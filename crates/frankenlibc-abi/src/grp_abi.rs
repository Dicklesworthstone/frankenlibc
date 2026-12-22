//! ABI layer for `<grp.h>` functions.
//!
//! Implements `getgrnam`, `getgrgid`, `getgrent`, `setgrent`, `endgrent`
//! using a files backend (parsing `/etc/group`).
//!
//! Returns pointers to thread-local static storage, matching glibc behavior
//! where each call overwrites the previous result.

#[cfg(not(feature = "owned-tls-cache"))]
use std::cell::RefCell;
use std::ffi::{CString, c_char, c_int};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use frankenlibc_core::errno;
use frankenlibc_core::nss::{Answer, Database, Service, SourceKind, Status};
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};

use crate::errno_abi::set_abi_errno;
use crate::malloc_abi::known_remaining;
use crate::nss_module::{self, EntDb, FilesFingerprint as FileFingerprint};
use crate::runtime_policy;
use crate::util::scan_c_string;

const GROUP_PATH: &str = "/etc/group";
const GROUP_PATH_ENV: &str = "FRANKENLIBC_GROUP_PATH";

unsafe fn bounded_cstr_bytes<'a>(ptr: *const c_char) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: ptr is a caller-provided C string; known_remaining bounds scans
    // over tracked malloc-backed buffers before they can cross allocation end.
    let (len, terminated) = unsafe { scan_c_string(ptr, known_remaining(ptr as usize)) };
    if !terminated {
        return None;
    }
    // SAFETY: scan_c_string observed len readable bytes before the terminator.
    Some(unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) })
}

fn tracked_object_fits<T>(ptr: *const T) -> bool {
    (ptr as usize) & (std::mem::align_of::<T>() - 1) == 0
        && known_remaining(ptr as usize)
            .is_none_or(|remaining| remaining >= std::mem::size_of::<T>())
}

fn effective_buffer_len(ptr: *const c_char, requested: libc::size_t) -> libc::size_t {
    known_remaining(ptr as usize).map_or(requested, |remaining| remaining.min(requested))
}

fn group_string_space(entry: &frankenlibc_core::grp::Group) -> Option<usize> {
    let mut needed = entry.gr_name.len().checked_add(1)?;
    needed = needed.checked_add(entry.gr_passwd.len())?.checked_add(1)?;
    for member in &entry.gr_mem {
        needed = needed.checked_add(member.len())?.checked_add(1)?;
    }
    Some(needed)
}

fn aligned_offset_from(base: *const c_char, offset: usize, align: usize) -> Option<usize> {
    debug_assert!(align.is_power_of_two());
    let addr = (base as usize).checked_add(offset)?;
    let padding = addr.wrapping_neg() & (align - 1);
    offset.checked_add(padding)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct CacheMetrics {
    hits: u64,
    misses: u64,
    reloads: u64,
    invalidations: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedGidLookup {
    gid: u32,
    generation: u64,
    entry: frankenlibc_core::grp::Group,
}

/// Thread-local storage for the most recent group result.
struct GrpStorage {
    gr: libc::group,
    /// Concatenated NUL-terminated strings backing the group fields.
    buf: Vec<u8>,
    /// Pointer array for gr_mem (NULL-terminated).
    mem_ptrs: Vec<*mut c_char>,
    /// File path for group backend (defaults to /etc/group).
    source_path: PathBuf,
    /// Cached C-compatible source path for the hot fingerprint probe.
    source_path_cstr: Option<CString>,
    /// Cached file content.
    file_cache: Option<Vec<u8>>,
    /// Fingerprint for the cached file snapshot.
    cache_fingerprint: Option<FileFingerprint>,
    /// Monotonic generation for cache reloads.
    cache_generation: u64,
    /// Generation used to build `entries`.
    entries_generation: u64,
    /// Parsed entries for iteration.
    entries: Vec<frankenlibc_core::grp::Group>,
    /// Physical line ends corresponding to `entries`; reentrant files
    /// enumeration must also fit the original line and parser pointer slots.
    entry_line_ends: Vec<usize>,
    /// Parse accounting from the most recent `entries` build.
    #[allow(dead_code)]
    last_parse_stats: frankenlibc_core::grp::ParseStats,
    /// Current iteration index for getgrent.
    iter_idx: usize,
    /// Successfully skipped physical lines within the current entry/EOF span.
    iter_scan_offset: usize,
    /// Cache hit/miss/reload/invalidation counters.
    cache_metrics: CacheMetrics,
    /// Most recent backend I/O error encountered while refreshing the cache.
    last_io_error: Option<c_int>,
    /// Last successful gid lookup for this cached file generation.
    last_gid_lookup: Option<CachedGidLookup>,
    /// The gid/generation currently materialized in `gr`, `buf`, and
    /// `mem_ptrs`, when it came from `fill_gid_lookup`.
    current_gid_result: Option<(u32, u64)>,
}

// SAFETY: answer buffers belong to one thread. The separate files iterator
// is protected by its process mutex and never publishes `gr` or `mem_ptrs`.
// Internal pointers are rebuilt before publishing a thread-local answer.
unsafe impl Send for GrpStorage {}

impl GrpStorage {
    fn new() -> Self {
        Self::new_with_path(Self::configured_source_path())
    }

    fn new_with_path(path: impl Into<PathBuf>) -> Self {
        let source_path = path.into();
        let source_path_cstr = Self::path_cstring(&source_path);
        Self {
            gr: unsafe { std::mem::zeroed() },
            buf: Vec::new(),
            mem_ptrs: Vec::new(),
            source_path,
            source_path_cstr,
            file_cache: None,
            cache_fingerprint: None,
            cache_generation: 0,
            entries_generation: 0,
            entries: Vec::new(),
            entry_line_ends: Vec::new(),
            last_parse_stats: frankenlibc_core::grp::ParseStats::default(),
            iter_idx: 0,
            iter_scan_offset: 0,
            cache_metrics: CacheMetrics::default(),
            last_io_error: None,
            last_gid_lookup: None,
            current_gid_result: None,
        }
    }

    fn path_cstring(path: &Path) -> Option<CString> {
        CString::new(path.as_os_str().as_bytes()).ok()
    }

    fn configured_source_path() -> PathBuf {
        crate::stdlib_abi::secure_var_os(GROUP_PATH_ENV)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(GROUP_PATH))
    }

    fn refresh_source_path_from_env(&mut self) {
        let configured = Self::configured_source_path();
        if configured == self.source_path {
            return;
        }

        self.source_path = configured;
        self.source_path_cstr = Self::path_cstring(&self.source_path);
        if self.file_cache.is_some() || !self.entries.is_empty() {
            self.cache_metrics.invalidations += 1;
        }
        self.file_cache = None;
        self.cache_fingerprint = None;
        self.entries.clear();
        self.entry_line_ends.clear();
        self.clear_lookup_cache();
        self.iter_idx = 0;
        self.iter_scan_offset = 0;
        self.entries_generation = 0;
        self.last_parse_stats = frankenlibc_core::grp::ParseStats::default();
        self.last_io_error = None;
    }

    fn file_fingerprint_cstr(path: &CString) -> Option<FileFingerprint> {
        let mut statbuf = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `path` is NUL-terminated and `statbuf` points to valid,
        // writable storage for libc to initialize.
        // Raw syscall, not `libc::stat` and not fl's own `stat()`. `libc::stat`
        // is a host call-through the replacement guard forbids -- and in a
        // release build it already binds to fl's export anyway, so it bought
        // nothing. fl's `stat()` would work but adds a decide/observe pair per
        // call for an internal cache check that no caller can observe.
        let rc = match unsafe {
            frankenlibc_core::syscall::sys_newfstatat(
                libc::AT_FDCWD,
                path.as_ptr() as *const u8,
                statbuf.as_mut_ptr() as *mut u8,
                0,
            )
        } {
            Ok(()) => 0,
            Err(_) => -1,
        };
        if rc != 0 {
            return None;
        }

        // SAFETY: newfstatat succeeded, so the stat buffer is initialized.
        let statbuf = unsafe { statbuf.assume_init() };
        FileFingerprint::from_stat(&statbuf)
    }

    fn file_fingerprint(path: &Path) -> Option<FileFingerprint> {
        let metadata = std::fs::metadata(path).ok()?;
        Some(FileFingerprint::from_metadata(&metadata))
    }

    fn current_file_fingerprint(&self, prefer_c_stat: bool) -> Option<FileFingerprint> {
        if prefer_c_stat {
            self.source_path_cstr
                .as_ref()
                .and_then(Self::file_fingerprint_cstr)
                .or_else(|| Self::file_fingerprint(&self.source_path))
        } else {
            Self::file_fingerprint(&self.source_path)
        }
    }

    /// Refresh cache from disk when fingerprint changes.
    ///
    /// Invalidation policy:
    /// - cache hit: retain parsed entries/cursor
    /// - reload or read failure: drop parsed entries and reset cursor
    fn refresh_cache(&mut self) {
        self.refresh_cache_with_probe(false);
    }

    fn refresh_cache_fast_stat(&mut self) {
        self.refresh_cache_with_probe(true);
    }

    fn refresh_cache_with_probe(&mut self, prefer_c_stat: bool) {
        self.refresh_source_path_from_env();
        let current_fp = self.current_file_fingerprint(prefer_c_stat);

        if let (Some(_), Some(cached_fp), Some(now_fp)) =
            (&self.file_cache, self.cache_fingerprint, current_fp)
            && cached_fp == now_fp
        {
            self.cache_metrics.hits += 1;
            self.last_io_error = None;
            return;
        }

        self.cache_metrics.misses += 1;

        match nss_module::read_files_snapshot(&self.source_path) {
            Ok((bytes, fingerprint)) => {
                let had_cache = self.file_cache.is_some();

                self.file_cache = Some(bytes);
                self.cache_fingerprint = fingerprint;
                self.cache_generation = self.cache_generation.wrapping_add(1);
                self.cache_metrics.reloads += 1;
                self.last_io_error = None;

                if had_cache {
                    self.entries.clear();
                    self.entry_line_ends.clear();
                    self.clear_lookup_cache();
                    self.iter_idx = 0;
                    self.iter_scan_offset = 0;
                    self.entries_generation = 0;
                    self.last_parse_stats = frankenlibc_core::grp::ParseStats::default();
                    self.cache_metrics.invalidations += 1;
                }
            }
            Err(err) => {
                if self.file_cache.is_some() || !self.entries.is_empty() {
                    self.cache_metrics.invalidations += 1;
                }
                self.file_cache = None;
                self.cache_fingerprint = None;
                self.entries.clear();
                self.entry_line_ends.clear();
                self.clear_lookup_cache();
                self.iter_idx = 0;
                self.iter_scan_offset = 0;
                self.entries_generation = 0;
                self.last_parse_stats = frankenlibc_core::grp::ParseStats::default();
                self.last_io_error = Some(err.raw_os_error().unwrap_or(errno::EIO));
            }
        }
    }

    fn current_content(&self) -> &[u8] {
        self.file_cache.as_deref().unwrap_or_default()
    }

    fn backend_io_error(&self) -> Option<c_int> {
        if self.file_cache.is_none() {
            self.last_io_error
        } else {
            None
        }
    }

    fn rebuild_entries(&mut self) {
        let (entries, stats) = frankenlibc_core::grp::parse_all_with_stats(self.current_content());
        let mut end = 0;
        let entry_line_ends = self
            .current_content()
            .split_inclusive(|&byte| byte == b'\n')
            .filter_map(|line| {
                end += line.len();
                frankenlibc_core::grp::parse_group_line(line).map(|_| end)
            })
            .collect();
        self.entries = entries;
        self.entry_line_ends = entry_line_ends;
        self.last_parse_stats = stats;
        self.iter_idx = 0;
        self.iter_scan_offset = 0;
        self.entries_generation = self.cache_generation;
    }

    fn enumeration_exceeds_buffer(&mut self, buffer: *const c_char, buflen: usize) -> bool {
        let content = self.current_content();
        let start = self
            .iter_idx
            .checked_sub(1)
            .and_then(|idx| self.entry_line_ends.get(idx))
            .copied()
            .unwrap_or(0)
            .max(self.iter_scan_offset);
        let entry_end = self.entry_line_ends.get(self.iter_idx).copied();
        let end = entry_end.unwrap_or(content.len());
        let mut consumed = start;
        let mut too_small = false;
        for line in content[start..end].split_inclusive(|&byte| byte == b'\n') {
            if frankenlibc_core::grp::files_lookup_exceeds_buffer(
                line,
                buffer as usize,
                buflen,
                |_| false,
            ) {
                too_small = true;
                break;
            }
            // Leave a valid record in place for an ERANGE retry; only skipped
            // lines and an observed EOF can advance without producing a row.
            if Some(consumed + line.len()) == entry_end {
                break;
            }
            consumed += line.len();
        }
        self.iter_scan_offset = consumed;
        too_small
    }

    fn clear_lookup_cache(&mut self) {
        self.last_gid_lookup = None;
        self.current_gid_result = None;
    }

    fn lookup_by_gid_cached(&mut self, gid: u32) -> Option<frankenlibc_core::grp::Group> {
        self.refresh_cache_fast_stat();
        if let Some(cached) = &self.last_gid_lookup
            && cached.gid == gid
            && cached.generation == self.cache_generation
        {
            return Some(cached.entry.clone());
        }

        let entry = frankenlibc_core::grp::lookup_by_gid(self.current_content(), gid)?;
        self.last_gid_lookup = Some(CachedGidLookup {
            gid,
            generation: self.cache_generation,
            entry: entry.clone(),
        });
        Some(entry)
    }

    fn fill_gid_lookup(&mut self, gid: u32) -> *mut libc::group {
        self.refresh_cache_fast_stat();
        if let Some(cached) = &self.last_gid_lookup
            && cached.gid == gid
            && cached.generation == self.cache_generation
        {
            if self.current_gid_result == Some((gid, self.cache_generation)) {
                return &mut self.gr as *mut libc::group;
            }

            let entry = cached.entry.clone();
            let result = self.fill_from(&entry);
            self.current_gid_result = Some((gid, self.cache_generation));
            return result;
        }

        match frankenlibc_core::grp::lookup_by_gid(self.current_content(), gid) {
            Some(entry) => {
                self.last_gid_lookup = Some(CachedGidLookup {
                    gid,
                    generation: self.cache_generation,
                    entry: entry.clone(),
                });
                let result = self.fill_from(&entry);
                self.current_gid_result = Some((gid, self.cache_generation));
                result
            }
            None => {
                self.current_gid_result = None;
                ptr::null_mut()
            }
        }
    }

    /// Populate the C struct from a parsed entry.
    fn fill_from(&mut self, entry: &frankenlibc_core::grp::Group) -> *mut libc::group {
        self.current_gid_result = None;

        // Colon-less NIS compat markers have NULL password/member fields in
        // glibc, rather than empty strings and a one-element NULL list.
        self.buf.clear();
        let name_off = 0;
        self.buf.extend_from_slice(&entry.gr_name);
        self.buf.push(0);
        let passwd_off = if entry.nis_compat_null_fields {
            None
        } else {
            let offset = self.buf.len();
            self.buf.extend_from_slice(&entry.gr_passwd);
            self.buf.push(0);
            Some(offset)
        };

        // Member strings
        let mut mem_offsets = Vec::with_capacity(entry.gr_mem.len());
        if !entry.nis_compat_null_fields {
            for member in &entry.gr_mem {
                mem_offsets.push(self.buf.len());
                self.buf.extend_from_slice(member);
                self.buf.push(0);
            }
        }

        let base = self.buf.as_ptr() as *mut c_char;

        // Build the NULL-terminated pointer array for gr_mem
        self.mem_ptrs.clear();
        for off in &mem_offsets {
            // SAFETY: offsets are within buf allocation.
            self.mem_ptrs.push(unsafe { base.add(*off) });
        }
        self.mem_ptrs.push(ptr::null_mut()); // NULL terminator

        // SAFETY: offsets are within buf allocation. Pointers are stable
        // because we don't resize buf/mem_ptrs again until the next fill_from call.
        self.gr = libc::group {
            gr_name: unsafe { base.add(name_off) },
            gr_passwd: passwd_off.map_or(ptr::null_mut(), |off| unsafe { base.add(off) }),
            gr_gid: entry.gr_gid,
            gr_mem: self.mem_ptrs.as_mut_ptr(),
        };

        &mut self.gr as *mut libc::group
    }

    // `cache_metrics()` stood here, gated `#[cfg(test)]` for the inline tests
    // that never compiled (bd-xh08pf). With those reconstructed against the
    // public ABI in tests/grp_abi_test.rs, the accessor had no caller in either
    // configuration. The `cache_metrics` FIELD is kept: it is still updated on
    // the live paths and is what a future metrics surface would read.
}

#[cfg(feature = "owned-tls-cache")]
static GRP_OWNED_TLS: crate::owned_tls_cache::OwnedTlsCache<GrpStorage> =
    crate::owned_tls_cache::OwnedTlsCache::new(GrpStorage::new);

#[cfg(not(feature = "owned-tls-cache"))]
thread_local! {
    static GRP_TLS: crate::util::TlsHeapCell<RefCell<GrpStorage>> =
        const { crate::util::TlsHeapCell::new() };
}

fn with_grp_storage<R>(callback: impl FnOnce(&mut GrpStorage) -> R) -> R {
    #[cfg(feature = "owned-tls-cache")]
    {
        GRP_OWNED_TLS.with(callback)
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        GRP_TLS.with(|slot| {
            slot.with_init(
                || RefCell::new(GrpStorage::new()),
                |cell| {
                    let mut storage = cell.borrow_mut();
                    callback(&mut storage)
                },
            )
        })
    }
}

static GROUP_ENUMERATION: std::sync::Mutex<Option<GrpStorage>> = std::sync::Mutex::new(None);

fn with_grp_enumeration<R>(callback: impl FnOnce(&mut GrpStorage) -> R) -> R {
    let mut storage = GROUP_ENUMERATION.lock().unwrap_or_else(|e| e.into_inner());
    callback(storage.get_or_insert_with(GrpStorage::new))
}

pub(crate) struct GroupFilesForkGuard {
    _group: std::sync::MutexGuard<'static, Option<GrpStorage>>,
}

pub(crate) fn try_lock_group_files_for_fork() -> Option<GroupFilesForkGuard> {
    Some(GroupFilesForkGuard {
        _group: nss_module::try_lock_account_state(&GROUP_ENUMERATION)?,
    })
}

/// Fill thread-local group struct from a parsed entry.
/// Used by `fgetgrent` in `unistd_abi` to avoid duplicating TLS storage.
pub(crate) fn fill_group_from_entry(entry: &frankenlibc_core::grp::Group) -> *mut libc::group {
    with_grp_storage(|storage| storage.fill_from(entry))
}

// ---------------------------------------------------------------------------
// Name Service Switch dispatch
// ---------------------------------------------------------------------------
//
// nsswitch.conf's `group:` line picks the sources: `files`/`compat` run the
// native backend, anything else a `libnss_<name>.so.2` module. `[SUCCESS=merge]`
// folds the members of same-named, same-gid groups from later sources in.

#[derive(Clone, Copy)]
enum GrKey<'a> {
    Name(&'a [u8]),
    Gid(u32),
}

/// The files source. `buffer` is the caller's (address, length) for the `_r`
/// entry points, whose files lookups glibc runs inside that buffer.
fn files_group_answer(
    key: GrKey<'_>,
    buffer: Option<(usize, usize)>,
) -> Answer<frankenlibc_core::grp::Group> {
    with_grp_storage(|storage| {
        let found = match key {
            GrKey::Name(name) => {
                storage.refresh_cache();
                frankenlibc_core::grp::lookup_by_name(storage.current_content(), name)
            }
            GrKey::Gid(gid) => storage.lookup_by_gid_cached(gid),
        };
        // Same snapshot the lookup just used.
        if buffer.is_some_and(|(addr, buflen)| {
            frankenlibc_core::grp::files_lookup_exceeds_buffer(
                storage.current_content(),
                addr,
                buflen,
                |entry| match key {
                    GrKey::Name(name) => entry.gr_name == name,
                    GrKey::Gid(gid) => entry.gr_gid == gid,
                },
            )
        }) {
            return Answer::BufferTooSmall;
        }
        match found {
            Some(entry) => Answer::Found(entry),
            None => match storage.backend_io_error() {
                Some(err) => Answer::Unavailable(err),
                None => Answer::NotFound,
            },
        }
    })
}

fn group_switch(
    services: &[Service],
    key: GrKey<'_>,
    buffer: Option<(usize, usize)>,
) -> Answer<frankenlibc_core::grp::Group> {
    if nss_module::is_files_only(services) {
        return files_group_answer(key, buffer);
    }
    let mut merge = nss_module::merge_group;
    frankenlibc_core::nss::lookup(
        services,
        |service| match service.kind() {
            SourceKind::Files => files_group_answer(key, buffer),
            SourceKind::Module => match key {
                GrKey::Name(name) => nss_module::getgrnam(service.name(), name),
                GrKey::Gid(gid) => nss_module::getgrgid(service.name(), gid),
            },
        },
        Some(&mut merge),
    )
}

/// A non-reentrant lookup's result in thread-local storage, or NULL with the
/// backend error, if any. A hit and an ordinary miss both clear errno.
fn static_group(answer: Answer<frankenlibc_core::grp::Group>) -> (*mut libc::group, Option<c_int>) {
    match answer {
        Answer::Found(entry) => (fill_group_from_entry(&entry), None),
        Answer::NotFound => (ptr::null_mut(), None),
        Answer::Unavailable(err) | Answer::TryAgain(err) => (ptr::null_mut(), Some(err)),
        Answer::BufferTooSmall => (ptr::null_mut(), Some(libc::ERANGE)),
    }
}

/// A reentrant lookup's return code: fill the caller's buffers on success.
///
/// # Safety
/// As for [`fill_group_r`].
/// GNU group snapshots reserve another pointer slot beyond the final NULL.
/// The first merge snapshot is heap-aligned; the final copy must account for
/// the actual caller address. Both admission checks are observable ERANGE.
fn group_merge_space(entry: &frankenlibc_core::grp::Group, base: *const c_char) -> Option<usize> {
    let strings = group_string_space(entry)?;
    let pointers = entry.gr_mem.len().checked_add(2)?;
    aligned_offset_from(base, strings, std::mem::align_of::<*mut c_char>())?
        .checked_add(pointers.checked_mul(std::mem::size_of::<*mut c_char>())?)
}

unsafe fn reentrant_group(
    key: GrKey<'_>,
    files_only: bool,
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
) -> c_int {
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    use frankenlibc_core::nss::Action;

    let capacity = effective_buffer_len(buf, buflen);
    let files = || {
        let mut invoked = false;
        let answer = nss_module::write_account_answer(
            files_group_answer(key, Some((buf as usize, capacity))),
            |entry| {
                let mut written = ptr::null_mut();
                invoked = true;
                // SAFETY: caller storage is validated; defer publication of
                // the result pointer until the source policy selects it.
                unsafe { fill_group_r(&entry, grp, buf, capacity, &mut written) }
            },
        );
        nss_module::AccountCall { answer, invoked }
    };
    if files_only {
        // SAFETY: the files writer and caller's output slot are valid here.
        // Files-only NSS entry points report the status without replacing errno.
        let rc = unsafe { nss_module::finish_account_r(files().answer, grp, result) };
        unsafe { set_abi_errno(saved_errno) };
        return rc;
    }

    struct WrittenGroup {
        entry: frankenlibc_core::grp::Group,
        current: bool,
    }
    let services = nss_module::services(Database::Group);
    let mut held: Option<WrittenGroup> = None;
    let mut selected = Answer::NotFound;
    for (index, service) in services.iter().enumerate() {
        let call = match service.kind() {
            SourceKind::Files => files(),
            // SAFETY: the callback signature matches the group key and
            // receives the caller's exact buffer, including alignment.
            SourceKind::Module => unsafe {
                match key {
                    GrKey::Name(name) => nss_module::account_by_name_r(
                        service.name(),
                        "getgrnam_r",
                        name,
                        grp,
                        buf,
                        capacity,
                    ),
                    GrKey::Gid(gid) => nss_module::account_by_id_r(
                        service.name(),
                        "getgrgid_r",
                        gid,
                        grp,
                        buf,
                        capacity,
                    ),
                }
            },
        };
        if matches!(call.answer, Answer::BufferTooSmall) {
            selected = Answer::BufferTooSmall;
            break;
        }
        let answer = match call.answer {
            Answer::Found(()) => Answer::Found(WrittenGroup {
                // SAFETY: SUCCESS established all group fields. Own them
                // before another source can overwrite the shared buffer.
                entry: unsafe { nss_module::group_from_c(&*grp) },
                current: true,
            }),
            Answer::NotFound => Answer::NotFound,
            Answer::Unavailable(error) => Answer::Unavailable(error),
            Answer::TryAgain(error) => Answer::TryAgain(error),
            Answer::BufferTooSmall => unreachable!(),
        };
        let answer = match held.take() {
            Some(mut kept) => {
                // A missing entry point cannot overwrite a held layout.
                kept.current &= !call.invoked;
                if let Answer::Found(next) = answer
                    && nss_module::merge_group(&mut kept.entry, next.entry)
                {
                    kept.current = false;
                    if group_merge_space(&kept.entry, buf).is_none_or(|need| need > capacity) {
                        selected = Answer::BufferTooSmall;
                        break;
                    }
                }
                Answer::Found(kept)
            }
            None => answer,
        };
        let last = index + 1 == services.len();
        let status = match &answer {
            Answer::Found(_) => Status::Success,
            Answer::NotFound => Status::NotFound,
            Answer::Unavailable(_) => Status::Unavailable,
            Answer::TryAgain(_) => Status::TryAgain,
            Answer::BufferTooSmall => unreachable!(),
        };
        let action = service.action(status);
        match (answer, action) {
            (Answer::Found(value), Action::Merge) if !last => {
                // Admit the private snapshot before consulting another source.
                // It has the same capacity as the caller, but malloc alignment.
                if group_merge_space(&value.entry, ptr::null()).is_none_or(|need| need > capacity) {
                    selected = Answer::BufferTooSmall;
                    break;
                }
                held = Some(value);
            }
            (answer, Action::Return | Action::Merge) => {
                selected = answer;
                break;
            }
            (answer, Action::Continue) if last => {
                selected = answer;
                break;
            }
            (_, Action::Continue) => {}
        }
    }
    let answer = nss_module::write_account_answer(selected, |selected| {
        if selected.current {
            // Preserve a successful provider's original pointer layout.
            return 0;
        }
        if group_merge_space(&selected.entry, buf).is_none_or(|need| need > capacity) {
            return libc::ERANGE;
        }
        let mut written = ptr::null_mut();
        // SAFETY: a merge or later callback invalidated the original layout;
        // reconstruct the selected owned snapshot in the same bounded buffer.
        unsafe { fill_group_r(&selected.entry, grp, buf, capacity, &mut written) }
    });
    // SAFETY: SUCCESS has filled grp; entry validated result's pointer slot.
    unsafe { nss_module::finish_account_r(answer, grp, result) }
}

/// The files source's contribution to `user`'s supplementary groups: every
/// group listing `user` as a member, except `base`, in file order.
fn files_initgroups_segment(user: &[u8], base: u32) -> (Status, Vec<u32>) {
    let content = match with_grp_storage(|storage| {
        storage.refresh_cache();
        storage
            .file_cache
            .clone()
            .ok_or_else(|| storage.backend_io_error().unwrap_or(libc::ENOENT))
    }) {
        Ok(content) => content,
        Err(_) => return (Status::Unavailable, Vec::new()),
    };
    let mut segment = Vec::new();
    for line in content.split(|&b| b == b'\n') {
        let Some(group) = frankenlibc_core::grp::parse_group_line(line) else {
            continue;
        };
        if group.gr_gid != base
            && group.gr_mem.iter().any(|m| m.as_slice() == user)
            && !segment.contains(&group.gr_gid)
        {
            segment.push(group.gr_gid);
        }
    }
    let status = if segment.is_empty() {
        Status::NotFound
    } else {
        Status::Success
    };
    (status, segment)
}

/// Append this files provider's supplementary groups to the NSS caller's
/// growable array. Unlike the public getgrouplist dispatcher, a provider keeps
/// duplicate GIDs and the caller's existing prefix; de-duplication belongs to
/// the dispatcher. A positive limit bounds the complete resulting array.
///
/// # Safety
/// The scalar slots must be writable and non-aliasing. `groupsp` owns a
/// realloc-compatible allocation of `*size` GIDs with `*start` initialized
/// entries, or a null pointer with zero capacity. `user` is a C string.
pub(crate) unsafe fn files_initgroups_dyn(
    user: *const c_char,
    base: libc::gid_t,
    start: *mut libc::c_long,
    size: *mut libc::c_long,
    groupsp: *mut *mut libc::gid_t,
    limit: libc::c_long,
) -> Result<bool, c_int> {
    // Validate before inspecting the user or opening its account database.
    let mut output = unsafe { InitgroupsArray::new(start, size, groupsp, limit) }?;
    // SAFETY: the caller supplies a C string; tracked allocations are bounded.
    let user = unsafe { bounded_cstr_bytes(user) }.ok_or(libc::EINVAL)?;
    with_grp_storage(|storage| {
        storage.refresh_cache();
        if let Some(error) = storage.backend_io_error() {
            return Err(error);
        }
        let mut appended = false;
        for line in storage.current_content().split(|&byte| byte == b'\n') {
            let Some(group) = frankenlibc_core::grp::parse_group_line(line) else {
                continue;
            };
            if group.gr_gid == base || !group.gr_mem.iter().any(|member| member.as_slice() == user)
            {
                continue;
            }
            if !unsafe { output.append(group.gr_gid) }? {
                break;
            }
            appended = true;
        }
        Ok(appended)
    })
}

/// Append a provider's selected GIDs without changing its duplicate policy.
/// Both files and compat providers use the same checked allocation ownership
/// and partial-result publication as the public NSS growable-array contract.
///
/// # Safety
/// The slots and allocation obey [`files_initgroups_dyn`]'s array contract.
/// `gids` does not alias that allocation or any of the scalar output slots.
pub(crate) unsafe fn append_initgroups_dyn(
    gids: &[libc::gid_t],
    start: *mut libc::c_long,
    size: *mut libc::c_long,
    groupsp: *mut *mut libc::gid_t,
    limit: libc::c_long,
) -> Result<bool, c_int> {
    // SAFETY: the provider retains the caller's array contract.
    let mut output = unsafe { InitgroupsArray::new(start, size, groupsp, limit) }?;
    let mut appended = false;
    for &gid in gids {
        if !unsafe { output.append(gid) }? {
            break;
        }
        appended = true;
    }
    Ok(appended)
}

/// A borrowed, validated NSS output array. It never owns or frees the array;
/// every successful resize/append is immediately visible in the caller slots.
struct InitgroupsArray {
    start: *mut libc::c_long,
    size: *mut libc::c_long,
    groupsp: *mut *mut libc::gid_t,
    count: libc::c_long,
    capacity: libc::c_long,
    groups: *mut libc::gid_t,
    limit: libc::c_long,
}

impl InitgroupsArray {
    unsafe fn new(
        start: *mut libc::c_long,
        size: *mut libc::c_long,
        groupsp: *mut *mut libc::gid_t,
        limit: libc::c_long,
    ) -> Result<Self, c_int> {
        if start.is_null()
            || size.is_null()
            || groupsp.is_null()
            || !tracked_object_fits(start)
            || !tracked_object_fits(size)
            || !tracked_object_fits(groupsp)
        {
            return Err(libc::EINVAL);
        }
        // SAFETY: these complete, aligned slots are writable under the ABI.
        let (count, capacity, groups) = unsafe { (*start, *size, *groupsp) };
        if count < 0 || capacity < 0 || count > capacity {
            return Err(libc::EINVAL);
        }
        let bytes = usize::try_from(capacity)
            .ok()
            .and_then(|count| count.checked_mul(std::mem::size_of::<libc::gid_t>()))
            .filter(|&bytes| bytes <= isize::MAX as usize)
            .ok_or(libc::EINVAL)?;
        if (capacity != 0 && groups.is_null())
            || (groups as usize) & (std::mem::align_of::<libc::gid_t>() - 1) != 0
            || (!groups.is_null()
                && known_remaining(groups as usize).is_some_and(|remaining| remaining < bytes))
        {
            return Err(libc::EINVAL);
        }
        Ok(Self {
            start,
            size,
            groupsp,
            count,
            capacity,
            groups,
            limit,
        })
    }

    /// Return false only when the caller's positive limit is already reached.
    unsafe fn append(&mut self, gid: libc::gid_t) -> Result<bool, c_int> {
        if self.limit > 0 && self.count >= self.limit {
            return Ok(false);
        }
        if self.count == self.capacity {
            let ceiling = if self.limit > 0 {
                self.limit
            } else {
                libc::c_long::MAX
            };
            let next = self.capacity.saturating_mul(2).max(1).min(ceiling);
            let bytes = usize::try_from(next)
                .ok()
                .and_then(|count| count.checked_mul(std::mem::size_of::<libc::gid_t>()))
                .filter(|&bytes| bytes <= isize::MAX as usize);
            let Some(bytes) = bytes.filter(|_| next > self.capacity) else {
                return Err(libc::ENOMEM);
            };
            let resized = if self.groups.is_null()
                || known_remaining(self.groups as usize).is_some()
            {
                // SAFETY: public realloc preserves native/tracked ownership.
                unsafe { crate::malloc_abi::realloc(self.groups.cast(), bytes) }
            } else {
                // Normalize untracked or bootstrap-hidden allocations before
                // asking the host allocator to resize them. Preparation may
                // move the allocation, even when the subsequent resize fails.
                let old_bytes = (self.capacity as usize)
                    .checked_mul(std::mem::size_of::<libc::gid_t>())
                    .ok_or(libc::ENOMEM)?;
                let Some(prepared) = (unsafe {
                    crate::malloc_abi::prepare_host_realloc_buffer(self.groups.cast(), old_bytes)
                }) else {
                    return Err(libc::ENOMEM);
                };
                self.groups = prepared.cast();
                unsafe { *self.groupsp = self.groups };
                // SAFETY: preparation established host-compatible ownership.
                let resized =
                    unsafe { crate::malloc_abi::host_passthrough_realloc(prepared, bytes) };
                let (live, live_bytes) = if resized.is_null() {
                    (prepared, old_bytes)
                } else {
                    (resized, bytes)
                };
                crate::malloc_abi::finish_host_realloc_buffer(live, live_bytes);
                resized
            };
            let resized = resized.cast::<libc::gid_t>();
            if resized.is_null() {
                return Err(libc::ENOMEM);
            }
            self.groups = resized;
            self.capacity = next;
            // SAFETY: keep the caller's live allocation and capacity together.
            unsafe {
                *self.groupsp = self.groups;
                *self.size = self.capacity;
            }
        }
        // SAFETY: count is below capacity and every earlier prefix stays live.
        unsafe {
            *self.groups.add(self.count as usize) = gid;
            self.count += 1;
            *self.start = self.count;
        }
        Ok(true)
    }
}

/// `user`'s group list as `getgrouplist`/`initgroups` compute it: `base`
/// first, then each initgroups source's groups (nsswitch.conf `initgroups:`,
/// else `group:`), de-duplicated against earlier sources. `limit` is passed
/// to modules (`-1` for none).
pub(crate) fn initgroups_list(user: &[u8], base: u32, limit: i64) -> Vec<u32> {
    let (services, explicit_line) = nss_module::initgroups_policy();
    let mut groups = vec![base];
    for service in services.iter() {
        let (status, segment) = match service.kind() {
            SourceKind::Files => files_initgroups_segment(user, base),
            SourceKind::Module => nss_module::initgroups_segment(
                service.name(),
                user,
                base,
                &groups,
                limit as std::ffi::c_long,
            ),
        };
        frankenlibc_core::nss::append_initgroups_segment(&mut groups, &segment);
        if frankenlibc_core::nss::initgroups_stops(service, status, explicit_line) {
            break;
        }
    }
    groups
}

fn group_backend_io_error() -> Option<c_int> {
    with_grp_storage(|storage| storage.backend_io_error())
}

fn do_getgrnam(name: &[u8]) -> *mut libc::group {
    with_grp_storage(|storage| {
        storage.refresh_cache();
        match frankenlibc_core::grp::lookup_by_name(storage.current_content(), name) {
            Some(entry) => storage.fill_from(&entry),
            None => ptr::null_mut(),
        }
    })
}

fn do_getgrgid(gid: u32) -> *mut libc::group {
    with_grp_storage(|storage| storage.fill_gid_lookup(gid))
}

/// POSIX `getgrnam` — look up group entry by name.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getgrnam(name: *const c_char) -> *mut libc::group {
    if name.is_null() {
        return ptr::null_mut();
    }

    let (_, decision) =
        runtime_policy::decide(ApiFamily::Resolver, name as usize, 0, false, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EACCES) };
        runtime_policy::observe(ApiFamily::Resolver, decision.profile, 15, true);
        return ptr::null_mut();
    }

    let Some(name_bytes) = (unsafe { bounded_cstr_bytes(name) }) else {
        runtime_policy::observe(ApiFamily::Resolver, decision.profile, 15, true);
        return ptr::null_mut();
    };
    let services = nss_module::services(Database::Group);
    let (result, err) = if nss_module::is_files_only(&services) {
        let result = do_getgrnam(name_bytes);
        (
            result,
            result.is_null().then(group_backend_io_error).flatten(),
        )
    } else {
        static_group(group_switch(&services, GrKey::Name(name_bytes), None))
    };
    runtime_policy::observe(ApiFamily::Resolver, decision.profile, 15, result.is_null());
    // SAFETY: publish only the final lookup status to this thread's errno.
    unsafe { set_abi_errno(err.unwrap_or(0)) };
    result
}

/// POSIX `getgrgid` — look up group entry by group ID.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getgrgid(gid: libc::gid_t) -> *mut libc::group {
    let (_, decision) = runtime_policy::decide(ApiFamily::Resolver, 0, 0, false, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EACCES) };
        runtime_policy::observe(ApiFamily::Resolver, decision.profile, 15, true);
        return ptr::null_mut();
    }

    let services = nss_module::services(Database::Group);
    let (result, err) = if nss_module::is_files_only(&services) {
        let result = do_getgrgid(gid);
        (
            result,
            result.is_null().then(group_backend_io_error).flatten(),
        )
    } else {
        static_group(group_switch(&services, GrKey::Gid(gid), None))
    };
    runtime_policy::observe(ApiFamily::Resolver, decision.profile, 15, result.is_null());
    // SAFETY: publish only the final lookup status to this thread's errno.
    unsafe { set_abi_errno(err.unwrap_or(0)) };
    result
}

/// POSIX `setgrent` — rewind the group iteration cursor.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setgrent() {
    nss_module::account_setent(EntDb::Group);
}

/// Rewind only the native files source, without invoking NSS modules.
pub(crate) fn files_setgrent() -> c_int {
    with_grp_enumeration(|storage| {
        storage.refresh_cache();
        storage.rebuild_entries();
        storage.backend_io_error().unwrap_or(0)
    })
}

/// POSIX `endgrent` — close group enumeration and free cached data.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn endgrent() {
    nss_module::account_endent(EntDb::Group);
}

/// Release only the files source's snapshot and enumeration state.
pub(crate) fn files_endgrent() {
    with_grp_enumeration(|storage| {
        if storage.file_cache.is_some() || !storage.entries.is_empty() {
            storage.cache_metrics.invalidations += 1;
        }
        storage.entries.clear();
        storage.entry_line_ends.clear();
        storage.clear_lookup_cache();
        storage.iter_idx = 0;
        storage.iter_scan_offset = 0;
        storage.file_cache = None;
        storage.cache_fingerprint = None;
        storage.entries_generation = 0;
        storage.last_parse_stats = frankenlibc_core::grp::ParseStats::default();
    });
}

/// POSIX `getgrent` — return the next group entry in iteration order.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getgrent() -> *mut libc::group {
    nss_module::account_getgrent()
}

/// POSIX `getgrnam_r` — reentrant version of `getgrnam`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getgrnam_r(
    name: *const c_char,
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
) -> c_int {
    // SAFETY: forward the public reentrant lookup contract.
    unsafe { getgrnam_r_impl(name, grp, buf, buflen, result, false) }
}

/// Files-module lookup: never re-enter the configured NSS service chain.
pub(crate) unsafe fn files_getgrnam_r(
    name: *const c_char,
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
) -> c_int {
    // SAFETY: caller supplies the same buffers as getgrnam_r.
    unsafe { getgrnam_r_impl(name, grp, buf, buflen, result, true) }
}

unsafe fn getgrnam_r_impl(
    name: *const c_char,
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
    files_only: bool,
) -> c_int {
    if name.is_null() || grp.is_null() || buf.is_null() || result.is_null() {
        return libc::EINVAL;
    }
    if !tracked_object_fits(result as *const *mut libc::group) {
        return libc::EINVAL;
    }

    // SAFETY: result is non-null.
    unsafe { *result = ptr::null_mut() };
    if !tracked_object_fits(grp as *const libc::group) {
        return libc::EINVAL;
    }

    let (_, decision) =
        runtime_policy::decide(ApiFamily::Resolver, name as usize, 0, false, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Resolver, decision.profile, 15, true);
        return libc::EACCES;
    }

    let Some(name_bytes) = (unsafe { bounded_cstr_bytes(name) }) else {
        runtime_policy::observe(ApiFamily::Resolver, decision.profile, 15, true);
        return libc::EINVAL;
    };
    // A miss leaves *result NULL and returns 0.
    let rc = unsafe {
        reentrant_group(
            GrKey::Name(name_bytes),
            files_only,
            grp,
            buf,
            buflen,
            result,
        )
    };
    runtime_policy::observe(ApiFamily::Resolver, decision.profile, 15, rc != 0);
    rc
}

/// POSIX `getgrgid_r` — reentrant version of `getgrgid`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getgrgid_r(
    gid: libc::gid_t,
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
) -> c_int {
    // SAFETY: forward the public reentrant lookup contract.
    unsafe { getgrgid_r_impl(gid, grp, buf, buflen, result, false) }
}

/// Files-module lookup by gid, independent of nsswitch.conf.
pub(crate) unsafe fn files_getgrgid_r(
    gid: libc::gid_t,
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
) -> c_int {
    // SAFETY: caller supplies the same buffers as getgrgid_r.
    unsafe { getgrgid_r_impl(gid, grp, buf, buflen, result, true) }
}

unsafe fn getgrgid_r_impl(
    gid: libc::gid_t,
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
    files_only: bool,
) -> c_int {
    if grp.is_null() || buf.is_null() || result.is_null() {
        return libc::EINVAL;
    }
    if !tracked_object_fits(result as *const *mut libc::group) {
        return libc::EINVAL;
    }

    // SAFETY: result is non-null.
    unsafe { *result = ptr::null_mut() };
    if !tracked_object_fits(grp as *const libc::group) {
        return libc::EINVAL;
    }

    let (_, decision) = runtime_policy::decide(ApiFamily::Resolver, 0, 0, false, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::Resolver, decision.profile, 15, true);
        return libc::EACCES;
    }

    let rc = unsafe { reentrant_group(GrKey::Gid(gid), files_only, grp, buf, buflen, result) };
    runtime_policy::observe(ApiFamily::Resolver, decision.profile, 15, rc != 0);
    rc
}

/// Fill a caller-provided `libc::group` and string buffer for `_r` variants.
///
/// Buffer layout: name\0passwd\0mem0\0mem1\0...\0 [padding] [ptr_array]
///
/// # Safety
///
/// `grp`, `buf`, `result` must be valid writable pointers. `buflen` must be
/// capped to the actual writable size of `buf`.
pub(crate) unsafe fn fill_group_r(
    entry: &frankenlibc_core::grp::Group,
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
) -> c_int {
    // Calculate needed string space
    let Some(str_needed) = group_string_space(entry) else {
        return libc::ERANGE;
    };

    // Pointer array needs (n_members + 1) * sizeof(*mut c_char), aligned
    let Some(n_ptrs) = entry.gr_mem.len().checked_add(1) else {
        return libc::ERANGE;
    };
    let ptr_size = std::mem::size_of::<*mut c_char>();
    let ptr_align = std::mem::align_of::<*mut c_char>();

    let base = buf;

    // Align the pointer array address, not just the offset, because callers
    // may pass an interior byte pointer as their scratch buffer.
    let Some(ptr_start) = aligned_offset_from(base, str_needed, ptr_align) else {
        return libc::ERANGE;
    };
    let Some(ptr_bytes) = n_ptrs.checked_mul(ptr_size) else {
        return libc::ERANGE;
    };
    let Some(total_needed) = ptr_start.checked_add(ptr_bytes) else {
        return libc::ERANGE;
    };

    if buflen < total_needed {
        return libc::ERANGE;
    }

    let mut off = 0usize;

    // SAFETY: all writes are within [buf, buf+buflen) since total_needed <= buflen.
    unsafe {
        // gr_name
        let name_ptr = base.add(off);
        ptr::copy_nonoverlapping(
            entry.gr_name.as_ptr().cast::<c_char>(),
            name_ptr,
            entry.gr_name.len(),
        );
        *base.add(off + entry.gr_name.len()) = 0;
        off += entry.gr_name.len() + 1;

        // gr_passwd
        let passwd_ptr = base.add(off);
        ptr::copy_nonoverlapping(
            entry.gr_passwd.as_ptr().cast::<c_char>(),
            passwd_ptr,
            entry.gr_passwd.len(),
        );
        *base.add(off + entry.gr_passwd.len()) = 0;
        off += entry.gr_passwd.len() + 1;

        // Member strings
        let ptr_array = base.add(ptr_start).cast::<*mut c_char>();
        for (i, member) in entry.gr_mem.iter().enumerate() {
            let mem_ptr = base.add(off);
            ptr::copy_nonoverlapping(member.as_ptr().cast::<c_char>(), mem_ptr, member.len());
            *base.add(off + member.len()) = 0;
            off += member.len() + 1;
            *ptr_array.add(i) = mem_ptr;
        }
        // NULL terminator for the pointer array
        *ptr_array.add(entry.gr_mem.len()) = ptr::null_mut();

        (*grp) = libc::group {
            gr_name: name_ptr,
            gr_passwd: if entry.nis_compat_null_fields {
                ptr::null_mut()
            } else {
                passwd_ptr
            },
            gr_gid: entry.gr_gid,
            gr_mem: ptr_array,
        };

        *result = grp;
    }

    0
}

/// GNU `getgrent_r` — reentrant version of `getgrent`.
///
/// Iterates through `/etc/group` entries, filling a caller-provided buffer.
/// Returns 0 on success, `ENOENT` at end of file, `ERANGE` if buffer too small.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getgrent_r(
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
) -> c_int {
    // SAFETY: forward the public reentrant enumeration contract.
    unsafe { getgrent_r_impl(grp, buf, buflen, result, false) }
}

/// Enumerate the files source without consulting other NSS services.
/// EOF is a successful null result; real backend errors retain their errno.
pub(crate) unsafe fn files_getgrent_r(
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
) -> c_int {
    // SAFETY: caller supplies the same buffers as getgrent_r.
    unsafe { getgrent_r_impl(grp, buf, buflen, result, true) }
}

unsafe fn getgrent_r_impl(
    grp: *mut libc::group,
    buf: *mut c_char,
    buflen: libc::size_t,
    result: *mut *mut libc::group,
    files_only: bool,
) -> c_int {
    if grp.is_null() || buf.is_null() || result.is_null() {
        return libc::EINVAL;
    }
    if !tracked_object_fits(result as *const *mut libc::group) {
        return libc::EINVAL;
    }

    unsafe { *result = ptr::null_mut() };
    if !tracked_object_fits(grp as *const libc::group) {
        return libc::EINVAL;
    }

    if !files_only {
        // SAFETY: the complete group, result slot and effective buffer have
        // been validated. Direct files providers take the branch below.
        return unsafe {
            nss_module::account_getent_r(
                EntDb::Group,
                grp,
                buf,
                effective_buffer_len(buf, buflen),
                result,
            )
        };
    }

    with_grp_enumeration(|storage| {
        storage.refresh_cache();

        if storage.entries_generation != storage.cache_generation {
            storage.rebuild_entries();
        }

        if storage.enumeration_exceeds_buffer(buf, effective_buffer_len(buf, buflen)) {
            return libc::ERANGE;
        }

        if storage.iter_idx >= storage.entries.len() {
            if let Some(err) = storage.backend_io_error() {
                return err;
            }
            return 0;
        }

        let entry = storage.entries[storage.iter_idx].clone();
        let rc =
            unsafe { fill_group_r(&entry, grp, buf, effective_buffer_len(buf, buflen), result) };
        if rc == 0 {
            storage.iter_idx += 1;
        }
        rc
    })
}

// ---------------------------------------------------------------------------
// gid_from_group / group_from_gid (BSD libutil pwcache)
// ---------------------------------------------------------------------------
//
// Mirrors of uid_from_user / user_from_uid (pwd_abi), wrapping
// getgrnam/getgrgid with the same "lookup or report" interface used
// by ls -l, find -group, etc.

/// BSD `gid_from_group(name, gid)` — look up the gid for `name` and
/// store it through `*gid`. Returns 0 on success, -1 if `name` is
/// NULL or no matching group exists.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string or NULL. `gid`,
/// when non-NULL, must point to writable `gid_t` storage.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn gid_from_group(name: *const c_char, gid: *mut libc::gid_t) -> c_int {
    if name.is_null() {
        return -1;
    }
    // SAFETY: caller-supplied C string.
    let g = unsafe { getgrnam(name) };
    if g.is_null() {
        return -1;
    }
    if !gid.is_null() {
        // SAFETY: g is a valid group struct returned by our getgrnam.
        unsafe { *gid = (*g).gr_gid };
    }
    0
}

/// BSD `group_from_gid(gid, nogroup)` — return a pointer to a static
/// C string with the group name matching `gid`. If no group matches:
/// * with `nogroup == 0`, returns NULL;
/// * with `nogroup != 0`, formats `gid` as decimal ASCII into a
///   process-static buffer and returns its pointer.
///
/// The returned pointer is owned by the runtime and remains valid
/// until the next call to `group_from_gid` from any thread.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn group_from_gid(gid: libc::gid_t, nogroup: c_int) -> *const c_char {
    use std::sync::Mutex;
    static FALLBACK: Mutex<[u8; 24]> = Mutex::new([0; 24]);

    // SAFETY: getgrgid returns either NULL or a group in process-
    // static storage owned by our grp_abi machinery.
    let g = unsafe { getgrgid(gid) };
    if !g.is_null() {
        // SAFETY: gr_name is a valid C string in the same static storage.
        let name = unsafe { (*g).gr_name };
        if !name.is_null() {
            return name as *const c_char;
        }
    }
    if nogroup == 0 {
        return std::ptr::null();
    }

    let mut guard = FALLBACK.lock().unwrap_or_else(|p| p.into_inner());
    let buf: &mut [u8; 24] = &mut guard;
    let mut tmp = [0u8; 23];
    let mut len = 0usize;
    let mut v = gid as u64;
    if v == 0 {
        tmp[0] = b'0';
        len = 1;
    } else {
        while v > 0 {
            tmp[len] = b'0' + (v % 10) as u8;
            len += 1;
            v /= 10;
        }
    }
    for i in 0..len {
        buf[i] = tmp[len - 1 - i];
    }
    buf[len] = 0;
    let ptr = buf.as_ptr() as *const c_char;
    drop(guard);
    ptr
}

/// Keep the creator's group caches borrowed while a native worker is tested.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn with_group_cache_borrows_for_tests<R>(f: impl FnOnce() -> R) -> R {
    with_grp_storage(|_| f())
}

// The inline `#[cfg(test)] mod tests` that stood here never compiled: lib.rs
// declares this module `#[cfg(not(test))]`, so the two cfgs are mutually
// exclusive and its two tests built in neither configuration (bd-xh08pf).
//
// Both are reconstructed in tests/grp_abi_test.rs against the PUBLIC entry
// points — `getgrent_skips_malformed_and_comment_lines` and
// `getgrent_restarts_when_the_group_file_changes_mid_iteration` — rather than
// relocated, because they reached module-private state (`GrpStorage::
// new_with_path`, `cache_metrics()`, `iter_idx`, `entries_generation`) and
// widening the ABI surface to expose internal counters would be a worse trade
// than asserting the behaviour those counters produce. The internal hit/miss/
// reload tallies are dropped: they have no caller-visible consequence beyond
// the two behaviours now covered. tests/no_dead_inline_tests.rs enforces that
// no new dead block appears here.
