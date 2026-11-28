//! ABI layer for `<dirent.h>` functions (`opendir`, `readdir`, `closedir`).
//!
//! Manages stateful `DIR` streams backed by `SYS_getdents64` via `libc`.
//! Parsing of raw kernel dirent buffers delegates to `frankenlibc_core::dirent`.

use std::ffi::{c_char, c_int, c_void};
use std::os::raw::c_long;
use std::sync::{Arc, Mutex, MutexGuard};

use frankenlibc_core::dirent as dirent_core;
use frankenlibc_core::errno;
use frankenlibc_core::syscall;
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};

use crate::errno_abi::set_abi_errno;
use crate::runtime_policy;
use crate::util::{ArtifactHashMap, artifact_hash_map};

/// Internal directory stream state.
struct DirState {
    fd: c_int,
    buffer: Vec<u8>,
    offset: usize,
    valid_bytes: usize,
    eof: bool,
    /// Kernel d_off of the last returned entry (for telldir/seekdir).
    last_d_off: i64,
    /// Stable storage owned by this stream, rather than shared across a thread.
    entry: libc::dirent,
}

/// Global registry of open directory streams, keyed by a unique handle.
type SharedDirState = Arc<Mutex<DirState>>;

static DIR_REGISTRY: Mutex<Option<ArtifactHashMap<usize, SharedDirState>>> = Mutex::new(None);

fn lock_registry() -> MutexGuard<'static, Option<ArtifactHashMap<usize, SharedDirState>>> {
    crate::runtime_policy::lock_std_mutex_preserving_errno(&DIR_REGISTRY)
}

fn lock_state(state: &SharedDirState) -> MutexGuard<'_, DirState> {
    crate::runtime_policy::lock_std_mutex_preserving_errno(state)
}

fn lookup_dir_state(handle: usize) -> Option<SharedDirState> {
    lock_registry()
        .as_ref()
        .and_then(|map| map.get(&handle).cloned())
}

fn next_handle() -> usize {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(1);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// Opaque DIR pointer passed to C callers.
/// We use the handle value as the pointer value for identification.
#[repr(C)]
pub struct DIR {
    _opaque: [u8; 0],
}

const GETDENTS_BUF_SIZE: usize = 4096;

fn write_dirent(
    dst: *mut libc::dirent,
    entry: &dirent_core::DirEntry<'_>,
    d_reclen: libc::c_ushort,
    output: *mut libc::dirent,
) -> *mut libc::dirent {
    // SAFETY: dst is this stream's writable entry, protected by its mutex.
    // Non-null output is a caller-provided readdir_r record, distinct from dst.
    unsafe {
        std::ptr::write_bytes(dst, 0, 1);
        (*dst).d_ino = entry.d_ino;
        (*dst).d_off = entry.d_off;
        (*dst).d_reclen = d_reclen;
        (*dst).d_type = entry.d_type;
        let name_dst = &mut (&mut (*dst).d_name)[..];
        let copy_len = entry.d_name.len().min(name_dst.len().saturating_sub(1));
        for (dst_slot, &b) in name_dst.iter_mut().take(copy_len).zip(entry.d_name.iter()) {
            *dst_slot = b as libc::c_char;
        }
        if let Some(last) = name_dst.get_mut(copy_len) {
            *last = 0;
        }
        if output.is_null() {
            dst
        } else {
            // GNU reentrant reads omit padding beyond the maximum name slot.
            // Copy only the record, leaving the caller's remaining bytes alone.
            let limit = std::mem::offset_of!(libc::dirent, d_name) + 256;
            let length = usize::from(d_reclen).min(limit);
            std::ptr::copy_nonoverlapping(dst.cast::<u8>(), output.cast::<u8>(), length);
            (*output).d_reclen = length as libc::c_ushort;
            output
        }
    }
}

fn empty_readdir_entry() -> libc::dirent {
    // SAFETY: `libc::dirent` is a plain C record; zero initialization matches
    // the stream buffer initialization before each entry is populated.
    unsafe { std::mem::zeroed() }
}

// ---------------------------------------------------------------------------
// opendir
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn opendir(name: *const c_char) -> *mut DIR {
    let (mode, decision) = runtime_policy::decide(ApiFamily::IoFd, 0, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
        return std::ptr::null_mut();
    }

    if name.is_null() {
        if mode.heals_enabled() {
            runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
            return std::ptr::null_mut();
        }
        unsafe { set_abi_errno(errno::EFAULT) };
        runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
        return std::ptr::null_mut();
    }

    let fd = match unsafe {
        syscall::sys_openat(
            libc::AT_FDCWD,
            name as *const u8,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            0,
        )
    } {
        Ok(fd) => fd,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            runtime_policy::observe(ApiFamily::IoFd, decision.profile, 15, true);
            return std::ptr::null_mut();
        }
    };

    let handle = next_handle();
    let state = DirState {
        fd,
        buffer: vec![0u8; GETDENTS_BUF_SIZE],
        offset: 0,
        valid_bytes: 0,
        eof: false,
        last_d_off: 0,
        entry: empty_readdir_entry(),
    };

    let mut registry = lock_registry();
    let map = registry.get_or_insert_with(artifact_hash_map);
    map.insert(handle, Arc::new(Mutex::new(state)));

    runtime_policy::observe(ApiFamily::IoFd, decision.profile, 15, false);
    handle as *mut DIR
}

// ---------------------------------------------------------------------------
// readdir
// ---------------------------------------------------------------------------

/// POSIX `readdir` — returns a pointer to stream-owned `dirent` storage.
///
/// Reads on a different stream cannot invalidate this entry. The registry's
/// Arc keeps its address stable until the stream is closed.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn readdir(dirp: *mut DIR) -> *mut libc::dirent {
    // SAFETY: the caller supplies an open stream; null output selects its slot.
    unsafe { readdir_to(dirp, std::ptr::null_mut()) }
}

/// Read and optionally copy a record while holding the stream mutex. In
/// particular, reentrant reads must not copy after releasing that mutex.
unsafe fn readdir_to(dirp: *mut DIR, output: *mut libc::dirent) -> *mut libc::dirent {
    let (_mode, decision) =
        runtime_policy::decide(ApiFamily::IoFd, dirp as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EBADF) };
        runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
        return std::ptr::null_mut();
    }

    if dirp.is_null() {
        unsafe { set_abi_errno(errno::EBADF) };
        runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
        return std::ptr::null_mut();
    }

    let handle = dirp as usize;
    let state = match lookup_dir_state(handle) {
        Some(s) => s,
        None => {
            unsafe { set_abi_errno(errno::EBADF) };
            runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
            return std::ptr::null_mut();
        }
    };
    let mut state = lock_state(&state);

    {
        let DirState {
            buffer,
            offset,
            valid_bytes,
            last_d_off,
            entry: slot,
            ..
        } = &mut *state;
        let current_offset = *offset;
        if current_offset < *valid_bytes
            && let Some((entry, next_off)) =
                dirent_core::parse_dirent64(&buffer[..*valid_bytes], current_offset)
        {
            let d_reclen = (next_off - current_offset) as libc::c_ushort;
            *last_d_off = entry.d_off;
            *offset = next_off;
            return write_dirent(slot, &entry, d_reclen, output);
        }
    }

    if state.eof {
        runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, false);
        return std::ptr::null_mut();
    }

    // Refill buffer via SYS_getdents64
    let nread = match unsafe {
        syscall::sys_getdents64(state.fd, state.buffer.as_mut_ptr(), state.buffer.len())
    } {
        Ok(n) => n,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            runtime_policy::observe(ApiFamily::IoFd, decision.profile, 10, true);
            return std::ptr::null_mut();
        }
    };
    if nread == 0 {
        state.eof = true;
        runtime_policy::observe(ApiFamily::IoFd, decision.profile, 10, false);
        return std::ptr::null_mut();
    }

    state.valid_bytes = nread;
    state.offset = 0;

    {
        let DirState {
            buffer,
            offset,
            valid_bytes,
            last_d_off,
            entry: slot,
            ..
        } = &mut *state;
        if let Some((entry, next_off)) = dirent_core::parse_dirent64(&buffer[..*valid_bytes], 0) {
            let d_reclen = next_off as libc::c_ushort;
            *last_d_off = entry.d_off;
            *offset = next_off;
            runtime_policy::observe(ApiFamily::IoFd, decision.profile, 10, false);
            return write_dirent(slot, &entry, d_reclen, output);
        }
    }

    unsafe { set_abi_errno(errno::EIO) };
    runtime_policy::observe(ApiFamily::IoFd, decision.profile, 10, true);
    std::ptr::null_mut()
}

// ---------------------------------------------------------------------------
// closedir
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn closedir(dirp: *mut DIR) -> c_int {
    let (mode, decision) =
        runtime_policy::decide(ApiFamily::IoFd, dirp as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe { set_abi_errno(errno::EBADF) };
        runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
        return -1;
    }

    if dirp.is_null() {
        if mode.heals_enabled() {
            runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, false);
            return 0;
        }
        unsafe { set_abi_errno(errno::EBADF) };
        runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
        return -1;
    }

    let handle = dirp as usize;
    let state = {
        let mut registry = lock_registry();
        registry.as_mut().and_then(|m| m.remove(&handle))
    };

    match state {
        Some(state) => {
            let state = lock_state(&state);
            let rc = match syscall::sys_close(state.fd) {
                Ok(()) => 0,
                Err(e) => {
                    unsafe { set_abi_errno(e) };
                    -1
                }
            };
            let adverse = rc != 0;
            runtime_policy::observe(ApiFamily::IoFd, decision.profile, 10, adverse);
            rc
        }
        None => {
            if mode.heals_enabled() {
                runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, false);
                0
            } else {
                unsafe { set_abi_errno(errno::EBADF) };
                runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
                -1
            }
        }
    }
}

// ---------------------------------------------------------------------------
// seekdir — native implementation using our DIR registry
// ---------------------------------------------------------------------------

/// POSIX `seekdir` — set position in directory stream.
///
/// Uses lseek on the underlying fd to restore the kernel position,
/// then resets the buffer so the next readdir refills from that point.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn seekdir(dirp: *mut DIR, loc: c_long) {
    if dirp.is_null() {
        return;
    }
    let handle = dirp as usize;
    if let Some(state) = lookup_dir_state(handle) {
        let mut state = lock_state(&state);
        let _ = syscall::sys_lseek(state.fd, loc, libc::SEEK_SET);
        state.offset = 0;
        state.valid_bytes = 0;
        state.eof = false;
        state.last_d_off = loc;
    }
}

// ---------------------------------------------------------------------------
// telldir — native implementation using tracked d_off
// ---------------------------------------------------------------------------

/// POSIX `telldir` — get current position in directory stream.
///
/// Returns the kernel d_off of the last entry returned by readdir.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn telldir(dirp: *mut DIR) -> c_long {
    if dirp.is_null() {
        unsafe { set_abi_errno(errno::EBADF) };
        return -1;
    }
    let handle = dirp as usize;
    match lookup_dir_state(handle) {
        Some(state) => lock_state(&state).last_d_off,
        None => {
            unsafe { set_abi_errno(errno::EBADF) };
            -1
        }
    }
}

// ---------------------------------------------------------------------------
// rewinddir — native implementation
// ---------------------------------------------------------------------------

/// POSIX `rewinddir` — reset directory stream to beginning.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rewinddir(dirp: *mut DIR) {
    if dirp.is_null() {
        return;
    }
    let handle = dirp as usize;
    if let Some(state) = lookup_dir_state(handle) {
        let mut state = lock_state(&state);
        let _ = syscall::sys_lseek(state.fd, 0, libc::SEEK_SET);
        state.offset = 0;
        state.valid_bytes = 0;
        state.eof = false;
        state.last_d_off = 0;
    }
}

// ---------------------------------------------------------------------------
// readdir_r — native implementation (deprecated but widely used)
// ---------------------------------------------------------------------------

/// POSIX `readdir_r` — reentrant directory read.
///
/// Reads the next entry into the caller-provided `entry` buffer.
/// Sets `*result` to `entry` on success, or null at end-of-directory.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn readdir_r(
    dirp: *mut DIR,
    entry: *mut libc::dirent,
    result: *mut *mut libc::dirent,
) -> c_int {
    if dirp.is_null() || entry.is_null() || result.is_null() {
        return libc::EINVAL;
    }
    // To distinguish EOF from error without modifying the caller's errno.
    let old_errno = unsafe { *super::errno_abi::__errno_location() };
    unsafe { set_abi_errno(0) };
    // SAFETY: entry is the caller's writable record. The copy takes place
    // under the stream mutex, including when other threads use this stream.
    let ptr = unsafe { readdir_to(dirp, entry) };
    if ptr.is_null() {
        unsafe { *result = std::ptr::null_mut() };
        let e = unsafe { *super::errno_abi::__errno_location() };
        unsafe { set_abi_errno(old_errno) };
        if e != 0 {
            e
        } else {
            0 // End of directory
        }
    } else {
        unsafe { set_abi_errno(old_errno) };
        // SAFETY: result is the caller's non-null output pointer, checked above.
        unsafe {
            *result = entry;
        }
        0
    }
}

/// glibc reserved-namespace alias for [`opendir`].
///
/// # Safety
///
/// Same as [`opendir`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __opendir(name: *const c_char) -> *mut DIR {
    unsafe { opendir(name) }
}

/// glibc reserved-namespace alias for [`closedir`].
///
/// # Safety
///
/// Same as [`closedir`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __closedir(dirp: *mut DIR) -> c_int {
    unsafe { closedir(dirp) }
}

/// glibc reserved-namespace alias for [`readdir`].
///
/// # Safety
///
/// Same as [`readdir`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __readdir(dirp: *mut DIR) -> *mut libc::dirent {
    unsafe { readdir(dirp) }
}

/// glibc reserved-namespace alias for [`readdir_r`].
///
/// # Safety
///
/// Same as [`readdir_r`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __readdir_r(
    dirp: *mut DIR,
    entry: *mut libc::dirent,
    result: *mut *mut libc::dirent,
) -> c_int {
    unsafe { readdir_r(dirp, entry, result) }
}

// ---------------------------------------------------------------------------
// readdir64 — on 64-bit Linux, identical layout to readdir
// ---------------------------------------------------------------------------

/// `readdir64` — 64-bit variant of readdir.
///
/// On 64-bit Linux, `struct dirent` and `struct dirent64` have identical
/// layouts (both use 64-bit d_ino). Delegates to our native readdir.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn readdir64(dirp: *mut DIR) -> *mut c_void {
    unsafe { readdir(dirp) as *mut c_void }
}

// ---------------------------------------------------------------------------
// alphasort — pure comparison function
// ---------------------------------------------------------------------------

/// POSIX `alphasort` — compare two directory entries by name.
///
/// Use the calling thread's LC_COLLATE ordering, as required by POSIX.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn alphasort(
    a: *mut *const libc::dirent,
    b: *mut *const libc::dirent,
) -> c_int {
    if a.is_null() || b.is_null() {
        return 0;
    }
    let da = unsafe { *a };
    let db = unsafe { *b };
    if da.is_null() || db.is_null() {
        return 0;
    }
    // A scandir entry may be allocated to d_reclen, shorter than the Rust
    // dirent type. Take raw field addresses without borrowing the full array.
    let na = unsafe { (&raw const (*da).d_name).cast::<c_char>() };
    let nb = unsafe { (&raw const (*db).d_name).cast::<c_char>() };
    const NAME_CAPACITY: usize = 256;
    if let Some(tables) = crate::locale_abi::named_collate() {
        let name = |ptr: *const c_char| unsafe {
            let len = crate::string_abi::strnlen(ptr, NAME_CAPACITY);
            std::slice::from_raw_parts(ptr.cast::<u8>(), len)
        };
        return tables.compare(name(na), name(nb));
    }
    unsafe { crate::string_abi::strncmp(na, nb, NAME_CAPACITY) }
}

// ---------------------------------------------------------------------------
// versionsort — Implemented
// ---------------------------------------------------------------------------

/// GNU extension `versionsort` — version-aware directory entry comparator.
///
/// Like `alphasort` but uses `strverscmp` for version-aware ordering.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn versionsort(
    a: *mut *const libc::dirent,
    b: *mut *const libc::dirent,
) -> c_int {
    if a.is_null() || b.is_null() {
        return 0;
    }
    let da = unsafe { *a };
    let db = unsafe { *b };
    if da.is_null() || db.is_null() {
        return 0;
    }
    // Compare d_name fields using strverscmp semantics.
    let na = unsafe { (*da).d_name.as_ptr() };
    let nb = unsafe { (*db).d_name.as_ptr() };
    unsafe { crate::string_abi::strverscmp(na, nb) }
}

// ---------------------------------------------------------------------------
// scandir — native implementation using our opendir/readdir
// ---------------------------------------------------------------------------

/// POSIX `scandir` — scan a directory for matching entries.
///
/// Opens the directory at `path`, reads all entries (applying `filter`
/// if provided), sorts with `compar` if provided, and returns the
/// result in a malloc-allocated array that the caller must free.
/// Everything `scandir` owns while user callbacks run: the open directory,
/// the copied entries and the result array. Dropping it releases all of them,
/// so an error return or a `filter`/`compar` callback that unwinds (a C++
/// exception) leaks nothing. The directory is marked closed before sorting.
/// A successful scan hands the entries to the caller with `into_namelist`.
struct ScandirState {
    dir: *mut DIR,
    entries: Vec<*mut libc::dirent>,
    array: *mut *mut libc::dirent,
}

impl ScandirState {
    fn close_dir(&mut self) {
        if !self.dir.is_null() {
            unsafe { closedir(self.dir) };
            self.dir = std::ptr::null_mut();
        }
    }

    /// Transfer ownership of `array` and the entries it points to.
    fn into_namelist(mut self) -> *mut *mut libc::dirent {
        let array = self.array;
        self.array = std::ptr::null_mut();
        self.entries.clear();
        array
    }
}

impl Drop for ScandirState {
    fn drop(&mut self) {
        self.close_dir();
        for &e in &self.entries {
            unsafe { crate::malloc_abi::free(e as *mut c_void) };
        }
        if !self.array.is_null() {
            unsafe { crate::malloc_abi::free(self.array as *mut c_void) };
        }
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn scandir(
    path: *const c_char,
    namelist: *mut *mut *mut libc::dirent,
    filter: Option<unsafe extern "C-unwind" fn(*const libc::dirent) -> c_int>,
    compar: Option<
        unsafe extern "C-unwind" fn(*mut *const libc::dirent, *mut *const libc::dirent) -> c_int,
    >,
) -> c_int {
    if path.is_null() || namelist.is_null() {
        unsafe { set_abi_errno(errno::EINVAL) };
        return -1;
    }

    let dir = unsafe { opendir(path) };
    if dir.is_null() {
        return -1; // errno set by opendir
    }
    unsafe { scandir_dir(dir, namelist, filter, compar) }
}

/// Body of `scandir`/`scandirat` once the directory is open: takes ownership
/// of `dir` and closes it on every path.
pub(crate) unsafe fn scandir_dir(
    dir: *mut DIR,
    namelist: *mut *mut *mut libc::dirent,
    filter: Option<unsafe extern "C-unwind" fn(*const libc::dirent) -> c_int>,
    compar: Option<
        unsafe extern "C-unwind" fn(*mut *const libc::dirent, *mut *const libc::dirent) -> c_int,
    >,
) -> c_int {
    // SAFETY: this thread's ABI errno slot is live throughout the scan.
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let mut state = ScandirState {
        dir,
        entries: Vec::new(),
        array: std::ptr::null_mut(),
    };

    loop {
        // Callbacks and successful allocations may change errno. Only the
        // read immediately preceding NULL determines whether it means EOF.
        // SAFETY: errno is the current thread's ABI-owned slot.
        unsafe { set_abi_errno(0) };
        let entry = unsafe { readdir(state.dir) };
        if entry.is_null() {
            // SAFETY: readdir reports errors through this same live slot.
            let error = unsafe { *crate::errno_abi::__errno_location() };
            if error != 0 {
                drop(state);
                // SAFETY: publish the read error after closing/freeing state,
                // leaving the caller's namelist unchanged on failure.
                unsafe { set_abi_errno(error) };
                return -1;
            }
            break;
        }

        let include = match filter {
            Some(f) => {
                let r = unsafe { f(entry) };
                r != 0
            }
            None => true,
        };

        if include {
            let size = std::mem::size_of::<libc::dirent>();
            // POSIX scandir(3) contract: "The caller should free the memory
            // allocated for each of the returned directory entries and the
            // array itself". Route through FrankenLibC's allocator entrypoint
            // so replacement builds do not retain a host libc escape hatch.
            let copy = unsafe { crate::malloc_abi::malloc(size) } as *mut libc::dirent;
            if copy.is_null() {
                drop(state);
                unsafe { set_abi_errno(errno::ENOMEM) };
                return -1;
            }
            unsafe { std::ptr::copy_nonoverlapping(entry, copy, 1) };
            state.entries.push(copy);
        }
    }

    state.close_dir();

    let count = state.entries.len();

    // Prevent integer overflow in array size calculation.
    // libc::dirent is large (~280 bytes), and namelist is an array of pointers.
    if count > (usize::MAX / std::mem::size_of::<*mut libc::dirent>()) {
        drop(state);
        unsafe { set_abi_errno(errno::ENOMEM) };
        return -1;
    }

    // Allocate the namelist array through our allocator so replacement-mode
    // scans stay free of direct host libc calls. An empty result still gets a
    // minimal array.
    let array_size = count.max(1) * std::mem::size_of::<*mut libc::dirent>();
    state.array = unsafe { crate::malloc_abi::malloc(array_size) } as *mut *mut libc::dirent;
    if state.array.is_null() {
        drop(state);
        unsafe { set_abi_errno(errno::ENOMEM) };
        return -1;
    }

    for (i, &e) in state.entries.iter().enumerate() {
        unsafe { *state.array.add(i) = e };
    }

    // Sort if comparator provided
    if let Some(cmp) = compar
        && count > 0
    {
        let slice = unsafe { std::slice::from_raw_parts_mut(state.array, count) };
        slice.sort_unstable_by(|a, b| {
            let pa = a as *const *mut libc::dirent as *mut *const libc::dirent;
            let pb = b as *const *mut libc::dirent as *mut *const libc::dirent;
            let r = unsafe { cmp(pa, pb) };
            r.cmp(&0)
        });
    }

    unsafe { *namelist = state.into_namelist() };
    // SAFETY: restore caller errno after callbacks and all internal cleanup.
    unsafe { set_abi_errno(saved_errno) };
    count as c_int
}

// ---------------------------------------------------------------------------
// scandir64 — on 64-bit Linux, identical to scandir
// ---------------------------------------------------------------------------

/// `scandir64` — 64-bit variant of scandir.
///
/// On 64-bit Linux, dirent and dirent64 have identical layouts.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn scandir64(
    path: *const c_char,
    namelist: *mut *mut *mut c_void,
    filter: Option<unsafe extern "C-unwind" fn(*const c_void) -> c_int>,
    compar: Option<unsafe extern "C-unwind" fn(*mut *const c_void, *mut *const c_void) -> c_int>,
) -> c_int {
    // On 64-bit Linux, dirent64 == dirent. Transmute function pointers.
    unsafe {
        scandir(
            path,
            namelist as *mut *mut *mut libc::dirent,
            std::mem::transmute::<
                Option<unsafe extern "C-unwind" fn(*const c_void) -> c_int>,
                Option<unsafe extern "C-unwind" fn(*const libc::dirent) -> c_int>,
            >(filter),
            std::mem::transmute::<
                Option<
                    unsafe extern "C-unwind" fn(*mut *const c_void, *mut *const c_void) -> c_int,
                >,
                Option<
                    unsafe extern "C-unwind" fn(
                        *mut *const libc::dirent,
                        *mut *const libc::dirent,
                    ) -> c_int,
                >,
            >(compar),
        )
    }
}

// ---------------------------------------------------------------------------
// fdopendir / dirfd
// ---------------------------------------------------------------------------

/// POSIX `fdopendir` — open directory stream from file descriptor.
///
/// Native implementation: creates a DirState from the given fd and registers
/// it in our DIR_REGISTRY, returning an opaque handle.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fdopendir(fd: c_int) -> *mut libc::DIR {
    if fd < 0 {
        unsafe { set_abi_errno(errno::EBADF) };
        return std::ptr::null_mut();
    }

    let (_, decision) = runtime_policy::decide(ApiFamily::IoFd, fd as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
        return std::ptr::null_mut();
    }

    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { crate::unistd_abi::fstat(fd, stat.as_mut_ptr()) } != 0 {
        runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
        return std::ptr::null_mut();
    }
    let stat = unsafe { stat.assume_init() };
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        unsafe { set_abi_errno(libc::ENOTDIR) };
        runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, true);
        return std::ptr::null_mut();
    }

    // SAFETY: F_GETFL has no pointer argument; the kernel validates the fd.
    let flags = match unsafe { syscall::sys_fcntl(fd, libc::F_GETFL, 0) } {
        Ok(flags) => flags,
        Err(error) => {
            // SAFETY: errno is this thread's ABI-owned slot.
            unsafe { set_abi_errno(error) };
            return std::ptr::null_mut();
        }
    };
    let error = if flags & libc::O_PATH != 0 {
        libc::EBADF
    } else if flags & libc::O_ACCMODE == libc::O_WRONLY {
        libc::EINVAL
    } else {
        0
    };
    if error != 0 {
        // SAFETY: errno is this thread's ABI-owned slot. Rejection retains fd.
        unsafe { set_abi_errno(error) };
        return std::ptr::null_mut();
    }
    // SAFETY: F_SETFD consumes integer flags, not a pointer. Ownership passes
    // to the stream only after validation and close-on-exec setup succeed.
    if let Err(error) = unsafe { syscall::sys_fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC as usize) }
    {
        // SAFETY: errno is this thread's ABI-owned slot; fd stays caller-owned.
        unsafe { set_abi_errno(error) };
        return std::ptr::null_mut();
    }

    let handle = next_handle();
    let state = DirState {
        fd,
        buffer: vec![0u8; GETDENTS_BUF_SIZE],
        offset: 0,
        valid_bytes: 0,
        eof: false,
        last_d_off: 0,
        entry: empty_readdir_entry(),
    };

    let mut registry = lock_registry();
    let map = registry.get_or_insert_with(artifact_hash_map);
    map.insert(handle, Arc::new(Mutex::new(state)));

    runtime_policy::observe(ApiFamily::IoFd, decision.profile, 5, false);
    handle as *mut libc::DIR
}

/// POSIX `dirfd` — get file descriptor from directory stream.
///
/// Native implementation: looks up the fd from our DIR_REGISTRY.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dirfd(dirp: *mut libc::DIR) -> c_int {
    if dirp.is_null() {
        unsafe { set_abi_errno(errno::EINVAL) };
        return -1;
    }

    let handle = dirp as usize;
    match lookup_dir_state(handle) {
        Some(state) => lock_state(&state).fd,
        None => {
            unsafe { set_abi_errno(errno::EBADF) };
            -1
        }
    }
}
