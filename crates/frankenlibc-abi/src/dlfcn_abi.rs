//! ABI layer for `<dlfcn.h>` functions.
//!
//! Dynamic linker interface: `dlopen`, `dlsym`, `dlclose`, `dlerror`.
//! Phase-1 replacement mode provides a native main-program handle and a
//! deterministic resolver for the exported FrankenLibC surface instead of
//! delegating back into the host loader.

use std::ffi::{c_char, c_int, c_void};

use frankenlibc_core::dlfcn as dlfcn_core;
use frankenlibc_core::elf::{Elf64Header, Elf64ProgramHeader, ElfType, ProgramType};
use frankenlibc_core::proc_maps::MapsEntry;
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};

use crate::runtime_policy;

// ---------------------------------------------------------------------------
// Thread-local dlerror state
// ---------------------------------------------------------------------------

#[cfg(not(feature = "owned-tls-cache"))]
use std::cell::Cell;

#[derive(Clone, Copy, Default)]
struct DlErrorState {
    pending: usize,
    stable: usize,
}

static DLERROR_OWNED_TLS: crate::owned_tls_cache::OwnedTlsCache<DlErrorState> =
    crate::owned_tls_cache::OwnedTlsCache::new(DlErrorState::default);

// Hosted dlerror state uses `Cell` with simple pointer get/set operations.
//
// `RefCell` panics on reentrant `borrow_mut()`, which happens during early
// startup when `dlsym` → `set_dlerror` → TLS init → `dlsym` → `clear_dlerror`
// creates a reentrant access. The hosted fast path therefore does not borrow
// or allocate. Native clones must use lifecycle-owned records instead: their
// inherited compiler TLS still belongs to the creator. Keep the creator's
// existing pending error and returned pointer in its original hosted record.
#[cfg(not(feature = "owned-tls-cache"))]
std::thread_local! {
    /// Pending error: pointer to static NUL-terminated error message, or null.
    static PENDING_PTR: Cell<*const u8> = const { Cell::new(std::ptr::null()) };
    /// Stable pointer returned by dlerror() — retired by the next dlerror call.
    static STABLE_PTR: Cell<*const u8> = const { Cell::new(std::ptr::null()) };
}

/// Publish only into the calling thread's error record. Static diagnostics,
/// borrowed host diagnostics, and successful calls must select the same owner.
fn set_dlerror_pointer(msg: *const u8) {
    #[cfg(not(feature = "owned-tls-cache"))]
    if !crate::owned_tls_cache::uses_owned_tls() {
        let _ = PENDING_PTR.try_with(|cell| cell.set(msg));
        return;
    }
    DLERROR_OWNED_TLS.with(|state| state.pending = msg as usize);
}

/// Set the thread-local dlerror message from a static byte slice.
fn set_dlerror(msg: &'static [u8]) {
    set_dlerror_pointer(msg.as_ptr());
}

/// Record a host-owned dlerror string (valid until the host's next dlerror on
/// this thread, which is also glibc's lifetime rule for the returned text).
#[cfg(not(feature = "standalone"))]
fn set_dlerror_host(msg: *const c_char) {
    set_dlerror_pointer(msg.cast::<u8>());
}

/// Interpose-mode host `dlopen`, carrying the host's own error text through to
/// our `dlerror` (e.g. "libfoo.so: cannot open shared object file: ...")
/// instead of a generic message.
#[cfg(not(feature = "standalone"))]
unsafe fn host_dlopen_with_error(filename: *const c_char, flags: c_int) -> *mut c_void {
    type DlopenFn = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;
    let Some(addr) = crate::host_resolve::resolve_host_symbol_raw("dlopen") else {
        set_dlerror(dlfcn_core::ERR_NOT_FOUND);
        return std::ptr::null_mut();
    };
    let host_dlopen: DlopenFn = unsafe { core::mem::transmute(addr) }; // ubs:ignore — host symbol ABI resolved, pointer cast is deliberate
    // RTLD_DEEPBIND puts the object's own dependencies -- libc.so.6 among
    // them -- ahead of the global scope that holds fl, so the host loader
    // would bind its malloc/free/stdio to glibc's while the rest of the
    // process uses fl's: two C runtimes sharing pointers, and the first
    // cross-heap free aborts (PHP loads every extension this way:
    // `php -r 'echo 1;'` died in munmap_chunk). One libc per process wins
    // over deep binding's precedence for clashing names, as with every
    // interposed allocator.
    let flags = flags & !dlfcn_core::RTLD_DEEPBIND;
    let handle = unsafe { host_dlopen(filename, flags) };
    // SAFETY: the result and any pending diagnostic belong to this host loader.
    unsafe { host_open_result(handle) }
}

/// Share the host error lifetime between ordinary and namespace-aware loads.
#[cfg(not(feature = "standalone"))]
unsafe fn host_open_result(handle: *mut c_void) -> *mut c_void {
    type DlerrorFn = unsafe extern "C" fn() -> *const c_char;
    if !handle.is_null() {
        clear_dlerror();
        return handle;
    }
    let host_msg = crate::host_resolve::resolve_host_symbol_raw("dlerror").map(|addr| {
        let host_dlerror: DlerrorFn = unsafe { core::mem::transmute(addr) }; // ubs:ignore — host symbol ABI resolved, pointer cast is deliberate
        unsafe { host_dlerror() }
    });
    match host_msg {
        Some(msg) if !msg.is_null() => set_dlerror_host(msg),
        _ => set_dlerror(dlfcn_core::ERR_NOT_FOUND),
    }
    std::ptr::null_mut()
}

/// A non-base namespace belongs entirely to the host loader in interpose
/// builds. Preserve all flags: the base-namespace DEEPBIND adjustment must not
/// turn an explicitly isolated load into a shared-runtime load.
#[cfg(not(feature = "standalone"))]
unsafe fn host_dlmopen_with_error(
    lmid: libc::c_long,
    filename: *const c_char,
    flags: c_int,
) -> *mut c_void {
    type DlmopenFn = unsafe extern "C" fn(libc::c_long, *const c_char, c_int) -> *mut c_void;
    let Some(addr) = crate::host_resolve::resolve_host_symbol_raw("dlmopen") else {
        set_dlerror(dlfcn_core::ERR_OPERATION_UNAVAILABLE);
        return std::ptr::null_mut();
    };
    // SAFETY: the host symbol has dlmopen's GNU C ABI. Its namespace IDs and
    // returned opaque handles are interpreted only by the owning host loader.
    let host_dlmopen: DlmopenFn = unsafe { core::mem::transmute(addr) };
    let handle = unsafe { host_dlmopen(lmid, filename, flags) };
    // SAFETY: consume the diagnostic on the same hosted thread as the call.
    unsafe { host_open_result(handle) }
}

/// Pathname `dlopen` in interpose builds: the native loader is authoritative
/// for objects it fully supports; anything it cannot load (initial-exec TLS,
/// dependencies already owned by the host `ld.so`, unsupported relocations,
/// or a missing file) goes to the host loader, which is still in the process
/// at L0/L1. Failing instead broke every Python C extension import
/// (bd-rc0923-epic-eeuy4f.3). Standalone builds never reach this function.
#[cfg(not(feature = "standalone"))]
unsafe fn dlopen_pathname(name: &[u8], filename: *const c_char, flags: c_int) -> *mut c_void {
    let mut declined = None;
    let load_err = match native::load_native_dso_with_declined(name, flags, &mut declined) {
        Ok(handle) => {
            clear_dlerror();
            return handle;
        }
        Err(err) => err,
    };
    if load_err.forbids_fallback() {
        set_dlerror(load_err.as_dlerror());
        return std::ptr::null_mut();
    }
    // Only host-coupled regular files (or paths that do not exist, which the
    // host reports precisely) go to the host: a FIFO or device would block or
    // have side effects, and a self-contained object the native loader
    // rejected as invalid must stay rejected.
    // SAFETY: `filename` is a bounded NUL-terminated string; `st` is a
    // correctly sized stat buffer.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe {
        frankenlibc_core::syscall::sys_newfstatat(
            libc::AT_FDCWD,
            filename.cast::<u8>(),
            (&raw mut st).cast::<u8>(),
            0,
        )
    };
    let host_may_try = match stat_rc {
        Ok(()) => {
            (st.st_mode & libc::S_IFMT) == libc::S_IFREG
                && match declined {
                    Some(declined)
                        if (st.st_dev, st.st_ino) == (declined.device(), declined.inode()) =>
                    {
                        declined
                            .parsed_host_verdict()
                            .unwrap_or_else(|| host_may_load_declined_object(name))
                    }
                    _ => host_may_load_declined_object(name),
                }
        }
        Err(e) => e == libc::ENOENT || e == libc::ENOTDIR,
    };
    if !host_may_try {
        set_dlerror(load_err.as_dlerror());
        return std::ptr::null_mut();
    }
    NATIVE_PATHNAME_FALLBACKS.fetch_add(1, Ordering::Relaxed);
    unsafe { host_dlopen_with_error(filename, flags) }
}

/// Count of pathname loads the native loader declined and the host served.
#[cfg(not(feature = "standalone"))]
static NATIVE_PATHNAME_FALLBACKS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

#[cfg(not(feature = "standalone"))]
#[doc(hidden)]
pub fn native_pathname_fallback_count() -> u64 {
    NATIVE_PATHNAME_FALLBACKS.load(Ordering::Relaxed)
}

/// Clear the thread-local dlerror message.
fn clear_dlerror() {
    set_dlerror_pointer(std::ptr::null());
}

/// Read only the hosted creator's record before an internal loader operation
/// that could invalidate borrowed host text. Native workers must never enter
/// that operation, even if their own record is empty.
#[cfg(not(feature = "standalone"))]
pub(super) fn hosted_dlerror_pointer_outstanding() -> bool {
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        PENDING_PTR
            .try_with(|pointer| !pointer.get().is_null())
            .unwrap_or(true)
            || STABLE_PTR
                .try_with(|pointer| !pointer.get().is_null())
                .unwrap_or(true)
    }
    #[cfg(feature = "owned-tls-cache")]
    {
        DLERROR_OWNED_TLS
            .try_peek(|state| state.pending != 0 || state.stable != 0)
            .unwrap_or(false)
    }
}

#[cfg(not(feature = "standalone"))]
#[inline]
pub(crate) unsafe fn dlvsym_next(symbol: *const c_char, version: *const c_char) -> *mut c_void {
    // SAFETY: callers provide symbol/version pointers for host-side symbol lookup.
    unsafe { crate::host_resolve::host_dlvsym_next_raw(symbol, version) }
}

#[inline]
fn main_program_handle() -> *mut c_void {
    static MAIN_PROGRAM_SENTINEL: u8 = 0;
    (&MAIN_PROGRAM_SENTINEL as *const u8)
        .cast_mut()
        .cast::<c_void>()
}

use std::sync::atomic::{AtomicUsize, Ordering};

static MAIN_PROGRAM_REFS: AtomicUsize = AtomicUsize::new(0);

fn is_main_program_handle(handle: *mut c_void) -> bool {
    handle == main_program_handle()
}

fn is_rtld_default(handle: *mut c_void) -> bool {
    handle as usize == dlfcn_core::RTLD_DEFAULT
}

fn is_rtld_next(handle: *mut c_void) -> bool {
    handle as usize == dlfcn_core::RTLD_NEXT
}

fn is_native_handle(handle: *mut c_void) -> bool {
    is_rtld_default(handle)
        || is_rtld_next(handle)
        || is_main_program_handle(handle)
        || native_dso_id_from_handle(handle).is_some()
}

#[cfg(not(feature = "standalone"))]
fn library_alias_matches(name: &[u8]) -> bool {
    matches!(
        name,
        b"libc.so" | b"libc.so.6" | b"libfrankenlibc.so" | b"libfrankenlibc.so.0"
    )
}

unsafe fn bounded_cstr_bytes<'a>(ptr: *const c_char) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: ptr is a caller-supplied C string pointer; known_remaining
    // bounds tracked malloc-backed storage before the scan can cross it.
    let (len, terminated) = unsafe {
        crate::util::scan_c_string(ptr, crate::malloc_abi::known_remaining(ptr as usize))
    };
    if !terminated {
        return None;
    }
    // SAFETY: scan_c_string observed len readable bytes before the terminator.
    Some(unsafe { core::slice::from_raw_parts(ptr.cast::<u8>(), len) })
}

fn version_supported(version: &[u8]) -> bool {
    let baseline: &[u8] = if cfg!(target_arch = "aarch64") {
        b"GLIBC_2.17"
    } else {
        b"GLIBC_2.2.5"
    };
    version == baseline || version == b"GLIBC_2.34"
}

fn resolve_exported_symbol(symbol: &[u8]) -> *mut c_void {
    match symbol {
        b"dlopen" => {
            (dlopen as unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void as usize)
                as *mut c_void
        }
        b"dlsym" => {
            (dlsym as unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void as usize)
                as *mut c_void
        }
        b"dlvsym" => {
            (dlvsym
                as unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> *mut c_void
                as usize) as *mut c_void
        }
        b"dlclose" => {
            (dlclose as unsafe extern "C" fn(*mut c_void) -> c_int as usize) as *mut c_void
        }
        b"dlerror" => (dlerror as unsafe extern "C" fn() -> *const c_char as usize) as *mut c_void,
        b"dl_iterate_phdr" => dl_iterate_phdr as *const () as *mut c_void,
        b"dladdr" => dladdr as *const () as *mut c_void,
        b"dlinfo" => crate::glibc_internal_abi::dlinfo as *const () as *mut c_void,
        b"dladdr1" => crate::glibc_internal_abi::dladdr1 as *const () as *mut c_void,
        b"dlmopen" => crate::glibc_internal_abi::dlmopen as *const () as *mut c_void,
        b"malloc" => {
            (crate::malloc_abi::malloc as unsafe extern "C" fn(usize) -> *mut c_void as usize)
                as *mut c_void
        }
        b"free" => {
            (crate::malloc_abi::free as unsafe extern "C" fn(*mut c_void) as usize) as *mut c_void
        }
        b"memcpy" => {
            (crate::string_abi::memcpy
                as unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> *mut c_void
                as usize) as *mut c_void
        }
        b"memmove" => {
            (crate::string_abi::memmove
                as unsafe extern "C" fn(*mut c_void, *const c_void, usize) -> *mut c_void
                as usize) as *mut c_void
        }
        b"memset" => {
            (crate::string_abi::memset
                as unsafe extern "C" fn(*mut c_void, c_int, usize) -> *mut c_void
                as usize) as *mut c_void
        }
        b"printf" => {
            (crate::stdio_abi::printf as unsafe extern "C-unwind" fn(*const c_char, ...) -> c_int
                as usize) as *mut c_void
        }
        b"puts" => {
            (crate::stdio_abi::puts as unsafe extern "C-unwind" fn(*const c_char) -> c_int as usize)
                as *mut c_void
        }
        b"strlen" => {
            (crate::string_abi::strlen as unsafe extern "C" fn(*const c_char) -> usize as usize)
                as *mut c_void
        }
        b"strcmp" => {
            (crate::string_abi::strcmp
                as unsafe extern "C" fn(*const c_char, *const c_char) -> c_int
                as usize) as *mut c_void
        }
        b"__frankenlibc_is_runtime_ready" => {
            crate::startup_abi::__frankenlibc_is_runtime_ready as *const () as *mut c_void
        }
        b"__frankenlibc_runtime_phase" => {
            crate::startup_abi::__frankenlibc_runtime_phase as *const () as *mut c_void
        }
        b"__frankenlibc_is_feedback_enabled" => {
            crate::startup_abi::__frankenlibc_is_feedback_enabled as *const () as *mut c_void
        }
        b"__frankenlibc_decision_count" => {
            crate::startup_abi::__frankenlibc_decision_count as *const () as *mut c_void
        }
        b"__frankenlibc_runtime_decision_snapshot" => {
            crate::startup_abi::__frankenlibc_runtime_decision_snapshot as *const () as *mut c_void
        }
        b"__frankenlibc_runtime_route_counts" => {
            crate::startup_abi::__frankenlibc_runtime_route_counts as *const () as *mut c_void
        }
        b"__frankenlibc_healing_double_free_count" => {
            crate::startup_abi::__frankenlibc_healing_double_free_count as *const () as *mut c_void
        }
        b"__frankenlibc_healing_foreign_free_count" => {
            crate::startup_abi::__frankenlibc_healing_foreign_free_count as *const () as *mut c_void
        }
        b"__frankenlibc_healing_action_count" => {
            crate::startup_abi::__frankenlibc_healing_action_count as *const () as *mut c_void
        }
        b"__frankenlibc_is_runtime_math_enabled" => {
            crate::startup_abi::__frankenlibc_is_runtime_math_enabled as *const () as *mut c_void
        }
        _ => std::ptr::null_mut(),
    }
}

/// Standalone public lookups share the native import provider/version map.
/// Non-libc process objects (`-rdynamic` main executable and startup DSOs)
/// preempt runtime exports for non-`GLIBC_*` lookups, matching ELF global
/// scope order and `dlfcn_binding::select`.
///
/// Outer `None` is a miss (callers may proceed to global native `dlopen` DSOs).
/// `Some(None)` means an earlier startup object preempted the symbol with an
/// unmaterializable definition (e.g. startup `STT_TLS` without a usable TLS
/// block) and callers MUST fail closed.
#[cfg(feature = "standalone")]
fn resolve_standalone_export(symbol: &[u8], version: Option<&[u8]>) -> Option<Option<*mut c_void>> {
    if version.is_none_or(|v| !v.starts_with(b"GLIBC_"))
        && let Some(result) = standalone_process_lookup_non_libc_symbol_versioned(symbol, version)
    {
        return Some(result);
    }
    let name = std::str::from_utf8(symbol).ok()?;
    let version_name = version.map(std::str::from_utf8).transpose().ok()?;
    // Keep public standalone `dlsym` and `dlvsym` aligned on the exported
    // introspection wrappers (`dlinfo`/`dladdr1`), while native plugin
    // relocations retain the private non-preemptible bridges via `runtime_export`.
    if matches!(name, "dlinfo" | "dladdr1") {
        let supported = native::info_resolver_address(name, version_name).is_some();
        return supported.then(|| {
            Some(if name == "dlinfo" {
                crate::glibc_internal_abi::dlinfo as *const () as usize as *mut c_void
            } else {
                crate::glibc_internal_abi::dladdr1 as *const () as usize as *mut c_void
            })
        });
    }
    if let Some(address) = native::runtime_export(name, version_name) {
        return address.map(|address| Some(address as *mut c_void));
    }
    if version.is_none_or(version_supported) {
        let address = resolve_exported_symbol(symbol);
        if !address.is_null() {
            return Some(Some(address));
        }
    }
    None
}

#[cfg(not(feature = "standalone"))]
fn main_executable_base() -> Option<usize> {
    let phdr = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_PHDR) } as usize;
    let phnum = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_PHNUM) } as usize;
    let phent = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_PHENT) } as usize;
    if phdr == 0
        || phnum == 0
        || phnum > STANDALONE_DL_ITERATE_MAX_PHDRS
        || phent != std::mem::size_of::<libc::Elf64_Phdr>()
        || !phdr.is_multiple_of(std::mem::align_of::<libc::Elf64_Phdr>())
    {
        return None;
    }
    let headers = unsafe { std::slice::from_raw_parts(phdr as *const libc::Elf64_Phdr, phnum) };
    let entry = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_ENTRY) } as usize;
    crate::startup_abi::executable_load_bias(phdr, headers, Some(entry)).ok()
}

const STARTUP_GLOBAL_MAP_MAX: usize = 1024;
const STARTUP_GLOBAL_UNINIT: u8 = 0;
const STARTUP_GLOBAL_INITING: u8 = 1;
const STARTUP_GLOBAL_READY: u8 = 2;

struct StartupGlobalMapCache {
    state: std::sync::atomic::AtomicU8,
    count: std::cell::UnsafeCell<usize>,
    keys: std::cell::UnsafeCell<[(usize, usize); STARTUP_GLOBAL_MAP_MAX]>,
}

// SAFETY: writes happen exclusively under the `STARTUP_GLOBAL_INITING`
// transition before the `Release` store to `STARTUP_GLOBAL_READY`.
unsafe impl Sync for StartupGlobalMapCache {}

static STARTUP_GLOBAL_MAPS: StartupGlobalMapCache = StartupGlobalMapCache {
    state: std::sync::atomic::AtomicU8::new(STARTUP_GLOBAL_UNINIT),
    count: std::cell::UnsafeCell::new(0),
    keys: std::cell::UnsafeCell::new([(0, 0); STARTUP_GLOBAL_MAP_MAX]),
};

/// Record the startup global-scope `(l_addr, l_ld)` link-map keys once during
/// `.init_array` (before user code can call `dlopen(..., RTLD_LOCAL)`), using
/// zero heap allocations and zero file I/O.
#[cfg(all(not(test), target_os = "linux"))]
pub(crate) fn snapshot_startup_global_objects() {
    use std::sync::atomic::Ordering;
    if STARTUP_GLOBAL_MAPS.state.load(Ordering::Acquire) == STARTUP_GLOBAL_READY {
        return;
    }
    let phdr = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_PHDR) } as usize;
    let phnum = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_PHNUM) } as usize;
    let phent = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_PHENT) } as usize;
    if phdr == 0
        || phnum == 0
        || phnum > STANDALONE_DL_ITERATE_MAX_PHDRS
        || phent != std::mem::size_of::<libc::Elf64_Phdr>()
        || !phdr.is_multiple_of(std::mem::align_of::<libc::Elf64_Phdr>())
    {
        return;
    }
    let headers = unsafe { std::slice::from_raw_parts(phdr as *const libc::Elf64_Phdr, phnum) };
    let entry = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_ENTRY) } as usize;
    let Ok(base) = crate::startup_abi::executable_load_bias(phdr, headers, Some(entry)) else {
        return;
    };
    let Some(dyn_phdr) = headers.iter().find(|p| p.p_type == libc::PT_DYNAMIC) else {
        return;
    };
    let Some(dyn_addr) = usize::try_from(dyn_phdr.p_vaddr)
        .ok()
        .and_then(|v| base.checked_add(v))
    else {
        return;
    };
    let dyn_count = (usize::try_from(dyn_phdr.p_memsz).unwrap_or(0) / 16).min(2048);
    let mut r_debug_addr = 0usize;
    let mut entry_buf = [0u8; 16];
    for idx in 0..dyn_count {
        let Some(off) = dyn_addr.checked_add(idx * 16) else {
            break;
        };
        if unsafe {
            crate::io_abi::iov_snapshot::copy_user_bytes_raw(
                off as *const u8,
                entry_buf.as_mut_ptr(),
                entry_buf.len(),
            )
        }
        .is_err()
        {
            break;
        }
        let tag = i64::from_le_bytes(entry_buf[0..8].try_into().unwrap_or([0; 8]));
        let val = u64::from_le_bytes(entry_buf[8..16].try_into().unwrap_or([0; 8]));
        if tag == 0 {
            break;
        }
        if tag == 21 {
            r_debug_addr = usize::try_from(val).unwrap_or(0);
            break;
        }
    }
    if r_debug_addr == 0 {
        return;
    }
    let mut r_debug_buf = [0u8; 16];
    if unsafe {
        crate::io_abi::iov_snapshot::copy_user_bytes_raw(
            r_debug_addr as *const u8,
            r_debug_buf.as_mut_ptr(),
            r_debug_buf.len(),
        )
    }
    .is_err()
    {
        return;
    }
    let r_version = i32::from_le_bytes(r_debug_buf[0..4].try_into().unwrap_or([0; 4]));
    let mut cur = usize::from_le_bytes(r_debug_buf[8..16].try_into().unwrap_or([0; 8]));
    if r_version < 1 || cur == 0 {
        return;
    }
    let mut keys = [(0usize, 0usize); STARTUP_GLOBAL_MAP_MAX];
    let mut seen_nodes = [0usize; STARTUP_GLOBAL_MAP_MAX];
    let mut count = 0usize;
    let mut incomplete = false;
    let mut node_buf = [0u8; 32];
    while cur != 0 {
        if count >= STARTUP_GLOBAL_MAP_MAX {
            incomplete = true;
            break;
        }
        if seen_nodes[..count].contains(&cur) {
            break;
        }
        if unsafe {
            crate::io_abi::iov_snapshot::copy_user_bytes_raw(
                cur as *const u8,
                node_buf.as_mut_ptr(),
                node_buf.len(),
            )
        }
        .is_err()
        {
            incomplete = true;
            break;
        }
        seen_nodes[count] = cur;
        let l_addr = usize::from_le_bytes(node_buf[0..8].try_into().unwrap_or([0; 8]));
        let l_ld = usize::from_le_bytes(node_buf[16..24].try_into().unwrap_or([0; 8]));
        let l_next = usize::from_le_bytes(node_buf[24..32].try_into().unwrap_or([0; 8]));
        keys[count] = (l_addr, l_ld);
        count += 1;
        cur = l_next;
    }
    // Only publish `STARTUP_GLOBAL_READY` for a complete link-map walk. A
    // truncated or partially read snapshot leaves `STARTUP_GLOBAL_UNINIT` so
    // lookups fall back to `startup_needed_closure_mask` instead of hiding
    // legitimate startup DSOs past the fixed buffer.
    if !incomplete
        && count > 0
        && STARTUP_GLOBAL_MAPS
            .state
            .compare_exchange(
                STARTUP_GLOBAL_UNINIT,
                STARTUP_GLOBAL_INITING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    {
        unsafe {
            let dst = &mut *STARTUP_GLOBAL_MAPS.keys.get();
            dst[..count].copy_from_slice(&keys[..count]);
            *STARTUP_GLOBAL_MAPS.count.get() = count;
        }
        STARTUP_GLOBAL_MAPS
            .state
            .store(STARTUP_GLOBAL_READY, Ordering::Release);
    }
}

fn startup_global_map_contains(base: usize, dynamic: usize) -> Option<bool> {
    use std::sync::atomic::Ordering;
    if STARTUP_GLOBAL_MAPS.state.load(Ordering::Acquire) != STARTUP_GLOBAL_READY {
        return None;
    }
    // SAFETY: `STARTUP_GLOBAL_READY` publishes immutable process-startup keys.
    let count = unsafe { *STARTUP_GLOBAL_MAPS.count.get() };
    let keys = unsafe { &(&*STARTUP_GLOBAL_MAPS.keys.get())[..count] };
    Some(keys.iter().any(|&(l_addr, l_ld)| {
        if l_ld != 0 {
            l_addr == base && l_ld == dynamic
        } else {
            l_addr == base
        }
    }))
}

#[cfg(not(feature = "standalone"))]
fn address_in_self_or_host_runtime(addr: *mut c_void) -> bool {
    if addr.is_null() {
        return false;
    }
    let Some(host_dladdr_addr) = crate::host_resolve::host_dladdr_cached().or_else(|| {
        crate::host_resolve::bootstrap_host_symbols();
        crate::host_resolve::host_dladdr_cached()
    }) else {
        return false;
    };
    type DladdrFn = unsafe extern "C" fn(*const c_void, *mut libc::Dl_info) -> c_int;
    // SAFETY: `host_dladdr_addr` is host glibc's `dladdr`.
    let host_dladdr: DladdrFn = unsafe { core::mem::transmute(host_dladdr_addr) };
    static SELF_FBASE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let mut self_fbase = SELF_FBASE.load(std::sync::atomic::Ordering::Acquire);
    if self_fbase == 0 {
        let mut self_info: libc::Dl_info = unsafe { std::mem::zeroed() };
        let probe = address_in_self_or_host_runtime as *const () as *const c_void;
        if unsafe { host_dladdr(probe, &mut self_info) } != 0 && !self_info.dli_fbase.is_null() {
            let candidate = self_info.dli_fbase as usize;
            // When statically linked into the main executable (e.g. `cargo test`
            // or staticlib), do not classify the main executable's own `-rdynamic`
            // symbols as FrankenLibC runtime exports.
            self_fbase = if main_executable_base() == Some(candidate) {
                usize::MAX
            } else {
                candidate
            };
            SELF_FBASE.store(self_fbase, std::sync::atomic::Ordering::Release);
        }
    }
    let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
    if unsafe { host_dladdr(addr.cast_const(), &mut info) } == 0 {
        return false;
    }
    if self_fbase != 0 && self_fbase != usize::MAX && info.dli_fbase as usize == self_fbase {
        return true;
    }
    if !info.dli_fname.is_null() {
        // SAFETY: `dladdr` populates `dli_fname` with a NUL-terminated path.
        let fname = unsafe { std::ffi::CStr::from_ptr(info.dli_fname) }.to_bytes();
        if standalone_is_host_runtime_soname(fname) {
            return true;
        }
    }
    false
}

/// Reconcile a non-standalone `host_dlvsym` result against FrankenLibC's owned
/// runtime export table.
///
/// Under `LD_PRELOAD`, `fromfp_abi` adds a `DT_VERDEF` table to
/// `libfrankenlibc_abi.so` while most other exports stay unversioned, so host
/// `dlvsym(RTLD_DEFAULT, "free_sized", "GLIBC_2.43")` or
/// `dlvsym(RTLD_DEFAULT, "_IO_fclose", "GLIBC_2.2.5")` skips FrankenLibC and
/// leaks host `libc.so.6`'s allocator/libio pointer (cross-domain heap/FILE*
/// corruption). Conversely, without `DT_VERDEF`, host `dlvsym` matches
/// unversioned FrankenLibC symbols against arbitrary version strings.
///
/// When `raw_host_sym` resolved inside FrankenLibC itself or a host runtime
/// library (`libc.so.6`, `libm.so.6`, `libresolv.so.2`, ...), substitute the
/// owned FrankenLibC symbol (or `None` when that version is not exported).
/// User `-rdynamic` main-executable and user-DSO definitions pass through
/// untouched (`None`).
#[cfg(not(feature = "standalone"))]
fn reconcile_interpose_dlvsym(
    symbol_name: &[u8],
    version_name: &[u8],
    raw_host_sym: *mut c_void,
) -> Option<Option<*mut c_void>> {
    if is_self_non_glibc_symbol(symbol_name, raw_host_sym) {
        return Some(None);
    }
    if raw_host_sym.is_null() || !address_in_self_or_host_runtime(raw_host_sym) {
        return None;
    }
    if let Some(intro) = introspection_export(symbol_name, version_name) {
        return Some(intro);
    }
    // Public `dlopen`/`dlsym`/`dlvsym` must return the public wrappers rather
    // than private plugin bridges; `dlclose`/`dlerror`/`dl_iterate_phdr`/
    // `dladdr`/`dlmopen` flow through `native::runtime_export` below with exact
    // per-symbol version checks (e.g. `dlmopen@GLIBC_2.3.4`, `dl_iterate_phdr@baseline`).
    if matches!(symbol_name, b"dlopen" | b"dlsym" | b"dlvsym") {
        let sym = if version_supported(version_name) {
            let p = resolve_exported_symbol(symbol_name);
            (!p.is_null()).then_some(p)
        } else {
            None
        };
        return Some(sym);
    }
    let name = std::str::from_utf8(symbol_name).ok()?;
    let version = std::str::from_utf8(version_name).ok()?;
    native::runtime_export(name, Some(version)).map(|opt| opt.map(|addr| addr as *mut c_void))
}

#[cfg(not(feature = "standalone"))]
fn is_self_non_glibc_symbol(symbol_name: &[u8], addr: *mut c_void) -> bool {
    if addr.is_null() {
        return false;
    }
    let Ok(name) = std::str::from_utf8(symbol_name) else {
        return false;
    };
    let addr_u64 = addr as usize as u64;
    let self_non_glibc: Option<u64> = match name {
        "wmemrchr" => Some(crate::wchar_abi::wmemrchr as *const () as usize as u64),
        "atexit" => Some(crate::stdlib_abi::atexit as *const () as usize as u64),
        "at_quick_exit" => Some(crate::stdlib_abi::at_quick_exit as *const () as usize as u64),
        "fgetln" => Some(crate::stdio_abi::fgetln as *const () as usize as u64),
        "fparseln" => Some(crate::stdio_abi::fparseln as *const () as usize as u64),
        "sigsetjmp" => Some(crate::setjmp_abi::sigsetjmp as *const () as usize as u64),
        _ => None,
    };
    self_non_glibc.is_some_and(|ours| ours == addr_u64)
}

#[cfg(not(feature = "standalone"))]
fn is_self_compat_only_symbol(symbol_name: &[u8], addr: *mut c_void) -> bool {
    if addr.is_null() {
        return false;
    }
    if is_self_non_glibc_symbol(symbol_name, addr) {
        return true;
    }
    let Ok(name) = std::str::from_utf8(symbol_name) else {
        return false;
    };
    if !matches!(native::runtime_export(name, None), Some(None)) {
        return false;
    }
    let addr_u64 = addr as usize as u64;
    let baseline = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        "GLIBC_2.2.5"
    };
    native::runtime_export(name, Some(baseline))
        .flatten()
        .is_some_and(|ours| ours == addr_u64)
        || native::runtime_export(name, Some("GLIBC_2.42"))
            .flatten()
            .is_some_and(|ours| ours == addr_u64)
}

#[cfg(not(feature = "standalone"))]
unsafe fn host_dlsym(handle: *mut c_void, symbol: *const c_char) -> Option<*mut c_void> {
    type DlsymFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
    let addr = crate::host_resolve::resolve_host_symbol_raw("dlsym")?;
    // SAFETY: resolved symbol address is the host dlsym with the expected ABI.
    let host_dlsym: DlsymFn = unsafe { core::mem::transmute(addr) }; // ubs:ignore — host symbol ABI resolved, pointer cast is deliberate
    Some(unsafe { host_dlsym(handle, symbol) })
}

/// The program's definition of data symbol `name`: the first definition in
/// the global scope (the executable, then fl itself when preloaded), unless
/// that is host libc's own copy — which only happens when neither the
/// program nor fl exports the symbol (e.g. unit-test binaries) and must not
/// shadow fl's statics. Null when there is no such definition. Used for
/// program-settable variables such as `argp_program_version_hook`, whose
/// executable definition interposes fl's copy for every reference except fl's
/// own direct ones.
pub(crate) unsafe fn program_data_symbol(name: &core::ffi::CStr) -> *mut c_void {
    #[cfg(feature = "standalone")]
    {
        standalone_program_data_symbol(name.to_bytes()).unwrap_or(std::ptr::null_mut())
    }
    #[cfg(not(feature = "standalone"))]
    {
        let Some(found) = (unsafe { host_dlsym(libc::RTLD_DEFAULT, name.as_ptr()) }) else {
            return std::ptr::null_mut();
        };
        let host_own = name
            .to_str()
            .ok()
            .and_then(crate::host_resolve::resolve_host_symbol_raw);
        if found.is_null() || host_own == Some(found as usize) {
            return std::ptr::null_mut();
        }
        found
    }
}

#[cfg(not(feature = "standalone"))]
unsafe fn host_dlvsym(
    handle: *mut c_void,
    symbol: *const c_char,
    version: *const c_char,
) -> Option<*mut c_void> {
    type DlvsymFn = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> *mut c_void;
    let addr = crate::host_resolve::resolve_host_symbol_raw("dlvsym")?;
    // SAFETY: resolved symbol address is the host dlvsym with the expected ABI.
    let host_dlvsym: DlvsymFn = unsafe { core::mem::transmute(addr) }; // ubs:ignore — host symbol ABI resolved, pointer cast is deliberate
    Some(unsafe { host_dlvsym(handle, symbol, version) })
}

/// Search the host prefix through a real main-program handle. RTLD_DEFAULT
/// is not interchangeable: a lookup through it may retain the provider as a
/// dependency of the caller, defeating a later dlclose of a GLOBAL plugin.
/// Some(NULL) is a successful IFUNC result; None is an actual lookup miss.
#[cfg(not(feature = "standalone"))]
unsafe fn host_main_program_symbol(
    symbol: *const c_char,
    version: Option<*const c_char>,
) -> Option<*mut c_void> {
    type Open = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;
    type Close = unsafe extern "C" fn(*mut c_void) -> c_int;
    type Error = unsafe extern "C" fn() -> *const c_char;
    type Lookup = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
    type VersionedLookup =
        unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> *mut c_void;

    // Resolve every entry point before clearing the host's thread-local error;
    // resolving a helper must not contaminate the result of the actual lookup.
    let open = crate::host_resolve::resolve_host_symbol_raw("dlopen")?;
    let close = crate::host_resolve::resolve_host_symbol_raw("dlclose")?;
    let error = crate::host_resolve::resolve_host_symbol_raw("dlerror")?;
    let lookup = crate::host_resolve::resolve_host_symbol_raw(if version.is_some() {
        "dlvsym"
    } else {
        "dlsym"
    })?;
    // SAFETY: these are host-owned symbols with the declared C ABI signatures.
    let open: Open = unsafe { core::mem::transmute(open) };
    let close: Close = unsafe { core::mem::transmute(close) };
    let error: Error = unsafe { core::mem::transmute(error) };
    let main = unsafe { open(std::ptr::null(), dlfcn_core::RTLD_NOW) };
    if main.is_null() {
        let _ = unsafe { error() };
        return None;
    }
    let _ = unsafe { error() };
    // SAFETY: the public ABI has bounded both strings, and main is a live host
    // handle. No native registry lock is held across the host/IFUNC callbacks.
    let address = unsafe {
        if let Some(version) = version {
            let lookup: VersionedLookup = core::mem::transmute(lookup);
            lookup(main, symbol, version)
        } else {
            let lookup: Lookup = core::mem::transmute(lookup);
            lookup(main, symbol)
        }
    };
    let failed = !unsafe { error() }.is_null();
    // Balance the temporary reference. Capture lookup status before dlclose
    // can change the host error state; never infer failure from address == 0.
    let _ = unsafe { close(main) };
    (!failed).then_some(address)
}

unsafe fn resolve_main_program_symbol(
    symbol: *const c_char,
    symbol_name: &[u8],
) -> Option<*mut c_void> {
    #[cfg(feature = "standalone")]
    let _ = symbol;
    let sym = resolve_exported_symbol(symbol_name);
    if !sym.is_null() {
        return Some(sym);
    }
    #[cfg(not(feature = "standalone"))]
    if let Some(sym) = unsafe { host_main_program_symbol(symbol, None) }
        && !is_self_compat_only_symbol(symbol_name, sym)
    {
        return Some(sym);
    }
    // Host-owned globals retain their prefix precedence. Native GLOBAL
    // objects then participate in promotion order, with LOCAL objects excluded.
    resolve_native_dso_symbol(main_program_handle(), symbol_name, None).flatten()
}

// This API family has its own compatibility versions. Outer None means a
// different symbol; Some(None) is a recognized name with an unsupported
// version. Do not fall through to the generic GLIBC builtin allowlist then.
fn introspection_export(symbol: &[u8], version: &[u8]) -> Option<Option<*mut c_void>> {
    let name = match symbol {
        b"dlinfo" => "dlinfo",
        b"dladdr1" => "dladdr1",
        _ => return None,
    };
    let supported = std::str::from_utf8(version)
        .ok()
        .and_then(|version| native::info_resolver_address(name, Some(version)));
    // Return the public wrapper, not the private plugin bridge: unversioned
    // and compatibility-version lookups must name the same public function.
    Some(supported.map(|_| resolve_exported_symbol(symbol)))
}

#[cfg(not(feature = "standalone"))]
unsafe fn resolve_main_program_versioned_symbol(
    symbol: *const c_char,
    version: *const c_char,
    symbol_name: &[u8],
    version_name: &[u8],
) -> Option<*mut c_void> {
    if let Some(result) = introspection_export(symbol_name, version_name) {
        return result;
    }
    if matches!(symbol_name, b"dlopen" | b"dlsym" | b"dlvsym") && version_supported(version_name) {
        let native = resolve_exported_symbol(symbol_name);
        if !native.is_null() {
            return Some(native);
        }
    }
    if let Some(sym) = unsafe { host_main_program_symbol(symbol, Some(version)) } {
        if let Some(reconciled) = reconcile_interpose_dlvsym(symbol_name, version_name, sym) {
            return reconciled;
        }
        if !is_self_non_glibc_symbol(symbol_name, sym) {
            return Some(sym);
        }
    } else if let (Ok(name), Ok(ver)) = (
        std::str::from_utf8(symbol_name),
        std::str::from_utf8(version_name),
    ) && let Some(owned) = native::runtime_export(name, Some(ver))
    {
        if let Some(addr) = owned {
            return Some(addr as *mut c_void);
        }
        if version_name.starts_with(b"GLIBC_") {
            return None;
        }
    }
    resolve_native_dso_symbol(main_program_handle(), symbol_name, Some(version_name)).flatten()
}

fn open_main_program_handle() -> *mut c_void {
    MAIN_PROGRAM_REFS.fetch_add(1, Ordering::Relaxed);
    main_program_handle()
}

fn close_main_program_handle() -> c_int {
    let _ = MAIN_PROGRAM_REFS.try_update(Ordering::Relaxed, Ordering::Relaxed, |refs| {
        if refs > 0 { Some(refs - 1) } else { None }
    });
    0
}

#[path = "dlfcn_native.rs"]
mod native;

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) unsafe fn initialize_surplus_static_tls_for_new_thread(tp: usize) {
    unsafe { native::initialize_surplus_static_tls_for_new_thread(tp) };
}
#[cfg(feature = "standalone")]
use native::DlFindObject;
pub(crate) use native::fork_prepare as native_fork_prepare;
#[cfg(not(feature = "standalone"))]
use native::host_may_load_declined_object;
#[cfg(feature = "standalone")]
use native::load_native_dso;
use native::{
    NativeDsoCloseResult, close_native_dso, native_dso_id_from_handle, resolve_native_dso_symbol,
};
#[cfg(not(test))]
pub(crate) use native::{ThreadExitForkGuard, lock_thread_exit_for_fork};
pub(crate) use native::{
    drain_current_thread_tls_destructors, prepare_native_public_tls_destructors,
    register_native_public_tls_destructor,
};
pub(crate) use native::{
    find_native_object, native_address_info_extra, native_find_object, query_object_info,
};

#[cfg(any(feature = "standalone", feature = "conformance-testing"))]
pub(crate) fn native_tls_address(module_id: usize, offset: usize) -> *mut c_void {
    native::tls_address(module_id, offset)
}

#[doc(hidden)]
pub use native::native_dso_handle_for_tests;

#[cfg(not(feature = "standalone"))]
fn is_pathname(name: &[u8]) -> bool {
    name.contains(&b'/')
}

/// A pathname-loaded native object must retain its identity when reopened by
/// SONAME. Only an absent native name may use the existing host search path;
/// a rejected reopen must not be rescued by loading a second host-owned copy.
#[cfg(not(feature = "standalone"))]
unsafe fn dlopen_soname(name: &[u8], filename: *const c_char, flags: c_int) -> *mut c_void {
    match native::reopen_native_soname(name, flags) {
        native::NativeReopen::Opened(handle) => {
            clear_dlerror();
            handle
        }
        native::NativeReopen::Rejected => {
            set_dlerror(dlfcn_core::ERR_LOADER_BUSY);
            std::ptr::null_mut()
        }
        // SAFETY: the caller validated the original bounded C string and flags.
        native::NativeReopen::Missing => unsafe { host_dlopen_with_error(filename, flags) },
    }
}

// ---------------------------------------------------------------------------
// dlopen
// ---------------------------------------------------------------------------

/// Open a shared object.
///
/// If `filename` is null, returns a handle to the main program. Otherwise
/// loads the named shared object. `flags` must have exactly one of
/// `RTLD_LAZY` or `RTLD_NOW` set; additional modifier flags are allowed.
#[allow(unreachable_code)]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void {
    #[cfg(feature = "standalone")]
    {
        // There is no host loader to repair a rejected native transaction.
        // Validate flags even for the main-program handle, before side effects.
        if !dlfcn_core::valid_flags(flags) {
            set_dlerror(dlfcn_core::ERR_INVALID_FLAGS);
            return std::ptr::null_mut();
        }
        if filename.is_null() {
            clear_dlerror();
            return open_main_program_handle();
        }
        // SAFETY: this is the ABI's existing bounded caller-string reader.
        let Some(name) = (unsafe { bounded_cstr_bytes(filename) }) else {
            set_dlerror(dlfcn_core::ERR_NOT_FOUND);
            return std::ptr::null_mut();
        };
        if name.is_empty() || standalone_is_owned_runtime_soname_bytes(name) {
            clear_dlerror();
            return open_main_program_handle();
        }
        if let Some(startup_handle) = standalone_startup_handle_by_soname(name) {
            clear_dlerror();
            return startup_handle;
        }
        match load_native_dso(name, flags) {
            Ok(handle) => {
                clear_dlerror();
                handle
            }
            Err(err) => {
                set_dlerror(err.as_dlerror());
                std::ptr::null_mut()
            }
        }
    }
    #[cfg(not(feature = "standalone"))]
    {
        // SAFETY: forward the original ABI arguments to the interpose path.
        unsafe { dlopen_interpose(filename, flags) }
    }
}

/// Shared implementation for the GNU dlmopen export. Namespace identity is
/// part of the request: only LM_ID_BASE may enter the native base loader.
/// Other namespaces must never silently reuse base handles or global state.
pub(crate) unsafe fn open_namespace(
    lmid: libc::c_long,
    filename: *const c_char,
    flags: c_int,
) -> *mut c_void {
    if lmid == 0 {
        // SAFETY: LM_ID_BASE retains the existing dlopen argument contract.
        return unsafe { dlopen(filename, flags) };
    }

    #[cfg(feature = "standalone")]
    {
        if !dlfcn_core::valid_flags(flags) {
            set_dlerror(dlfcn_core::ERR_INVALID_FLAGS);
            return std::ptr::null_mut();
        }
        if filename.is_null() {
            set_dlerror(dlfcn_core::ERR_NOT_FOUND);
            return std::ptr::null_mut();
        }
        let Some(name_bytes) = (unsafe { bounded_cstr_bytes(filename) }) else {
            set_dlerror(dlfcn_core::ERR_NOT_FOUND);
            return std::ptr::null_mut();
        };
        let target_ns = if lmid == -1 {
            let Some(fresh) = native::allocate_namespace_id() else {
                set_dlerror(b"no more namespaces available for dlmopen()\0");
                return std::ptr::null_mut();
            };
            fresh
        } else if native::namespace_is_valid(lmid) {
            lmid
        } else {
            set_dlerror(b"invalid target namespace in dlmopen()\0");
            return std::ptr::null_mut();
        };
        match native::load_native_dso_in_namespace(name_bytes, flags, target_ns) {
            Ok(handle) => {
                clear_dlerror();
                handle
            }
            Err(err) => {
                set_dlerror(err.as_dlerror());
                std::ptr::null_mut()
            }
        }
    }
    #[cfg(not(feature = "standalone"))]
    {
        // Native clones still share their creator's compiler TLS. Entering
        // host ld.so here would mutate the creator's loader/allocator state.
        if frankenlibc_core::pthread::thread::current_thread_handle().is_some()
            || crate::malloc_abi::raw_shared_tls_clone_active()
        {
            set_dlerror(dlfcn_core::ERR_OPERATION_UNAVAILABLE);
            return std::ptr::null_mut();
        }
        // GNU documents at most 16 namespaces, including LM_ID_BASE. Reject
        // IDs outside that public range before entering the host: some GNU
        // versions leave loader state locked after an invalid-target error.
        // Live IDs within the range remain the host's responsibility, including
        // namespaces created externally and discovered through dlinfo.
        const HOST_NAMESPACE_LIMIT: libc::c_long = 16;
        if !(-1..HOST_NAMESPACE_LIMIT).contains(&lmid) {
            set_dlerror(b"invalid target namespace in dlmopen()\0");
            return std::ptr::null_mut();
        }
        // SAFETY: use the same caller-string validation as public dlopen.
        if !filename.is_null() && unsafe { bounded_cstr_bytes(filename) }.is_none() {
            set_dlerror(dlfcn_core::ERR_NOT_FOUND);
            return std::ptr::null_mut();
        }
        let decision = if runtime_policy::bootstrap_passthrough_active() {
            None
        } else {
            let (_, decision) =
                runtime_policy::decide(ApiFamily::Loader, filename as usize, 0, false, true, 0);
            Some(decision)
        };
        if let Some(decision) = &decision
            && matches!(decision.action, MembraneAction::Deny)
        {
            set_dlerror(dlfcn_core::ERR_NOT_FOUND);
            runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
            return std::ptr::null_mut();
        }
        // SAFETY: the non-null filename was bounded above; null filenames and
        // invalid/nonexistent namespace IDs retain the host's error contract.
        // No native registry lock crosses host constructors or finalizers.
        let handle = unsafe { host_dlmopen_with_error(lmid, filename, flags) };
        if let Some(decision) = decision {
            runtime_policy::observe(ApiFamily::Loader, decision.profile, 12, handle.is_null());
        }
        handle
    }
}

// Keep host-only names out of standalone type checking, not merely behind
// an unreachable early return. Interpose/bootstrap behavior is unchanged.
#[cfg(not(feature = "standalone"))]
unsafe fn dlopen_interpose(filename: *const c_char, flags: c_int) -> *mut c_void {
    if runtime_policy::bootstrap_passthrough_active() {
        if filename.is_null() {
            clear_dlerror();
            return open_main_program_handle();
        }
        if !dlfcn_core::valid_flags(flags) {
            set_dlerror(dlfcn_core::ERR_INVALID_FLAGS);
            return std::ptr::null_mut();
        }
        let Some(name) = (unsafe { bounded_cstr_bytes(filename) }) else {
            set_dlerror(dlfcn_core::ERR_NOT_FOUND);
            return std::ptr::null_mut();
        };
        if name.is_empty()
            || ((flags & dlfcn_core::RTLD_NOLOAD) != 0 && library_alias_matches(name))
        {
            clear_dlerror();
            return open_main_program_handle();
        }
        if is_pathname(name) {
            return unsafe { dlopen_pathname(name, filename, flags) };
        }
        return unsafe { dlopen_soname(name, filename, flags) };
    }

    let (mode, decision) =
        runtime_policy::decide(ApiFamily::Loader, filename as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        set_dlerror(dlfcn_core::ERR_NOT_FOUND);
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
        return std::ptr::null_mut();
    }
    let name_bytes = if filename.is_null() {
        b"".as_slice()
    } else {
        let Some(bytes) = (unsafe { bounded_cstr_bytes(filename) }) else {
            set_dlerror(dlfcn_core::ERR_NOT_FOUND);
            runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
            return std::ptr::null_mut();
        };
        bytes
    };
    let flags = if !dlfcn_core::valid_flags(flags) {
        if mode.heals_enabled() {
            // Hardened mode: repair invalid flags to RTLD_NOW | RTLD_LOCAL.
            dlfcn_core::RTLD_NOW
        } else {
            set_dlerror(dlfcn_core::ERR_INVALID_FLAGS);
            runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
            return std::ptr::null_mut();
        }
    } else {
        flags
    };

    clear_dlerror();
    let handle = if filename.is_null() {
        open_main_program_handle()
    } else {
        // Use the bounded `name_bytes` slice instead of re-scanning via
        // CStr::from_ptr which has no length bound. (REVIEW round 4.)
        let name = name_bytes;
        if name.is_empty()
            || ((flags & dlfcn_core::RTLD_NOLOAD) != 0 && library_alias_matches(name))
        {
            open_main_program_handle()
        } else if is_pathname(name) {
            unsafe { dlopen_pathname(name, filename, flags) }
        } else {
            unsafe { dlopen_soname(name, filename, flags) }
        }
    };
    let adverse = handle.is_null();
    if adverse && filename.is_null() {
        set_dlerror(dlfcn_core::ERR_NOT_FOUND);
    }
    runtime_policy::observe(ApiFamily::Loader, decision.profile, 12, adverse);
    handle
}

// ---------------------------------------------------------------------------
// dlsym
// ---------------------------------------------------------------------------

#[cfg(feature = "standalone")]
pub(crate) unsafe fn dlsym_with_caller(
    handle: *mut c_void,
    symbol: *const c_char,
    caller: usize,
) -> *mut c_void {
    if symbol.is_null() {
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        return std::ptr::null_mut();
    }
    let (symbol_len, symbol_terminated) = unsafe {
        crate::util::scan_c_string(symbol, crate::malloc_abi::known_remaining(symbol as usize))
    };
    if !symbol_terminated {
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        return std::ptr::null_mut();
    }
    let symbol_name = unsafe { std::slice::from_raw_parts(symbol as *const u8, symbol_len) };
    // Builtins retain their existing precedence. Public standalone main
    // and DEFAULT lookups then search GLOBAL plugins. DEFAULT retains its
    // successful provider for the program; explicit handles do not.
    // Native import bridges keep their caller-relative scope and lifetime.
    if is_rtld_next(handle) {
        if let Some(native_res) =
            unsafe { native::resolve_native_caller_next(caller, symbol, None) }
        {
            return match native_res {
                Some(address) => {
                    clear_dlerror();
                    address
                }
                None => {
                    set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                    std::ptr::null_mut()
                }
            };
        }
        if let Some(address) = standalone_resolve_rtld_next(caller, symbol_name, None) {
            clear_dlerror();
            return address;
        }
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        return std::ptr::null_mut();
    }
    if is_main_program_handle(handle) || is_rtld_default(handle) {
        if let Some(result) = resolve_standalone_export(symbol_name, None) {
            return match result {
                Some(address) => {
                    clear_dlerror();
                    address
                }
                None => {
                    set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                    std::ptr::null_mut()
                }
            };
        }
        let global = if is_rtld_default(handle) {
            native::resolve_program_default_symbol(symbol_name, None)
        } else {
            resolve_native_dso_symbol(handle, symbol_name, None)
        };
        if let Some(Some(address)) = global {
            // A resolved IFUNC is allowed to return NULL without an error.
            clear_dlerror();
            return address;
        }
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        return std::ptr::null_mut();
    }
    if let Some(symbol) = resolve_native_dso_symbol(handle, symbol_name, None) {
        return match symbol {
            Some(address) => {
                clear_dlerror();
                address
            }
            None => {
                set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                std::ptr::null_mut()
            }
        };
    }
    if let Some(found) = standalone_lookup_in_startup_handle(handle, symbol_name, None) {
        return match found {
            Some(address) => {
                clear_dlerror();
                address
            }
            None => {
                set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                std::ptr::null_mut()
            }
        };
    }
    // An unknown or stale handle is never handed to a host resolver.
    set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
    std::ptr::null_mut()
}

/// Find a symbol in a shared object.
///
/// `handle` may be a real handle from `dlopen`, or one of the pseudo-handles
/// `RTLD_DEFAULT` / `RTLD_NEXT`.
#[allow(unreachable_code)]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void {
    // Standalone lookups stay entirely within the owned loader namespace.
    #[cfg(feature = "standalone")]
    {
        let caller = core::intrinsics::return_address() as usize;
        return unsafe { dlsym_with_caller(handle, symbol, caller) };
    }
    #[cfg(not(feature = "standalone"))]
    if runtime_policy::bootstrap_passthrough_active() {
        if symbol.is_null() {
            set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
            return std::ptr::null_mut();
        }
        let (symbol_len, symbol_terminated) = unsafe {
            crate::util::scan_c_string(symbol, crate::malloc_abi::known_remaining(symbol as usize))
        };
        if !symbol_terminated {
            set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
            return std::ptr::null_mut();
        }
        let symbol_name = unsafe { std::slice::from_raw_parts(symbol as *const u8, symbol_len) };
        if !is_main_program_handle(handle) {
            if let Some(native_sym) = resolve_native_dso_symbol(handle, symbol_name, None) {
                return if let Some(sym) = native_sym {
                    clear_dlerror();
                    sym
                } else {
                    set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                    std::ptr::null_mut()
                };
            }
            if native_dso_id_from_handle(handle).is_some() {
                set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
                return std::ptr::null_mut();
            }
            let host_handle = if is_rtld_default(handle) {
                libc::RTLD_DEFAULT
            } else if is_rtld_next(handle) {
                libc::RTLD_NEXT
            } else {
                handle
            };
            let raw_host_sym =
                unsafe { host_dlsym(host_handle, symbol) }.unwrap_or(std::ptr::null_mut());
            let host_sym = if is_self_compat_only_symbol(symbol_name, raw_host_sym) {
                std::ptr::null_mut()
            } else {
                raw_host_sym
            };
            let resolved = if !host_sym.is_null() {
                Some(host_sym)
            } else if is_rtld_default(handle) {
                let builtin = resolve_exported_symbol(symbol_name);
                if !builtin.is_null() {
                    Some(builtin)
                } else {
                    native::resolve_program_default_symbol(symbol_name, None).flatten()
                }
            } else {
                None
            };
            let Some(sym) = resolved else {
                set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                return std::ptr::null_mut();
            };
            clear_dlerror();
            return sym;
        }
        let resolved = unsafe { resolve_main_program_symbol(symbol, symbol_name) };
        if resolved.is_none() {
            set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        } else {
            clear_dlerror();
        }
        return resolved.unwrap_or(std::ptr::null_mut());
    }

    let (_mode, decision) =
        runtime_policy::decide(ApiFamily::Loader, handle as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
        return std::ptr::null_mut();
    }

    if symbol.is_null() {
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
        return std::ptr::null_mut();
    }

    let (symbol_len, terminated) = unsafe {
        crate::util::scan_c_string(symbol, crate::malloc_abi::known_remaining(symbol as usize))
    };
    // Reject non-NUL-terminated symbols in EVERY mode. The original guard
    // only fired in hardened mode and let strict mode fall through to
    // host_dlsym(symbol)/CStr::from_ptr(symbol) — both unbounded reads of
    // user-supplied memory. (REVIEW round 4: same defense class as bd-z4k96.)
    if !terminated {
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
        return std::ptr::null_mut();
    }
    let symbol_name = unsafe { std::slice::from_raw_parts(symbol as *const u8, symbol_len) };

    if is_rtld_next(handle) || is_rtld_default(handle) {
        #[cfg(feature = "standalone")]
        let resolved = if is_rtld_default(handle) {
            let builtin = resolve_exported_symbol(symbol_name);
            if !builtin.is_null() {
                Some(builtin)
            } else {
                native::resolve_program_default_symbol(symbol_name, None).flatten()
            }
        } else {
            None
        };
        #[cfg(not(feature = "standalone"))]
        let resolved = {
            let host_handle = if is_rtld_default(handle) {
                libc::RTLD_DEFAULT
            } else {
                libc::RTLD_NEXT
            };
            let raw_host_sym =
                unsafe { host_dlsym(host_handle, symbol) }.unwrap_or(std::ptr::null_mut());
            let host_sym = if is_self_compat_only_symbol(symbol_name, raw_host_sym) {
                std::ptr::null_mut()
            } else {
                raw_host_sym
            };
            if !host_sym.is_null() {
                Some(host_sym)
            } else if is_rtld_default(handle) {
                let builtin = resolve_exported_symbol(symbol_name);
                if !builtin.is_null() {
                    Some(builtin)
                } else {
                    native::resolve_program_default_symbol(symbol_name, None).flatten()
                }
            } else {
                None
            }
        };
        let adverse = resolved.is_none();
        let sym = resolved.unwrap_or(std::ptr::null_mut());
        if adverse {
            set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        } else {
            clear_dlerror();
        }
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 8, adverse);
        return sym;
    }

    // The explicit main handle must search builtins/host globals before
    // native globals. Ordinary owned handles keep their dependency scope.
    if !is_main_program_handle(handle)
        && let Some(native_sym) = resolve_native_dso_symbol(handle, symbol_name, None)
    {
        // NULL can be a successful IFUNC result; absence is represented by None.
        let adverse = native_sym.is_none();
        let sym = native_sym.unwrap_or(std::ptr::null_mut());
        if adverse {
            set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        } else {
            clear_dlerror();
        }
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 8, adverse);
        return sym;
    }

    if native_dso_id_from_handle(handle).is_some() {
        set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
        return std::ptr::null_mut();
    }

    if !is_native_handle(handle) {
        #[cfg(not(feature = "standalone"))]
        {
            // Handle is from host dlopen — delegate to host dlsym.
            type DlsymFn = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
            if let Some(addr) = crate::host_resolve::resolve_host_symbol_raw("dlsym") {
                // SAFETY: resolved symbol address is the host dlsym with the expected ABI.
                let host_dlsym: DlsymFn = unsafe { core::mem::transmute(addr) }; // ubs:ignore — host symbol ABI resolved, pointer cast is deliberate
                let raw_sym = unsafe { host_dlsym(handle, symbol) };
                let sym = if is_self_compat_only_symbol(symbol_name, raw_sym) {
                    std::ptr::null_mut()
                } else {
                    raw_sym
                };
                let adverse = sym.is_null();
                if adverse {
                    set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                } else {
                    clear_dlerror();
                }
                runtime_policy::observe(ApiFamily::Loader, decision.profile, 8, adverse);
                return sym;
            }
        }
        set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
        return std::ptr::null_mut();
    }

    let resolved = unsafe { resolve_main_program_symbol(symbol, symbol_name) };
    let adverse = resolved.is_none();
    if adverse {
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
    } else {
        clear_dlerror();
    }
    runtime_policy::observe(ApiFamily::Loader, decision.profile, 8, adverse);
    resolved.unwrap_or(std::ptr::null_mut())
}

#[cfg(feature = "standalone")]
pub(crate) unsafe fn dlvsym_with_caller(
    handle: *mut c_void,
    symbol: *const c_char,
    version: *const c_char,
    caller: usize,
) -> *mut c_void {
    if symbol.is_null() || version.is_null() {
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        return std::ptr::null_mut();
    }
    let (symbol_len, symbol_terminated) = unsafe {
        crate::util::scan_c_string(symbol, crate::malloc_abi::known_remaining(symbol as usize))
    };
    let (version_len, version_terminated) = unsafe {
        crate::util::scan_c_string(
            version,
            crate::malloc_abi::known_remaining(version as usize),
        )
    };
    if !symbol_terminated || !version_terminated {
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        return std::ptr::null_mut();
    }
    let symbol_name = unsafe { std::slice::from_raw_parts(symbol as *const u8, symbol_len) };
    let version_name = unsafe { std::slice::from_raw_parts(version as *const u8, version_len) };
    // The libc-version allowlist applies only to this exported-symbol scope.
    if is_rtld_next(handle) {
        if let Some(native_res) =
            unsafe { native::resolve_native_caller_next(caller, symbol, Some(version)) }
        {
            return match native_res {
                Some(address) => {
                    clear_dlerror();
                    address
                }
                None => {
                    set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                    std::ptr::null_mut()
                }
            };
        }
        if let Some(address) = standalone_resolve_rtld_next(caller, symbol_name, Some(version_name))
        {
            clear_dlerror();
            return address;
        }
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        return std::ptr::null_mut();
    }
    if is_main_program_handle(handle) || is_rtld_default(handle) {
        if let Some(result) = introspection_export(symbol_name, version_name) {
            return match result {
                Some(address) => {
                    clear_dlerror();
                    address
                }
                None => {
                    set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                    std::ptr::null_mut()
                }
            };
        }
        if let Some(result) = resolve_standalone_export(symbol_name, Some(version_name)) {
            return match result {
                Some(address) => {
                    clear_dlerror();
                    address
                }
                None => {
                    set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                    std::ptr::null_mut()
                }
            };
        }
        // Plugin versions are defined by the object's own version table,
        // not the GLIBC allowlist used for the builtin export surface.
        let global = if is_rtld_default(handle) {
            native::resolve_program_default_symbol(symbol_name, Some(version_name))
        } else {
            resolve_native_dso_symbol(handle, symbol_name, Some(version_name))
        };
        if let Some(Some(address)) = global {
            clear_dlerror();
            return address;
        }
        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        return std::ptr::null_mut();
    }
    if let Some(symbol) = resolve_native_dso_symbol(handle, symbol_name, Some(version_name)) {
        return match symbol {
            Some(address) => {
                clear_dlerror();
                address
            }
            None => {
                set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                std::ptr::null_mut()
            }
        };
    }
    if let Some(found) =
        standalone_lookup_in_startup_handle(handle, symbol_name, Some(version_name))
    {
        return match found {
            Some(address) => {
                clear_dlerror();
                address
            }
            None => {
                set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                std::ptr::null_mut()
            }
        };
    }
    // Reject foreign and stale handles without host delegation.
    set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
    std::ptr::null_mut()
}

/// Find a symbol with a specific version in a shared object.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dlvsym(
    handle: *mut c_void,
    symbol: *const c_char,
    version: *const c_char,
) -> *mut c_void {
    // Native handles use their own version tables, not the libc export list.
    #[cfg(feature = "standalone")]
    {
        let caller = core::intrinsics::return_address() as usize;
        unsafe { dlvsym_with_caller(handle, symbol, version, caller) }
    }
    #[cfg(not(feature = "standalone"))]
    {
        if runtime_policy::bootstrap_passthrough_active() {
            if symbol.is_null() || version.is_null() {
                set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                return std::ptr::null_mut();
            }
            let (symbol_len, symbol_terminated) = unsafe {
                crate::util::scan_c_string(
                    symbol,
                    crate::malloc_abi::known_remaining(symbol as usize),
                )
            };
            let (version_len, version_terminated) = unsafe {
                crate::util::scan_c_string(
                    version,
                    crate::malloc_abi::known_remaining(version as usize),
                )
            };
            if !symbol_terminated || !version_terminated {
                set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                return std::ptr::null_mut();
            }
            let symbol_name =
                unsafe { std::slice::from_raw_parts(symbol as *const u8, symbol_len) };
            let version_name =
                unsafe { std::slice::from_raw_parts(version as *const u8, version_len) };
            if !is_main_program_handle(handle) {
                if let Some(native_sym) =
                    resolve_native_dso_symbol(handle, symbol_name, Some(version_name))
                {
                    return if let Some(sym) = native_sym {
                        clear_dlerror();
                        sym
                    } else {
                        set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                        std::ptr::null_mut()
                    };
                }
                if native_dso_id_from_handle(handle).is_some() {
                    set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
                    return std::ptr::null_mut();
                }
                let host_handle = if is_rtld_default(handle) {
                    libc::RTLD_DEFAULT
                } else if is_rtld_next(handle) {
                    libc::RTLD_NEXT
                } else {
                    handle
                };
                let raw_host_sym = unsafe { host_dlvsym(host_handle, symbol, version) }
                    .unwrap_or(std::ptr::null_mut());
                let resolved = if is_rtld_next(handle) {
                    let sym = if is_self_non_glibc_symbol(symbol_name, raw_host_sym) {
                        std::ptr::null_mut()
                    } else {
                        raw_host_sym
                    };
                    (!sym.is_null()).then_some(sym)
                } else if let Some(reconciled) =
                    reconcile_interpose_dlvsym(symbol_name, version_name, raw_host_sym)
                {
                    reconciled
                } else if !raw_host_sym.is_null() {
                    Some(raw_host_sym)
                } else if is_rtld_default(handle) {
                    if let Some(intro) = introspection_export(symbol_name, version_name) {
                        intro
                    } else {
                        let runtime_fallback = match (
                            std::str::from_utf8(symbol_name),
                            std::str::from_utf8(version_name),
                        ) {
                            (Ok(name), Ok(ver)) => native::runtime_export(name, Some(ver)),
                            _ => None,
                        };
                        if let Some(Some(addr)) = runtime_fallback {
                            Some(addr as *mut c_void)
                        } else if matches!(runtime_fallback, Some(None))
                            && version_name.starts_with(b"GLIBC_")
                        {
                            None
                        } else {
                            let builtin = if matches!(symbol_name, b"dlopen" | b"dlsym" | b"dlvsym")
                                && version_supported(version_name)
                            {
                                resolve_exported_symbol(symbol_name)
                            } else {
                                std::ptr::null_mut()
                            };
                            if !builtin.is_null() {
                                Some(builtin)
                            } else {
                                native::resolve_program_default_symbol(
                                    symbol_name,
                                    Some(version_name),
                                )
                                .flatten()
                            }
                        }
                    }
                } else {
                    None
                };
                let Some(sym) = resolved else {
                    set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
                    return std::ptr::null_mut();
                };
                clear_dlerror();
                return sym;
            }
            let resolved = unsafe {
                resolve_main_program_versioned_symbol(symbol, version, symbol_name, version_name)
            };
            if resolved.is_none() {
                set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
            } else {
                clear_dlerror();
            }
            return resolved.unwrap_or(std::ptr::null_mut());
        }

        let (_, decision) =
            runtime_policy::decide(ApiFamily::Loader, handle as usize, 0, false, true, 0);
        if matches!(decision.action, MembraneAction::Deny) {
            set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
            runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
            return std::ptr::null_mut();
        }

        if symbol.is_null() || version.is_null() {
            set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
            runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
            return std::ptr::null_mut();
        }

        let (symbol_len, symbol_terminated) = unsafe {
            crate::util::scan_c_string(symbol, crate::malloc_abi::known_remaining(symbol as usize))
        };
        let (version_len, version_terminated) = unsafe {
            crate::util::scan_c_string(
                version,
                crate::malloc_abi::known_remaining(version as usize),
            )
        };
        // Reject unterminated caller strings in every mode. Passing these through
        // to host dlvsym would let the dynamic linker walk beyond known allocation
        // bounds before it finds an accidental NUL.
        if !symbol_terminated || !version_terminated {
            set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
            runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
            return std::ptr::null_mut();
        }

        let symbol_name = unsafe { std::slice::from_raw_parts(symbol as *const u8, symbol_len) };
        let version_name = unsafe { std::slice::from_raw_parts(version as *const u8, version_len) };

        if is_rtld_next(handle) || is_rtld_default(handle) {
            let resolved = {
                let host_handle = if is_rtld_default(handle) {
                    libc::RTLD_DEFAULT
                } else {
                    libc::RTLD_NEXT
                };
                let raw_host_sym = unsafe { host_dlvsym(host_handle, symbol, version) }
                    .unwrap_or(std::ptr::null_mut());
                if is_rtld_next(handle) {
                    let sym = if is_self_non_glibc_symbol(symbol_name, raw_host_sym) {
                        std::ptr::null_mut()
                    } else {
                        raw_host_sym
                    };
                    (!sym.is_null()).then_some(sym)
                } else if let Some(reconciled) =
                    reconcile_interpose_dlvsym(symbol_name, version_name, raw_host_sym)
                {
                    reconciled
                } else if !raw_host_sym.is_null() {
                    Some(raw_host_sym)
                } else if is_rtld_default(handle) {
                    if let Some(intro) = introspection_export(symbol_name, version_name) {
                        intro
                    } else {
                        let runtime_fallback = match (
                            std::str::from_utf8(symbol_name),
                            std::str::from_utf8(version_name),
                        ) {
                            (Ok(name), Ok(ver)) => native::runtime_export(name, Some(ver)),
                            _ => None,
                        };
                        if let Some(Some(addr)) = runtime_fallback {
                            Some(addr as *mut c_void)
                        } else if matches!(runtime_fallback, Some(None))
                            && version_name.starts_with(b"GLIBC_")
                        {
                            None
                        } else {
                            let builtin = if matches!(symbol_name, b"dlopen" | b"dlsym" | b"dlvsym")
                                && version_supported(version_name)
                            {
                                resolve_exported_symbol(symbol_name)
                            } else {
                                std::ptr::null_mut()
                            };
                            if !builtin.is_null() {
                                Some(builtin)
                            } else {
                                native::resolve_program_default_symbol(
                                    symbol_name,
                                    Some(version_name),
                                )
                                .flatten()
                            }
                        }
                    }
                } else {
                    None
                }
            };
            let adverse = resolved.is_none();
            let sym = resolved.unwrap_or(std::ptr::null_mut());
            if adverse {
                set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
            } else {
                clear_dlerror();
            }
            runtime_policy::observe(ApiFamily::Loader, decision.profile, 8, adverse);
            return sym;
        }

        if !is_main_program_handle(handle)
            && let Some(native_sym) =
                resolve_native_dso_symbol(handle, symbol_name, Some(version_name))
        {
            // NULL can be a successful IFUNC result; absence is represented by None.
            let adverse = native_sym.is_none();
            let sym = native_sym.unwrap_or(std::ptr::null_mut());
            if adverse {
                set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
            } else {
                clear_dlerror();
            }
            runtime_policy::observe(ApiFamily::Loader, decision.profile, 8, adverse);
            return sym;
        }

        if native_dso_id_from_handle(handle).is_some() {
            set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
            runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
            return std::ptr::null_mut();
        }

        if !is_native_handle(handle) {
            // Handle is from host dlopen — delegate to host dlvsym, but keep
            // host runtime symbols (allocator/libio/etc.) owned by FrankenLibC.
            let raw_sym =
                unsafe { host_dlvsym(handle, symbol, version) }.unwrap_or(std::ptr::null_mut());
            let sym = if let Some(reconciled) =
                reconcile_interpose_dlvsym(symbol_name, version_name, raw_sym)
            {
                reconciled.unwrap_or(std::ptr::null_mut())
            } else if is_self_non_glibc_symbol(symbol_name, raw_sym) {
                std::ptr::null_mut()
            } else {
                raw_sym
            };
            let adverse = sym.is_null();
            if adverse {
                set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
            } else {
                clear_dlerror();
            }
            runtime_policy::observe(ApiFamily::Loader, decision.profile, 8, adverse);
            return sym;
        }

        let resolved = unsafe {
            resolve_main_program_versioned_symbol(symbol, version, symbol_name, version_name)
        };
        let adverse = resolved.is_none();
        if adverse {
            set_dlerror(dlfcn_core::ERR_SYMBOL_NOT_FOUND);
        } else {
            clear_dlerror();
        }
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 8, adverse);
        resolved.unwrap_or(std::ptr::null_mut())
    }
}

// ---------------------------------------------------------------------------
// dlclose
// ---------------------------------------------------------------------------

/// Close a shared object handle.
///
/// Returns 0 on success, non-zero on error.
#[allow(unreachable_code)]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dlclose(handle: *mut c_void) -> c_int {
    // Close owned handles through the native dependency/lifecycle collector.
    #[cfg(feature = "standalone")]
    {
        if handle.is_null() {
            set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
            return -1;
        }
        if is_main_program_handle(handle) {
            let rc = close_main_program_handle();
            if rc == 0 {
                clear_dlerror();
                return 0;
            }
            if runtime_policy::mode().heals_enabled() {
                clear_dlerror();
                return 0;
            }
            set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
            return rc;
        }
        if let Some(res) = close_native_dso(handle) {
            match res {
                NativeDsoCloseResult::Closed => {
                    clear_dlerror();
                    return 0;
                }
                NativeDsoCloseResult::AlreadyClosed if runtime_policy::mode().heals_enabled() => {
                    clear_dlerror();
                    return 0;
                }
                NativeDsoCloseResult::AlreadyClosed | NativeDsoCloseResult::BusyInIfunc => {
                    set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
                    return -1;
                }
            }
        }
        if standalone_is_startup_link_map_handle(handle) {
            clear_dlerror();
            return 0;
        }
        // A foreign or stale handle cannot name a host-owned object here.
        if runtime_policy::mode().heals_enabled() {
            clear_dlerror();
            return 0;
        }
        set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
        return -1;
    }
    #[cfg(not(feature = "standalone"))]
    if runtime_policy::bootstrap_passthrough_active() {
        if handle.is_null() {
            set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
            return -1;
        }
        if is_main_program_handle(handle) {
            let rc = close_main_program_handle();
            if rc == 0 {
                clear_dlerror();
            } else {
                set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
            }
            return rc;
        }
        if let Some(res) = close_native_dso(handle) {
            if res == NativeDsoCloseResult::Closed {
                clear_dlerror();
                return 0;
            }
            set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
            return -1;
        }
        if native_dso_id_from_handle(handle).is_some() {
            set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
            return -1;
        }
        // Non-main-program handle during bootstrap: delegate to host dlclose.
        type DlcloseFn = unsafe extern "C" fn(*mut c_void) -> c_int;
        if let Some(addr) = crate::host_resolve::resolve_host_symbol_raw("dlclose") {
            let host_dlclose: DlcloseFn = unsafe { core::mem::transmute(addr) }; // ubs:ignore — host symbol ABI resolved, pointer cast is deliberate
            let rc = unsafe { host_dlclose(handle) };
            if rc == 0 {
                clear_dlerror();
            } else {
                set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
            }
            return rc;
        }
        set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
        return -1;
    }

    let (mode, decision) =
        runtime_policy::decide(ApiFamily::Loader, handle as usize, 0, false, true, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        unsafe {
            let p = super::errno_abi::__errno_location();
            *p = libc::EPERM;
        }
        set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
        return -1;
    }

    if handle.is_null() {
        set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
        return -1;
    }

    if let Some(res) = close_native_dso(handle) {
        let adverse = res != NativeDsoCloseResult::Closed;
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 8, adverse);
        return match res {
            NativeDsoCloseResult::Closed => {
                clear_dlerror();
                0
            }
            NativeDsoCloseResult::AlreadyClosed if mode.heals_enabled() => {
                clear_dlerror();
                0
            }
            NativeDsoCloseResult::AlreadyClosed | NativeDsoCloseResult::BusyInIfunc => {
                set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
                -1
            }
        };
    }

    if native_dso_id_from_handle(handle).is_some() {
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
        if mode.heals_enabled() {
            clear_dlerror();
            return 0;
        }
        set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
        return -1;
    }

    if !is_main_program_handle(handle) {
        #[cfg(not(feature = "standalone"))]
        {
            // Handle from host dlopen — delegate to host dlclose.
            type DlcloseFn = unsafe extern "C" fn(*mut c_void) -> c_int;
            if let Some(addr) = crate::host_resolve::resolve_host_symbol_raw("dlclose") {
                let host_dlclose: DlcloseFn = unsafe { core::mem::transmute(addr) }; // ubs:ignore — host symbol ABI resolved, pointer cast is deliberate
                let rc = unsafe { host_dlclose(handle) };
                let adverse = rc != 0;
                runtime_policy::observe(ApiFamily::Loader, decision.profile, 8, adverse);
                if !adverse {
                    clear_dlerror();
                    return 0;
                }
                if mode.heals_enabled() {
                    clear_dlerror();
                    return 0;
                }
                set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
                return rc;
            }
        }
        set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
        runtime_policy::observe(ApiFamily::Loader, decision.profile, 5, true);
        return -1;
    }

    clear_dlerror();
    let rc = close_main_program_handle();
    let adverse = rc != 0;
    if adverse {
        set_dlerror(dlfcn_core::ERR_INVALID_HANDLE);
    }
    runtime_policy::observe(ApiFamily::Loader, decision.profile, 8, adverse);
    if adverse && mode.heals_enabled() {
        clear_dlerror();
        return 0;
    }
    rc
}

/// Return a human-readable error message for the last `dlopen`, `dlsym`,
/// or `dlclose` failure. Returns null if no error has occurred since the
/// last call to `dlerror`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dlerror() -> *const c_char {
    #[cfg(not(feature = "owned-tls-cache"))]
    if !crate::owned_tls_cache::uses_owned_tls() {
        let ptr = PENDING_PTR
            .try_with(|cell| cell.replace(std::ptr::null()))
            .unwrap_or(std::ptr::null());
        // The next explicit dlerror call retires our previous returned-pointer
        // marker, including when there is no new error. Other loader calls
        // leave this conservative marker intact; internal preparation must
        // not release it on the caller's behalf.
        let _ = STABLE_PTR.try_with(|cell| cell.set(ptr));
        return ptr.cast::<c_char>();
    }

    DLERROR_OWNED_TLS.with(|state| {
        let ptr = state.pending;
        state.pending = 0;
        state.stable = ptr;
        ptr as *const c_char
    })
}

// ---------------------------------------------------------------------------
// dl_iterate_phdr / dladdr — native fallback (no host call-through)
// ---------------------------------------------------------------------------

/// `dl_iterate_phdr` — enumerate loaded shared objects.
///
/// Preserve the existing host/startup prefix and append the native load map.
/// Native membership is pinned before invoking either prefix or user code;
/// iteration itself holds neither native loader lock across those callbacks.
/// The cached host address avoids recursively resolving this same symbol.
#[allow(clippy::needless_return)]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn dl_iterate_phdr(
    callback: Option<
        unsafe extern "C-unwind" fn(*mut libc::dl_phdr_info, usize, *mut c_void) -> c_int,
    >,
    data: *mut c_void,
) -> c_int {
    #[cfg(feature = "standalone")]
    {
        return unsafe { native::iterate_phdr(callback, data, Some(standalone_dl_iterate_phdr)) };
    }
    #[cfg(not(feature = "standalone"))]
    {
        type DlIteratePhdrFn = unsafe extern "C-unwind" fn(
            Option<
                unsafe extern "C-unwind" fn(*mut libc::dl_phdr_info, usize, *mut c_void) -> c_int,
            >,
            *mut c_void,
        ) -> c_int;
        if callback.is_none() {
            return 0;
        }
        let host_addr = crate::host_resolve::host_dl_iterate_phdr_cached().or_else(|| {
            crate::host_resolve::bootstrap_host_symbols();
            crate::host_resolve::host_dl_iterate_phdr_cached()
        });
        if let Some(addr) = host_addr {
            let host_fn: DlIteratePhdrFn = unsafe { core::mem::transmute(addr) }; // ubs:ignore — host symbol ABI resolved, pointer cast is deliberate
            return unsafe { native::iterate_phdr(callback, data, Some(host_fn)) };
        }
        // Native mappings remain visible even without a host prefix.
        unsafe { native::iterate_phdr(callback, data, None) }
    }
}

const STANDALONE_DL_ITERATE_MAX_OBJECTS: usize = 256;
const STANDALONE_DL_ITERATE_MAX_PHDRS: usize = 4096;

fn parse_maps_dev(dev: &str) -> Option<(u32, u32)> {
    let (maj, min) = dev.split_once(':')?;
    Some((
        u32::from_str_radix(maj, 16).ok()?,
        u32::from_str_radix(min, 16).ok()?,
    ))
}

fn linux_dev_major_minor(dev: u64) -> (u32, u32) {
    let major = (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32;
    let minor = ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32;
    (major, minor)
}

pub(crate) struct StandalonePhdrObject {
    pub(crate) base: usize,
    pub(crate) source_table: usize,
    pub(crate) dev: Option<(u32, u32)>,
    pub(crate) inode: u64,
    pub(crate) name: Vec<u8>,
    pub(crate) phdrs: Vec<libc::Elf64_Phdr>,
}

/// Maximum entries walked in an owned `ld-frankenlibc` `startup_map_v1` list
/// (`MAX_OBJECTS + 2` for main + dependencies + vDSO + interpreter).
#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const OWNED_STARTUP_MAP_MAX: usize = 512 + 2;

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn owned_startup_map_ptr_for_key(
    base: usize,
    dynamic: usize,
) -> Option<*const crate::glibc_internal_abi::StartupMapObject> {
    let mut cur = unsafe { crate::glibc_internal_abi::owned_startup_map_head() };
    for _ in 0..OWNED_STARTUP_MAP_MAX {
        if cur.is_null() {
            break;
        }
        // SAFETY: `ld-frankenlibc` publishes static, immutable `StartupMapObject`
        // records in `OBJECTS` before running any relocation/constructor callback.
        let obj = unsafe { &*cur };
        if obj.addr == base && (dynamic == 0 || obj.ld as usize == dynamic) {
            return Some(cur);
        }
        cur = obj.next;
    }
    None
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn owned_startup_map_tls_info(base: usize, dynamic: usize) -> Option<(usize, *mut c_void)> {
    let cur = owned_startup_map_ptr_for_key(base, dynamic)?;
    let obj = unsafe { &*cur };
    if obj.tls_modid == 0 {
        return Some((0, std::ptr::null_mut()));
    }
    let pair = [obj.tls_modid, 0usize];
    let data = unsafe { crate::glibc_internal_abi::resolve_startup_tls(&pair) };
    Some((obj.tls_modid, data))
}

#[cfg(feature = "standalone")]
unsafe extern "C-unwind" fn standalone_dl_iterate_phdr(
    callback: Option<
        unsafe extern "C-unwind" fn(*mut libc::dl_phdr_info, usize, *mut c_void) -> c_int,
    >,
    data: *mut c_void,
) -> c_int {
    let Some(callback) = callback else {
        return 0;
    };

    // Fast path under `ld-frankenlibc`: consume the immutable `startup_map_v1`
    // note-3 table directly (zero `/proc/self/maps`, zero heap allocation,
    // async-signal-safe, and exact `dlpi_tls_modid`/`dlpi_tls_data` for every
    // startup DSO).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let head = unsafe { crate::glibc_internal_abi::owned_startup_map_head() };
        if !head.is_null() {
            let mut adds = 0u64;
            let mut cur = head;
            for _ in 0..OWNED_STARTUP_MAP_MAX {
                if cur.is_null() {
                    break;
                }
                adds += 1;
                cur = unsafe { (*cur).next };
            }
            cur = head;
            for _ in 0..OWNED_STARTUP_MAP_MAX {
                if cur.is_null() {
                    break;
                }
                let obj = unsafe { &*cur };
                if !obj.phdr.is_null() && obj.phnum <= STANDALONE_DL_ITERATE_MAX_PHDRS {
                    let tls_data = if obj.tls_modid != 0 {
                        let pair = [obj.tls_modid, 0usize];
                        unsafe { crate::glibc_internal_abi::resolve_startup_tls(&pair) }
                    } else {
                        std::ptr::null_mut()
                    };
                    let mut info = libc::dl_phdr_info {
                        dlpi_addr: obj.addr as libc::Elf64_Addr,
                        dlpi_name: if obj.name.is_null() {
                            c"".as_ptr()
                        } else {
                            obj.name
                        },
                        dlpi_phdr: obj.phdr,
                        dlpi_phnum: obj.phnum as libc::Elf64_Half,
                        dlpi_adds: adds as libc::c_ulonglong,
                        dlpi_subs: 0,
                        dlpi_tls_modid: obj.tls_modid,
                        dlpi_tls_data: tls_data,
                    };
                    let rc = unsafe {
                        callback(&mut info, core::mem::size_of::<libc::dl_phdr_info>(), data)
                    };
                    if rc != 0 {
                        return rc;
                    }
                }
                cur = obj.next;
            }
            return 0;
        }
    }

    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let objects = standalone_phdr_objects();
    let adds = objects.len() as libc::c_ulonglong;
    let main_tls = native::standalone_main_tls_info();
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    for object in objects {
        let (tls_modid, tls_data) = if object.name == [0] {
            main_tls.unwrap_or((0, std::ptr::null_mut()))
        } else {
            (0, std::ptr::null_mut())
        };
        let mut info = libc::dl_phdr_info {
            dlpi_addr: object.base as libc::Elf64_Addr,
            dlpi_name: object.name.as_ptr().cast::<c_char>(),
            dlpi_phdr: object.phdrs.as_ptr(),
            dlpi_phnum: object.phdrs.len() as libc::Elf64_Half,
            dlpi_adds: adds,
            dlpi_subs: 0,
            dlpi_tls_modid: tls_modid,
            dlpi_tls_data: tls_data,
        };
        let rc = unsafe { callback(&mut info, core::mem::size_of::<libc::dl_phdr_info>(), data) };
        if rc != 0 {
            return rc;
        }
    }

    0
}

#[cfg(feature = "standalone")]
pub(crate) unsafe fn standalone_find_object(
    address: *const c_void,
    result: *mut DlFindObject,
) -> bool {
    if address.is_null() || result.is_null() {
        return false;
    }
    let addr = address as usize;
    // Fast path under `ld-frankenlibc`: walk the immutable `startup_map_v1`
    // list with zero allocations and zero syscalls, so `_dl_find_object` stays
    // async-signal-safe even inside signal handlers.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut cur = unsafe { crate::glibc_internal_abi::owned_startup_map_head() };
        if !cur.is_null() {
            for _ in 0..OWNED_STARTUP_MAP_MAX {
                if cur.is_null() {
                    break;
                }
                let obj = unsafe { &*cur };
                if !obj.phdr.is_null() && obj.phnum <= STANDALONE_DL_ITERATE_MAX_PHDRS {
                    let phdrs = unsafe { core::slice::from_raw_parts(obj.phdr, obj.phnum) };
                    let mut min_start = usize::MAX;
                    let mut max_end = 0usize;
                    let mut matched = false;
                    let mut eh_frame = std::ptr::null_mut();
                    for phdr in phdrs {
                        if phdr.p_type == libc::PT_LOAD {
                            let Some(seg_start) = obj.addr.checked_add(phdr.p_vaddr as usize)
                            else {
                                continue;
                            };
                            let Some(seg_end) = seg_start.checked_add(phdr.p_memsz as usize) else {
                                continue;
                            };
                            min_start = min_start.min(seg_start);
                            max_end = max_end.max(seg_end);
                            if addr >= seg_start && addr < seg_end {
                                matched = true;
                            }
                        } else if phdr.p_type == libc::PT_GNU_EH_FRAME
                            && let Some(eh_addr) = obj.addr.checked_add(phdr.p_vaddr as usize)
                        {
                            eh_frame = eh_addr as *mut c_void;
                        }
                    }
                    if matched && min_start < max_end {
                        let out = DlFindObject {
                            dlfo_flags: 0,
                            dlfo_map_start: min_start as *mut c_void,
                            dlfo_map_end: max_end as *mut c_void,
                            dlfo_link_map: cur.cast_mut().cast::<c_void>(),
                            dlfo_eh_frame: eh_frame,
                            dlfo_sframe: std::ptr::null_mut(),
                            __dlfo_reserved: [0u64; 6],
                        };
                        unsafe { result.write(out) };
                        return true;
                    }
                }
                cur = obj.next;
            }
            return false;
        }
    }
    // `standalone_phdr_objects` reads `/proc/self/maps` and allocates `Vec`s;
    // fail closed in signal-handler context to remain async-signal-safe.
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return false;
    }
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let objects = standalone_phdr_objects();
    standalone_refresh_link_map_chain(&objects);
    // SAFETY: preserve caller `errno` even if `/proc/self/maps` open/read failed.
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    for object in &objects {
        let mut min_start = usize::MAX;
        let mut max_end = 0usize;
        let mut matched = false;
        let mut eh_frame = std::ptr::null_mut();
        let mut dynamic = 0usize;
        for phdr in &object.phdrs {
            if phdr.p_type == libc::PT_LOAD {
                let Some(seg_start) = object.base.checked_add(phdr.p_vaddr as usize) else {
                    continue;
                };
                let Some(seg_end) = seg_start.checked_add(phdr.p_memsz as usize) else {
                    continue;
                };
                min_start = min_start.min(seg_start);
                max_end = max_end.max(seg_end);
                if addr >= seg_start && addr < seg_end {
                    matched = true;
                }
            } else if phdr.p_type == libc::PT_GNU_EH_FRAME
                && let Some(eh_addr) = object.base.checked_add(phdr.p_vaddr as usize)
            {
                eh_frame = eh_addr as *mut c_void;
            } else if phdr.p_type == libc::PT_DYNAMIC
                && let Some(dyn_addr) = object.base.checked_add(phdr.p_vaddr as usize)
            {
                dynamic = dyn_addr;
            }
        }
        if matched && min_start < max_end {
            let map_name = standalone_link_map_name_ptr(object);
            let link_map = intern_standalone_link_map(object.base, map_name, dynamic);
            let out = DlFindObject {
                dlfo_flags: 0,
                dlfo_map_start: min_start as *mut c_void,
                dlfo_map_end: max_end as *mut c_void,
                dlfo_link_map: link_map,
                dlfo_eh_frame: eh_frame,
                dlfo_sframe: std::ptr::null_mut(),
                __dlfo_reserved: [0u64; 6],
            };
            // SAFETY: caller supplied writable `struct dl_find_object` storage.
            unsafe { result.write(out) };
            return true;
        }
    }
    false
}

pub(crate) fn standalone_phdr_objects() -> Vec<StandalonePhdrObject> {
    // Under `ld-frankenlibc`, consume the immutable `startup_map_v1` list
    // directly: zero `/proc/self/maps` reads, exact ELF load order, and full
    // preservation of unmapped-PHDR DSOs retained by `debug_map::retained_phdrs`.
    #[cfg(all(
        feature = "standalone",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let head = unsafe { crate::glibc_internal_abi::owned_startup_map_head() };
        if !head.is_null() {
            let mut objects = Vec::new();
            let mut cur = head;
            for _ in 0..OWNED_STARTUP_MAP_MAX {
                if cur.is_null() {
                    break;
                }
                // SAFETY: `ld-frankenlibc` publishes immutable `StartupMapObject`
                // records before running any relocation/constructor callback.
                let map_obj = unsafe { &*cur };
                if !map_obj.phdr.is_null()
                    && map_obj.phnum > 0
                    && map_obj.phnum <= STANDALONE_DL_ITERATE_MAX_PHDRS
                {
                    let name = if cur == head {
                        vec![0]
                    } else if !map_obj.name.is_null() {
                        // SAFETY: `ld-frankenlibc` publishes NUL-terminated immutable C strings
                        // for non-null `StartupMapObject::name` pointers.
                        let bytes = unsafe { std::ffi::CStr::from_ptr(map_obj.name).to_bytes() };
                        if bytes.is_empty() {
                            Vec::new()
                        } else {
                            let mut v = Vec::with_capacity(bytes.len() + 1);
                            v.extend_from_slice(bytes);
                            v.push(0);
                            v
                        }
                    } else {
                        Vec::new()
                    };
                    // SAFETY: `map_obj.phdr` is non-null and `ld-frankenlibc` retains at least
                    // `map_obj.phnum` contiguous `Elf64_Phdr` entries for process lifetime.
                    let phdrs = unsafe {
                        core::slice::from_raw_parts(map_obj.phdr, map_obj.phnum).to_vec()
                    };
                    objects.push(StandalonePhdrObject {
                        base: map_obj.addr,
                        source_table: map_obj.phdr as usize,
                        dev: None,
                        inode: 0,
                        name,
                        phdrs,
                    });
                }
                cur = map_obj.next;
            }
            if !objects.is_empty() {
                return objects;
            }
        }
    }

    let Ok(maps) = std::fs::read_to_string("/proc/self/maps") else {
        return Vec::new();
    };
    let entries = maps
        .lines()
        .filter_map(frankenlibc_core::proc_maps::parse_maps_line)
        .collect::<Vec<_>>();
    // Auxv identifies the executable and vDSO independently of their names
    // and the continued existence of their backing files. Preserve caller errno
    // when an optional auxv entry such as `AT_SYSINFO_EHDR` is absent.
    let main_phdr =
        unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_PHDR) } as usize;
    let main_count =
        unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_PHNUM) } as usize;
    let vdso =
        unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_SYSINFO_EHDR) } as usize;
    let mut objects = Vec::<StandalonePhdrObject>::new();
    if let Some(main) = standalone_main_phdr_object(&entries, main_phdr, main_count) {
        objects.push(main);
    }

    // Reserve the bounded prefix's first entries for the process-lifetime
    // executable and vDSO, even when many file-backed images are present.
    for entry in entries
        .iter()
        .filter(|entry| vdso != 0 && entry.start == vdso)
        .chain(
            entries
                .iter()
                .filter(|entry| vdso == 0 || entry.start != vdso),
        )
    {
        if objects.len() == STANDALONE_DL_ITERATE_MAX_OBJECTS {
            break;
        }
        if entry.offset != 0
            || !entry.perms.contains('r')
            || !(entry.inode != 0
                || (vdso != 0 && entry.start == vdso && entry.path == Some("[vdso]")))
        {
            continue;
        }
        let Some(object) = standalone_mapped_phdr_object(entry, &entries) else {
            continue;
        };
        if objects
            .iter()
            .any(|existing| existing.source_table == object.source_table)
        {
            continue;
        }
        let mut object = object;
        if object.source_table == main_phdr && object.phdrs.len() == main_count {
            // dl_iterate_phdr(3): the executable is first with an empty name.
            object.name = vec![0];
            objects.insert(0, object);
        } else if vdso != 0 && entry.start == vdso {
            // Both supported Linux ABIs (x86_64 and aarch64) use this name.
            object.name = b"linux-vdso.so.1\0".to_vec();
            let after_main = usize::from(objects.first().is_some_and(|first| first.name == [0]));
            objects.insert(after_main, object);
        } else {
            objects.push(object);
        }
    }

    objects
}

fn standalone_main_phdr_object(
    entries: &[MapsEntry<'_>],
    table: usize,
    count: usize,
) -> Option<StandalonePhdrObject> {
    let stride = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_PHENT) } as usize;
    if table == 0
        || count == 0
        || count > STANDALONE_DL_ITERATE_MAX_PHDRS
        || stride != Elf64ProgramHeader::SIZE
        || !table.is_multiple_of(std::mem::align_of::<libc::Elf64_Phdr>())
    {
        return None;
    }
    let origin = entries
        .iter()
        .find(|entry| entry.start <= table && table < entry.end)?;
    let offset = origin.offset.checked_add((table - origin.start) as u64)?;
    let length = count.checked_mul(stride)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(length).ok()?;
    bytes.resize(length, 0);
    standalone_copy_mapped(entries, origin, table, offset, &mut bytes)?;
    let mut headers = Vec::new();
    headers.try_reserve_exact(count).ok()?;
    for bytes in bytes.chunks_exact(stride) {
        headers.push(Elf64ProgramHeader::parse(bytes).ok()?);
    }
    let phdrs = headers
        .iter()
        .map(libc_phdr_from_clean_room_header)
        .collect::<Vec<_>>();
    let entry = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_ENTRY) } as usize;
    // The executable's ELF header need not itself be mapped. The shared
    // startup helper derives bias from PT_PHDR, or proves fixed ET_EXEC when
    // PT_PHDR is absent. The published program headers always come from the
    // live auxv table, including when that fallback reads the file's ELF header.
    let base = crate::startup_abi::executable_load_bias(table, &phdrs, Some(entry)).ok()?;
    if !standalone_loads_match_mappings(base, &headers, table, offset, length, origin, entries) {
        return None;
    }
    Some(StandalonePhdrObject {
        base,
        source_table: table,
        dev: parse_maps_dev(origin.dev),
        inode: origin.inode,
        name: vec![0],
        phdrs,
    })
}

fn standalone_mapped_phdr_object(
    origin: &MapsEntry<'_>,
    entries: &[MapsEntry<'_>],
) -> Option<StandalonePhdrObject> {
    // /proc/self/maps is an address/identity index, never a reason to reopen
    // its path. An unlink, rename, replacement, or memfd must not change the
    // metadata describing code already mapped into this process.
    let mut header_bytes = [0u8; Elf64Header::SIZE];
    standalone_copy_mapped(entries, origin, origin.start, 0, &mut header_bytes)?;
    let header = Elf64Header::parse(&header_bytes).ok()?;
    let native_machine = if cfg!(target_arch = "x86_64") {
        62
    } else {
        183
    };
    if !matches!(header.e_type, ElfType::Exec | ElfType::Dyn)
        || header.e_machine.to_u16() != native_machine
        || header.e_ident[6] != 1
        || header.e_version != 1
        || usize::from(header.e_ehsize) != Elf64Header::SIZE
        || usize::from(header.e_phentsize) != Elf64ProgramHeader::SIZE
        || header.e_phnum == 0
        || usize::from(header.e_phnum) > STANDALONE_DL_ITERATE_MAX_PHDRS
        || header.e_phoff < Elf64Header::SIZE as u64
    {
        return None;
    }
    let table_len = usize::from(header.e_phnum).checked_mul(Elf64ProgramHeader::SIZE)?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(table_len).ok()?;
    bytes.resize(table_len, 0);
    // e_phoff is a file offset, not a virtual offset from the ELF header.
    // The table can occupy a different PT_LOAD. The decoded load geometry
    // must bind each candidate to this particular header and load bias.
    'candidate: for mapping in entries {
        if mapping.inode != origin.inode
            || mapping.dev != origin.dev
            || (origin.inode == 0 && mapping.path != origin.path)
            || !mapping.perms.contains('r')
        {
            continue;
        }
        let Some(delta) = header
            .e_phoff
            .checked_sub(mapping.offset)
            .and_then(|offset| usize::try_from(offset).ok())
        else {
            continue;
        };
        let Some(table) = mapping
            .start
            .checked_add(delta)
            .filter(|table| *table < mapping.end)
        else {
            continue;
        };
        if standalone_copy_mapped(entries, origin, table, header.e_phoff, &mut bytes).is_none() {
            continue;
        }
        let mut headers = Vec::new();
        headers
            .try_reserve_exact(usize::from(header.e_phnum))
            .ok()?;
        for bytes in bytes.as_chunks::<{ Elf64ProgramHeader::SIZE }>().0 {
            let Ok(header) = Elf64ProgramHeader::parse(bytes) else {
                continue 'candidate;
            };
            headers.push(header);
        }
        let Some(base) = standalone_load_base(&header, &headers, table, origin, entries) else {
            continue;
        };
        let mut name = origin.path.unwrap_or("").as_bytes().to_vec();
        name.push(0);
        let phdrs = headers
            .iter()
            .map(libc_phdr_from_clean_room_header)
            .collect();
        return Some(StandalonePhdrObject {
            base,
            source_table: table,
            dev: parse_maps_dev(origin.dev),
            inode: origin.inode,
            name,
            phdrs,
        });
    }
    None
}

fn standalone_load_base(
    header: &Elf64Header,
    phdrs: &[Elf64ProgramHeader],
    table: usize,
    origin: &MapsEntry<'_>,
    entries: &[MapsEntry<'_>],
) -> Option<usize> {
    let table_len = usize::from(header.e_phnum).checked_mul(Elf64ProgramHeader::SIZE)?;
    for first in phdrs.iter().filter(|phdr| {
        phdr.is_load() && phdr.p_offset == 0 && phdr.p_filesz >= Elf64Header::SIZE as u64
    }) {
        let Some(base) = origin
            .start
            .checked_sub(usize::try_from(first.p_vaddr).ok()?)
        else {
            continue;
        };
        if header.is_executable() && base != 0 {
            continue;
        }
        if standalone_loads_match_mappings(
            base,
            phdrs,
            table,
            header.e_phoff,
            table_len,
            origin,
            entries,
        ) {
            return Some(base);
        }
    }
    None
}

fn standalone_loads_match_mappings(
    base: usize,
    phdrs: &[Elf64ProgramHeader],
    table: usize,
    table_offset: u64,
    table_len: usize,
    origin: &MapsEntry<'_>,
    entries: &[MapsEntry<'_>],
) -> bool {
    let Some(table_end) = table_offset.checked_add(table_len as u64) else {
        return false;
    };
    let mut table_is_loaded = false;
    let valid = phdrs.iter().filter(|phdr| phdr.is_load()).all(|phdr| {
        let Some(start) = usize::try_from(phdr.p_vaddr)
            .ok()
            .and_then(|v| base.checked_add(v))
        else {
            return false;
        };
        let (Ok(filesz), Ok(memsz)) = (
            usize::try_from(phdr.p_filesz),
            usize::try_from(phdr.p_memsz),
        ) else {
            return false;
        };
        let Some(file_end) = phdr.p_offset.checked_add(phdr.p_filesz) else {
            return false;
        };
        if filesz > memsz
            || !phdr.is_valid_alignment()
            || (phdr.p_align > 1 && phdr.p_vaddr % phdr.p_align != phdr.p_offset % phdr.p_align)
            || !standalone_mapped_range(entries, None, start, memsz, None, phdr.p_flags.0)
            || !standalone_mapped_range(
                entries,
                Some(origin),
                start,
                filesz,
                Some(phdr.p_offset),
                phdr.p_flags.0,
            )
        {
            return false;
        }
        if phdr.p_flags.is_readable()
            && phdr.p_offset <= table_offset
            && table_end <= file_end
            && usize::try_from(table_offset - phdr.p_offset)
                .ok()
                .and_then(|offset| start.checked_add(offset))
                == Some(table)
        {
            table_is_loaded = true;
        }
        true
    });
    valid && table_is_loaded
}

fn standalone_mapped_range(
    entries: &[MapsEntry<'_>],
    origin: Option<&MapsEntry<'_>>,
    start: usize,
    bytes: usize,
    offset: Option<u64>,
    flags: u32,
) -> bool {
    let Some(end) = start.checked_add(bytes) else {
        return false;
    };
    let mut cursor = start;
    while cursor < end {
        let Some(entry) = entries
            .iter()
            .find(|entry| entry.start <= cursor && cursor < entry.end)
        else {
            return false;
        };
        if (flags & libc::PF_R != 0 && !entry.perms.contains('r'))
            || (flags & libc::PF_X != 0 && !entry.perms.contains('x'))
            || origin.is_some_and(|origin| {
                origin.inode != entry.inode
                    || origin.dev != entry.dev
                    || (origin.inode == 0 && origin.path != entry.path)
            })
        {
            return false;
        }
        if let Some(offset) = offset {
            let expected = offset.checked_add((cursor - start) as u64);
            let actual = entry.offset.checked_add((cursor - entry.start) as u64);
            if expected.is_none() || expected != actual {
                return false;
            }
        }
        cursor = end.min(entry.end);
    }
    true
}

fn standalone_copy_mapped(
    entries: &[MapsEntry<'_>],
    origin: &MapsEntry<'_>,
    address: usize,
    offset: u64,
    destination: &mut [u8],
) -> Option<()> {
    if !standalone_mapped_range(
        entries,
        Some(origin),
        address,
        destination.len(),
        Some(offset),
        libc::PF_R,
    ) {
        return None;
    }
    // SAFETY: the destination is exclusively borrowed initialized storage.
    // The source remains an integer address passed to the existing raw kernel
    // copy. A concurrent unmap/protection change or a partial read fails closed
    // without constructing a Rust reference to possibly vanished memory.
    unsafe {
        crate::io_abi::iov_snapshot::copy_user_bytes_raw(
            address as *const u8,
            destination.as_mut_ptr(),
            destination.len(),
        )
    }
    .ok()
}

fn libc_phdr_from_clean_room_header(phdr: &Elf64ProgramHeader) -> libc::Elf64_Phdr {
    libc::Elf64_Phdr {
        p_type: program_type_to_raw(phdr.p_type),
        p_flags: phdr.p_flags.0,
        p_offset: phdr.p_offset as libc::Elf64_Off,
        p_vaddr: phdr.p_vaddr as libc::Elf64_Addr,
        p_paddr: phdr.p_paddr as libc::Elf64_Addr,
        p_filesz: phdr.p_filesz as libc::Elf64_Xword,
        p_memsz: phdr.p_memsz as libc::Elf64_Xword,
        p_align: phdr.p_align as libc::Elf64_Xword,
    }
}

fn program_type_to_raw(program_type: ProgramType) -> u32 {
    match program_type {
        ProgramType::Null => 0,
        ProgramType::Load => 1,
        ProgramType::Dynamic => 2,
        ProgramType::Interp => 3,
        ProgramType::Note => 4,
        ProgramType::Shlib => 5,
        ProgramType::Phdr => 6,
        ProgramType::Tls => 7,
        ProgramType::GnuEhFrame => 0x6474_e550,
        ProgramType::GnuStack => 0x6474_e551,
        ProgramType::GnuRelro => 0x6474_e552,
        ProgramType::GnuProperty => 0x6474_e553,
        ProgramType::Unknown(raw) => raw,
    }
}

#[cfg(feature = "standalone")]
#[allow(dead_code)]
#[repr(C)]
struct StandaloneLinkMap {
    l_addr: usize,
    l_name: std::sync::atomic::AtomicUsize,
    l_ld: usize,
    l_next: std::sync::atomic::AtomicUsize,
    l_prev: std::sync::atomic::AtomicUsize,
}

#[cfg(feature = "standalone")]
struct PinnedStandaloneLinkMap(Box<StandaloneLinkMap>);

#[cfg(feature = "standalone")]
static STANDALONE_DLADDR_LINK_MAPS: std::sync::Mutex<
    Vec<((usize, usize), PinnedStandaloneLinkMap)>,
> = std::sync::Mutex::new(Vec::new());

#[cfg(feature = "standalone")]
fn standalone_link_map_name_ptr(obj: &StandalonePhdrObject) -> *const c_char {
    if obj.name == [0] {
        static EMPTY: [u8; 1] = [0];
        EMPTY.as_ptr().cast::<c_char>()
    } else {
        intern_standalone_dladdr_name(&obj.name)
    }
}

#[cfg(feature = "standalone")]
pub(crate) fn intern_standalone_link_map(
    base: usize,
    name_ptr: *const c_char,
    dynamic: usize,
) -> *mut c_void {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let key = (base, dynamic);
    let in_signal = crate::malloc_abi::signal_handler_context_now().unwrap_or(true);
    let mut cache = if in_signal {
        match STANDALONE_DLADDR_LINK_MAPS.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return std::ptr::null_mut(),
        }
    } else {
        STANDALONE_DLADDR_LINK_MAPS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    };
    for (existing_key, map) in cache.iter() {
        if *existing_key == key {
            if !name_ptr.is_null() {
                map.0.l_name.store(name_ptr as usize, Ordering::Release);
            }
            return std::ptr::from_ref::<StandaloneLinkMap>(&*map.0)
                .cast_mut()
                .cast::<c_void>();
        }
    }
    if in_signal {
        return std::ptr::null_mut();
    }
    let map = PinnedStandaloneLinkMap(Box::new(StandaloneLinkMap {
        l_addr: base,
        l_name: AtomicUsize::new(name_ptr as usize),
        l_ld: dynamic,
        l_next: AtomicUsize::new(0),
        l_prev: AtomicUsize::new(0),
    }));
    let ptr = std::ptr::from_ref::<StandaloneLinkMap>(&*map.0)
        .cast_mut()
        .cast::<c_void>();
    cache.push((key, map));
    ptr
}

#[cfg(feature = "standalone")]
pub(crate) fn standalone_refresh_link_map_chain(objects: &[StandalonePhdrObject]) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    if objects.is_empty() || crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return;
    }
    let mut entries: Vec<(usize, usize, *const c_char)> = Vec::with_capacity(objects.len());
    for obj in objects {
        let dynamic = obj
            .phdrs
            .iter()
            .find(|p| p.p_type == libc::PT_DYNAMIC)
            .and_then(|p| obj.base.checked_add(p.p_vaddr as usize))
            .unwrap_or(0);
        let name_ptr = standalone_link_map_name_ptr(obj);
        entries.push((obj.base, dynamic, name_ptr));
    }
    let mut cache = STANDALONE_DLADDR_LINK_MAPS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut active_indices: Vec<usize> = Vec::with_capacity(entries.len());
    for (base, dynamic, name_ptr) in entries {
        let key = (base, dynamic);
        let cache_idx = if let Some(idx) = cache.iter().position(|(k, _)| *k == key) {
            if !name_ptr.is_null() {
                cache[idx]
                    .1
                    .0
                    .l_name
                    .store(name_ptr as usize, Ordering::Release);
            }
            idx
        } else {
            let map = PinnedStandaloneLinkMap(Box::new(StandaloneLinkMap {
                l_addr: base,
                l_name: AtomicUsize::new(name_ptr as usize),
                l_ld: dynamic,
                l_next: AtomicUsize::new(0),
                l_prev: AtomicUsize::new(0),
            }));
            cache.push((key, map));
            cache.len() - 1
        };
        if !active_indices.contains(&cache_idx) {
            active_indices.push(cache_idx);
        }
    }
    // Clear stale chain pointers on any cached map no longer present in `objects`.
    for (idx, (_, entry)) in cache.iter().enumerate() {
        if !active_indices.contains(&idx) {
            entry.0.l_prev.store(0, Ordering::Release);
            entry.0.l_next.store(0, Ordering::Release);
        }
    }
    let ptrs: Vec<usize> = active_indices
        .iter()
        .map(|&idx| std::ptr::from_ref::<StandaloneLinkMap>(&*cache[idx].1.0) as usize)
        .collect();
    for (pos, &cache_idx) in active_indices.iter().enumerate() {
        let prev = if pos > 0 { ptrs[pos - 1] } else { 0 };
        let next = ptrs.get(pos + 1).copied().unwrap_or(0);
        cache[cache_idx].1.0.l_prev.store(prev, Ordering::Release);
        cache[cache_idx].1.0.l_next.store(next, Ordering::Release);
    }
}

#[cfg(feature = "standalone")]
pub(crate) struct StandaloneStartupObjectInfo {
    pub(crate) map_ptr: usize,
    pub(crate) origin: Option<Vec<u8>>,
    pub(crate) rpath: Option<Vec<u8>>,
    pub(crate) runpath: Option<Vec<u8>>,
    pub(crate) no_default: bool,
    pub(crate) phdr_addr: usize,
    pub(crate) phdr_count: usize,
    pub(crate) tls_modid: usize,
    pub(crate) tls_data: *mut c_void,
    pub(crate) is_main: bool,
}

#[cfg(feature = "standalone")]
fn standalone_object_search_metadata(
    obj: &StandalonePhdrObject,
) -> (Option<Vec<u8>>, Option<Vec<u8>>, bool) {
    const DF_1_NODEFLIB: u64 = 0x800;
    let Some(info) = standalone_object_dynsym_info(obj) else {
        return (None, None, false);
    };
    let rpath = info
        .dt_rpath
        .and_then(|off| standalone_read_strtab_cstr(obj, &info, off));
    let runpath = info
        .dt_runpath
        .and_then(|off| standalone_read_strtab_cstr(obj, &info, off));
    let no_default = info.dt_flags_1 & DF_1_NODEFLIB != 0;
    (rpath, runpath, no_default)
}

#[cfg(feature = "standalone")]
pub(crate) type StandaloneSearchMetadata = (Option<Vec<u8>>, Option<Vec<u8>>, bool);

#[cfg(feature = "standalone")]
pub(crate) fn standalone_main_search_metadata() -> Option<StandaloneSearchMetadata> {
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return None;
    }
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let objects = standalone_phdr_objects();
    let result = objects
        .iter()
        .find(|obj| obj.name == [0])
        .map(standalone_object_search_metadata);
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    result
}

#[cfg(feature = "standalone")]
fn standalone_link_map_key_for_handle(handle: *mut c_void) -> Option<(usize, usize)> {
    let target = handle as usize;
    if target == 0 {
        return None;
    }
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut cur = unsafe { crate::glibc_internal_abi::owned_startup_map_head() };
        for _ in 0..OWNED_STARTUP_MAP_MAX {
            if cur.is_null() {
                break;
            }
            if cur as usize == target {
                let obj = unsafe { &*cur };
                return Some((obj.addr, obj.ld as usize));
            }
            cur = unsafe { (*cur).next };
        }
    }
    let cache = STANDALONE_DLADDR_LINK_MAPS
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    cache.iter().find_map(|(key, entry)| {
        let ptr = std::ptr::from_ref::<StandaloneLinkMap>(&*entry.0) as usize;
        (ptr == target).then_some(*key)
    })
}

#[cfg(feature = "standalone")]
fn standalone_is_startup_link_map_handle(handle: *mut c_void) -> bool {
    standalone_link_map_key_for_handle(handle).is_some()
}

#[cfg(feature = "standalone")]
pub(crate) fn standalone_startup_object_by_link_map(
    handle: *mut c_void,
) -> Option<StandaloneStartupObjectInfo> {
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return None;
    }
    // Fast path under `ld-frankenlibc`: resolve a `StartupMapObject *`
    // directly without reading `/proc/self/maps`, which also preserves
    // PHDRs excluded from `PT_LOAD` and exact startup DSO TLS metadata.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let target = handle as usize;
        if target != 0 {
            let head = unsafe { crate::glibc_internal_abi::owned_startup_map_head() };
            let mut cur = head;
            for _ in 0..OWNED_STARTUP_MAP_MAX {
                if cur.is_null() {
                    break;
                }
                if cur as usize == target {
                    let map_obj = unsafe { &*cur };
                    if map_obj.phdr.is_null()
                        || map_obj.phnum == 0
                        || map_obj.phnum > STANDALONE_DL_ITERATE_MAX_PHDRS
                    {
                        return None;
                    }
                    let is_main = cur == head;
                    let name_bytes = if map_obj.name.is_null() {
                        &[][..]
                    } else {
                        unsafe { std::ffi::CStr::from_ptr(map_obj.name).to_bytes() }
                    };
                    let origin = if is_main {
                        None
                    } else {
                        match name_bytes.iter().rposition(|&b| b == b'/') {
                            Some(0) => Some(b"/".to_vec()),
                            Some(pos) => Some(name_bytes[..pos].to_vec()),
                            None if !name_bytes.is_empty()
                                && name_bytes != b"linux-vdso.so.1"
                                && !name_bytes.starts_with(b"[") =>
                            {
                                Some(b".".to_vec())
                            }
                            None => None,
                        }
                    };
                    let phdrs = unsafe {
                        core::slice::from_raw_parts(map_obj.phdr, map_obj.phnum).to_vec()
                    };
                    let synth = StandalonePhdrObject {
                        base: map_obj.addr,
                        source_table: map_obj.phdr as usize,
                        dev: None,
                        inode: 0,
                        name: Vec::new(),
                        phdrs,
                    };
                    let (rpath, runpath, no_default) = standalone_object_search_metadata(&synth);
                    let tls_data = if map_obj.tls_modid != 0 {
                        let pair = [map_obj.tls_modid, 0usize];
                        unsafe { crate::glibc_internal_abi::resolve_startup_tls(&pair) }
                    } else {
                        std::ptr::null_mut()
                    };
                    return Some(StandaloneStartupObjectInfo {
                        map_ptr: target,
                        origin,
                        rpath,
                        runpath,
                        no_default,
                        phdr_addr: map_obj.phdr as usize,
                        phdr_count: map_obj.phnum,
                        tls_modid: map_obj.tls_modid,
                        tls_data,
                        is_main,
                    });
                }
                cur = unsafe { (*cur).next };
            }
        }
    }
    let key = standalone_link_map_key_for_handle(handle)?;
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let objects = standalone_phdr_objects();
    let matched = objects.iter().find(|obj| {
        let dynamic = obj
            .phdrs
            .iter()
            .find(|p| p.p_type == libc::PT_DYNAMIC)
            .and_then(|p| obj.base.checked_add(p.p_vaddr as usize))
            .unwrap_or(0);
        (obj.base, dynamic) == key
    });
    let result = matched.map(|obj| {
        let is_main = obj.name == [0];
        let trimmed = obj.name.strip_suffix(b"\0").unwrap_or(&obj.name);
        let trimmed = trimmed.strip_suffix(b" (deleted)").unwrap_or(trimmed);
        let origin = if is_main {
            None
        } else {
            match trimmed.iter().rposition(|&b| b == b'/') {
                Some(0) => Some(b"/".to_vec()),
                Some(pos) => Some(trimmed[..pos].to_vec()),
                None if !trimmed.is_empty()
                    && trimmed != b"linux-vdso.so.1"
                    && !trimmed.starts_with(b"[") =>
                {
                    Some(b".".to_vec())
                }
                None => None,
            }
        };
        let (rpath, runpath, no_default) = standalone_object_search_metadata(obj);
        let dynamic = obj
            .phdrs
            .iter()
            .find(|p| p.p_type == libc::PT_DYNAMIC)
            .and_then(|p| obj.base.checked_add(p.p_vaddr as usize))
            .unwrap_or(0);
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        let (tls_modid, tls_data) = owned_startup_map_tls_info(obj.base, dynamic)
            .or_else(|| {
                is_main.then(|| {
                    native::standalone_main_tls_info().unwrap_or((0, std::ptr::null_mut()))
                })
            })
            .unwrap_or((0, std::ptr::null_mut()));
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        let (tls_modid, tls_data) = if is_main {
            native::standalone_main_tls_info().unwrap_or((0, std::ptr::null_mut()))
        } else {
            (0, std::ptr::null_mut())
        };
        StandaloneStartupObjectInfo {
            map_ptr: handle as usize,
            origin,
            rpath,
            runpath,
            no_default,
            phdr_addr: obj.source_table,
            phdr_count: obj.phdrs.len(),
            tls_modid,
            tls_data,
            is_main,
        }
    });
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    result
}

#[cfg(feature = "standalone")]
pub(crate) fn standalone_startup_handle_by_soname(name: &[u8]) -> Option<*mut c_void> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    if name.is_empty() || crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return None;
    }
    let self_addr = standalone_startup_handle_by_soname as *const () as usize;
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let at_base = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_BASE) } as usize;
    let target_identity = if name.contains(&b'/') {
        std::fs::metadata(std::ffi::OsStr::from_bytes(name))
            .ok()
            .filter(|meta| meta.ino() != 0)
            .map(|meta| (linux_dev_major_minor(meta.dev()), meta.ino()))
    } else {
        None
    };
    let objects = standalone_phdr_objects();
    let matched_idx = objects.iter().position(|obj| {
        if obj.name == [0]
            || standalone_object_contains_range(obj, self_addr, 1)
            || (at_base != 0 && standalone_object_contains_range(obj, at_base, 1))
            || standalone_is_host_runtime_object(obj, self_addr)
        {
            return false;
        }
        let trimmed = obj.name.strip_suffix(b"\0").unwrap_or(&obj.name);
        let (trimmed, was_deleted) = match trimmed.strip_suffix(b" (deleted)") {
            Some(stripped) => (stripped, true),
            None => (trimmed, false),
        };
        if name.contains(&b'/') {
            if let Some((dev, ino)) = target_identity {
                if obj.inode != 0
                    && let Some(obj_dev) = obj.dev
                {
                    return obj_dev == dev && obj.inode == ino;
                }
                if !was_deleted && !trimmed.is_empty() && trimmed == name {
                    return true;
                }
                if !was_deleted
                    && !trimmed.is_empty()
                    && trimmed.starts_with(b"/")
                    && let Ok(meta) = std::fs::metadata(std::ffi::OsStr::from_bytes(trimmed))
                    && meta.ino() != 0
                {
                    return linux_dev_major_minor(meta.dev()) == dev && meta.ino() == ino;
                }
                false
            } else {
                !trimmed.is_empty() && trimmed == name
            }
        } else {
            standalone_object_matches_soname_or_basename(obj, name)
        }
    });
    let handle = matched_idx.and_then(|idx| {
        let obj = &objects[idx];
        let dynamic = obj
            .phdrs
            .iter()
            .find(|p| p.p_type == libc::PT_DYNAMIC)
            .and_then(|p| obj.base.checked_add(p.p_vaddr as usize))
            .unwrap_or(0);
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if let Some(owned) = owned_startup_map_ptr_for_key(obj.base, dynamic) {
            return Some(owned.cast_mut().cast::<c_void>());
        }
        standalone_refresh_link_map_chain(&objects);
        let name_ptr = standalone_link_map_name_ptr(obj);
        let ptr = intern_standalone_link_map(obj.base, name_ptr, dynamic);
        (!ptr.is_null()).then_some(ptr)
    });
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    handle
}

/// If `handle` is a pinned `StandaloneLinkMap *` for a startup object, search
/// that object and its breadth-first `DT_NEEDED` dependency closure (respecting
/// `DT_VERSYM`/`DT_VERDEF`). Returns `None` if `handle` is NOT a known startup
/// link map, `Some(None)` if absent, or `Some(Some(ptr))` on hit.
#[cfg(feature = "standalone")]
fn standalone_lookup_in_startup_handle(
    handle: *mut c_void,
    symbol: &[u8],
    version: Option<&[u8]>,
) -> Option<Option<*mut c_void>> {
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return None;
    }
    let key = standalone_link_map_key_for_handle(handle)?;
    let self_addr = standalone_lookup_in_startup_handle as *const () as usize;
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let objects = standalone_phdr_objects();
    let matched_idx = objects.iter().position(|obj| {
        let dynamic = obj
            .phdrs
            .iter()
            .find(|p| p.p_type == libc::PT_DYNAMIC)
            .and_then(|p| obj.base.checked_add(p.p_vaddr as usize))
            .unwrap_or(0);
        (obj.base, dynamic) == key
    });
    let found = if let Some(root_idx) = matched_idx {
        let root_obj = &objects[root_idx];
        if root_obj.name == [0] {
            // Main executable link_map shares main-program handle lookup scope.
            unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
            let resolved = match resolve_standalone_export(symbol, version) {
                Some(result) => result,
                None => resolve_native_dso_symbol(main_program_handle(), symbol, version).flatten(),
            };
            return Some(resolved);
        }
        if standalone_object_contains_range(root_obj, self_addr, 1) {
            // FrankenLibC's own link_map must enforce runtime_export versioning.
            unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
            return Some(resolve_standalone_builtin_only(symbol, version).flatten());
        }
        if standalone_is_host_runtime_object(root_obj, self_addr) {
            None
        } else {
            // POSIX/glibc `dlsym(handle, sym)` searches `handle` and its
            // transitive breadth-first `DT_NEEDED` dependency tree. Enqueue
            // the owned runtime node in BFS order rather than resolving it
            // eagerly so earlier or shallower `DT_NEEDED` siblings keep
            // precedence over libc/libm/libpthread.
            enum StartupLookupNode {
                Object(usize),
                Runtime,
            }
            let mut queue = std::collections::VecDeque::new();
            let mut visited = vec![false; objects.len()];
            let mut queued_runtime = false;
            queue.push_back(StartupLookupNode::Object(root_idx));
            visited[root_idx] = true;
            let mut hit = None;
            while let Some(node) = queue.pop_front() {
                let idx = match node {
                    StartupLookupNode::Runtime => {
                        if let Some(Some(ptr)) = resolve_standalone_builtin_only(symbol, version) {
                            hit = Some(ptr);
                            break;
                        }
                        continue;
                    }
                    StartupLookupNode::Object(idx) => idx,
                };
                let obj = &objects[idx];
                match standalone_object_lookup_symbol_versioned(
                    obj, symbol, version, None, false, true,
                ) {
                    StandaloneSymLookup::Hit(ptr, _, _) => {
                        hit = Some(ptr);
                        break;
                    }
                    StandaloneSymLookup::TlsConflict => {
                        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                        match lookup_standalone_object_tls_via_startup_map(obj, symbol, version) {
                            MainTlsLookup::Found {
                                module_id, offset, ..
                            } => {
                                let addr = native::tls_address(module_id, offset as usize);
                                hit = (!addr.is_null()).then_some(addr);
                            }
                            MainTlsLookup::TlsUnavailable
                            | MainTlsLookup::NonTlsConflict
                            | MainTlsLookup::NotFound => {}
                        }
                        break;
                    }
                    StandaloneSymLookup::Miss => {}
                }
                let Some(info) = standalone_object_dynsym_info(obj) else {
                    continue;
                };
                for &needed_off in &info.dt_needed {
                    let Some(needed) = standalone_read_strtab_cstr(obj, &info, needed_off) else {
                        continue;
                    };
                    if standalone_is_owned_runtime_soname_bytes(&needed) {
                        if !queued_runtime {
                            queued_runtime = true;
                            queue.push_back(StartupLookupNode::Runtime);
                        }
                        continue;
                    }
                    if let Some(dep_idx) = objects.iter().enumerate().position(|(i, cand)| {
                        !visited[i]
                            && cand.name != [0]
                            && !standalone_object_contains_range(cand, self_addr, 1)
                            && !standalone_is_host_runtime_object(cand, self_addr)
                            && standalone_object_matches_soname_or_basename(cand, &needed)
                    }) {
                        visited[dep_idx] = true;
                        queue.push_back(StartupLookupNode::Object(dep_idx));
                    }
                }
            }
            hit
        }
    } else {
        None
    };
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    Some(found)
}

#[cfg(feature = "standalone")]
static STANDALONE_DLADDR_NAMES: std::sync::Mutex<Vec<Box<[u8]>>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(feature = "standalone")]
fn intern_standalone_dladdr_name(bytes: &[u8]) -> *const c_char {
    let in_signal = crate::malloc_abi::signal_handler_context_now().unwrap_or(true);
    let mut cache = if in_signal {
        match STANDALONE_DLADDR_NAMES.try_lock() {
            Ok(guard) => guard,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return std::ptr::null(),
        }
    } else {
        STANDALONE_DLADDR_NAMES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    };
    for existing in cache.iter() {
        if existing.as_ref() == bytes {
            return existing.as_ptr().cast::<c_char>();
        }
    }
    if in_signal {
        return std::ptr::null();
    }
    let boxed: Box<[u8]> = bytes.to_vec().into_boxed_slice();
    let ptr = boxed.as_ptr().cast::<c_char>();
    cache.push(boxed);
    ptr
}

fn standalone_object_contains_exec_range(
    obj: &StandalonePhdrObject,
    addr: usize,
    len: usize,
) -> bool {
    const PF_X: u32 = 1;
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    obj.phdrs.iter().any(|phdr| {
        if phdr.p_type != libc::PT_LOAD || phdr.p_memsz == 0 || (phdr.p_flags & PF_X) == 0 {
            return false;
        }
        let Some(seg_start) = usize::try_from(phdr.p_vaddr)
            .ok()
            .and_then(|v| obj.base.checked_add(v))
        else {
            return false;
        };
        let Some(seg_end) = usize::try_from(phdr.p_memsz)
            .ok()
            .and_then(|sz| seg_start.checked_add(sz))
        else {
            return false;
        };
        seg_start <= addr && end <= seg_end
    })
}

fn standalone_object_contains_range(obj: &StandalonePhdrObject, addr: usize, len: usize) -> bool {
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    obj.phdrs.iter().any(|phdr| {
        if phdr.p_type != libc::PT_LOAD || phdr.p_memsz == 0 {
            return false;
        }
        let Some(seg_start) = usize::try_from(phdr.p_vaddr)
            .ok()
            .and_then(|v| obj.base.checked_add(v))
        else {
            return false;
        };
        let Some(seg_end) = usize::try_from(phdr.p_memsz)
            .ok()
            .and_then(|sz| seg_start.checked_add(sz))
        else {
            return false;
        };
        seg_start <= addr && end <= seg_end
    })
}

fn standalone_read_object_bytes(
    obj: &StandalonePhdrObject,
    addr: usize,
    dst: &mut [u8],
) -> Option<()> {
    if !standalone_object_contains_range(obj, addr, dst.len()) {
        return None;
    }
    // SAFETY: `dst` is valid writable memory and `copy_user_bytes_raw` safely
    // copies from process memory without constructing a Rust reference.
    unsafe {
        crate::io_abi::iov_snapshot::copy_user_bytes_raw(
            addr as *const u8,
            dst.as_mut_ptr(),
            dst.len(),
        )
    }
    .ok()
}

fn standalone_resolve_dyn_ptr(obj: &StandalonePhdrObject, raw: u64) -> Option<usize> {
    let val = usize::try_from(raw).ok()?;
    if val == 0 {
        return None;
    }
    if standalone_object_contains_range(obj, val, 1) {
        return Some(val);
    }
    let rebased = obj.base.checked_add(val)?;
    standalone_object_contains_range(obj, rebased, 1).then_some(rebased)
}

struct StandaloneDynSymInfo {
    symtab: usize,
    strtab: usize,
    strsz: usize,
    dt_hash: Option<usize>,
    dt_gnu_hash: Option<usize>,
    dt_soname: Option<usize>,
    dt_needed: Vec<usize>,
    dt_debug: Option<usize>,
    #[cfg_attr(not(feature = "standalone"), allow(dead_code))]
    dt_rpath: Option<usize>,
    #[cfg_attr(not(feature = "standalone"), allow(dead_code))]
    dt_runpath: Option<usize>,
    #[cfg_attr(not(feature = "standalone"), allow(dead_code))]
    dt_flags_1: u64,
    dt_versym: Option<usize>,
    dt_verdef: Option<usize>,
    dt_verdefnum: usize,
}

const STANDALONE_MAX_DYNSYMS: usize = 262_144;

fn standalone_object_dynsym_info(obj: &StandalonePhdrObject) -> Option<StandaloneDynSymInfo> {
    const DT_NULL: i64 = 0;
    const DT_NEEDED: i64 = 1;
    const DT_HASH: i64 = 4;
    const DT_STRTAB: i64 = 5;
    const DT_SYMTAB: i64 = 6;
    const DT_STRSZ: i64 = 10;
    const DT_SYMENT: i64 = 11;
    const DT_SONAME: i64 = 14;
    const DT_RPATH: i64 = 15;
    const DT_DEBUG: i64 = 21;
    const DT_RUNPATH: i64 = 29;
    const DT_GNU_HASH: i64 = 0x6fff_fef5;
    const DT_VERSYM: i64 = 0x6fff_fff0;
    const DT_FLAGS_1: i64 = 0x6fff_fffb;
    const DT_VERDEF: i64 = 0x6fff_fffc;
    const DT_VERDEFNUM: i64 = 0x6fff_fffd;
    const MAX_DYN_ENTRIES: usize = 2048;
    const MAX_NEEDED_ENTRIES: usize = 128;

    let dyn_phdr = obj.phdrs.iter().find(|p| p.p_type == libc::PT_DYNAMIC)?;
    let dyn_addr = obj
        .base
        .checked_add(usize::try_from(dyn_phdr.p_vaddr).ok()?)?;
    let dyn_len = usize::try_from(dyn_phdr.p_memsz).ok()?;
    let dyn_count = (dyn_len / 16).min(MAX_DYN_ENTRIES);
    if dyn_count == 0 {
        return None;
    }

    let mut dt_symtab = 0u64;
    let mut dt_strtab = 0u64;
    let mut dt_strsz = 0usize;
    let mut dt_syment = 24usize;
    let mut dt_hash = 0u64;
    let mut dt_gnu_hash = 0u64;
    let mut dt_soname: Option<usize> = None;
    let mut dt_needed: Vec<usize> = Vec::new();
    let mut dt_debug: Option<usize> = None;
    let mut dt_rpath: Option<usize> = None;
    let mut dt_runpath: Option<usize> = None;
    let mut dt_flags_1 = 0u64;
    let mut dt_versym = 0u64;
    let mut dt_verdef = 0u64;
    let mut dt_verdefnum = 0usize;

    let read_len = dyn_count * 16;
    let mut stack_buf = [0u8; 2048];
    let mut heap_buf = Vec::new();
    let bulk_slice: Option<&[u8]> = if read_len <= stack_buf.len() {
        standalone_read_object_bytes(obj, dyn_addr, &mut stack_buf[..read_len])
            .map(|()| &stack_buf[..read_len])
    } else {
        heap_buf.resize(read_len, 0);
        standalone_read_object_bytes(obj, dyn_addr, &mut heap_buf).map(|()| heap_buf.as_slice())
    };

    let mut parse_entry = |tag: i64, val: u64| -> Option<bool> {
        match tag {
            DT_NULL => return Some(true),
            DT_NEEDED => {
                if dt_needed.len() < MAX_NEEDED_ENTRIES
                    && let Ok(off) = usize::try_from(val)
                {
                    dt_needed.push(off);
                }
            }
            DT_SYMTAB => dt_symtab = val,
            DT_STRTAB => dt_strtab = val,
            DT_STRSZ => dt_strsz = usize::try_from(val).ok()?,
            DT_SYMENT => dt_syment = usize::try_from(val).ok()?,
            DT_SONAME => dt_soname = usize::try_from(val).ok(),
            DT_RPATH => dt_rpath = usize::try_from(val).ok(),
            DT_DEBUG => {
                if let Ok(addr) = usize::try_from(val)
                    && addr != 0
                {
                    dt_debug = Some(addr);
                }
            }
            DT_RUNPATH => dt_runpath = usize::try_from(val).ok(),
            DT_FLAGS_1 => dt_flags_1 = val,
            DT_HASH => dt_hash = val,
            DT_GNU_HASH => dt_gnu_hash = val,
            DT_VERSYM => dt_versym = val,
            DT_VERDEF => dt_verdef = val,
            DT_VERDEFNUM => dt_verdefnum = usize::try_from(val).ok()?,
            _ => {}
        }
        Some(false)
    };
    if let Some(bytes) = bulk_slice {
        for chunk in bytes.as_chunks::<16>().0 {
            let tag = i64::from_le_bytes(chunk[..8].try_into().ok()?);
            let val = u64::from_le_bytes(chunk[8..16].try_into().ok()?);
            if parse_entry(tag, val)? {
                break;
            }
        }
    } else {
        let mut entry_buf = [0u8; 16];
        for idx in 0..dyn_count {
            let off = dyn_addr.checked_add(idx * 16)?;
            standalone_read_object_bytes(obj, off, &mut entry_buf)?;
            let tag = i64::from_le_bytes(entry_buf[..8].try_into().ok()?);
            let val = u64::from_le_bytes(entry_buf[8..16].try_into().ok()?);
            if parse_entry(tag, val)? {
                break;
            }
        }
    }

    if dt_syment != 24 || dt_strsz == 0 {
        return None;
    }
    let symtab = standalone_resolve_dyn_ptr(obj, dt_symtab)?;
    let strtab = standalone_resolve_dyn_ptr(obj, dt_strtab)?;
    if !standalone_object_contains_range(obj, strtab, dt_strsz) {
        return None;
    }
    Some(StandaloneDynSymInfo {
        symtab,
        strtab,
        strsz: dt_strsz,
        dt_hash: standalone_resolve_dyn_ptr(obj, dt_hash),
        dt_gnu_hash: standalone_resolve_dyn_ptr(obj, dt_gnu_hash),
        dt_soname,
        dt_needed,
        dt_debug,
        dt_rpath,
        dt_runpath,
        dt_flags_1,
        dt_versym: standalone_resolve_dyn_ptr(obj, dt_versym),
        dt_verdef: standalone_resolve_dyn_ptr(obj, dt_verdef),
        dt_verdefnum,
    })
}

fn standalone_read_strtab_cstr(
    obj: &StandalonePhdrObject,
    info: &StandaloneDynSymInfo,
    offset: usize,
) -> Option<Vec<u8>> {
    if offset >= info.strsz {
        return None;
    }
    let max_len = (info.strsz - offset).min(4096);
    let addr = info.strtab.checked_add(offset)?;
    let mut buf = vec![0u8; max_len];
    standalone_read_object_bytes(obj, addr, &mut buf)?;
    let nul = buf.iter().position(|&b| b == 0)?;
    buf.truncate(nul);
    Some(buf)
}

fn standalone_strtab_matches(
    obj: &StandalonePhdrObject,
    info: &StandaloneDynSymInfo,
    offset: usize,
    needle: &[u8],
) -> bool {
    if needle.is_empty()
        || offset
            .checked_add(needle.len())
            .is_none_or(|end| end >= info.strsz)
    {
        return false;
    }
    let Some(addr) = info.strtab.checked_add(offset) else {
        return false;
    };
    let needed = needle.len() + 1;
    if needed <= 256 {
        let mut buf = [0u8; 256];
        let slice = &mut buf[..needed];
        if standalone_read_object_bytes(obj, addr, slice).is_none() {
            return false;
        }
        &slice[..needle.len()] == needle && slice[needle.len()] == 0
    } else {
        let mut buf = vec![0u8; needed];
        if standalone_read_object_bytes(obj, addr, &mut buf).is_none() {
            return false;
        }
        &buf[..needle.len()] == needle && buf[needle.len()] == 0
    }
}

fn standalone_object_verdef_matches(
    obj: &StandalonePhdrObject,
    info: &StandaloneDynSymInfo,
    ver_idx: Option<u16>,
    target_ver: &[u8],
) -> bool {
    const VER_FLG_BASE: u16 = 1;
    let Some(mut cur) = info.dt_verdef else {
        return false;
    };
    let count = info.dt_verdefnum.min(4096);
    let mut vd_buf = [0u8; 20];
    let mut vda_buf = [0u8; 8];
    for _ in 0..count {
        if standalone_read_object_bytes(obj, cur, &mut vd_buf).is_none() {
            return false;
        }
        let vd_version = u16::from_le_bytes([vd_buf[0], vd_buf[1]]);
        let vd_flags = u16::from_le_bytes([vd_buf[2], vd_buf[3]]);
        let vd_ndx = u16::from_le_bytes([vd_buf[4], vd_buf[5]]) & 0x7fff;
        let vd_cnt = u16::from_le_bytes([vd_buf[6], vd_buf[7]]);
        let vd_aux = u32::from_le_bytes([vd_buf[12], vd_buf[13], vd_buf[14], vd_buf[15]]) as usize;
        let vd_next = u32::from_le_bytes([vd_buf[16], vd_buf[17], vd_buf[18], vd_buf[19]]) as usize;
        if vd_version == 1
            && vd_cnt > 0
            && (vd_flags & VER_FLG_BASE == 0)
            && ver_idx.is_none_or(|want| want == vd_ndx)
            && let Some(aux_addr) = cur.checked_add(vd_aux)
            && standalone_read_object_bytes(obj, aux_addr, &mut vda_buf).is_some()
        {
            let vda_name =
                u32::from_le_bytes([vda_buf[0], vda_buf[1], vda_buf[2], vda_buf[3]]) as usize;
            if standalone_strtab_matches(obj, info, vda_name, target_ver) {
                return true;
            }
            if ver_idx.is_some() {
                return false;
            }
        }
        if vd_next == 0 {
            break;
        }
        let Some(next_cur) = cur.checked_add(vd_next) else {
            break;
        };
        cur = next_cur;
    }
    false
}

fn standalone_gnu_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    for &b in name {
        h = h.wrapping_mul(33).wrapping_add(u32::from(b));
    }
    h
}

fn standalone_sysv_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &b in name {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

const STANDALONE_MAX_BLOOM_WORDS: usize = 65_536;

/// Result of looking up a symbol in a startup process ELF object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StandaloneSymLookup {
    /// Non-TLS symbol definition `(address, st_size, is_ifunc)`.
    Hit(*mut c_void, u64, bool),
    /// A matching `STT_TLS` symbol exists in this startup object. Non-TLS
    /// relocation callers MUST fail closed instead of skipping past it, while
    /// public `dlsym`/`RTLD_NEXT` callers resolve TLS at this exact slot.
    TlsConflict,
    /// No matching exported definition in this startup object.
    Miss,
}

#[derive(Clone, Copy, Debug)]
enum StandaloneSymMatch {
    Exact(*mut c_void, u64, bool),
    Fallback(*mut c_void, u64, bool),
    ExactTls,
    FallbackTls,
    Reject,
}

struct CachedGnuHash {
    nbuckets: usize,
    symoffset: usize,
    bloom_shift: u32,
    bloom: Vec<u64>,
    buckets: Vec<u32>,
    chains_addr: usize,
}

impl CachedGnuHash {
    fn parse(obj: &StandalonePhdrObject, gnu_hash_addr: usize) -> Option<Self> {
        let mut hdr = [0u8; 16];
        standalone_read_object_bytes(obj, gnu_hash_addr, &mut hdr)?;
        let nbuckets = u32::from_le_bytes(hdr[0..4].try_into().ok()?) as usize;
        let symoffset = u32::from_le_bytes(hdr[4..8].try_into().ok()?) as usize;
        let bloom_size = u32::from_le_bytes(hdr[8..12].try_into().ok()?) as usize;
        let bloom_shift = u32::from_le_bytes(hdr[12..16].try_into().ok()?);
        if nbuckets == 0
            || nbuckets > STANDALONE_MAX_DYNSYMS
            || bloom_size == 0
            || bloom_size > STANDALONE_MAX_BLOOM_WORDS
        {
            return None;
        }
        let bloom_addr = gnu_hash_addr.checked_add(16)?;
        let bloom_bytes = bloom_size.checked_mul(8)?;
        let buckets_bytes = nbuckets.checked_mul(4)?;
        let total_bytes = bloom_bytes.checked_add(buckets_bytes)?;
        let buckets_addr = bloom_addr.checked_add(bloom_bytes)?;
        let chains_addr = buckets_addr.checked_add(buckets_bytes)?;
        let mut raw = vec![0u8; total_bytes];
        standalone_read_object_bytes(obj, bloom_addr, &mut raw)?;
        let mut bloom = Vec::with_capacity(bloom_size);
        for &chunk in raw[..bloom_bytes].as_chunks::<8>().0 {
            bloom.push(u64::from_le_bytes(chunk));
        }
        let mut buckets = Vec::with_capacity(nbuckets);
        for &chunk in raw[bloom_bytes..].as_chunks::<4>().0 {
            buckets.push(u32::from_le_bytes(chunk));
        }
        Some(Self {
            nbuckets,
            symoffset,
            bloom_shift,
            bloom,
            buckets,
            chains_addr,
        })
    }

    #[inline]
    fn bucket_start(&self, hash: u32) -> Option<usize> {
        let h64 = u64::from(hash);
        let word = self.bloom[((h64 / 64) as usize) % self.bloom.len()];
        let mask = (1u64 << (h64 & 63)) | (1u64 << ((h64 >> (self.bloom_shift & 63)) & 63));
        if (word & mask) != mask {
            return None;
        }
        let idx = self.buckets[(hash as usize) % self.nbuckets] as usize;
        (idx != 0 && idx >= self.symoffset).then_some(idx)
    }
}

#[allow(clippy::too_many_arguments)]
fn standalone_object_check_symbol_at(
    obj: &StandalonePhdrObject,
    info: &StandaloneDynSymInfo,
    sym_idx: usize,
    target_name: &[u8],
    target_version: Option<&[u8]>,
    relocation_hidden: Option<bool>,
    data_only: bool,
) -> StandaloneSymMatch {
    const STT_NOTYPE: u8 = 0;
    const STT_OBJECT: u8 = 1;
    const STT_TLS: u8 = 6;
    const SHN_ABS: u16 = 0xfff1;
    const SHN_COMMON: u16 = 0xfff2;
    const STT_GNU_IFUNC: u8 = 10;
    let Some(s_addr) = sym_idx
        .checked_mul(24)
        .and_then(|off| info.symtab.checked_add(off))
    else {
        return StandaloneSymMatch::Reject;
    };
    let mut sym_buf = [0u8; 24];
    if standalone_read_object_bytes(obj, s_addr, &mut sym_buf).is_none() {
        return StandaloneSymMatch::Reject;
    }
    let st_name = u32::from_le_bytes(sym_buf[0..4].try_into().unwrap()) as usize;
    let st_info = sym_buf[4];
    let st_other = sym_buf[5];
    let st_shndx = u16::from_le_bytes(sym_buf[6..8].try_into().unwrap());
    let st_value = u64::from_le_bytes(sym_buf[8..16].try_into().unwrap());
    let st_size = u64::from_le_bytes(sym_buf[16..24].try_into().unwrap());

    let bind = st_info >> 4;
    let sym_type = st_info & 0x0f;
    // Skip undefined, common, local, STV_INTERNAL (1), and STV_HIDDEN (2).
    if st_shndx == 0
        || st_shndx == SHN_COMMON
        || bind == 0
        || matches!(st_other & 3, 1 | 2)
        || st_name == 0
        || st_name
            .checked_add(target_name.len())
            .is_none_or(|end| end >= info.strsz)
    {
        return StandaloneSymMatch::Reject;
    }

    if !standalone_strtab_matches(obj, info, st_name, target_name) {
        return StandaloneSymMatch::Reject;
    }

    // Match `dlfcn_versions::Table::lookup` GNU ELF version precedence exactly:
    // - Unversioned provider (`dt_versym.is_none()`) matches both unversioned
    //   and versioned lookups (including interposition and `dlvsym`).
    // - Versioned provider accepts exact `verdef` match, `VER_NDX_GLOBAL` (1)
    //   fallback on non-hidden relocations, `ver_idx == 2` compat on
    //   unversioned relocations, and unique non-hidden public version fallback.
    let is_exact = if let Some(versym_addr) = info.dt_versym {
        let Some(vs_addr) = sym_idx
            .checked_mul(2)
            .and_then(|off| versym_addr.checked_add(off))
        else {
            return StandaloneSymMatch::Reject;
        };
        let mut vs_buf = [0u8; 2];
        if standalone_read_object_bytes(obj, vs_addr, &mut vs_buf).is_none() {
            return StandaloneSymMatch::Reject;
        }
        let raw = u16::from_le_bytes(vs_buf);
        let hidden = (raw & 0x8000) != 0;
        let ver_idx = raw & 0x7fff;
        if ver_idx == 0 {
            return StandaloneSymMatch::Reject;
        }
        match target_version {
            Some(req_ver) => {
                if ver_idx > 1
                    && standalone_object_verdef_matches(obj, info, Some(ver_idx), req_ver)
                {
                    true
                } else if relocation_hidden == Some(false) && ver_idx == 1 && !hidden {
                    false
                } else {
                    return StandaloneSymMatch::Reject;
                }
            }
            None => {
                let compat = relocation_hidden.is_some() && ver_idx == 2;
                if compat || (ver_idx == 1 && !hidden) {
                    true
                } else if hidden {
                    return StandaloneSymMatch::Reject;
                } else {
                    false
                }
            }
        }
    } else {
        true
    };

    // A matching `STT_TLS` symbol (`st_value == 0` is valid for TLS) preempts
    // later DSOs and MUST NOT be silently skipped by non-TLS lookups.
    if sym_type == STT_TLS {
        return if is_exact {
            StandaloneSymMatch::ExactTls
        } else {
            StandaloneSymMatch::FallbackTls
        };
    }

    if (data_only && (!matches!(sym_type, STT_NOTYPE | STT_OBJECT) || st_shndx == SHN_ABS))
        || st_value == 0
    {
        return StandaloneSymMatch::Reject;
    }

    let Ok(val_usize) = usize::try_from(st_value) else {
        return StandaloneSymMatch::Reject;
    };
    let Some(sym_addr) = (if st_shndx == SHN_ABS {
        Some(val_usize)
    } else {
        obj.base.checked_add(val_usize)
    }) else {
        return StandaloneSymMatch::Reject;
    };
    if data_only && st_size != 0 {
        let Ok(copy_len) = usize::try_from(st_size) else {
            return StandaloneSymMatch::Reject;
        };
        if !standalone_object_contains_range(obj, sym_addr, copy_len) {
            return StandaloneSymMatch::Reject;
        }
    }
    let (ptr, size, is_ifunc) = if sym_type == STT_GNU_IFUNC {
        if !standalone_object_contains_exec_range(obj, sym_addr, 1) {
            return StandaloneSymMatch::Reject;
        }
        // Never invoke the IFUNC resolver before the full hash-chain walk
        // selects the final unambiguous winner; `finalize_standalone_lookup`
        // resolves it once after winner selection when `resolve_ifunc` is true.
        (sym_addr as *mut c_void, st_size, true)
    } else {
        (sym_addr as *mut c_void, st_size, false)
    };
    if is_exact {
        StandaloneSymMatch::Exact(ptr, size, is_ifunc)
    } else {
        StandaloneSymMatch::Fallback(ptr, size, is_ifunc)
    }
}

fn finalize_standalone_lookup(
    result: StandaloneSymLookup,
    resolve_ifunc: bool,
) -> StandaloneSymLookup {
    match result {
        StandaloneSymLookup::Hit(ptr, sz, true) if resolve_ifunc => {
            let sym_addr = ptr as usize;
            // SAFETY: `standalone_object_check_symbol_at` verified `sym_addr`
            // resides inside an executable (`PF_X`) `PT_LOAD` segment of this
            // live object, and winner selection is complete.
            #[cfg(target_arch = "x86_64")]
            let resolved = unsafe {
                let resolver: unsafe extern "C" fn() -> *mut c_void = std::mem::transmute(sym_addr);
                resolver()
            };
            #[cfg(not(target_arch = "x86_64"))]
            let resolved = unsafe {
                let hwcap = crate::stdlib_abi::getauxval_preserving_errno(libc::AT_HWCAP) as u64;
                let resolver: unsafe extern "C" fn(u64) -> *mut c_void =
                    std::mem::transmute(sym_addr);
                resolver(hwcap)
            };
            StandaloneSymLookup::Hit(resolved, sz, false)
        }
        other => other,
    }
}

#[allow(clippy::too_many_arguments)]
fn standalone_object_lookup_gnu_chain(
    obj: &StandalonePhdrObject,
    info: &StandaloneDynSymInfo,
    symoffset: usize,
    chains_addr: usize,
    h: u32,
    mut idx: usize,
    target_name: &[u8],
    target_version: Option<&[u8]>,
    relocation_hidden: Option<bool>,
    data_only: bool,
) -> StandaloneSymLookup {
    let mut fallback: Option<StandaloneSymLookup> = None;
    let mut ambiguous = false;
    let mut word = [0u8; 4];
    let mut steps = 0usize;
    while idx < STANDALONE_MAX_DYNSYMS && steps < 4096 {
        let Some(c_addr) = (idx - symoffset)
            .checked_mul(4)
            .and_then(|off| chains_addr.checked_add(off))
        else {
            break;
        };
        if standalone_read_object_bytes(obj, c_addr, &mut word).is_none() {
            break;
        }
        let chain_val = u32::from_le_bytes(word);
        if (chain_val | 1) == (h | 1) {
            match standalone_object_check_symbol_at(
                obj,
                info,
                idx,
                target_name,
                target_version,
                relocation_hidden,
                data_only,
            ) {
                StandaloneSymMatch::Exact(ptr, sz, is_ifunc) => {
                    return StandaloneSymLookup::Hit(ptr, sz, is_ifunc);
                }
                StandaloneSymMatch::ExactTls => {
                    return StandaloneSymLookup::TlsConflict;
                }
                StandaloneSymMatch::Fallback(ptr, sz, is_ifunc) => {
                    ambiguous |= fallback.is_some();
                    fallback = Some(StandaloneSymLookup::Hit(ptr, sz, is_ifunc));
                }
                StandaloneSymMatch::FallbackTls => {
                    ambiguous |= fallback.is_some();
                    fallback = Some(StandaloneSymLookup::TlsConflict);
                }
                StandaloneSymMatch::Reject => {}
            }
        }
        if chain_val & 1 != 0 {
            break;
        }
        idx += 1;
        steps += 1;
    }
    if ambiguous {
        StandaloneSymLookup::Miss
    } else {
        fallback.unwrap_or(StandaloneSymLookup::Miss)
    }
}

#[allow(clippy::too_many_arguments)]
fn standalone_object_lookup_symbol_with_info(
    obj: &StandalonePhdrObject,
    info: &StandaloneDynSymInfo,
    cached_gnu_hash: Option<&CachedGnuHash>,
    target_name: &[u8],
    target_version: Option<&[u8]>,
    relocation_hidden: Option<bool>,
    data_only: bool,
    resolve_ifunc: bool,
) -> StandaloneSymLookup {
    if target_name.is_empty() || target_name.len() > 4096 {
        return StandaloneSymLookup::Miss;
    }

    if let Some(gnu_hash) = cached_gnu_hash {
        let h = standalone_gnu_hash(target_name);
        let Some(idx) = gnu_hash.bucket_start(h) else {
            return StandaloneSymLookup::Miss;
        };
        let raw = standalone_object_lookup_gnu_chain(
            obj,
            info,
            gnu_hash.symoffset,
            gnu_hash.chains_addr,
            h,
            idx,
            target_name,
            target_version,
            relocation_hidden,
            data_only,
        );
        return finalize_standalone_lookup(raw, resolve_ifunc);
    }

    if let Some(gnu_hash_addr) = info.dt_gnu_hash {
        let mut hdr = [0u8; 16];
        if standalone_read_object_bytes(obj, gnu_hash_addr, &mut hdr).is_some() {
            let nbuckets = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
            let symoffset = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
            let bloom_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
            let bloom_shift = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
            if nbuckets > 0
                && nbuckets <= STANDALONE_MAX_DYNSYMS
                && let Some(bloom_addr) = gnu_hash_addr.checked_add(16)
                && let Some(buckets_addr) = bloom_size
                    .checked_mul(8)
                    .and_then(|b| bloom_addr.checked_add(b))
                && let Some(chains_addr) = nbuckets
                    .checked_mul(4)
                    .and_then(|n| buckets_addr.checked_add(n))
            {
                let h = standalone_gnu_hash(target_name);
                if bloom_size > 0 {
                    let h64 = u64::from(h);
                    let word_idx = ((h64 / 64) as usize) % bloom_size;
                    let mut bword = [0u8; 8];
                    if let Some(word_addr) = word_idx
                        .checked_mul(8)
                        .and_then(|off| bloom_addr.checked_add(off))
                        && standalone_read_object_bytes(obj, word_addr, &mut bword).is_some()
                    {
                        let word = u64::from_le_bytes(bword);
                        let mask =
                            (1u64 << (h64 & 63)) | (1u64 << ((h64 >> (bloom_shift & 63)) & 63));
                        if (word & mask) != mask {
                            return StandaloneSymLookup::Miss;
                        }
                    }
                }
                let bucket_idx = (h as usize) % nbuckets;
                let mut word = [0u8; 4];
                if let Some(bucket_addr) = buckets_addr.checked_add(bucket_idx * 4)
                    && standalone_read_object_bytes(obj, bucket_addr, &mut word).is_some()
                {
                    let idx = u32::from_le_bytes(word) as usize;
                    if idx == 0 || idx < symoffset {
                        return StandaloneSymLookup::Miss;
                    }
                    let raw = standalone_object_lookup_gnu_chain(
                        obj,
                        info,
                        symoffset,
                        chains_addr,
                        h,
                        idx,
                        target_name,
                        target_version,
                        relocation_hidden,
                        data_only,
                    );
                    return finalize_standalone_lookup(raw, resolve_ifunc);
                }
            }
        }
    }

    if let Some(hash_addr) = info.dt_hash {
        let mut hdr = [0u8; 8];
        if standalone_read_object_bytes(obj, hash_addr, &mut hdr).is_some() {
            let nbucket = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
            let nchain = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
            if nbucket > 0
                && nchain > 0
                && nbucket <= STANDALONE_MAX_DYNSYMS
                && nchain <= STANDALONE_MAX_DYNSYMS
                && let Some(buckets_addr) = hash_addr.checked_add(8)
                && let Some(chains_addr) = nbucket
                    .checked_mul(4)
                    .and_then(|n| buckets_addr.checked_add(n))
            {
                let h = standalone_sysv_hash(target_name);
                let bucket_idx = (h as usize) % nbucket;
                let mut word = [0u8; 4];
                if let Some(bucket_addr) = buckets_addr.checked_add(bucket_idx * 4)
                    && standalone_read_object_bytes(obj, bucket_addr, &mut word).is_some()
                {
                    let mut idx = u32::from_le_bytes(word) as usize;
                    let mut fallback: Option<(usize, StandaloneSymLookup)> = None;
                    let mut ambiguous = false;
                    let mut steps = 0usize;
                    while idx != 0 && idx < nchain && steps < 4096 {
                        match standalone_object_check_symbol_at(
                            obj,
                            info,
                            idx,
                            target_name,
                            target_version,
                            relocation_hidden,
                            data_only,
                        ) {
                            StandaloneSymMatch::Exact(ptr, sz, is_ifunc) => {
                                return finalize_standalone_lookup(
                                    StandaloneSymLookup::Hit(ptr, sz, is_ifunc),
                                    resolve_ifunc,
                                );
                            }
                            StandaloneSymMatch::ExactTls => {
                                return StandaloneSymLookup::TlsConflict;
                            }
                            StandaloneSymMatch::Fallback(ptr, sz, is_ifunc) => {
                                if let Some((prev_idx, _)) = fallback {
                                    if prev_idx != idx {
                                        ambiguous = true;
                                    }
                                } else {
                                    fallback =
                                        Some((idx, StandaloneSymLookup::Hit(ptr, sz, is_ifunc)));
                                }
                            }
                            StandaloneSymMatch::FallbackTls => {
                                if let Some((prev_idx, _)) = fallback {
                                    if prev_idx != idx {
                                        ambiguous = true;
                                    }
                                } else {
                                    fallback = Some((idx, StandaloneSymLookup::TlsConflict));
                                }
                            }
                            StandaloneSymMatch::Reject => {}
                        }
                        let Some(c_addr) = idx
                            .checked_mul(4)
                            .and_then(|off| chains_addr.checked_add(off))
                        else {
                            break;
                        };
                        if standalone_read_object_bytes(obj, c_addr, &mut word).is_none() {
                            break;
                        }
                        idx = u32::from_le_bytes(word) as usize;
                        steps += 1;
                    }
                    let raw = if ambiguous {
                        StandaloneSymLookup::Miss
                    } else {
                        fallback
                            .map(|(_, hit)| hit)
                            .unwrap_or(StandaloneSymLookup::Miss)
                    };
                    return finalize_standalone_lookup(raw, resolve_ifunc);
                }
            }
        }
    }

    StandaloneSymLookup::Miss
}

#[cfg(feature = "standalone")]
fn standalone_object_lookup_symbol_versioned(
    obj: &StandalonePhdrObject,
    target_name: &[u8],
    target_version: Option<&[u8]>,
    relocation_hidden: Option<bool>,
    data_only: bool,
    resolve_ifunc: bool,
) -> StandaloneSymLookup {
    if target_name.is_empty() || target_name.len() > 4096 {
        return StandaloneSymLookup::Miss;
    }
    let Some(info) = standalone_object_dynsym_info(obj) else {
        return StandaloneSymLookup::Miss;
    };
    standalone_object_lookup_symbol_with_info(
        obj,
        &info,
        None,
        target_name,
        target_version,
        relocation_hidden,
        data_only,
        resolve_ifunc,
    )
}

#[cfg(feature = "standalone")]
const STANDALONE_OWNED_RUNTIME_SONAMES: &[&str] = &[
    "libc.so",
    "libc.so.6",
    "libm.so.6",
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    "libmvec.so.1",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libutil.so.1",
    "libresolv.so.2",
    "libanl.so.1",
    "libfrankenlibc.so",
    "libfrankenlibc.so.0",
    "libfrankenlibc_replace.so",
    "libfrankenlibc_abi.so",
    #[cfg(target_arch = "x86_64")]
    "ld-linux-x86-64.so.2",
    #[cfg(target_arch = "aarch64")]
    "ld-linux-aarch64.so.1",
];

/// An image may supply a separate libxcrypt. Only the self-contained package
/// installs a link to the replacement itself. A bare name can use that link
/// beside the runtime unless a distinct startup object owns the name.
#[cfg(feature = "standalone")]
fn standalone_runtime_link(name: &str) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return false;
    }
    let self_addr = standalone_runtime_link as *const () as usize;
    let objects = standalone_phdr_objects();
    let Some(runtime) = objects
        .iter()
        .find(|obj| standalone_object_contains_range(obj, self_addr, 1))
    else {
        return false;
    };
    if name.contains('/') {
        return standalone_object_matches_soname_or_basename(runtime, name.as_bytes());
    }
    if objects.iter().any(|obj| {
        obj.base != runtime.base
            && standalone_object_matches_soname_or_basename(obj, name.as_bytes())
    }) {
        return false;
    }
    let path = runtime.name.strip_suffix(b"\0").unwrap_or(&runtime.name);
    let path = Path::new(std::ffi::OsStr::from_bytes(path));
    path.is_absolute()
        && standalone_object_matches_soname_or_basename(
            runtime,
            path.with_file_name(name).as_os_str().as_bytes(),
        )
}

#[cfg(feature = "standalone")]
pub(crate) fn standalone_is_owned_runtime_soname(name: &str) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    if matches!(base, "libcrypt.so.1" | "libcrypt.so.2") {
        // SAFETY: this thread owns its errno cell. File identity probes
        // can set errno even when a subsequent image lookup succeeds.
        let saved = unsafe { *crate::errno_abi::__errno_location() };
        let owned = standalone_runtime_link(name);
        // SAFETY: restore the same thread's cell before returning to C.
        unsafe { crate::errno_abi::set_abi_errno(saved) };
        return owned;
    }
    STANDALONE_OWNED_RUNTIME_SONAMES.contains(&base)
}

#[cfg(feature = "standalone")]
pub(crate) fn standalone_is_owned_runtime_soname_bytes(name: &[u8]) -> bool {
    std::str::from_utf8(name).is_ok_and(standalone_is_owned_runtime_soname)
}

#[cfg(feature = "standalone")]
pub(crate) fn standalone_runtime_version_supported(version: &[u8]) -> bool {
    if matches!(
        version,
        b"GLIBC_PRIVATE"
            | b"GLIBC_ABI_DT_RELR"
            | b"GLIBC_ABI_GNU2_TLS"
            | b"XCRYPT_2.0"
            | b"XCRYPT_4.3"
            | b"XCRYPT_4.4"
    ) {
        return true;
    }
    #[cfg(target_arch = "x86_64")]
    if version == b"GLIBC_ABI_DT_X86_64_PLT" {
        return true;
    }
    let Some(rest) = version.strip_prefix(b"GLIBC_2.") else {
        return false;
    };
    #[cfg(target_arch = "aarch64")]
    {
        // AArch64 baseline is GLIBC_2.17 with canonical two-part minor versions 17..=43.
        if rest.len() != 2 || !rest.iter().all(u8::is_ascii_digit) {
            return false;
        }
        let minor = (rest[0] - b'0') as u32 * 10 + (rest[1] - b'0') as u32;
        (17..=43).contains(&minor)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        if matches!(rest, b"2.5" | b"2.6" | b"3" | b"3.2" | b"3.3" | b"3.4") {
            return true;
        }
        if rest.is_empty()
            || rest.len() > 2
            || rest[0] == b'0'
            || !rest.iter().all(u8::is_ascii_digit)
        {
            return false;
        }
        let Ok(minor) = std::str::from_utf8(rest).ok().unwrap_or("").parse::<u32>() else {
            return false;
        };
        (4..=43).contains(&minor)
    }
}

fn standalone_object_soname_matches(obj: &StandalonePhdrObject, needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > 255 {
        return false;
    }
    let Some(info) = standalone_object_dynsym_info(obj) else {
        return false;
    };
    let Some(off) = info.dt_soname else {
        return false;
    };
    standalone_strtab_matches(obj, &info, off, needle)
}

fn standalone_is_host_runtime_soname(name: &[u8]) -> bool {
    let trimmed = name.strip_suffix(b"\0").unwrap_or(name);
    let trimmed = trimmed.strip_suffix(b" (deleted)").unwrap_or(trimmed);
    let base = match trimmed.iter().rposition(|&b| b == b'/') {
        Some(pos) => &trimmed[pos + 1..],
        None => trimmed,
    };
    let is_libmvec = {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            base == b"libmvec.so.1" || (base.ends_with(b".so") && base.starts_with(b"libmvec-"))
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            false
        }
    };
    // Interposition reconciles libxcrypt exports with the host loader.
    // A standalone image's own provider must remain visible to lookup.
    let host_crypt = !cfg!(feature = "standalone")
        && (matches!(base, b"libcrypt.so.1" | b"libcrypt.so.2")
            || (base.starts_with(b"libcrypt-") && base.ends_with(b".so")));
    is_libmvec
        || host_crypt
        || base == b"ld-frankenlibc"
        || base.starts_with(b"ld-frankenlibc.")
        || matches!(
            base,
            b"libc.so.6"
                | b"libm.so.6"
                | b"libpthread.so.0"
                | b"libdl.so.2"
                | b"librt.so.1"
                | b"libutil.so.1"
                | b"libresolv.so.2"
                | b"libanl.so.1"
                | b"ld-linux-x86-64.so.2"
                | b"ld-linux-aarch64.so.1"
        )
        || (base.ends_with(b".so")
            && (base.starts_with(b"libc-")
                || base.starts_with(b"libm-")
                || base.starts_with(b"libpthread-")
                || base.starts_with(b"libdl-")
                || base.starts_with(b"librt-")
                || base.starts_with(b"libutil-")
                || base.starts_with(b"libresolv-")
                || base.starts_with(b"libanl-")
                || base.starts_with(b"ld-")))
}

fn standalone_is_host_runtime_object_with_info(
    obj: &StandalonePhdrObject,
    self_addr: usize,
    info: Option<&StandaloneDynSymInfo>,
) -> bool {
    // If FrankenLibC itself is deployed directly as `libc.so.6`, never
    // misclassify our own mapped object as foreign host glibc.
    if standalone_object_contains_range(obj, self_addr, 1) {
        return false;
    }
    if standalone_is_host_runtime_soname(&obj.name) {
        return true;
    }
    if let Some(info) = info
        && let Some(off) = info.dt_soname
        && off < info.strsz
        && let Some(addr) = info.strtab.checked_add(off)
    {
        let mut buf = [0u8; 64];
        let max_len = (info.strsz - off).min(buf.len());
        if standalone_read_object_bytes(obj, addr, &mut buf[..max_len]).is_some() {
            let end = buf[..max_len]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(max_len);
            if standalone_is_host_runtime_soname(&buf[..end]) {
                return true;
            }
        }
    }
    false
}

#[cfg(feature = "standalone")]
fn standalone_is_host_runtime_object(obj: &StandalonePhdrObject, self_addr: usize) -> bool {
    if standalone_object_contains_range(obj, self_addr, 1) {
        return false;
    }
    if standalone_is_host_runtime_soname(&obj.name) {
        return true;
    }
    let info = standalone_object_dynsym_info(obj);
    standalone_is_host_runtime_object_with_info(obj, self_addr, info.as_ref())
}

fn standalone_object_matches_soname_or_basename(obj: &StandalonePhdrObject, needle: &[u8]) -> bool {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    let trimmed = obj.name.strip_suffix(b"\0").unwrap_or(&obj.name);
    let trimmed = trimmed.strip_suffix(b" (deleted)").unwrap_or(trimmed);
    if needle.contains(&b'/') {
        if !trimmed.is_empty() && trimmed == needle {
            return true;
        }
        if let Ok(meta) = std::fs::metadata(std::ffi::OsStr::from_bytes(needle))
            && meta.ino() != 0
        {
            let target_dev = linux_dev_major_minor(meta.dev());
            if obj.inode != 0 && obj.dev == Some(target_dev) && obj.inode == meta.ino() {
                return true;
            }
            if obj.inode == 0
                && !trimmed.is_empty()
                && trimmed.starts_with(b"/")
                && let Ok(obj_meta) = std::fs::metadata(std::ffi::OsStr::from_bytes(trimmed))
                && obj_meta.ino() == meta.ino()
                && linux_dev_major_minor(obj_meta.dev()) == target_dev
            {
                return true;
            }
        }
    }
    if !trimmed.is_empty() {
        let base = match trimmed.iter().rposition(|&b| b == b'/') {
            Some(pos) => &trimmed[pos + 1..],
            None => trimmed,
        };
        if base == needle {
            return true;
        }
    }
    standalone_object_soname_matches(obj, needle)
}

#[cfg(feature = "standalone")]
pub(crate) fn standalone_phdr_has_soname(name: &str) -> bool {
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return false;
    }
    let needle = name.as_bytes();
    let self_addr = standalone_phdr_has_soname as *const () as usize;
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let objects = standalone_phdr_objects();
    let found = objects.iter().any(|obj| {
        !standalone_is_host_runtime_object(obj, self_addr)
            && standalone_object_matches_soname_or_basename(obj, needle)
    });
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    found
}

#[cfg(feature = "standalone")]
fn standalone_object_has_non_base_verdef(
    obj: &StandalonePhdrObject,
    info: &StandaloneDynSymInfo,
) -> Option<bool> {
    const VER_FLG_BASE: u16 = 1;
    let Some(mut cur) = info.dt_verdef else {
        return Some(false);
    };
    if info.dt_verdefnum == 0 {
        return Some(false);
    }
    let count = info.dt_verdefnum.min(4096);
    let mut vd_buf = [0u8; 20];
    for _ in 0..count {
        standalone_read_object_bytes(obj, cur, &mut vd_buf)?;
        let vd_version = u16::from_le_bytes([vd_buf[0], vd_buf[1]]);
        let vd_flags = u16::from_le_bytes([vd_buf[2], vd_buf[3]]);
        let vd_cnt = u16::from_le_bytes([vd_buf[6], vd_buf[7]]);
        let vd_next = u32::from_le_bytes([vd_buf[16], vd_buf[17], vd_buf[18], vd_buf[19]]) as usize;
        if vd_version == 1 && vd_cnt > 0 && (vd_flags & VER_FLG_BASE == 0) {
            return Some(true);
        }
        if vd_next == 0 {
            break;
        }
        cur = cur.checked_add(vd_next)?;
    }
    Some(false)
}

/// Check whether a startup-mapped non-host-runtime DSO matches `library` and
/// defines every required non-weak version in its ELF `DT_VERDEF` table.
/// Returns `None` when no startup object matches `library`.
#[cfg(feature = "standalone")]
pub(crate) fn standalone_phdr_satisfies_verneed(
    library: &str,
    required_versions: &[&str],
) -> Option<bool> {
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return None;
    }
    let needle = library.as_bytes();
    let self_addr = standalone_phdr_satisfies_verneed as *const () as usize;
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let objects = standalone_phdr_objects();
    let mut matched_obj = None;
    for obj in &objects {
        if standalone_is_host_runtime_object(obj, self_addr) {
            continue;
        }
        if standalone_object_matches_soname_or_basename(obj, needle) {
            matched_obj = Some(obj);
            break;
        }
    }
    let result = matched_obj.map(|obj| {
        if required_versions.is_empty() {
            return true;
        }
        let Some(info) = standalone_object_dynsym_info(obj) else {
            return false;
        };
        // Per GNU ELF versioning (matching `dlfcn_versions::Table::satisfies`),
        // an unversioned provider (no `DT_VERDEF`, `VERDEFNUM == 0`, or only a
        // `VER_FLG_BASE` SONAME node) satisfies version requirements. An
        // unreadable/corrupt `DT_VERDEF` table fails closed.
        match standalone_object_has_non_base_verdef(obj, &info) {
            None => return false,
            Some(false) => return true,
            Some(true) => {}
        }
        required_versions
            .iter()
            .all(|ver| standalone_object_verdef_matches(obj, &info, None, ver.as_bytes()))
    });
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    result
}

fn object_dynamic_addr(obj: &StandalonePhdrObject) -> usize {
    obj.phdrs
        .iter()
        .find(|p| p.p_type == libc::PT_DYNAMIC)
        .and_then(|p| obj.base.checked_add(p.p_vaddr as usize))
        .unwrap_or(0)
}

fn standalone_load_order(objects: &[StandalonePhdrObject], self_idx: Option<usize>) -> Vec<usize> {
    // Under `ld-frankenlibc`, `standalone_phdr_objects()` already reads
    // `startup_map_v1` in exact ELF load order (main, BFS `DT_NEEDED`, vDSO,
    // interpreter), so no `r_debug` or `DT_NEEDED` walk is needed.
    #[cfg(all(
        feature = "standalone",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if !unsafe { crate::glibc_internal_abi::owned_startup_map_head() }.is_null() {
        return (0..objects.len()).collect();
    }

    fn push_idx(idx: usize, placed: &mut [bool], load_order: &mut Vec<usize>) {
        if idx < placed.len() && !placed[idx] {
            placed[idx] = true;
            load_order.push(idx);
        }
    }

    let mut load_order: Vec<usize> = Vec::with_capacity(objects.len());
    let mut placed = vec![false; objects.len()];

    // 1. Primary source of truth: the dynamic linker's `DT_DEBUG -> r_debug.r_map`
    //    `l_next` chain, which records exact ELF load order regardless of 2 MiB
    //    segment alignment holes or `ADDR_COMPAT_LAYOUT` (bottom-up mmap).
    let main_idx = objects.iter().position(|obj| obj.name == [0]);
    if let Some(midx) = main_idx
        && let Some(main_info) = standalone_object_dynsym_info(&objects[midx])
        && let Some(r_debug_addr) = main_info.dt_debug
    {
        let mut r_debug_buf = [0u8; 16];
        // SAFETY: `copy_user_bytes_raw` reads safely without constructing a Rust reference.
        if unsafe {
            crate::io_abi::iov_snapshot::copy_user_bytes_raw(
                r_debug_addr as *const u8,
                r_debug_buf.as_mut_ptr(),
                r_debug_buf.len(),
            )
        }
        .is_ok()
        {
            let r_version = i32::from_le_bytes(r_debug_buf[0..4].try_into().unwrap_or([0; 4]));
            let mut cur = usize::from_le_bytes(r_debug_buf[8..16].try_into().unwrap_or([0; 8]));
            if r_version >= 1 && cur != 0 {
                let obj_dynamics: Vec<usize> = objects.iter().map(object_dynamic_addr).collect();
                let mut seen_nodes: Vec<usize> = Vec::new();
                let max_nodes = objects.len().saturating_add(64);
                let mut node_buf = [0u8; 32];
                for _ in 0..max_nodes {
                    if cur == 0 || seen_nodes.contains(&cur) {
                        break;
                    }
                    seen_nodes.push(cur);
                    if unsafe {
                        crate::io_abi::iov_snapshot::copy_user_bytes_raw(
                            cur as *const u8,
                            node_buf.as_mut_ptr(),
                            node_buf.len(),
                        )
                    }
                    .is_err()
                    {
                        break;
                    }
                    let l_addr = usize::from_le_bytes(node_buf[0..8].try_into().unwrap_or([0; 8]));
                    let l_ld = usize::from_le_bytes(node_buf[16..24].try_into().unwrap_or([0; 8]));
                    let l_next =
                        usize::from_le_bytes(node_buf[24..32].try_into().unwrap_or([0; 8]));
                    let matched = if l_ld != 0 {
                        objects
                            .iter()
                            .enumerate()
                            .position(|(i, obj)| obj.base == l_addr && obj_dynamics[i] == l_ld)
                    } else {
                        objects
                            .iter()
                            .enumerate()
                            .position(|(_, obj)| obj.base == l_addr)
                    };
                    if let Some(idx) = matched {
                        push_idx(idx, &mut placed, &mut load_order);
                    }
                    cur = l_next;
                }
            }
        }
    }

    // 2. Fallback when `DT_DEBUG` is absent or incomplete (e.g. static PIE):
    //    breadth-first traversal of `DT_NEEDED` starting from the main executable.
    if load_order.is_empty()
        && let Some(midx) = main_idx
    {
        let mut queue = std::collections::VecDeque::new();
        push_idx(midx, &mut placed, &mut load_order);
        queue.push_back(midx);
        while let Some(idx) = queue.pop_front() {
            let Some(info) = standalone_object_dynsym_info(&objects[idx]) else {
                continue;
            };
            for &needed_off in &info.dt_needed {
                let Some(needed) = standalone_read_strtab_cstr(&objects[idx], &info, needed_off)
                else {
                    continue;
                };
                if let Some(dep_idx) = objects.iter().enumerate().position(|(i, cand)| {
                    !placed[i]
                        && cand.name != [0]
                        && standalone_object_matches_soname_or_basename(cand, &needed)
                }) {
                    push_idx(dep_idx, &mut placed, &mut load_order);
                    queue.push_back(dep_idx);
                }
            }
        }
    }

    // 3. Append any remaining unvisited startup objects (preloaded DSOs not
    //    reached by BFS, `self_idx`, and vDSO).
    let vdso_idx = objects
        .iter()
        .position(|obj| obj.name == b"linux-vdso.so.1\0");
    if let Some(midx) = main_idx {
        push_idx(midx, &mut placed, &mut load_order);
    }
    for idx in (0..objects.len()).rev() {
        if !placed[idx] && Some(idx) != vdso_idx && Some(idx) != self_idx {
            push_idx(idx, &mut placed, &mut load_order);
        }
    }
    if let Some(sidx) = self_idx {
        push_idx(sidx, &mut placed, &mut load_order);
    }
    if let Some(vidx) = vdso_idx {
        push_idx(vidx, &mut placed, &mut load_order);
    }
    load_order
}

fn startup_needed_closure_mask(objects: &[StandalonePhdrObject]) -> Vec<bool> {
    let mut allowed = vec![false; objects.len()];
    let Some(main_idx) = objects.iter().position(|obj| obj.name == [0]) else {
        return allowed;
    };
    let mut queue = std::collections::VecDeque::new();
    allowed[main_idx] = true;
    queue.push_back(main_idx);
    while let Some(idx) = queue.pop_front() {
        let Some(info) = standalone_object_dynsym_info(&objects[idx]) else {
            continue;
        };
        for &needed_off in &info.dt_needed {
            let Some(needed) = standalone_read_strtab_cstr(&objects[idx], &info, needed_off) else {
                continue;
            };
            if let Some(dep_idx) = objects.iter().enumerate().position(|(i, cand)| {
                !allowed[i]
                    && cand.name != [0]
                    && standalone_object_matches_soname_or_basename(cand, &needed)
            }) {
                allowed[dep_idx] = true;
                queue.push_back(dep_idx);
            }
        }
    }
    allowed
}

struct CachedStartupObject {
    obj_idx: usize,
    is_self_main: bool,
    is_self_dso: bool,
    info: StandaloneDynSymInfo,
    gnu_hash: Option<CachedGnuHash>,
}

/// Reusable per-load snapshot of non-libc startup global-scope objects so
/// multi-relocation `dlopen` preparation scans `/proc/self/maps`, `PT_DYNAMIC`,
/// and `.gnu.hash` bloom/bucket tables ONCE instead of once per symbol.
pub(crate) struct StartupProcessSnapshot {
    objects: Vec<StandalonePhdrObject>,
    eligible: Vec<CachedStartupObject>,
}

pub(crate) fn snapshot_startup_process_objects() -> Option<StartupProcessSnapshot> {
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return None;
    }
    let self_addr = snapshot_startup_process_objects as *const () as usize;
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let at_base = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_BASE) } as usize;
    let objects = standalone_phdr_objects();
    let self_idx = objects
        .iter()
        .position(|obj| standalone_object_contains_range(obj, self_addr, 1));
    let load_order = standalone_load_order(&objects, self_idx);
    let owned_startup_active = {
        #[cfg(all(
            feature = "standalone",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        {
            !unsafe { crate::glibc_internal_abi::owned_startup_map_head() }.is_null()
        }
        #[cfg(not(all(
            feature = "standalone",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )))]
        {
            false
        }
    };
    let fallback_startup_mask = if !owned_startup_active
        && STARTUP_GLOBAL_MAPS
            .state
            .load(std::sync::atomic::Ordering::Acquire)
            != STARTUP_GLOBAL_READY
    {
        Some(startup_needed_closure_mask(&objects))
    } else {
        None
    };

    let mut eligible = Vec::with_capacity(load_order.len());
    for &idx in &load_order {
        let obj = &objects[idx];
        let is_self = Some(idx) == self_idx;
        let is_self_dso = is_self && obj.name != [0];
        if is_self_dso && !owned_startup_active {
            // When deployed as a separate `.so` without `ld-frankenlibc`, never
            // search our own `.dynsym` here. Under `ld-frankenlibc`
            // (`owned_startup_active`), retain `self` with `is_self_dso = true`
            // so `lookup_startup_tls_symbol` can resolve FrankenLibC's own
            // `STT_TLS` exports (`errno`, `__h_errno`, `__resp`, etc.) while
            // non-TLS lookup still skips `is_self_dso`.
            continue;
        }
        // Never allow the ELF `PT_INTERP` dynamic linker (e.g. `ld-frankenlibc`
        // or host `ld-linux`) to interpose user or libc symbols.
        if at_base != 0 && standalone_object_contains_range(obj, at_base, 1) {
            continue;
        }
        if !owned_startup_active && obj.name != [0] {
            // Exclude post-startup host `dlopen(..., RTLD_LOCAL)` DSOs from
            // global relocation scope: only objects present in the `.init_array`
            // startup `r_debug.r_map` snapshot (or `main`'s `DT_NEEDED` closure
            // in tests) belong to the startup global scope.
            let in_startup_global =
                match startup_global_map_contains(obj.base, object_dynamic_addr(obj)) {
                    Some(present) => present,
                    None => fallback_startup_mask
                        .as_ref()
                        .is_some_and(|mask| mask.get(idx).copied().unwrap_or(false)),
                };
            if !in_startup_global {
                continue;
            }
        }
        let Some(info) = standalone_object_dynsym_info(obj) else {
            continue;
        };
        if standalone_is_host_runtime_object_with_info(obj, self_addr, Some(&info)) {
            continue;
        }
        let gnu_hash = info
            .dt_gnu_hash
            .and_then(|addr| CachedGnuHash::parse(obj, addr));
        eligible.push(CachedStartupObject {
            obj_idx: idx,
            is_self_main: is_self && !is_self_dso,
            is_self_dso,
            info,
            gnu_hash,
        });
    }

    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    Some(StartupProcessSnapshot { objects, eligible })
}

impl StartupProcessSnapshot {
    pub(crate) fn lookup_non_libc_symbol_versioned_with_size(
        &self,
        symbol: &[u8],
        version: Option<&[u8]>,
        relocation_hidden: Option<bool>,
        data_only: bool,
        resolve_ifunc: bool,
    ) -> StandaloneSymLookup {
        let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
        let mut result = StandaloneSymLookup::Miss;
        for entry in &self.eligible {
            if entry.is_self_dso {
                continue;
            }
            if entry.is_self_main
                && let Ok(name) = std::str::from_utf8(symbol)
            {
                let ver = version.and_then(|v| std::str::from_utf8(v).ok());
                if matches!(name, "dlopen" | "dlsym" | "dlvsym")
                    || native::runtime_export(name, ver).is_some()
                {
                    continue;
                }
            }
            let obj = &self.objects[entry.obj_idx];
            match standalone_object_lookup_symbol_with_info(
                obj,
                &entry.info,
                entry.gnu_hash.as_ref(),
                symbol,
                version,
                relocation_hidden,
                data_only,
                resolve_ifunc,
            ) {
                StandaloneSymLookup::Miss => {}
                found => {
                    result = found;
                    break;
                }
            }
        }
        unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
        result
    }

    /// Probe startup objects in exact ELF load order for a `STT_TLS` symbol
    /// using the pre-cached bloom/bucket tables.
    ///
    /// - Under `ld-frankenlibc` (`startup_map_v1` installed), binds any startup
    ///   DSO's static TLS (`module_id` in `1..=64`).
    /// - Under `LD_PRELOAD=standalone`, binds `main` (`module_id == 1`) and
    ///   fails closed (`TlsUnavailable`) on any non-main startup DSO exporting
    ///   a matching `STT_TLS` symbol instead of silently skipping to a later DSO
    ///   or touching foreign host DTV state.
    #[cfg(all(
        feature = "standalone",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    pub(crate) fn lookup_startup_tls_symbol(
        &self,
        symbol: &[u8],
        version: Option<&[u8]>,
        relocation_hidden: Option<bool>,
    ) -> MainTlsLookup {
        if symbol.is_empty() || symbol.len() > 4096 {
            return MainTlsLookup::NotFound;
        }
        let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
        let mut result = MainTlsLookup::NotFound;
        for entry in &self.eligible {
            if entry.is_self_main
                && let Ok(name) = std::str::from_utf8(symbol)
            {
                let ver = version.and_then(|v| std::str::from_utf8(v).ok());
                if matches!(name, "dlopen" | "dlsym" | "dlvsym")
                    || native::runtime_export(name, ver).is_some()
                {
                    continue;
                }
            }
            let obj = &self.objects[entry.obj_idx];
            if obj.name == b"linux-vdso.so.1\0" {
                continue;
            }
            match lookup_standalone_object_tls_with_info(
                obj,
                &entry.info,
                entry.gnu_hash.as_ref(),
                symbol,
                version,
                relocation_hidden,
            ) {
                MainTlsLookup::NotFound => {}
                other => {
                    result = other;
                    break;
                }
            }
        }
        unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
        result
    }
}

/// Result of probing the main executable (`module == 1`) for a `STT_TLS` symbol
/// in standalone mode.
#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MainTlsLookup {
    /// A startup object (`module_id` in `1..=MAX_STATIC_TLS_MODULES`) exports a
    /// valid `STT_TLS` symbol at `offset` within `limit`.
    Found {
        module_id: usize,
        offset: u64,
        limit: u64,
    },
    /// A startup object exports a matching `STT_TLS` symbol, but its runtime
    /// static TLS block is not currently materializable. Both TLS relocations
    /// and ELF global-scope symbol lookups MUST fail closed rather than falling
    /// through to preempted later DSOs.
    TlsUnavailable,
    /// A startup object exports a matching symbol that is NOT a valid `STT_TLS`
    /// definition (e.g. an ordinary object/function or out-of-range TLS symbol).
    /// Callers performing TLS relocation MUST fail closed instead of silently
    /// skipping that object to a later DSO.
    NonTlsConflict,
    /// No startup object exports a matching symbol of this name/version.
    NotFound,
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MainSymKind {
    Tls(u64),
    NonTlsOrInvalid,
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MainSymMatch {
    Exact(MainSymKind),
    Fallback(MainSymKind),
    Reject,
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn standalone_object_classify_symbol_at(
    obj: &StandalonePhdrObject,
    info: &StandaloneDynSymInfo,
    sym_idx: usize,
    target_name: &[u8],
    target_version: Option<&[u8]>,
    relocation_hidden: Option<bool>,
    tls_memsz: u64,
) -> MainSymMatch {
    const STT_TLS: u8 = 6;
    const SHN_COMMON: u16 = 0xfff2;
    let Some(s_addr) = sym_idx
        .checked_mul(24)
        .and_then(|off| info.symtab.checked_add(off))
    else {
        return MainSymMatch::Reject;
    };
    let mut sym_buf = [0u8; 24];
    if standalone_read_object_bytes(obj, s_addr, &mut sym_buf).is_none() {
        return MainSymMatch::Reject;
    }
    let st_name = u32::from_le_bytes(sym_buf[0..4].try_into().unwrap()) as usize;
    let st_info = sym_buf[4];
    let st_other = sym_buf[5];
    let st_shndx = u16::from_le_bytes(sym_buf[6..8].try_into().unwrap());
    let st_value = u64::from_le_bytes(sym_buf[8..16].try_into().unwrap());
    let st_size = u64::from_le_bytes(sym_buf[16..24].try_into().unwrap());

    let bind = st_info >> 4;
    let sym_type = st_info & 0x0f;
    if st_shndx == 0
        || st_shndx == SHN_COMMON
        || bind == 0
        || matches!(st_other & 3, 1 | 2)
        || st_name == 0
        || st_name
            .checked_add(target_name.len())
            .is_none_or(|end| end >= info.strsz)
    {
        return MainSymMatch::Reject;
    }

    if !standalone_strtab_matches(obj, info, st_name, target_name) {
        return MainSymMatch::Reject;
    }

    // Match `dlfcn_versions::Table::lookup` version precedence exactly.
    let is_exact = if let Some(versym_addr) = info.dt_versym {
        let Some(vs_addr) = sym_idx
            .checked_mul(2)
            .and_then(|off| versym_addr.checked_add(off))
        else {
            return MainSymMatch::Reject;
        };
        let mut vs_buf = [0u8; 2];
        if standalone_read_object_bytes(obj, vs_addr, &mut vs_buf).is_none() {
            return MainSymMatch::Reject;
        }
        let raw = u16::from_le_bytes(vs_buf);
        let hidden = (raw & 0x8000) != 0;
        let ver_idx = raw & 0x7fff;
        if ver_idx == 0 {
            return MainSymMatch::Reject;
        }
        match target_version {
            Some(req_ver) => {
                if ver_idx > 1
                    && standalone_object_verdef_matches(obj, info, Some(ver_idx), req_ver)
                {
                    true
                } else if relocation_hidden == Some(false) && ver_idx == 1 && !hidden {
                    false
                } else {
                    return MainSymMatch::Reject;
                }
            }
            None => {
                let compat = relocation_hidden.is_some() && ver_idx == 2;
                if compat || (ver_idx == 1 && !hidden) {
                    true
                } else if hidden {
                    return MainSymMatch::Reject;
                } else {
                    false
                }
            }
        }
    } else {
        // Unversioned provider: matches both unversioned and versioned lookups
        // (including public `dlvsym`), matching `dlfcn_versions.rs:379-381`.
        true
    };

    let kind = if sym_type == STT_TLS {
        if st_shndx < 0xff00
            && tls_memsz > 0
            && st_value
                .checked_add(st_size)
                .is_some_and(|end| end <= tls_memsz)
        {
            MainSymKind::Tls(st_value)
        } else {
            MainSymKind::NonTlsOrInvalid
        }
    } else {
        MainSymKind::NonTlsOrInvalid
    };

    if is_exact {
        MainSymMatch::Exact(kind)
    } else {
        MainSymMatch::Fallback(kind)
    }
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[allow(clippy::too_many_arguments)]
fn standalone_object_lookup_main_gnu_chain(
    obj: &StandalonePhdrObject,
    info: &StandaloneDynSymInfo,
    symoffset: usize,
    chains_addr: usize,
    h: u32,
    mut idx: usize,
    target_name: &[u8],
    target_version: Option<&[u8]>,
    relocation_hidden: Option<bool>,
    tls_memsz: u64,
) -> Option<MainSymKind> {
    let mut fallback = None;
    let mut ambiguous = false;
    let mut word = [0u8; 4];
    let mut steps = 0usize;
    while idx < STANDALONE_MAX_DYNSYMS && steps < 4096 {
        let Some(c_addr) = (idx - symoffset)
            .checked_mul(4)
            .and_then(|off| chains_addr.checked_add(off))
        else {
            break;
        };
        if standalone_read_object_bytes(obj, c_addr, &mut word).is_none() {
            break;
        }
        let chain_val = u32::from_le_bytes(word);
        if (chain_val | 1) == (h | 1) {
            match standalone_object_classify_symbol_at(
                obj,
                info,
                idx,
                target_name,
                target_version,
                relocation_hidden,
                tls_memsz,
            ) {
                MainSymMatch::Exact(kind) => return Some(kind),
                MainSymMatch::Fallback(kind) => {
                    ambiguous |= fallback.is_some();
                    fallback = Some(kind);
                }
                MainSymMatch::Reject => {}
            }
        }
        if chain_val & 1 != 0 {
            break;
        }
        idx += 1;
        steps += 1;
    }
    if ambiguous { None } else { fallback }
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn standalone_object_lookup_main_sym_versioned(
    obj: &StandalonePhdrObject,
    info: &StandaloneDynSymInfo,
    cached_gnu_hash: Option<&CachedGnuHash>,
    target_name: &[u8],
    target_version: Option<&[u8]>,
    relocation_hidden: Option<bool>,
    tls_memsz: u64,
) -> Option<MainSymKind> {
    if target_name.is_empty() || target_name.len() > 4096 {
        return None;
    }

    if let Some(gnu_hash) = cached_gnu_hash {
        let h = standalone_gnu_hash(target_name);
        let idx = gnu_hash.bucket_start(h)?;
        return standalone_object_lookup_main_gnu_chain(
            obj,
            info,
            gnu_hash.symoffset,
            gnu_hash.chains_addr,
            h,
            idx,
            target_name,
            target_version,
            relocation_hidden,
            tls_memsz,
        );
    }

    if let Some(gnu_hash_addr) = info.dt_gnu_hash {
        let mut hdr = [0u8; 16];
        if standalone_read_object_bytes(obj, gnu_hash_addr, &mut hdr).is_some() {
            let nbuckets = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
            let symoffset = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
            let bloom_size = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
            let bloom_shift = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
            if nbuckets > 0
                && nbuckets <= STANDALONE_MAX_DYNSYMS
                && let Some(bloom_addr) = gnu_hash_addr.checked_add(16)
                && let Some(buckets_addr) = bloom_size
                    .checked_mul(8)
                    .and_then(|b| bloom_addr.checked_add(b))
                && let Some(chains_addr) = nbuckets
                    .checked_mul(4)
                    .and_then(|n| buckets_addr.checked_add(n))
            {
                let h = standalone_gnu_hash(target_name);
                if bloom_size > 0 {
                    let h64 = u64::from(h);
                    let word_idx = ((h64 / 64) as usize) % bloom_size;
                    let mut bword = [0u8; 8];
                    if let Some(word_addr) = word_idx
                        .checked_mul(8)
                        .and_then(|off| bloom_addr.checked_add(off))
                        && standalone_read_object_bytes(obj, word_addr, &mut bword).is_some()
                    {
                        let word = u64::from_le_bytes(bword);
                        let mask =
                            (1u64 << (h64 & 63)) | (1u64 << ((h64 >> (bloom_shift & 63)) & 63));
                        if (word & mask) != mask {
                            return None;
                        }
                    }
                }
                let bucket_idx = (h as usize) % nbuckets;
                let mut word = [0u8; 4];
                if let Some(bucket_addr) = buckets_addr.checked_add(bucket_idx * 4)
                    && standalone_read_object_bytes(obj, bucket_addr, &mut word).is_some()
                {
                    let idx = u32::from_le_bytes(word) as usize;
                    if idx == 0 || idx < symoffset {
                        return None;
                    }
                    return standalone_object_lookup_main_gnu_chain(
                        obj,
                        info,
                        symoffset,
                        chains_addr,
                        h,
                        idx,
                        target_name,
                        target_version,
                        relocation_hidden,
                        tls_memsz,
                    );
                }
            }
        }
    }

    if let Some(hash_addr) = info.dt_hash {
        let mut hdr = [0u8; 8];
        if standalone_read_object_bytes(obj, hash_addr, &mut hdr).is_some() {
            let nbucket = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
            let nchain = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
            if nbucket > 0
                && nchain > 0
                && nbucket <= STANDALONE_MAX_DYNSYMS
                && nchain <= STANDALONE_MAX_DYNSYMS
                && let Some(buckets_addr) = hash_addr.checked_add(8)
                && let Some(chains_addr) = nbucket
                    .checked_mul(4)
                    .and_then(|n| buckets_addr.checked_add(n))
            {
                let h = standalone_sysv_hash(target_name);
                let bucket_idx = (h as usize) % nbucket;
                let mut word = [0u8; 4];
                if let Some(bucket_addr) = buckets_addr.checked_add(bucket_idx * 4)
                    && standalone_read_object_bytes(obj, bucket_addr, &mut word).is_some()
                {
                    let mut idx = u32::from_le_bytes(word) as usize;
                    let mut fallback = None;
                    let mut ambiguous = false;
                    let mut steps = 0usize;
                    while idx != 0 && idx < nchain && steps < 4096 {
                        match standalone_object_classify_symbol_at(
                            obj,
                            info,
                            idx,
                            target_name,
                            target_version,
                            relocation_hidden,
                            tls_memsz,
                        ) {
                            MainSymMatch::Exact(kind) => return Some(kind),
                            MainSymMatch::Fallback(kind) => {
                                ambiguous |= fallback.is_some();
                                fallback = Some(kind);
                            }
                            MainSymMatch::Reject => {}
                        }
                        let Some(c_addr) = idx
                            .checked_mul(4)
                            .and_then(|off| chains_addr.checked_add(off))
                        else {
                            break;
                        };
                        if standalone_read_object_bytes(obj, c_addr, &mut word).is_none() {
                            break;
                        }
                        idx = u32::from_le_bytes(word) as usize;
                        steps += 1;
                    }
                    return if ambiguous { None } else { fallback };
                }
            }
        }
    }

    None
}

/// Probe `obj` for a `STT_TLS` symbol FIRST, then materialize its static TLS
/// block via `ld-frankenlibc`'s `startup_map_v1` (or module 1's ABI-fixed
/// static TLS block for `main` under `LD_PRELOAD=standalone`). Any matching
/// `STT_TLS` symbol whose static TLS block cannot be materialized returns
/// `MainTlsLookup::TlsUnavailable` so callers ALWAYS fail closed rather than
/// falling through to later DSOs or touching a foreign host DTV.
#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn lookup_standalone_object_tls_with_info(
    obj: &StandalonePhdrObject,
    info: &StandaloneDynSymInfo,
    cached_gnu_hash: Option<&CachedGnuHash>,
    symbol: &[u8],
    version: Option<&[u8]>,
    relocation_hidden: Option<bool>,
) -> MainTlsLookup {
    let tls_memsz = obj
        .phdrs
        .iter()
        .find(|p| p.p_type == libc::PT_TLS && p.p_memsz > 0)
        .map_or(0, |p| p.p_memsz);
    match standalone_object_lookup_main_sym_versioned(
        obj,
        info,
        cached_gnu_hash,
        symbol,
        version,
        relocation_hidden,
        tls_memsz,
    ) {
        Some(MainSymKind::Tls(offset)) => {
            let dynamic = object_dynamic_addr(obj);
            if let Some((modid, data)) = owned_startup_map_tls_info(obj.base, dynamic) {
                if modid != 0
                    && modid <= frankenlibc_core::pthread::thread::MAX_STATIC_TLS_MODULES
                    && !data.is_null()
                {
                    return MainTlsLookup::Found {
                        module_id: modid,
                        offset,
                        limit: tls_memsz,
                    };
                }
                return MainTlsLookup::TlsUnavailable;
            }
            if obj.name == [0] {
                let ready = native::standalone_main_tls_block()
                    .is_some_and(|(_, cached_limit)| cached_limit as u64 == tls_memsz);
                if ready {
                    return MainTlsLookup::Found {
                        module_id: 1,
                        offset,
                        limit: tls_memsz,
                    };
                }
            }
            MainTlsLookup::TlsUnavailable
        }
        Some(MainSymKind::NonTlsOrInvalid) => MainTlsLookup::NonTlsConflict,
        None => MainTlsLookup::NotFound,
    }
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn lookup_standalone_object_tls_via_startup_map(
    obj: &StandalonePhdrObject,
    symbol: &[u8],
    version: Option<&[u8]>,
) -> MainTlsLookup {
    let Some(info) = standalone_object_dynsym_info(obj) else {
        return MainTlsLookup::NotFound;
    };
    lookup_standalone_object_tls_with_info(obj, &info, None, symbol, version, None)
}

/// Outer `None` is a scope miss. `Some(None)` means an earlier startup object
/// (e.g. `main` or a startup DSO's `STT_TLS` symbol) preempted the symbol but
/// failed to materialize; callers MUST fail closed rather than falling through
/// to later DSOs or libc runtime exports.
#[cfg(feature = "standalone")]
pub(crate) fn standalone_process_lookup_non_libc_symbol_versioned(
    symbol: &[u8],
    version: Option<&[u8]>,
) -> Option<Option<*mut c_void>> {
    let snapshot = snapshot_startup_process_objects()?;
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let mut found: Option<Option<*mut c_void>> = None;
    for entry in &snapshot.eligible {
        if entry.is_self_dso {
            continue;
        }
        if entry.is_self_main
            && let Ok(name) = std::str::from_utf8(symbol)
        {
            let ver = version.and_then(|v| std::str::from_utf8(v).ok());
            if matches!(name, "dlopen" | "dlsym" | "dlvsym")
                || native::runtime_export(name, ver).is_some()
            {
                continue;
            }
        }
        let obj = &snapshot.objects[entry.obj_idx];
        match standalone_object_lookup_symbol_with_info(
            obj,
            &entry.info,
            entry.gnu_hash.as_ref(),
            symbol,
            version,
            None,
            false,
            true,
        ) {
            StandaloneSymLookup::Hit(ptr, _, _) => {
                found = Some(Some(ptr));
                break;
            }
            StandaloneSymLookup::TlsConflict => {
                // Resolve `STT_TLS` at this startup object's exact ELF
                // load-order slot (and fail closed if unmaterializable).
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                match lookup_standalone_object_tls_with_info(
                    obj,
                    &entry.info,
                    entry.gnu_hash.as_ref(),
                    symbol,
                    version,
                    None,
                ) {
                    MainTlsLookup::Found {
                        module_id, offset, ..
                    } => {
                        let addr = native::tls_address(module_id, offset as usize);
                        found = Some((!addr.is_null()).then_some(addr));
                    }
                    MainTlsLookup::TlsUnavailable
                    | MainTlsLookup::NonTlsConflict
                    | MainTlsLookup::NotFound => {
                        found = Some(None);
                    }
                }
                #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                {
                    found = Some(None);
                }
                break;
            }
            StandaloneSymLookup::Miss => {}
        }
    }
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    found
}

#[cfg(feature = "standalone")]
pub(crate) fn resolve_standalone_builtin_only(
    symbol: &[u8],
    version: Option<&[u8]>,
) -> Option<Option<*mut c_void>> {
    let name = std::str::from_utf8(symbol).ok()?;
    let version_name = version.map(std::str::from_utf8).transpose().ok()?;
    // Keep public `dlsym`/`dlvsym` on `RTLD_NEXT` and FrankenLibC's own
    // `link_map` aligned on the exported introspection wrappers (`dlinfo`/
    // `dladdr1`), matching `resolve_standalone_export`.
    if matches!(name, "dlinfo" | "dladdr1") {
        let supported = native::info_resolver_address(name, version_name).is_some();
        return Some(supported.then(|| {
            if name == "dlinfo" {
                crate::glibc_internal_abi::dlinfo as *const () as usize as *mut c_void
            } else {
                crate::glibc_internal_abi::dladdr1 as *const () as usize as *mut c_void
            }
        }));
    }
    if let Some(address) = native::runtime_export(name, version_name) {
        return Some(address.map(|address| address as *mut c_void));
    }
    if version.is_some_and(|version| !version_supported(version)) {
        return None;
    }
    let address = resolve_exported_symbol(symbol);
    (!address.is_null()).then_some(Some(address))
}

#[cfg(feature = "standalone")]
fn standalone_resolve_rtld_next(
    caller: usize,
    symbol: &[u8],
    version: Option<&[u8]>,
) -> Option<*mut c_void> {
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return None;
    }
    let call_pc = caller.checked_sub(1)?;
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let at_base = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_BASE) } as usize;
    let objects = standalone_phdr_objects();
    let self_addr = standalone_resolve_rtld_next as *const () as usize;
    let self_idx = objects
        .iter()
        .position(|obj| standalone_object_contains_range(obj, self_addr, 1));
    let caller_idx = objects
        .iter()
        .position(|obj| standalone_object_contains_range(obj, call_pc, 1));

    let mut found: Option<Option<*mut c_void>> = None;
    if let Some(caller_raw_idx) = caller_idx {
        let load_order = standalone_load_order(&objects, self_idx);
        if let Some(pos) = load_order.iter().position(|&idx| idx == caller_raw_idx) {
            for &idx in &load_order[pos + 1..] {
                let obj = &objects[idx];
                if Some(idx) == self_idx {
                    if let Some(builtin) = resolve_standalone_builtin_only(symbol, version) {
                        if let Some(address) = builtin {
                            found = Some(Some(address));
                            break;
                        }
                        // Known FrankenLibC symbol with an unsupported version: do
                        // not resurrect it from our raw `.dynsym`.
                        continue;
                    }
                    if version.is_none_or(|v| !v.starts_with(b"GLIBC_"))
                        && let StandaloneSymLookup::Hit(ptr, _, _) =
                            standalone_object_lookup_symbol_versioned(
                                obj, symbol, version, None, false, true,
                            )
                    {
                        found = Some(Some(ptr));
                        break;
                    }
                    continue;
                }
                if (at_base != 0 && standalone_object_contains_range(obj, at_base, 1))
                    || standalone_is_host_runtime_object(obj, self_addr)
                {
                    continue;
                }
                match standalone_object_lookup_symbol_versioned(
                    obj, symbol, version, None, false, true,
                ) {
                    StandaloneSymLookup::Hit(ptr, _, _) => {
                        found = Some(Some(ptr));
                        break;
                    }
                    StandaloneSymLookup::TlsConflict => {
                        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                        match lookup_standalone_object_tls_via_startup_map(obj, symbol, version) {
                            MainTlsLookup::Found {
                                module_id, offset, ..
                            } => {
                                let addr = native::tls_address(module_id, offset as usize);
                                found = Some((!addr.is_null()).then_some(addr));
                            }
                            MainTlsLookup::TlsUnavailable
                            | MainTlsLookup::NonTlsConflict
                            | MainTlsLookup::NotFound => {
                                found = Some(None);
                            }
                        }
                        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                        {
                            found = Some(None);
                        }
                        break;
                    }
                    StandaloneSymLookup::Miss => {}
                }
            }
        }
    }
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    if let Some(result) = found {
        return result;
    }
    // Only search global native `dlopen` DSOs when the caller belongs to a
    // startup object (preventing an `RTLD_GLOBAL` native plugin from
    // self-resolving via `RTLD_NEXT`).
    if caller_idx.is_some()
        && let Some(Some(address)) = native::resolve_program_default_symbol(symbol, version)
    {
        return Some(address);
    }
    None
}

#[cfg(feature = "standalone")]
fn standalone_program_data_symbol(symbol: &[u8]) -> Option<*mut c_void> {
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return None;
    }
    let self_addr = standalone_program_data_symbol as *const () as usize;
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let at_base = unsafe { crate::stdlib_abi::getauxval_preserving_errno(libc::AT_BASE) } as usize;
    let objects = standalone_phdr_objects();
    let self_idx = objects
        .iter()
        .position(|obj| standalone_object_contains_range(obj, self_addr, 1));
    let load_order = standalone_load_order(&objects, self_idx);
    let mut found = None;
    for idx in load_order {
        let obj = &objects[idx];
        if (at_base != 0 && standalone_object_contains_range(obj, at_base, 1))
            || standalone_is_host_runtime_object(obj, self_addr)
        {
            continue;
        }
        match standalone_object_lookup_symbol_versioned(obj, symbol, None, None, true, false) {
            StandaloneSymLookup::Hit(ptr, _, _) => {
                found = Some(ptr);
                break;
            }
            StandaloneSymLookup::TlsConflict => {
                break;
            }
            StandaloneSymLookup::Miss => {}
        }
    }
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    found
}

#[cfg(feature = "standalone")]
fn standalone_object_nearest_symbol(
    obj: &StandalonePhdrObject,
    target: usize,
) -> Option<(*const c_char, *mut c_void, *mut c_void)> {
    let info = standalone_object_dynsym_info(obj)?;
    let symtab = info.symtab;
    let strtab = info.strtab;
    let dt_strsz = info.strsz;

    let mut sym_count = 0usize;
    if let Some(hash_addr) = info.dt_hash {
        let mut hdr = [0u8; 8];
        if standalone_read_object_bytes(obj, hash_addr, &mut hdr).is_some() {
            sym_count = u32::from_le_bytes(hdr[4..8].try_into().ok()?) as usize;
        }
    }
    if sym_count == 0
        && let Some(gnu_hash_addr) = info.dt_gnu_hash
    {
        let mut hdr = [0u8; 16];
        if standalone_read_object_bytes(obj, gnu_hash_addr, &mut hdr).is_some() {
            let nbuckets = u32::from_le_bytes(hdr[0..4].try_into().ok()?) as usize;
            let symoffset = u32::from_le_bytes(hdr[4..8].try_into().ok()?) as usize;
            let bloom_size = u32::from_le_bytes(hdr[8..12].try_into().ok()?) as usize;
            let buckets_addr = gnu_hash_addr
                .checked_add(16)?
                .checked_add(bloom_size.checked_mul(8)?)?;
            let chains_addr = buckets_addr.checked_add(nbuckets.checked_mul(4)?)?;
            let mut max_sym = 0usize;
            let mut word = [0u8; 4];
            for b in 0..nbuckets.min(STANDALONE_MAX_DYNSYMS) {
                let b_addr = buckets_addr.checked_add(b * 4)?;
                if standalone_read_object_bytes(obj, b_addr, &mut word).is_none() {
                    break;
                }
                let sym_idx = u32::from_le_bytes(word) as usize;
                if sym_idx > max_sym {
                    max_sym = sym_idx;
                }
            }
            if max_sym == 0 || max_sym < symoffset {
                sym_count = symoffset;
            } else {
                let mut idx = max_sym;
                while idx < STANDALONE_MAX_DYNSYMS {
                    let c_addr = chains_addr.checked_add((idx - symoffset).checked_mul(4)?)?;
                    if standalone_read_object_bytes(obj, c_addr, &mut word).is_none() {
                        break;
                    }
                    let chain_val = u32::from_le_bytes(word);
                    idx += 1;
                    if chain_val & 1 != 0 {
                        break;
                    }
                }
                sym_count = idx;
            }
        }
    }
    sym_count = sym_count.min(STANDALONE_MAX_DYNSYMS);
    if sym_count == 0 {
        return None;
    }

    let mut best_addr = 0usize;
    let mut best_name_off = 0usize;
    let mut best_sym_addr = 0usize;
    let mut best_exact = false;
    let mut sym_buf = [0u8; 24];
    for idx in 1..sym_count {
        let s_addr = symtab.checked_add(idx * 24)?;
        if standalone_read_object_bytes(obj, s_addr, &mut sym_buf).is_none() {
            break;
        }
        let st_name = u32::from_le_bytes(sym_buf[0..4].try_into().ok()?) as usize;
        let st_info = sym_buf[4];
        let st_shndx = u16::from_le_bytes(sym_buf[6..8].try_into().ok()?);
        let st_value = u64::from_le_bytes(sym_buf[8..16].try_into().ok()?);
        let st_size = u64::from_le_bytes(sym_buf[16..24].try_into().ok()?);

        const SHN_ABS: u16 = 0xfff1;
        const SHN_COMMON: u16 = 0xfff2;
        const STT_SECTION: u8 = 3;
        const STT_FILE: u8 = 4;
        const STT_TLS: u8 = 6;
        let bind = st_info >> 4;
        let sym_type = st_info & 0x0f;
        if st_shndx == 0
            || st_shndx == SHN_COMMON
            || bind == 0
            || matches!(sym_type, STT_SECTION | STT_FILE | STT_TLS)
            || st_value == 0
            || st_name == 0
            || st_name >= dt_strsz
        {
            continue;
        }
        let Some(val_usize) = usize::try_from(st_value).ok() else {
            continue;
        };
        let Some(sym_addr) = (if st_shndx == SHN_ABS {
            standalone_object_contains_range(obj, val_usize, 1).then_some(val_usize)
        } else {
            obj.base.checked_add(val_usize)
        }) else {
            continue;
        };
        if sym_addr > target {
            continue;
        }
        let exact = st_size > 0
            && usize::try_from(st_size)
                .ok()
                .and_then(|sz| sym_addr.checked_add(sz))
                .is_some_and(|end| target < end);
        // Per glibc `elf/dl-addr.c`, a symbol with a non-zero `st_size` only
        // covers `[sym_addr, sym_addr + st_size)`; never let it claim unrelated
        // addresses past its end.
        if st_size > 0 && !exact {
            continue;
        }
        let better = if exact && !best_exact {
            true
        } else if !exact && best_exact {
            false
        } else {
            sym_addr > best_addr || (sym_addr == best_addr && best_name_off == 0)
        };
        if better {
            best_addr = sym_addr;
            best_name_off = st_name;
            best_sym_addr = s_addr;
            best_exact = exact;
            if sym_addr == target && exact {
                break;
            }
        }
    }

    if best_name_off == 0 {
        return None;
    }
    let name_addr = strtab.checked_add(best_name_off)?;
    let max_scan = (dt_strsz - best_name_off).min(65_536);
    let mut probe = [0u8; 512];
    let mut scanned = 0usize;
    let mut terminated = false;
    while scanned < max_scan {
        let chunk_len = (max_scan - scanned).min(probe.len());
        let slice = &mut probe[..chunk_len];
        standalone_read_object_bytes(obj, name_addr.checked_add(scanned)?, slice)?;
        if slice.contains(&0) {
            terminated = true;
            break;
        }
        scanned += chunk_len;
    }
    if !terminated {
        return None;
    }
    Some((
        name_addr as *const c_char,
        best_addr as *mut c_void,
        best_sym_addr as *mut c_void,
    ))
}

#[cfg(feature = "standalone")]
pub(crate) unsafe fn standalone_process_address_info_extra(
    addr: *const c_void,
    info: *mut libc::Dl_info,
    extra_info: *mut *mut c_void,
    flags: c_int,
) -> bool {
    const RTLD_DL_SYMENT: c_int = 1;
    const RTLD_DL_LINKMAP: c_int = 2;
    if crate::malloc_abi::signal_handler_context_now().unwrap_or(true) {
        return false;
    }
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let target = addr as usize;
    let objects = standalone_phdr_objects();
    let mut found = false;
    for obj in &objects {
        if !standalone_object_contains_range(obj, target, 1) {
            continue;
        }
        let fname_ptr = if obj.name == [0] {
            let mut exe_bytes = std::fs::read_link("/proc/self/exe")
                .map(|p| {
                    use std::os::unix::ffi::OsStrExt;
                    p.as_os_str().as_bytes().to_vec()
                })
                .unwrap_or_default();
            exe_bytes.push(0);
            intern_standalone_dladdr_name(&exe_bytes)
        } else {
            intern_standalone_dladdr_name(&obj.name)
        };
        let fbase = obj
            .phdrs
            .iter()
            .filter(|p| p.p_type == libc::PT_LOAD && p.p_memsz > 0)
            .filter_map(|p| {
                usize::try_from(p.p_vaddr)
                    .ok()
                    .and_then(|v| obj.base.checked_add(v))
            })
            .min()
            .unwrap_or(obj.base);
        let (sname, saddr, sym_entry) = standalone_object_nearest_symbol(obj, target).unwrap_or((
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ));
        // SAFETY: `info` was validated non-null by `dladdr` / `dladdr1`.
        unsafe {
            (*info).dli_fname = fname_ptr;
            (*info).dli_fbase = fbase as *mut c_void;
            (*info).dli_sname = sname;
            (*info).dli_saddr = saddr;
        }
        if !extra_info.is_null() {
            match flags {
                RTLD_DL_SYMENT => {
                    // SAFETY: caller passed a writable `const Elf64_Sym **` slot.
                    unsafe { *extra_info = sym_entry };
                }
                RTLD_DL_LINKMAP => {
                    let dynamic = obj
                        .phdrs
                        .iter()
                        .find(|p| p.p_type == libc::PT_DYNAMIC)
                        .and_then(|p| obj.base.checked_add(p.p_vaddr as usize))
                        .unwrap_or(0);
                    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                    let map = if let Some(owned) = owned_startup_map_ptr_for_key(obj.base, dynamic)
                    {
                        owned.cast_mut().cast::<c_void>()
                    } else {
                        standalone_refresh_link_map_chain(&objects);
                        let map_name = standalone_link_map_name_ptr(obj);
                        intern_standalone_link_map(obj.base, map_name, dynamic)
                    };
                    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
                    let map = {
                        standalone_refresh_link_map_chain(&objects);
                        let map_name = standalone_link_map_name_ptr(obj);
                        intern_standalone_link_map(obj.base, map_name, dynamic)
                    };
                    // SAFETY: caller passed a writable `struct link_map **` slot.
                    unsafe { *extra_info = map };
                }
                _ => {}
            }
        }
        found = true;
        break;
    }
    unsafe { crate::errno_abi::set_abi_errno(saved_errno) };
    found
}

#[cfg(feature = "standalone")]
unsafe fn standalone_process_address_info(addr: *const c_void, info: *mut libc::Dl_info) -> bool {
    unsafe { standalone_process_address_info_extra(addr, info, std::ptr::null_mut(), 0) }
}

/// `dladdr` — resolve address to shared object info.
///
/// Delegates to the host dynamic linker for correct DSO metadata.
/// Per glibc `dladdr(3)`, `dladdr` never modifies `dlerror()`.
#[allow(clippy::needless_return)]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dladdr(addr: *const c_void, info: *mut c_void) -> c_int {
    if addr.is_null() || info.is_null() {
        return 0;
    }
    // Standalone objects check native dlopen mappings first, then all
    // kernel/loader-mapped ELF images in the process (executable,
    // libfrankenlibc_replace.so, DT_NEEDED DSOs, and vDSO).
    #[cfg(feature = "standalone")]
    {
        let dl_info = info.cast::<libc::Dl_info>();
        if unsafe { native::native_address_info(addr, dl_info) } {
            return 1;
        }
        if unsafe { standalone_process_address_info(addr, dl_info) } {
            return 1;
        }
        return 0;
    }
    #[cfg(not(feature = "standalone"))]
    {
        type DladdrFn = unsafe extern "C" fn(*const c_void, *mut c_void) -> c_int;
        if let Some(host_addr) = crate::host_resolve::host_dladdr_cached() {
            let host_fn: DladdrFn = unsafe { core::mem::transmute(host_addr) }; // ubs:ignore — host symbol ABI resolved, pointer cast is deliberate
            let rc = unsafe { host_fn(addr, info) };
            if rc != 0 {
                return rc;
            }
        }
        // Host ld.so does not know the ABI loader's anonymous mappings.
        // Query native metadata only after the host call has released its lock.
        if unsafe { native::native_address_info(addr, info.cast::<libc::Dl_info>()) } {
            return 1;
        }
        0
    }
}

// ---------------------------------------------------------------------------
// __libc_dlopen_mode / __libc_dlsym / __libc_dlclose
// (glibc internal aliases used by NSS, libidn, locale modules, audit hooks)
// ---------------------------------------------------------------------------

/// glibc internal `__libc_dlopen_mode(filename, mode)` — private
/// alias for [`dlopen`]. glibc-internal subsystems (NSS, libidn,
/// locale modules, audit hooks) link against this name to
/// dlopen-style load DSOs without entering the public name
/// namespace. The `mode` argument matches the public dlopen flags
/// (`RTLD_NOW | RTLD_LAZY | RTLD_GLOBAL | RTLD_LOCAL` etc.).
///
/// # Safety
///
/// Same as [`dlopen`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_dlopen_mode(filename: *const c_char, mode: c_int) -> *mut c_void {
    unsafe { dlopen(filename, mode) }
}

/// glibc internal `__libc_dlsym(handle, name)` — private alias for
/// [`dlsym`].
///
/// # Safety
///
/// Same as [`dlsym`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_dlsym(handle: *mut c_void, name: *const c_char) -> *mut c_void {
    unsafe { dlsym(handle, name) }
}

/// glibc internal `__libc_dlclose(handle)` — private alias for
/// [`dlclose`].
///
/// # Safety
///
/// Same as [`dlclose`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_dlclose(handle: *mut c_void) -> c_int {
    unsafe { dlclose(handle) }
}
