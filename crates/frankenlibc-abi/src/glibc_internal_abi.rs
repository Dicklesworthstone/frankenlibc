//! Internal glibc double-underscore aliases and compatibility symbols.
//!
//! glibc exports many `__foo` aliases for public `foo` functions. Programs
//! compiled against glibc may reference either form. This module provides
//! the internal variants as thin call-throughs via dlsym(RTLD_NEXT).
//!
//! Also covers: __ctype_*, __libc_*, __pthread_*, __sched_*, __res_*,
//! sys_* tables, environ, obstack, and other misc glibc internals.
#![allow(
    non_snake_case,
    non_upper_case_globals,
    non_camel_case_types,
    clippy::missing_safety_doc
)]

use std::ffi::{c_char, c_int, c_void};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::errno_abi::set_abi_errno;
use crate::malloc_abi::known_remaining;
use crate::util::scan_c_string;
use frankenlibc_core::float128::{BinaryFormat, RoundingMode};
use frankenlibc_core::syscall as raw_syscall;
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};

type c_uint = u32;
type c_long = i64;
type c_ulong = u64;
type WcharT = libc::wchar_t;
type SizeT = usize;
type SSizeT = isize;

const GCONV_OK: c_int = 0;
// glibc's `__GCONV_NOCONV` (enum: OK=0, NOCONV=1, NODB, NOMEM, ...).
const GCONV_NOCONV: c_int = 1;
const ICONV_ERROR_VALUE: usize = usize::MAX;
const HOSTID_PATH: &[u8] = b"/etc/hostid\0";
const DNS_CSTR_SCAN_LIMIT: usize = frankenlibc_core::resolv::dns_name::NS_MAXDNAME;
const INET_TEXT_SCAN_LIMIT: usize = 128;
const NSAP_TEXT_SCAN_LIMIT: usize = 512;
const GROUP_FIELD_SCAN_LIMIT: usize = 8192;
const GROUP_MEMBER_POINTER_SCAN_LIMIT: usize = 16_384;
const PASSWD_FIELD_SCAN_LIMIT: usize = 8192;
const SHADOW_LINE_SCAN_LIMIT: usize = 8192;
const FATAL_MESSAGE_SCAN_LIMIT: usize = 8192;

#[inline]
unsafe fn bounded_c_string_bytes(ptr: *const c_char, max_scan: usize) -> Option<Vec<u8>> {
    if ptr.is_null() {
        return None;
    }
    let bound = match known_remaining(ptr as usize) {
        Some(remaining) => remaining.min(max_scan),
        None => max_scan,
    };
    let (len, terminated) = unsafe { scan_c_string(ptr, Some(bound)) };
    if !terminated {
        return None;
    }
    let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), len) };
    Some(bytes.to_vec())
}

#[inline]
unsafe fn bounded_c_string_len(ptr: *const c_char) -> usize {
    let (len, _) = unsafe { scan_c_string(ptr, known_remaining(ptr as usize)) };
    len
}

#[inline]
unsafe fn bounded_wide_string_scan(ptr: *const WcharT) -> (usize, bool) {
    let bound = known_remaining(ptr as usize).map(|bytes| bytes / std::mem::size_of::<WcharT>());
    match bound {
        Some(limit) => {
            for i in 0..limit {
                if unsafe { *ptr.add(i) } == 0 {
                    return (i, true);
                }
            }
            (limit, false)
        }
        None => {
            let mut len = 0usize;
            while unsafe { *ptr.add(len) } != 0 {
                len += 1;
            }
            (len, true)
        }
    }
}

#[inline]
fn tracked_output_too_short(ptr: *mut c_void, requested: usize) -> bool {
    requested > 0 && known_remaining(ptr as usize).is_some_and(|remaining| requested > remaining)
}

#[inline]
fn tracked_region_too_short_addr(addr: usize, requested: usize) -> bool {
    requested > 0 && known_remaining(addr).is_some_and(|remaining| requested > remaining)
}

#[inline]
fn effective_output_len(ptr: *mut c_void, requested: usize) -> usize {
    known_remaining(ptr as usize).map_or(requested, |remaining| remaining.min(requested))
}

#[inline]
unsafe fn dns_c_string_bytes(ptr: *const c_char) -> Option<Vec<u8>> {
    unsafe { bounded_c_string_bytes(ptr, DNS_CSTR_SCAN_LIMIT) }
}

#[inline]
unsafe fn bounded_dns_wire_name_len(ptr: *const u8, max_scan: usize) -> Option<usize> {
    let bound = known_remaining(ptr as usize).map_or(max_scan, |remaining| remaining.min(max_scan));
    let mut offset = 0usize;
    while offset < bound {
        let label_len = unsafe { *ptr.add(offset) };
        if label_len == 0 {
            return offset.checked_add(1);
        }
        if label_len & 0xC0 == 0xC0 {
            return offset.checked_add(2).filter(|len| *len <= bound);
        }
        if label_len & 0xC0 != 0 {
            return offset.checked_add(1);
        }
        offset = offset.checked_add(1)?.checked_add(label_len as usize)?;
    }
    None
}

#[inline]
fn dns_message_span_offsets(
    msg: *const u8,
    eom: *const u8,
    src: *const u8,
) -> Option<(usize, usize)> {
    let msg_addr = msg as usize;
    let eom_addr = eom as usize;
    let src_addr = src as usize;
    if eom_addr <= msg_addr || src_addr < msg_addr || src_addr >= eom_addr {
        return None;
    }
    let msg_len = eom_addr.checked_sub(msg_addr)?;
    if msg_len > isize::MAX as usize || tracked_region_too_short_addr(msg_addr, msg_len) {
        return None;
    }
    Some((msg_len, src_addr - msg_addr))
}

// ==========================================================================
// Native math helpers
// ==========================================================================

/// ldexp(x, exp) = x * 2^exp, implemented via f64 bit manipulation.
#[inline]
fn native_ldexp(x: f64, exp: c_int) -> f64 {
    if x == 0.0 || x.is_nan() || x.is_infinite() || exp == 0 {
        return x;
    }
    // Use successive multiplications by powers of 2 to avoid overflow
    // in the exponent field. Max f64 exponent is 1023.
    let mut result = x;
    let mut n = exp;
    while n > 1023 {
        result *= f64::from_bits(0x7FE0_0000_0000_0000); // 2^1023
        n -= 1023;
    }
    while n < -1022 {
        result *= f64::from_bits(0x0010_0000_0000_0000); // 2^-1022
        n += 1022;
    }
    result * f64::from_bits(((n + 1023) as u64) << 52)
}

// The modern __pthread_register_cancel family lives in pthread_abi.rs.

// Pthread cleanup push/pop (4 symbols)
// The `buf` parameter is a __pthread_cleanup_buffer struct that the caller allocates on its stack.
// Layout (glibc): { void (*routine)(void*); void *arg; int canceltype; __pthread_cleanup_buffer *prev; }
// Host threads use the host chain. Native legacy and modern C cleanup buffers
// share one tagged chain in the native thread's owned cancellation state.

fn zero_usize() -> usize {
    0
}

unsafe fn legacy_cleanup_push(
    buf: *mut c_void,
    routine: *mut c_void,
    arg: *mut c_void,
    deferred: bool,
) {
    if buf.is_null() {
        return;
    }
    // Buffer layout: { void (*routine)(void*); void *arg; int canceltype; prev *; }
    // Size is approx 32 bytes on x86_64.
    let (_, decision) =
        crate::runtime_policy::decide(ApiFamily::Threading, buf as usize, 32, true, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        crate::runtime_policy::observe(ApiFamily::Threading, decision.profile, 5, true);
        return;
    }

    #[cfg(not(feature = "standalone"))]
    if let Some(push) = crate::pthread_abi::host_legacy_cleanup_push(deferred) {
        // SAFETY: the caller provides the live GNU cleanup buffer and handler.
        // Linking only our private TLS list would lose the handler on host exit.
        unsafe { push(buf, routine, arg) };
        crate::runtime_policy::observe(ApiFamily::Threading, decision.profile, 5, false);
        return;
    }
    // SAFETY: the caller owns an aligned, writable GNU cleanup buffer.
    unsafe { crate::pthread_abi::native_legacy_cleanup_push(buf, routine, arg, deferred) };
    crate::runtime_policy::observe(ApiFamily::Threading, decision.profile, 5, false);
}

unsafe fn legacy_cleanup_pop(buf: *mut c_void, execute: c_int, restore: bool) {
    if buf.is_null() {
        return;
    }
    let (_, decision) =
        crate::runtime_policy::decide(ApiFamily::Threading, buf as usize, 32, false, false, 0);
    if matches!(decision.action, MembraneAction::Deny) {
        crate::runtime_policy::observe(ApiFamily::Threading, decision.profile, 5, true);
        return;
    }

    #[cfg(not(feature = "standalone"))]
    if let Some(pop) = crate::pthread_abi::host_legacy_cleanup_pop(restore) {
        // SAFETY: this matches a live buffer registered with the host family.
        unsafe { pop(buf, execute) };
        crate::runtime_policy::observe(ApiFamily::Threading, decision.profile, 5, false);
        return;
    }
    // SAFETY: this is the matching live buffer supplied to native push.
    unsafe { crate::pthread_abi::native_legacy_cleanup_pop(buf, execute, restore) };
    crate::runtime_policy::observe(ApiFamily::Threading, decision.profile, 5, false);
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _pthread_cleanup_push(
    buf: *mut c_void,
    routine: *mut c_void,
    arg: *mut c_void,
) {
    unsafe { legacy_cleanup_push(buf, routine, arg, false) };
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _pthread_cleanup_pop(buf: *mut c_void, execute: c_int) {
    unsafe { legacy_cleanup_pop(buf, execute, false) };
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _pthread_cleanup_push_defer(
    buf: *mut c_void,
    routine: *mut c_void,
    arg: *mut c_void,
) {
    unsafe { legacy_cleanup_push(buf, routine, arg, true) };
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _pthread_cleanup_pop_restore(buf: *mut c_void, execute: c_int) {
    unsafe { legacy_cleanup_pop(buf, execute, true) };
}

// Public pthread extras (12 symbols)
// pthread_kill_other_threads_np: deprecated no-op (LinuxThreads compat)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_kill_other_threads_np() -> c_int {
    0 // deprecated, no-op in NPTL
}
// pthread_mutex_consistent_np: forward to native pthread_mutex_consistent
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_consistent_np(mutex: *mut c_void) -> c_int {
    unsafe { super::pthread_abi::pthread_mutex_consistent(mutex.cast()) }
}
// pthread_mutex_getprioceiling: the ceiling of a PRIO_PROTECT mutex; EINVAL otherwise.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_getprioceiling(
    mutex: *const c_void,
    prioceiling: *mut c_int,
) -> c_int {
    unsafe {
        super::pthread_abi::native_pthread_mutex_getprioceiling(
            mutex.cast_mut().cast(),
            prioceiling,
        )
    }
}
// pthread_mutex_setprioceiling: replace a PRIO_PROTECT mutex's ceiling.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutex_setprioceiling(
    mutex: *mut c_void,
    prioceiling: c_int,
    old: *mut c_int,
) -> c_int {
    unsafe {
        super::pthread_abi::native_pthread_mutex_setprioceiling(mutex.cast(), prioceiling, old)
    }
}
// pthread_mutexattr_getkind_np: GNU alias for pthread_mutexattr_gettype
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_getkind_np(
    attr: *const c_void,
    kind: *mut c_int,
) -> c_int {
    unsafe { super::pthread_abi::pthread_mutexattr_gettype(attr.cast(), kind) }
}
// pthread_mutexattr_getprioceiling: native managed-attribute round trip.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_getprioceiling(
    attr: *const c_void,
    prioceiling: *mut c_int,
) -> c_int {
    unsafe { super::pthread_abi::native_pthread_mutexattr_getprioceiling(attr.cast(), prioceiling) }
}
// pthread_mutexattr_getrobust_np: GNU alias for pthread_mutexattr_getrobust
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_getrobust_np(
    attr: *const c_void,
    robust: *mut c_int,
) -> c_int {
    unsafe { super::pthread_abi::pthread_mutexattr_getrobust(attr.cast(), robust) }
}
// pthread_mutexattr_setkind_np: GNU alias for pthread_mutexattr_settype
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_setkind_np(attr: *mut c_void, kind: c_int) -> c_int {
    unsafe { super::pthread_abi::pthread_mutexattr_settype(attr.cast(), kind) }
}
// pthread_mutexattr_setprioceiling: native managed-attribute round trip.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_setprioceiling(
    attr: *mut c_void,
    prioceiling: c_int,
) -> c_int {
    unsafe { super::pthread_abi::native_pthread_mutexattr_setprioceiling(attr.cast(), prioceiling) }
}
// pthread_mutexattr_setrobust_np: GNU alias for pthread_mutexattr_setrobust
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_mutexattr_setrobust_np(attr: *mut c_void, robust: c_int) -> c_int {
    unsafe { super::pthread_abi::pthread_mutexattr_setrobust(attr.cast(), robust) }
}
// pthread_rwlockattr_getkind_np: get rwlock scheduling preference
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlockattr_getkind_np(
    attr: *const c_void,
    kind: *mut c_int,
) -> c_int {
    if attr.is_null() || kind.is_null() {
        return libc::EINVAL;
    }
    // Return the preference stored by setkind_np (default PREFER_READER = 0).
    // glibc round-trips the kind through the attribute object; fl previously
    // always returned 0 regardless of what was set. bd-cykuni.
    let word = unsafe { *(attr as *const c_int) };
    if !super::pthread_abi::rwlockattr_word_valid(word) {
        return libc::EINVAL;
    }
    unsafe { *kind = super::pthread_abi::rwlockattr_kind(word) };
    0
}
// pthread_rwlockattr_setkind_np: set rwlock scheduling preference
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_rwlockattr_setkind_np(attr: *mut c_void, kind: c_int) -> c_int {
    if attr.is_null() || !(0..=2).contains(&kind) {
        return libc::EINVAL;
    }
    // Store the preference in the attribute so getkind_np round-trips it, like
    // glibc. (fl's rwlock itself uses a fixed strategy, but the attribute API
    // must still report back what was set.) bd-cykuni.
    let word = unsafe { *(attr as *const c_int) };
    if !super::pthread_abi::rwlockattr_word_valid(word) {
        return libc::EINVAL;
    }
    unsafe { *(attr as *mut c_int) = super::pthread_abi::rwlockattr_with_kind(word, kind) };
    0
}
// pthread_setschedprio: native — set thread scheduling priority
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pthread_setschedprio(thread: c_ulong, prio: c_int) -> c_int {
    let Some(tid) = crate::pthread_abi::resolve_thread_tid(thread) else {
        return libc::ESRCH;
    };
    let mut param: libc::sched_param = unsafe { std::mem::zeroed() };
    param.sched_priority = prio;
    // sched_setparam updates priority without changing the current policy.
    // A get-policy/set-scheduler pair would race another scheduler update.
    match unsafe {
        frankenlibc_core::syscall::sys_sched_setparam(tid, std::ptr::from_ref(&param).cast())
    } {
        Ok(()) => 0,
        Err(error) => error,
    }
}

// ==========================================================================
// __sched_* internal aliases (6 symbols)
// ==========================================================================
// __sched_*: native syscalls
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sched_get_priority_max(policy: c_int) -> c_int {
    match raw_syscall::sys_sched_get_priority_max(policy) {
        Ok(v) => v,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sched_get_priority_min(policy: c_int) -> c_int {
    match raw_syscall::sys_sched_get_priority_min(policy) {
        Ok(v) => v,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sched_getparam(pid: c_int, param: *mut c_void) -> c_int {
    match unsafe { raw_syscall::sys_sched_getparam(pid, param as *mut u8) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sched_getscheduler(pid: c_int) -> c_int {
    match raw_syscall::sys_sched_getscheduler(pid) {
        Ok(policy) => policy,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sched_setscheduler(
    pid: c_int,
    policy: c_int,
    param: *const c_void,
) -> c_int {
    match unsafe { raw_syscall::sys_sched_setscheduler(pid, policy, param as *const u8) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sched_yield() -> c_int {
    raw_syscall::sys_sched_yield();
    0
}

// ==========================================================================
// __libc_* malloc aliases (15 symbols)
// ==========================================================================
// __libc_calloc through __libc_freeres: already native in malloc_abi.rs
// __libc_init_first: glibc startup hook — no-op
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_init_first(
    _argc: c_int,
    _argv: *mut *mut c_char,
    _envp: *mut *mut c_char,
) {
}
// __libc_allocate_rtsig: allocate next available RT signal number
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_allocate_rtsig(high: c_int) -> c_int {
    use std::sync::atomic::{AtomicI32, Ordering};
    // Linux kernel: SIGRTMIN=32, SIGRTMAX=64; glibc reserves 32-33 for NPTL
    const KERNEL_SIGRTMIN: i32 = 34; // user-facing minimum
    const KERNEL_SIGRTMAX: i32 = 64;
    static NEXT_LOW: AtomicI32 = AtomicI32::new(KERNEL_SIGRTMIN);
    static NEXT_HIGH: AtomicI32 = AtomicI32::new(KERNEL_SIGRTMAX);
    if high != 0 {
        let sig = NEXT_HIGH.fetch_sub(1, Ordering::Relaxed);
        if sig < NEXT_LOW.load(Ordering::Relaxed) {
            NEXT_HIGH.fetch_add(1, Ordering::Relaxed);
            -1
        } else {
            sig
        }
    } else {
        let sig = NEXT_LOW.fetch_add(1, Ordering::Relaxed);
        if sig > NEXT_HIGH.load(Ordering::Relaxed) {
            NEXT_LOW.fetch_sub(1, Ordering::Relaxed);
            -1
        } else {
            sig
        }
    }
}
// __libc_sa_len: return size of socket address structure by family
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_sa_len(af: u16) -> c_int {
    // glibc's table (sysdeps/unix/sysv/linux/sa_len.c) covers TEN families, not
    // three. fl knew only AF_INET/AF_INET6/AF_UNIX and returned 0 for the rest,
    // so a caller using this to bound a copy for an AX.25, IPX, AppleTalk,
    // Rose, packet, Ash or Econet address got 0 where glibc gives a real size.
    //
    // Every value below was read from the live host, not from the headers:
    //   af=1  AF_UNIX/AF_LOCAL 110    af=2  AF_INET      16
    //   af=3  AF_AX25           16    af=4  AF_IPX       16
    //   af=5  AF_APPLETALK      16    af=10 AF_INET6     28
    //   af=11 AF_ROSE           28    af=17 AF_PACKET    20
    //   af=18 AF_ASH            32    af=19 AF_ECONET    16
    // Everything else is 0, which is glibc's "I do not know this family"
    // sentinel and NOT an error. bd-vw56nz.
    //
    // The three families with a Rust type available stay expressed as
    // `size_of` so they track the struct rather than a literal; the rest are
    // the sizes of kernel sockaddr variants libc does not expose here.
    match af as c_int {
        libc::AF_INET => std::mem::size_of::<libc::sockaddr_in>() as c_int,
        libc::AF_INET6 => std::mem::size_of::<libc::sockaddr_in6>() as c_int,
        libc::AF_UNIX => std::mem::size_of::<libc::sockaddr_un>() as c_int, // AF_LOCAL == AF_UNIX
        libc::AF_AX25 => 16,
        libc::AF_IPX => 16,
        libc::AF_APPLETALK => 16,
        libc::AF_ROSE => 28,
        libc::AF_PACKET => std::mem::size_of::<libc::sockaddr_ll>() as c_int,
        libc::AF_ASH => 32,
        libc::AF_ECONET => 16,
        _ => 0,
    }
}

// __libc_single_threaded: 1 at startup (single-threaded), cleared to 0
// when the first thread is created via pthread_create (or when a second host
// thread enters FrankenLibC via `note_current_thread_activity`).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static __libc_single_threaded: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(1);

#[cfg(not(feature = "standalone"))]
static HOST_SINGLE_THREADED_PTR: std::sync::atomic::AtomicPtr<std::sync::atomic::AtomicU8> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());

/// Cache host glibc's `__libc_single_threaded` byte during `.init_array` so
/// unlocked single-threaded fast paths immediately observe threads spawned
/// through un-interposed host `pthread_create` / `std::thread::spawn` (e.g.
/// under `dlopen(..., RTLD_LOCAL | RTLD_DEEPBIND)`).
#[cfg(not(feature = "standalone"))]
pub(crate) fn init_host_single_threaded_ptr() {
    if let Some(addr) = crate::host_resolve::resolve_host_symbol_raw("__libc_single_threaded") {
        let ptr = addr as *mut std::sync::atomic::AtomicU8;
        if !ptr.is_null() {
            HOST_SINGLE_THREADED_PTR.store(ptr, std::sync::atomic::Ordering::Release);
            // SAFETY: `ptr` points to host glibc's permanent `.data`
            // `__libc_single_threaded` byte (`c_char` / `u8`). If the host
            // process is already multi-threaded when FrankenLibC loads (e.g.
            // `dlopen` from a worker or after `std::thread::spawn`), latch MT
            // immediately so single-threaded caches never activate.
            if unsafe { (*ptr).load(std::sync::atomic::Ordering::Acquire) } == 0 {
                crate::malloc_abi::latch_multi_threaded_before_thread_create();
            }
        }
    }
}

/// Clear host glibc's `__libc_single_threaded` byte (and on x86_64 mark the
/// calling thread's `%fs:0x18` `tcbhead_t.multiple_threads = 1`) before
/// spawning a native thread via raw `clone(CLONE_SETTLS)` or raw `clone`.
///
/// Without this, host `libc.so.6`'s `__libc_malloc` / `_int_malloc` still sees
/// `__libc_single_threaded != 0` and allocates from `main_arena` without taking
/// `av->mutex`, corrupting the host heap under concurrent hardened-mode or
/// foreign-DSO allocations.
pub(crate) fn clear_host_single_threaded_for_native_threads() {
    __libc_single_threaded.store(0, std::sync::atomic::Ordering::Release);
    #[cfg(not(feature = "standalone"))]
    {
        let mut host_ptr = HOST_SINGLE_THREADED_PTR.load(std::sync::atomic::Ordering::Acquire);
        if host_ptr.is_null()
            && let Some(addr) =
                crate::host_resolve::resolve_host_symbol_raw("__libc_single_threaded")
        {
            let ptr = addr as *mut std::sync::atomic::AtomicU8;
            if !ptr.is_null() {
                HOST_SINGLE_THREADED_PTR.store(ptr, std::sync::atomic::Ordering::Release);
                host_ptr = ptr;
            }
        }
        if !host_ptr.is_null() {
            // SAFETY: `host_ptr` points to host glibc's permanent `.data`
            // `__libc_single_threaded` byte (`c_char` / `u8`). Clearing it to 0
            // matches glibc's `create_thread` transition so host `malloc`,
            // stdio, and internal locks switch to multi-threaded synchronization.
            unsafe { (*host_ptr).store(0, std::sync::atomic::Ordering::Release) };
        }
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: In interpose mode, `%fs:0x18` is glibc `tcbhead_t.multiple_threads`
            // (`int`). Setting it to 1 matches glibc's `pthread_create` (`movl $1, %fs:0x18`)
            // so the creator thread's `SINGLE_THREAD_P` / host-DSO fast paths agree
            // that the process is multi-threaded.
            unsafe {
                core::arch::asm!(
                    "mov dword ptr fs:[0x18], 1",
                    options(nostack, preserves_flags)
                );
            }
        }
        static HOST_IO_LOCKS_PID: std::sync::atomic::AtomicI32 =
            std::sync::atomic::AtomicI32::new(0);
        let pid = frankenlibc_core::syscall::sys_getpid();
        if HOST_IO_LOCKS_PID.swap(pid, std::sync::atomic::Ordering::AcqRel) != pid
            && let Some(addr) = crate::host_resolve::resolve_host_symbol_raw("_IO_enable_locks")
        {
            // SAFETY: `_IO_enable_locks` is glibc's zero-arg idempotent helper
            // called by `pthread_create` on the 1->2 thread transition to set
            // `_IO_FLAGS2_NEED_LOCK` on existing host `FILE*` streams (and re-run
            // after `fork()` when a child becomes multi-threaded).
            let enable_locks: unsafe extern "C" fn() = unsafe { std::mem::transmute(addr) };
            unsafe { enable_locks() };
        }
    }
}

/// Returns `true` only when BOTH FrankenLibC and host glibc confirm the process
/// is still single-threaded (never true under `cfg!(test)`).
#[inline(always)]
pub(crate) fn host_single_threaded_allows_st_fast() -> bool {
    #[cfg(not(feature = "standalone"))]
    {
        let host_ptr = HOST_SINGLE_THREADED_PTR.load(std::sync::atomic::Ordering::Relaxed);
        if !host_ptr.is_null() {
            // SAFETY: `host_ptr` points to host glibc's permanent `.data`
            // `__libc_single_threaded` byte (`c_char` / `u8`).
            return unsafe { (*host_ptr).load(std::sync::atomic::Ordering::Relaxed) } != 0;
        }
    }
    true
}

#[inline]
pub(crate) fn is_process_single_threaded() -> bool {
    if cfg!(test) {
        return false;
    }
    if __libc_single_threaded.load(std::sync::atomic::Ordering::Relaxed) == 0
        || crate::malloc_abi::is_multi_threaded()
        || crate::malloc_abi::native_thread_backend_active()
    {
        return false;
    }
    host_single_threaded_allows_st_fast()
}

static OBSERVED_PRIMARY_THREAD: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[thread_local]
static THREAD_ACTIVITY_MARKER: u8 = 0;

/// Observe the calling thread's canonical TLS marker address. If a second
/// distinct thread enters FrankenLibC without going through FrankenLibC's own
/// `pthread_create` (e.g., Rust `std::thread::spawn`, host `pthread_create`
/// under `RTLD_DEEPBIND`, or raw `clone`), clear `__libc_single_threaded` to `0`
/// so single-threaded fast paths disable.
///
/// Using a dedicated `#[thread_local]` address guarantees every call site on
/// the same thread (and across single-threaded `fork()`) observes the exact
/// same non-zero token, while any concurrent live thread has a distinct TLS
/// block address.
#[inline]
pub(crate) fn note_current_thread_activity() {
    if __libc_single_threaded.load(std::sync::atomic::Ordering::Relaxed) == 0
        || crate::malloc_abi::native_thread_backend_active()
    {
        return;
    }
    let thread_token = std::ptr::addr_of!(THREAD_ACTIVITY_MARKER) as usize;
    let prev = OBSERVED_PRIMARY_THREAD.load(std::sync::atomic::Ordering::Relaxed);
    if prev == thread_token {
        return;
    }
    if prev == 0
        && OBSERVED_PRIMARY_THREAD
            .compare_exchange(
                0,
                thread_token,
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
            )
            .is_ok()
    {
        return;
    }
    if OBSERVED_PRIMARY_THREAD.load(std::sync::atomic::Ordering::Relaxed) != thread_token {
        __libc_single_threaded.store(0, std::sync::atomic::Ordering::Release);
        crate::malloc_abi::latch_multi_threaded_before_thread_create();
    }
}

// ==========================================================================
// __ctype_* legacy table pointer objects (6 STT_OBJECT pointers + __ctype_get_mb_cur_max)
// ==========================================================================
// __ctype_b, __ctype_tolower, __ctype_toupper, __ctype32_b, __ctype32_tolower,
// __ctype32_toupper — legacy glibc@GLIBC_2.2.5 global pointers (STT_OBJECT, 8B)
// pointing at offset +128 into the C/POSIX classification & case tables.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __ctype_b: *const u16 = crate::ctype_abi::CTYPE_B_TABLE.as_ptr().wrapping_add(128);

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __ctype_tolower: *const c_int =
    crate::ctype_abi::TOLOWER_TABLE.as_ptr().wrapping_add(128);

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __ctype_toupper: *const c_int =
    crate::ctype_abi::TOUPPER_TABLE.as_ptr().wrapping_add(128);

/// `__ctype_get_mb_cur_max` — maximum width of the active UTF-8 codec.
///
/// The bootstrap locale and conversion family are UTF-8, so FORTIFY consumers
/// require the codec's six-byte maximum.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ctype_get_mb_cur_max() -> SizeT {
    crate::locale_abi::mb_cur_max()
}

// __ctype32_* (3 STT_OBJECT pointer globals, 8B each on LP64)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __ctype32_b: *const c_uint =
    crate::ctype_abi::CTYPE32_B_TABLE.as_ptr().wrapping_add(128);

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __ctype32_tolower: *const c_int =
    crate::ctype_abi::TOLOWER_TABLE.as_ptr().wrapping_add(128);

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __ctype32_toupper: *const c_int =
    crate::ctype_abi::TOUPPER_TABLE.as_ptr().wrapping_add(128);

// ==========================================================================
// Ctype/wchar locale variants — non-duplicate natives only
// (16 __is*_l + 14 isw*_l + 3 __tow*_l + 14 isw*_l + towctrans_l + wctrans_l
//  now exported from ctype_abi.rs / wchar_abi.rs — dlsym_passthrough removed)
// ==========================================================================
// __isctype: native — lookup ctype_b table
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __isctype(c: c_int, mask: c_int) -> c_int {
    if !(-128..=255).contains(&c) {
        return 0;
    }
    let table = unsafe { crate::ctype_abi::ctype_b_table_ptr() };
    let val = unsafe { *table.offset(c as isize) } as c_int;
    val & mask
}

// Wide-char locale variants
// __iswctype: forward to wchar_abi::iswctype
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iswctype(wc: WcharT, desc: c_ulong) -> c_int {
    unsafe { crate::wchar_abi::iswctype(wc as u32, desc as usize) }
}
// __towctrans: native — forward to our towctrans
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __towctrans(wc: WcharT, desc: c_ulong) -> WcharT {
    unsafe { super::unistd_abi::towctrans(wc as c_uint, desc) as WcharT }
}
// __wctrans_l: native — forward to our wctrans_l
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wctrans_l(name: *const c_char, loc: *mut c_void) -> c_ulong {
    unsafe { super::wchar_abi::wctrans_l(name.cast(), loc) }
}
// __wctype_l: native — forward to our wctype_l
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wctype_l(name: *const c_char, loc: *mut c_void) -> c_ulong {
    unsafe { super::wchar_abi::wctype_l(name.cast(), loc) as c_ulong }
}

// Public wchar locale variants (missing from matrix)
// wcscasecmp_l/wcsncasecmp_l share the explicit-locale wide comparison engine.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcscasecmp_l(
    s1: *const WcharT,
    s2: *const WcharT,
    loc: *mut c_void,
) -> c_int {
    unsafe { crate::wchar_abi::__wcscasecmp_l(s1, s2, loc) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcsncasecmp_l(
    s1: *const WcharT,
    s2: *const WcharT,
    n: SizeT,
    loc: *mut c_void,
) -> c_int {
    unsafe { crate::wchar_abi::__wcsncasecmp_l(s1, s2, n, loc) }
}
// __bzero → bzero
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __bzero(s: *mut c_void, n: SizeT) {
    unsafe { super::string_abi::bzero(s, n) };
}
// __ffs → ffs (find first set bit)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ffs(i: c_int) -> c_int {
    super::stdlib_abi::ffs(i)
}

// __strsep_*c / __strpbrk_*c / __strspn_*c / __strcspn_*c: now exported from string_abi.rs
// __wcscasecmp_l / __wcscoll_l / __wcsncasecmp_l / __wcsxfrm_l / __wcsftime_l: now from wchar_abi.rs
// __strtod/f/ld/l/ll/ul/ull _internal/_l: now exported from string_abi.rs
// __wcstod/f/ld/l/ll/ul/ull _internal/_l: now exported from wchar_abi.rs

// ==========================================================================
// f128 internal parse variants
// ==========================================================================
// The internal entrypoints retain their binary128 ABI and share the current
// locale parser. The GNU `group` extension is not implemented here.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __strtof128_internal(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    _group: c_int,
) -> f128 {
    f128::from_bits(unsafe { strtof128_bits(nptr, endptr) })
}

// __wcstof128_internal: wide-string variant of f128 parsing.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcstof128_internal(
    nptr: *const WcharT,
    endptr: *mut *mut WcharT,
    _group: c_int,
) -> f128 {
    f128::from_bits(unsafe { wcstof128_bits(nptr, endptr) })
}

// ==========================================================================
// strfrom* / strtof* / wcstof* TS 18661 float variants — native aliases
// ==========================================================================
// strfromf32 → strfromf, strfromf64/f32x → strfromd, strfromf64x/f128 → strfroml
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strfromf32(
    str: *mut c_char,
    n: SizeT,
    fmt: *const c_char,
    fp: f32,
) -> c_int {
    unsafe { crate::string_abi::strfromf(str, n, fmt, fp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strfromf32x(
    str: *mut c_char,
    n: SizeT,
    fmt: *const c_char,
    fp: f64,
) -> c_int {
    unsafe { crate::string_abi::strfromd(str, n, fmt, fp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strfromf64(
    str: *mut c_char,
    n: SizeT,
    fmt: *const c_char,
    fp: f64,
) -> c_int {
    unsafe { crate::string_abi::strfromd(str, n, fmt, fp) }
}
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strfromf64x(
    str: *mut c_char,
    n: SizeT,
    fmt: *const c_char,
    fp: f128,
) -> c_int {
    unsafe { strfromf128(str, n, fmt, fp) }
}
#[cfg(not(target_arch = "aarch64"))]
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn strfromf64x(
    str: *mut c_char,
    n: SizeT,
    fmt: *const c_char,
    fp: f64,
) -> c_int {
    unsafe { crate::string_abi::strfroml(str, n, fmt, fp) }
}
/// Parse a `strfrom`-style `%[flags][width][.precision]CONV` format string into
/// a `FmtSpec` (defaults to `%g` if the conversion can't be parsed).
pub(crate) unsafe fn parse_f128_fmt(fmt: *const c_char) -> frankenlibc_core::float128::FmtSpec {
    use frankenlibc_core::float128::FmtSpec;
    let mut spec = FmtSpec {
        conv: b'g',
        precision: None,
        width: 0,
        left: false,
        plus: false,
        space: false,
        alt: false,
        zero: false,
    };
    if fmt.is_null() {
        return spec;
    }
    let mut buf = Vec::new();
    let mut p = fmt.cast::<u8>();
    for _ in 0..256 {
        let c = unsafe { *p };
        if c == 0 {
            break;
        }
        buf.push(c);
        p = unsafe { p.add(1) };
    }
    let mut i = 0;
    while i < buf.len() && buf[i] != b'%' {
        i += 1;
    }
    if i >= buf.len() {
        return spec;
    }
    i += 1; // past '%'
    loop {
        match buf.get(i) {
            Some(b'-') => spec.left = true,
            Some(b'+') => spec.plus = true,
            Some(b' ') => spec.space = true,
            Some(b'#') => spec.alt = true,
            Some(b'0') => spec.zero = true,
            _ => break,
        }
        i += 1;
    }
    let mut w = 0usize;
    let mut have_w = false;
    while let Some(&c) = buf.get(i) {
        if c.is_ascii_digit() {
            w = w.saturating_mul(10).saturating_add((c - b'0') as usize);
            i += 1;
            have_w = true;
        } else {
            break;
        }
    }
    if have_w {
        spec.width = w;
    }
    if buf.get(i) == Some(&b'.') {
        i += 1;
        let mut pr = 0usize;
        while let Some(&c) = buf.get(i) {
            if c.is_ascii_digit() {
                pr = pr.saturating_mul(10).saturating_add((c - b'0') as usize);
                i += 1;
            } else {
                break;
            }
        }
        spec.precision = Some(pr);
    }
    if let Some(&c) = buf.get(i)
        && matches!(c, b'a' | b'A' | b'e' | b'E' | b'f' | b'F' | b'g' | b'G')
    {
        spec.conv = c;
    }
    spec
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strfromf128(
    str: *mut c_char,
    n: SizeT,
    fmt: *const c_char,
    fp: f128,
) -> c_int {
    // _Float128 is passed in the full 128-bit SSE register; decompose its bits
    // and format byte-exactly like glibc via the exact-decimal core. (The old
    // f64-typed stub read only the low 64 bits -> garbage.)
    let bits = fp.to_bits();
    let spec = unsafe { parse_f128_fmt(fmt) };
    let body = frankenlibc_core::float128::format_binary128(bits, &spec);
    let total = body.len();
    if n > 0 && !str.is_null() {
        let mut effective_n = n;
        if !crate::runtime_policy::strict_passthrough_active()
            && crate::runtime_policy::mode().heals_enabled()
            && let Some(rem) = crate::string_abi::known_remaining_for_write(str as usize, n)
            && rem < effective_n
        {
            frankenlibc_membrane::heal::global_healing_policy().record(
                "stdlib",
                "strfromf128",
                &frankenlibc_membrane::heal::HealingAction::ClampSize {
                    requested: effective_n,
                    clamped: rem,
                },
                frankenlibc_membrane::heal::RepairLogContext::new(0, Some(str as usize)),
            );
            effective_n = rem;
        }
        if effective_n > 0 {
            let cap = effective_n - 1;
            let w = total.min(cap);
            unsafe {
                core::ptr::copy_nonoverlapping(body.as_ptr(), str.cast::<u8>(), w);
                *str.add(w) = 0;
            }
        }
    }
    total as c_int
}

// strtof32 → strtof, strtof64/f32x → strtod, strtof64x/f128 → strtold
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof32(nptr: *const c_char, endptr: *mut *mut c_char) -> f32 {
    unsafe { crate::stdlib_abi::strtof(nptr, endptr) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof32_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    loc: *mut c_void,
) -> f32 {
    unsafe { crate::stdlib_abi::strtof_l(nptr, endptr, loc) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof32x(nptr: *const c_char, endptr: *mut *mut c_char) -> f64 {
    unsafe { crate::stdlib_abi::strtod(nptr, endptr) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof32x_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    loc: *mut c_void,
) -> f64 {
    unsafe { crate::stdlib_abi::strtod_l(nptr, endptr, loc) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof64(nptr: *const c_char, endptr: *mut *mut c_char) -> f64 {
    unsafe { crate::stdlib_abi::strtod(nptr, endptr) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof64_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    loc: *mut c_void,
) -> f64 {
    unsafe { crate::stdlib_abi::strtod_l(nptr, endptr, loc) }
}
/// `strtof64x` — `_Float64x` is x87 80-bit on x86-64, the same ABI class as
/// `long double`, so this returns in ST(0) exactly like
/// [`crate::stdlib_abi::strtold`]. It previously returned `f64`, which meant a
/// C caller read an untouched x87 register.
///
/// # Safety
///
/// Same contract as C's `strtof64x`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[unsafe(naked)]
pub unsafe extern "C" fn strtof64x(_nptr: *const c_char, _endptr: *mut *mut c_char) {
    core::arch::naked_asm!(
        "sub rsp, 24",
        "mov rdx, rsp",
        "call {into}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        into = sym crate::stdlib_abi::strtold_into,
    )
}

/// `strtof64x` on AArch64 — `_Float64x` is IEEE 754 binary128 (returned in `q0`).
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof64x(nptr: *const c_char, endptr: *mut *mut c_char) -> f128 {
    unsafe { strtof128(nptr, endptr) }
}

/// `strtof64x` where `_Float64x` is neither x87 nor binary128.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof64x(nptr: *const c_char, endptr: *mut *mut c_char) -> f64 {
    unsafe { crate::stdlib_abi::strtod(nptr, endptr) }
}
/// `strtof64x_l` — `_Float64x` is x87 80-bit on x86-64, the same ABI class as
/// `long double`, so this returns in ST(0) exactly like
/// [`crate::stdlib_abi::strtold`]. It previously returned `f64`, which meant a
/// C caller read an untouched x87 register.
///
/// # Safety
///
/// Same contract as C's `strtof64x_l`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[unsafe(naked)]
pub unsafe extern "C" fn strtof64x_l(
    _nptr: *const c_char,
    _endptr: *mut *mut c_char,
    _loc: *mut c_void,
) {
    // Preserve the explicit locale in RDX and pass the output slot in RCX.
    core::arch::naked_asm!(
        "sub rsp, 24",
        "mov rcx, rsp",
        "call {into}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        into = sym crate::stdlib_abi::strtold_l_into,
    )
}

/// `strtof64x_l` on AArch64 — `_Float64x` is IEEE 754 binary128 (returned in `q0`).
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof64x_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    loc: *mut c_void,
) -> f128 {
    unsafe { strtof128_l(nptr, endptr, loc) }
}

/// `strtof64x_l` where `_Float64x` is neither x87 nor binary128.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof64x_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    loc: *mut c_void,
) -> f64 {
    unsafe { crate::stdlib_abi::strtod_l(nptr, endptr, loc) }
}
unsafe fn strtof128_bits(nptr: *const c_char, endptr: *mut *mut c_char) -> u128 {
    unsafe { strtof128_in(nptr, endptr, crate::locale_abi::NumericLocale::current()) }
}

unsafe fn strtof128_in(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    locale: crate::locale_abi::NumericLocale,
) -> u128 {
    if nptr.is_null() {
        if !endptr.is_null() {
            unsafe { *endptr = nptr.cast_mut() };
        }
        return 0;
    }
    let rounding = RoundingMode::current();
    let (parsed, consumed, _) = unsafe {
        crate::stdlib_abi::parse_narrow_float(nptr, locale, |bytes| {
            crate::stdlib_abi::parse_float_c(bytes, BinaryFormat::Binary128, rounding)
        })
    };
    if !endptr.is_null() {
        unsafe { *endptr = nptr.add(consumed).cast_mut() };
    }
    crate::stdlib_abi::apply_float_status(parsed.status);
    parsed.bits
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof128(nptr: *const c_char, endptr: *mut *mut c_char) -> f128 {
    f128::from_bits(unsafe { strtof128_bits(nptr, endptr) })
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strtof128_l(
    nptr: *const c_char,
    endptr: *mut *mut c_char,
    loc: *mut c_void,
) -> f128 {
    let Some(locale) = crate::locale_abi::NumericLocale::for_handle(loc) else {
        unsafe { set_abi_errno(libc::EINVAL) };
        if !endptr.is_null() {
            unsafe { *endptr = nptr.cast_mut() };
        }
        return 0.0;
    };
    f128::from_bits(unsafe { strtof128_in(nptr, endptr, locale) })
}

// wcstof32 → wcstof, wcstof64/f32x → wcstod, wcstof64x/f128 → wcstold
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof32(nptr: *const WcharT, endptr: *mut *mut WcharT) -> f32 {
    unsafe { crate::wchar_abi::wcstof(nptr.cast(), endptr.cast()) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof32_l(
    nptr: *const WcharT,
    endptr: *mut *mut WcharT,
    loc: *mut c_void,
) -> f32 {
    unsafe { crate::wchar_abi::wcstof_l(nptr.cast(), endptr.cast(), loc) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof32x(nptr: *const WcharT, endptr: *mut *mut WcharT) -> f64 {
    unsafe { crate::wchar_abi::wcstod(nptr.cast(), endptr.cast()) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof32x_l(
    nptr: *const WcharT,
    endptr: *mut *mut WcharT,
    loc: *mut c_void,
) -> f64 {
    unsafe { crate::wchar_abi::wcstod_l(nptr.cast(), endptr.cast(), loc) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof64(nptr: *const WcharT, endptr: *mut *mut WcharT) -> f64 {
    unsafe { crate::wchar_abi::wcstod(nptr.cast(), endptr.cast()) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof64_l(
    nptr: *const WcharT,
    endptr: *mut *mut WcharT,
    loc: *mut c_void,
) -> f64 {
    unsafe { crate::wchar_abi::wcstod_l(nptr.cast(), endptr.cast(), loc) }
}
/// `wcstof64x` — `_Float64x` is x87 80-bit on x86-64, the same ABI class as
/// `long double`, so this returns in ST(0) exactly like
/// [`crate::stdlib_abi::strtold`]. It previously returned `f64`, which meant a
/// C caller read an untouched x87 register.
///
/// # Safety
///
/// Same contract as C's `wcstof64x`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[unsafe(naked)]
pub unsafe extern "C" fn wcstof64x(_nptr: *const WcharT, _endptr: *mut *mut WcharT) {
    core::arch::naked_asm!(
        "sub rsp, 24",
        "mov rdx, rsp",
        "call {into}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        into = sym crate::wchar_abi::wcstold_into,
    )
}

/// `wcstof64x` on AArch64 — `_Float64x` is IEEE 754 binary128 (returned in `q0`).
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof64x(nptr: *const WcharT, endptr: *mut *mut WcharT) -> f128 {
    unsafe { wcstof128(nptr, endptr) }
}

/// `wcstof64x` where `_Float64x` is neither x87 nor binary128.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof64x(nptr: *const WcharT, endptr: *mut *mut WcharT) -> f64 {
    unsafe { crate::wchar_abi::wcstod(nptr.cast(), endptr.cast()) }
}
/// `wcstof64x_l` — `_Float64x` is x87 80-bit on x86-64, the same ABI class as
/// `long double`, so this returns in ST(0) exactly like
/// [`crate::stdlib_abi::strtold`]. It previously returned `f64`, which meant a
/// C caller read an untouched x87 register.
///
/// # Safety
///
/// Same contract as C's `wcstof64x_l`.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[unsafe(naked)]
pub unsafe extern "C" fn wcstof64x_l(
    _nptr: *const WcharT,
    _endptr: *mut *mut WcharT,
    _loc: *mut c_void,
) {
    // Preserve the explicit locale in RDX and pass the output slot in RCX.
    core::arch::naked_asm!(
        "sub rsp, 24",
        "mov rcx, rsp",
        "call {into}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        into = sym crate::wchar_abi::wcstold_l_into,
    )
}

/// `wcstof64x_l` on AArch64 — `_Float64x` is IEEE 754 binary128 (returned in `q0`).
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof64x_l(
    nptr: *const WcharT,
    endptr: *mut *mut WcharT,
    loc: *mut c_void,
) -> f128 {
    unsafe { wcstof128_l(nptr, endptr, loc) }
}

/// `wcstof64x_l` where `_Float64x` is neither x87 nor binary128.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof64x_l(
    nptr: *const WcharT,
    endptr: *mut *mut WcharT,
    loc: *mut c_void,
) -> f64 {
    unsafe { crate::wchar_abi::wcstod_l(nptr.cast(), endptr.cast(), loc) }
}
/// Wide binary128 uses the same locale projection and bounded C-token parser
/// as the other widths, with one output byte per consumed wide character.
unsafe fn wcstof128_bits(nptr: *const WcharT, endptr: *mut *mut WcharT) -> u128 {
    unsafe { wcstof128_in(nptr, endptr, crate::locale_abi::NumericLocale::current()) }
}

unsafe fn wcstof128_in(
    nptr: *const WcharT,
    endptr: *mut *mut WcharT,
    locale: crate::locale_abi::NumericLocale,
) -> u128 {
    if nptr.is_null() {
        if !endptr.is_null() {
            unsafe { *endptr = nptr.cast_mut() };
        }
        return 0;
    }
    let rounding = RoundingMode::current();
    let (parsed, consumed, _) = unsafe {
        crate::wchar_abi::wide_parse_float(
            nptr.cast(),
            locale,
            |bytes| crate::stdlib_abi::parse_float_c(bytes, BinaryFormat::Binary128, rounding),
            |_value, _prefix, range_error| range_error,
        )
    };
    if !endptr.is_null() {
        unsafe { *endptr = nptr.add(consumed).cast_mut() };
    }
    crate::stdlib_abi::apply_float_status(parsed.status);
    parsed.bits
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof128(nptr: *const WcharT, endptr: *mut *mut WcharT) -> f128 {
    f128::from_bits(unsafe { wcstof128_bits(nptr, endptr) })
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstof128_l(
    nptr: *const WcharT,
    endptr: *mut *mut WcharT,
    loc: *mut c_void,
) -> f128 {
    let Some(locale) = crate::locale_abi::NumericLocale::for_handle(loc) else {
        unsafe { set_abi_errno(libc::EINVAL) };
        if !endptr.is_null() {
            unsafe { *endptr = nptr.cast_mut() };
        }
        return 0.0;
    };
    f128::from_bits(unsafe { wcstof128_in(nptr, endptr, locale) })
}

// Wide string extras
// wcstoq/wcstouq: native aliases for wcstoll/wcstoull
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstoq(nptr: *const WcharT, endptr: *mut *mut WcharT, base: c_int) -> i64 {
    unsafe { crate::wchar_abi::wcstoll(nptr, endptr, base) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcstouq(
    nptr: *const WcharT,
    endptr: *mut *mut WcharT,
    base: c_int,
) -> u64 {
    unsafe { crate::wchar_abi::wcstoull(nptr, endptr, base) }
}
// wcswcs: native — find wide substring (deprecated alias for wcsstr)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wcswcs(big: *const WcharT, little: *const WcharT) -> *mut WcharT {
    // wcswcs is a deprecated synonym for wcsstr. Route to the deployed fused wcsstr
    // (first-wchar scan + Two-Way; O(n+m), no whole-haystack prescan) instead of the
    // old naive O(n*m) double-loop-with-full-prescan (the substring anti-pattern the
    // rest of the family already retired). Null handling is preserved unchanged.
    if big.is_null() || little.is_null() {
        return std::ptr::null_mut();
    }
    unsafe { super::wchar_abi::wcsstr(big.cast::<u32>(), little.cast::<u32>()).cast::<WcharT>() }
}
// wmempcpy: native — copy n wchars via SIMD/TSM wmemcpy and return pointer past end
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn wmempcpy(dest: *mut WcharT, src: *const WcharT, n: SizeT) -> *mut WcharT {
    if dest.is_null() {
        return std::ptr::null_mut();
    }
    if n == 0 || src.is_null() {
        return dest;
    }
    let mut copy_n = n;
    if !crate::runtime_policy::strict_passthrough_active()
        && crate::runtime_policy::mode().heals_enabled()
    {
        let req_bytes = n.saturating_mul(std::mem::size_of::<WcharT>());
        let dst_cap = crate::string_abi::known_remaining_for_write(dest as usize, req_bytes)
            .map(|rem| rem / std::mem::size_of::<WcharT>());
        let src_cap = known_remaining(src as usize).map(|rem| rem / std::mem::size_of::<WcharT>());
        let limit = match (dst_cap, src_cap) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };
        if let Some(cap) = limit
            && cap < copy_n
        {
            frankenlibc_membrane::heal::global_healing_policy().record(
                "wide_string",
                "wmempcpy",
                &frankenlibc_membrane::heal::HealingAction::ClampSize {
                    requested: n,
                    clamped: cap,
                },
                frankenlibc_membrane::heal::RepairLogContext::new(0, Some(dest as usize)),
            );
            copy_n = cap;
        }
    }
    if copy_n > 0 {
        unsafe { crate::wchar_abi::wmemcpy(dest.cast::<u32>(), src.cast::<u32>(), copy_n) };
    }
    unsafe { dest.add(copy_n) }
}
// Use the supplied locale for the complete parse, including composite directives.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn strptime_l(
    s: *const c_char,
    fmt: *const c_char,
    tm: *mut c_void,
    loc: *mut c_void,
) -> *mut c_char {
    crate::locale_abi::with_locale(loc, || unsafe {
        super::time_abi::strptime(s, fmt, tm.cast())
    })
}

// ==========================================================================
// __res_* resolver internals (33 symbols)
// ==========================================================================
// __res_dnok: validate escaped DNS presentation and wire-name limits.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_dnok(dn: *const c_char) -> c_int {
    unsafe { res_dnok(dn) }
}
// __res_hnok: GNU hostname predicate over decoded DNS labels.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_hnok(dn: *const c_char) -> c_int {
    unsafe { res_hnok(dn) }
}
// __res_init: native — forward to our res_init
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_init() -> c_int {
    unsafe { super::unistd_abi::res_init() }
}
// __res_mailok: check if mail domain name is valid
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_mailok(dn: *const c_char) -> c_int {
    unsafe { res_mailok(dn) }
}
// __res_mkquery: build a DNS query packet in the caller's buffer.
// QUERY and NOTIFY use the calling thread's public resolver state.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_mkquery(
    op: c_int,
    dname: *const c_char,
    class: c_int,
    typ: c_int,
    data: *const c_void,
    datalen: c_int,
    newrr: *const c_void,
    buf: *mut c_void,
    buflen: c_int,
) -> c_int {
    // SAFETY: the shared boundary validates the caller's strings and output.
    unsafe {
        crate::resolv_state::global::mkquery(
            op,
            dname,
            class,
            typ,
            (data, datalen, newrr),
            buf,
            buflen,
        )
    }
}

// __res_nclose: release only native allocations owned by this resolver state.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_nclose(_statp: *mut c_void) {
    // SAFETY: the native boundary validates the caller-owned state and buffers.
    unsafe { crate::resolv_state::close(_statp) }
}

// __res_ninit: initialize independent caller-owned resolver configuration.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_ninit(_statp: *mut c_void) -> c_int {
    // SAFETY: the native boundary validates the caller-owned state and buffers.
    unsafe { crate::resolv_state::init(_statp) }
}

// __res_nmkquery: build from the caller state, including RD and AD options.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_nmkquery(
    _statp: *mut c_void,
    op: c_int,
    dname: *const c_char,
    class: c_int,
    typ: c_int,
    data: *const c_void,
    datalen: c_int,
    newrr: *const c_void,
    buf: *mut c_void,
    buflen: c_int,
) -> c_int {
    // SAFETY: the native boundary validates the caller-owned state and buffers.
    unsafe {
        crate::resolv_state::mkquery(
            _statp, op, dname, class, typ, data, datalen, newrr, buf, buflen,
        )
    }
}

// __res_nquery: query through the caller endpoints and update its error slot.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_nquery(
    _statp: *mut c_void,
    dname: *const c_char,
    class: c_int,
    typ: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    // SAFETY: the native boundary validates the caller-owned state and buffers.
    unsafe { crate::resolv_state::query(_statp, dname, class, typ, answer, anslen) }
}

// __res_nquerydomain: use the caller state for an exact combined name.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_nquerydomain(
    _statp: *mut c_void,
    name: *const c_char,
    domain: *const c_char,
    class: c_int,
    typ: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    // SAFETY: the native boundary validates the caller-owned state and buffers.
    unsafe { crate::resolv_state::querydomain(_statp, name, domain, class, typ, answer, anslen) }
}

// __res_nsearch: apply the caller search list, ndots and search option flags.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_nsearch(
    _statp: *mut c_void,
    dname: *const c_char,
    class: c_int,
    typ: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    // SAFETY: the native boundary validates the caller-owned state and buffers.
    unsafe { crate::resolv_state::search(_statp, dname, class, typ, answer, anslen) }
}

// __res_nsend: send through a snapshot of the caller endpoints and options.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_nsend(
    _statp: *mut c_void,
    msg: *const c_void,
    msglen: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    // SAFETY: the native boundary validates the caller-owned state and buffers.
    unsafe { crate::resolv_state::send(_statp, msg, msglen, answer, anslen) }
}
// __res_ownok: hostname predicate with an optional initial wildcard label.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_ownok(dn: *const c_char) -> c_int {
    unsafe { res_ownok(dn) }
}
// __res_query: native — forward to our res_query
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_query(
    dname: *const c_char,
    class: c_int,
    typ: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    unsafe { super::unistd_abi::res_query(dname, class, typ, answer.cast(), anslen) }
}
// __res_querydomain: combine the name and suffix using this thread's state.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_querydomain(
    name: *const c_char,
    domain: *const c_char,
    class: c_int,
    typ: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    // SAFETY: the shared boundary copies both strings before writing output.
    unsafe { crate::resolv_state::global::querydomain(name, domain, class, typ, answer, anslen) }
}
// __res_randomid: generate a random 16-bit DNS query ID
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_randomid() -> c_int {
    res_randomid()
}
// res_randomid: native random ID helper for DNS queries
fn res_randomid() -> c_int {
    use std::sync::atomic::{AtomicU32, Ordering};
    // Simple LCG seeded from thread ID + time
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let mut val = COUNTER.fetch_add(1, Ordering::Relaxed);
    // Mix with a time-based value for randomness
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let _ = unsafe {
        raw_syscall::sys_clock_gettime(libc::CLOCK_MONOTONIC, (&mut ts) as *mut _ as *mut u8)
    };
    val = val.wrapping_add(ts.tv_nsec as u32);
    val = val.wrapping_mul(1103515245).wrapping_add(12345);
    ((val >> 16) & 0xFFFF) as c_int
}
// __res_search: native — forward to our res_search
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_search(
    dname: *const c_char,
    class: c_int,
    typ: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    unsafe { super::unistd_abi::res_search(dname, class, typ, answer.cast(), anslen) }
}
// __res_send: raw messages use the same peer/question-bound UDP/TCP engine
// as native host lookup. Do not maintain a second, ID-only UDP receiver here.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_send(
    msg: *const c_void,
    msglen: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    // SAFETY: the shared boundary checks spans before socket I/O and permits
    // the caller to reuse its message storage for the answer.
    unsafe { crate::resolv_state::global::send(msg, msglen, answer, anslen) }
}

// __res_state: stable, initially zeroed public state for the calling thread.
// Legacy APIs initialize it on first use; direct callers can configure it and
// pass it to res_n*. Both TLS backends preserve its address and alignment.
//
// ALIGNMENT IS LOAD-BEARING. `__res_state()` hands this address to the caller as
// a `struct __res_state *`, and that struct is pointers, ints and longs — a
// caller reading or writing any field does a pointer-width access. A bare
// `[u8; 640]` has align 1, so the struct the caller sees can begin at any
// address the TLS block happens to give. Same class as the re_comp buffer below
// and the getmntent buffer in unistd_abi, both of which aborted with
// `misaligned pointer dereference` before their first assertion;
// `#[repr(C, align(8))]` pins offset 0 and the alignment so a pointer cast to the
// wrapper is also a valid pointer to its bytes.
#[repr(C, align(8))]
struct ResStateBuf([u8; 640]);

impl Drop for ResStateBuf {
    fn drop(&mut self) {
        // SAFETY: the aligned state remains live during its destructor. close
        // releases only native-owned configuration, never caller overrides.
        unsafe { crate::resolv_state::close(self.0.as_mut_ptr().cast()) };
    }
}

#[cfg(feature = "owned-tls-cache")]
static RES_STATE_OWNED_TLS: crate::owned_tls_cache::OwnedTlsCache<ResStateBuf> =
    crate::owned_tls_cache::OwnedTlsCache::new(empty_res_state);

#[cfg(feature = "owned-tls-cache")]
fn empty_res_state() -> ResStateBuf {
    ResStateBuf([0u8; 640])
}

#[cfg(not(feature = "owned-tls-cache"))]
thread_local! {
    static RES_STATE: crate::util::TlsHeapCell<std::cell::UnsafeCell<ResStateBuf>> =
        const { crate::util::TlsHeapCell::new() };
}

#[inline]
fn res_state_ptr() -> *mut c_void {
    #[cfg(feature = "owned-tls-cache")]
    {
        RES_STATE_OWNED_TLS.with(|state| state.0.as_mut_ptr().cast::<c_void>())
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        RES_STATE
            .with(|slot| slot.with_zeroed(None, |state| state.get().cast::<u8>().cast::<c_void>()))
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __res_state() -> *mut c_void {
    res_state_ptr()
}

// ==========================================================================
// res_*ok: GNU DNS presentation predicates over decoded RFC 1035 labels
// ==========================================================================

fn resolver_predicate_result(
    result: Result<bool, frankenlibc_core::resolv::dns_name::NameError>,
) -> c_int {
    match result {
        Ok(valid) => c_int::from(valid),
        Err(_) => {
            // SAFETY: updates only this thread's ABI errno. GNU's name parser
            // reports malformed escapes and wire-length violations as EMSGSIZE;
            // character-only rejection and successful checks leave errno alone.
            unsafe { set_abi_errno(libc::EMSGSIZE) };
            0
        }
    }
}

// res_hnok: glibc-compatible hostname-label predicate.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_hnok(dn: *const c_char) -> c_int {
    let Some(bytes) = (unsafe { dns_c_string_bytes(dn) }) else {
        return 0;
    };
    resolver_predicate_result(frankenlibc_core::resolv::dns_name::check_hostname(&bytes))
}

// res_dnok: structurally valid DNS presentation, including escaped binary labels.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_dnok(dn: *const c_char) -> c_int {
    let Some(bytes) = (unsafe { dns_c_string_bytes(dn) }) else {
        return 0;
    };
    resolver_predicate_result(frankenlibc_core::resolv::dns_name::check_domain_name(
        &bytes,
    ))
}

// res_mailok: root, or a mailbox label followed by a nonempty hostname domain.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_mailok(dn: *const c_char) -> c_int {
    let Some(bytes) = (unsafe { dns_c_string_bytes(dn) }) else {
        return 0;
    };
    resolver_predicate_result(frankenlibc_core::resolv::dns_name::check_mailbox_name(
        &bytes,
    ))
}
// res_mkquery: public alias for __res_mkquery (RFC 1035 query construction)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_mkquery(
    op: c_int,
    dname: *const c_char,
    class: c_int,
    typ: c_int,
    data: *const c_void,
    datalen: c_int,
    newrr: *const c_void,
    buf: *mut c_void,
    buflen: c_int,
) -> c_int {
    unsafe { __res_mkquery(op, dname, class, typ, data, datalen, newrr, buf, buflen) }
}
// res_nmkquery: stateful alias for __res_nmkquery
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_nmkquery(
    statp: *mut c_void,
    op: c_int,
    dname: *const c_char,
    class: c_int,
    typ: c_int,
    data: *const c_void,
    datalen: c_int,
    newrr: *const c_void,
    buf: *mut c_void,
    buflen: c_int,
) -> c_int {
    unsafe {
        __res_nmkquery(
            statp, op, dname, class, typ, data, datalen, newrr, buf, buflen,
        )
    }
}
// res_nquery: stateful alias for __res_nquery
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_nquery(
    statp: *mut c_void,
    dname: *const c_char,
    class: c_int,
    typ: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    unsafe { __res_nquery(statp, dname, class, typ, answer, anslen) }
}
// res_nquerydomain: stateful alias for __res_nquerydomain
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_nquerydomain(
    statp: *mut c_void,
    name: *const c_char,
    domain: *const c_char,
    class: c_int,
    typ: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    unsafe { __res_nquerydomain(statp, name, domain, class, typ, answer, anslen) }
}
// res_nsearch: stateful alias for __res_nsearch
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_nsearch(
    statp: *mut c_void,
    dname: *const c_char,
    class: c_int,
    typ: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    unsafe { __res_nsearch(statp, dname, class, typ, answer, anslen) }
}
// res_nsend: stateful alias for __res_nsend
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_nsend(
    statp: *mut c_void,
    msg: *const c_void,
    msglen: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    unsafe { __res_nsend(statp, msg, msglen, answer, anslen) }
}
// res_ownok: hostname predicate with an optional initial wildcard label.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_ownok(dn: *const c_char) -> c_int {
    let Some(bytes) = (unsafe { dns_c_string_bytes(dn) }) else {
        return 0;
    };
    resolver_predicate_result(frankenlibc_core::resolv::dns_name::check_owner_name(&bytes))
}
// res_querydomain: public alias for __res_querydomain
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_querydomain(
    name: *const c_char,
    domain: *const c_char,
    class: c_int,
    typ: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    unsafe { __res_querydomain(name, domain, class, typ, answer, anslen) }
}
// res_send: public alias for __res_send
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn res_send(
    msg: *const c_void,
    msglen: c_int,
    answer: *mut c_void,
    anslen: c_int,
) -> c_int {
    unsafe { __res_send(msg, msglen, answer, anslen) }
}

// ==========================================================================
// __nss_* public symbols (7)
// ==========================================================================
// Runtime source selection feeds the native files/DNS and loaded NSS module
// dispatchers. __nss_lookup_function preserves GNU-owned action lists for
// interposed service modules. Other legacy private service_user operations
// below remain unavailable; they do not share the Rust-owned policy model.
// NSS_STATUS_TRYAGAIN = -2, NSS_STATUS_UNAVAIL = -1, NSS_STATUS_NOTFOUND = 0
// __nss_configure_lookup: process-local source selection for live dispatchers.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_configure_lookup(
    db: *const c_char,
    service_line: *const c_char,
) -> c_int {
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    if db.is_null() || service_line.is_null() {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }
    // SAFETY: callers supply terminated database and service-list strings.
    // Tracked allocations retain their exact bounds during the scans.
    let (db_len, db_terminated) = unsafe { scan_c_string(db, known_remaining(db as usize)) };
    let (line_len, line_terminated) =
        unsafe { scan_c_string(service_line, known_remaining(service_line as usize)) };
    if !db_terminated || !line_terminated {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }
    // SAFETY: the preceding scans established readable byte spans.
    let database = unsafe { std::slice::from_raw_parts(db.cast::<u8>(), db_len) };
    let line = unsafe { std::slice::from_raw_parts(service_line.cast::<u8>(), line_len) };
    match crate::nss_module::configure_lookup(database, line) {
        Ok(()) => {
            unsafe { set_abi_errno(saved_errno) };
            0
        }
        Err(crate::nss_module::ConfigureError::UnknownDatabase) => {
            unsafe { set_abi_errno(saved_errno) };
            -1
        }
        Err(crate::nss_module::ConfigureError::InvalidServiceLine) => {
            unsafe { set_abi_errno(libc::EINVAL) };
            -1
        }
    }
}
// __nss_database_lookup: look up NSS database — return UNAVAIL
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_database_lookup(
    _database: *const c_char,
    _alt: *const c_char,
    _defconf: *const c_char,
    _ni: *mut *mut c_void,
) -> c_int {
    -1 // NSS_STATUS_UNAVAIL
}
// __nss_group_lookup: NSS group lookup — return UNAVAIL (use grp_abi instead)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_group_lookup(
    _status: *mut c_int,
    _nip: *mut *mut c_void,
    _name: *const c_char,
    _group: *mut c_void,
) -> c_int {
    -1
}
// __nss_hostname_digits_dots: check if hostname is numeric dotted — return 0 (not numeric)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_hostname_digits_dots(
    _name: *const c_char,
    _resbuf: *mut c_void,
) -> c_int {
    0 // not a numeric address, use normal resolution
}
// __nss_hosts_lookup: NSS hosts lookup — return UNAVAIL (use resolv_abi instead)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_hosts_lookup(
    _status: *mut c_int,
    _nip: *mut *mut c_void,
    _name: *const c_char,
    _result: *mut c_void,
) -> c_int {
    -1
}
// __nss_next: advance to next NSS service — return UNAVAIL (no modules)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_next(
    _ni: *mut *mut c_void,
    _fct_name: *const c_char,
    _status: *mut c_int,
    _all_values: c_int,
) -> c_int {
    -1
}
// __nss_passwd_lookup: NSS passwd lookup — return UNAVAIL (use pwd_abi instead)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_passwd_lookup(
    _status: *mut c_int,
    _nip: *mut *mut c_void,
    _name: *const c_char,
    _result: *mut c_void,
) -> c_int {
    -1
}

/// Resolve a function in a host-owned NSS action-list entry. This is the
/// counterpart to __nss_database_get for loaded GNU service modules.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_lookup_function(
    ni: *mut c_void,
    fct_name: *const c_char,
) -> *mut c_void {
    // SAFETY: the bridge leaves the host's opaque service layout untouched.
    unsafe { crate::nss_host_compat::lookup_function(ni, fct_name) }
}

/// Select a configured hosts callback, with an optional fallback name.
/// Like the other lookup2 helpers, this initializes an action-list cursor;
/// it does not itself perform a hostname lookup.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_hosts_lookup2(
    nip: *mut *mut c_void,
    name: *const c_char,
    fallback: *const c_char,
    callback: *mut *mut c_void,
) -> c_int {
    unsafe {
        crate::nss_host_compat::database_lookup(
            "__nss_hosts_lookup2",
            5,
            nip,
            name,
            fallback,
            callback,
        )
    }
}

/// Advance according to the current service's action for the value status.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nss_next2(
    ni: *mut *mut c_void,
    fct_name: *const c_char,
    fct2_name: *const c_char,
    fctp: *mut *mut c_void,
    status: c_int,
    all_values: c_int,
) -> c_int {
    unsafe { crate::nss_host_compat::next(ni, fct_name, fct2_name, fctp, status, all_values) }
}

// ==========================================================================
// __nl_langinfo_l and locale internals (4 symbols)
// ==========================================================================
// --- Native locale: forward to locale_abi implementations ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nl_langinfo_l(item: c_int, loc: *mut c_void) -> *const c_char {
    unsafe { crate::locale_abi::nl_langinfo_l(item, loc) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __newlocale(
    mask: c_int,
    locale: *const c_char,
    base: *mut c_void,
) -> *mut c_void {
    unsafe { crate::locale_abi::newlocale(mask, locale, base) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __freelocale(loc: *mut c_void) {
    unsafe { crate::locale_abi::freelocale(loc) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __uselocale(loc: *mut c_void) -> *mut c_void {
    unsafe { crate::locale_abi::uselocale(loc) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __duplocale(loc: *mut c_void) -> *mut c_void {
    unsafe { crate::locale_abi::duplocale(loc) }
}
// __dcgettext/__dgettext: glibc's internal aliases of dcgettext/dgettext.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __dcgettext(
    domainname: *const c_char,
    msgid: *const c_char,
    category: c_int,
) -> *mut c_char {
    unsafe {
        crate::locale_abi::dcigettext(domainname, msgid, std::ptr::null(), false, 1, category)
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __dgettext(
    domainname: *const c_char,
    msgid: *const c_char,
) -> *mut c_char {
    unsafe { crate::locale_abi::dgettext(domainname, msgid) }
}

// ==========================================================================
// ns_name_* DNS name manipulation (7 symbols)
// ==========================================================================
/// `ns_name_skip` — advance pointer past a compressed domain name (RFC 1035).
///
/// Unlike `dn_skipname` which returns bytes consumed, this advances `*ptrptr`
/// in-place and returns 0 on success, -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_skip(ptrptr: *mut *const c_void, eom: *const c_void) -> c_int {
    if ptrptr.is_null() || eom.is_null() {
        return -1;
    }
    let ptr = unsafe { *ptrptr } as *const u8;
    let eom = eom as *const u8;
    let ptr_addr = ptr as usize;
    let eom_addr = eom as usize;
    if ptr.is_null() || ptr_addr >= eom_addr {
        return -1;
    }
    let span_len = eom_addr - ptr_addr;
    if span_len > isize::MAX as usize || tracked_region_too_short_addr(ptr_addr, span_len) {
        return -1;
    }
    let buf = unsafe { std::slice::from_raw_parts(ptr, span_len) };
    match frankenlibc_core::resolv::dns_name::name_skip(buf) {
        Ok(n) => {
            unsafe { *ptrptr = ptr.add(n) as *const c_void };
            0
        }
        Err(_) => -1,
    }
}

/// True if a presentation DNS name is fully qualified — i.e. it ends with an
/// UNESCAPED trailing dot (the root label). This is what glibc/BIND
/// `ns_name_pton` reports via its 0/1 return value: `"a.b."` → true,
/// `"a.b"` → false, `"."` → true, `""` → false, and an escaped trailing dot
/// such as `"x\\."` → false (the `.` is a literal label byte, not a separator).
fn dns_name_fully_qualified(name: &[u8]) -> bool {
    if name.last() != Some(&b'.') {
        return false;
    }
    // Count consecutive backslashes immediately preceding the trailing '.'.
    // An even count means the '.' is unescaped (a real root separator).
    let mut backslashes = 0usize;
    let mut i = name.len() - 1;
    while i > 0 && name[i - 1] == b'\\' {
        backslashes += 1;
        i -= 1;
    }
    backslashes.is_multiple_of(2)
}

/// `ns_name_ntop` — convert uncompressed wire-format labels to dotted text (RFC 1035).
///
/// Walks length-prefixed labels and emits dot-separated text with escaping for
/// special characters. Returns the number of bytes written INCLUDING the NUL
/// terminator (matching glibc/BIND `ns_name_ntop`), or -1.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_ntop(
    src: *const c_void,
    dst: *mut c_char,
    dstsiz: SizeT,
) -> c_int {
    if src.is_null() || dst.is_null() {
        // SAFETY: errno belongs to the calling thread.
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }
    if dstsiz == 0 {
        // SAFETY: errno belongs to the calling thread.
        unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
        return -1;
    }
    // SAFETY: the bounded walker validates each label before advancing.
    let Some(wire_len) = (unsafe {
        bounded_dns_wire_name_len(
            src as *const u8,
            frankenlibc_core::resolv::dns_name::NS_MAXDNAME,
        )
    }) else {
        // SAFETY: errno belongs to the calling thread.
        unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
        return -1;
    };
    // SAFETY: the walker established a complete readable wire name.
    let wire = unsafe { std::slice::from_raw_parts(src as *const u8, wire_len) };
    let effective_dstsiz = effective_output_len(dst.cast(), dstsiz);
    // SAFETY: the caller's writable extent is further bounded for tracked memory.
    let out = unsafe { std::slice::from_raw_parts_mut(dst as *mut u8, effective_dstsiz) };
    match frankenlibc_core::resolv::dns_name::name_ntop(wire, out) {
        // The public ABI includes the NUL; the core result is its index.
        Ok(n) => (n + 1) as c_int,
        Err(_) => {
            // SAFETY: errno belongs to the calling thread.
            unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
            -1
        }
    }
}

/// `ns_name_pton` — convert dotted text to uncompressed wire-format labels (RFC 1035).
///
/// Thin shim over `frankenlibc_core::resolv::dns_name::name_pton`.
/// Returns -1 with errno EMSGSIZE for malformed DNS presentation, wire-length
/// violations or an insufficient destination buffer. Returns `1` for a fully
/// qualified name (unescaped trailing dot), `0` otherwise. Both success cases
/// write the wire bytes to `dst` and preserve errno, matching glibc/BIND.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_pton(
    src: *const c_char,
    dst: *mut c_void,
    dstsiz: SizeT,
) -> c_int {
    if src.is_null() || dst.is_null() {
        return -1;
    }
    if dstsiz == 0 {
        unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
        return -1;
    }
    let Some(name_bytes) = (unsafe { dns_c_string_bytes(src) }) else {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    };
    let effective_dstsiz = effective_output_len(dst, dstsiz);
    let out = unsafe { std::slice::from_raw_parts_mut(dst as *mut u8, effective_dstsiz) };
    match frankenlibc_core::resolv::dns_name::name_pton(&name_bytes, out) {
        // glibc/BIND ns_name_pton returns 1 for a fully-qualified name (the
        // input ended in an unescaped root dot) and 0 otherwise — NOT the
        // wire byte count.
        Ok(_) => i32::from(dns_name_fully_qualified(&name_bytes)),
        Err(_) => {
            unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
            -1
        }
    }
}

/// `ns_name_unpack` — decompress a compressed wire-format name to uncompressed labels.
///
/// Follows compression pointers within `[msg, eom)` starting at `src`, writing
/// uncompressed labels to `dst[..dstsiz]`. Returns bytes consumed from `src`, or -1.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_unpack(
    msg: *const c_void,
    eom: *const c_void,
    src: *const c_void,
    dst: *mut c_void,
    dstsiz: SizeT,
) -> c_int {
    let msg = msg as *const u8;
    let eom = eom as *const u8;
    let src = src as *const u8;
    let dst = dst as *mut u8;
    if msg.is_null() || eom.is_null() || src.is_null() || dst.is_null() || dstsiz == 0 {
        return -1;
    }
    let Some((msg_len, src_offset)) = dns_message_span_offsets(msg, eom, src) else {
        return -1;
    };
    let msg_slice = unsafe { std::slice::from_raw_parts(msg, msg_len) };
    let effective_dstsiz = effective_output_len(dst.cast(), dstsiz);
    let out = unsafe { std::slice::from_raw_parts_mut(dst, effective_dstsiz) };
    match frankenlibc_core::resolv::dns_name::name_unpack(msg_slice, src_offset, out) {
        Ok(n) => n as c_int,
        Err(_) => -1,
    }
}

/// `ns_name_pack` — compress uncompressed wire labels into a DNS message.
///
/// Takes uncompressed labels from `src`, writes compressed format to `dst[..dstlen]`.
/// Uses `dnptrs`/`lastdnptr` for compression pointer matching.
/// Returns bytes written to dst, or -1.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_pack(
    src: *const c_void,
    dst: *mut c_void,
    dstlen: c_int,
    _dnptrs: *mut *const c_void,
    _lastdnptr: *mut *const c_void,
) -> c_int {
    let src = src as *const u8;
    let dst = dst as *mut u8;
    if src.is_null() || dst.is_null() || dstlen < 1 {
        return -1;
    }
    let Some(src_len) = (unsafe {
        bounded_dns_wire_name_len(src, frankenlibc_core::resolv::dns_name::NS_MAXCDNAME)
    }) else {
        return -1;
    };
    let src_slice = unsafe { std::slice::from_raw_parts(src, src_len) };
    let effective_dstlen = effective_output_len(dst.cast(), dstlen as usize);
    let r = unsafe {
        crate::unistd_abi::pack_name_with_dnptrs(
            src_slice,
            dst,
            effective_dstlen,
            _dnptrs as *mut *mut u8,
            _lastdnptr as *mut *mut u8,
        )
    };
    if r < 0 {
        unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
    }
    r
}

/// `ns_name_compress` — convert dotted text to compressed wire format (RFC 1035).
///
/// Equivalent to `ns_name_pton` + `ns_name_pack`. Returns bytes written, or -1.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_compress(
    src: *const c_char,
    dst: *mut c_void,
    dstlen: SizeT,
    dnptrs: *mut *const c_void,
    lastdnptr: *mut *const c_void,
) -> c_int {
    // Stage 1: text → uncompressed wire labels (stack buffer).
    let mut wire_buf = [0u8; 256]; // NS_MAXCDNAME
    let ret = unsafe { ns_name_pton(src, wire_buf.as_mut_ptr() as *mut c_void, wire_buf.len()) };
    if ret < 0 {
        return -1;
    }
    // Stage 2: pack (with potential compression).
    unsafe {
        ns_name_pack(
            wire_buf.as_ptr() as *const c_void,
            dst,
            dstlen.min(c_int::MAX as usize) as c_int,
            dnptrs,
            lastdnptr,
        )
    }
}

/// `ns_name_uncompress` — decompress wire-format name to dotted text (RFC 1035).
///
/// Equivalent to `ns_name_unpack` + `ns_name_ntop`. Returns bytes consumed from
/// `src` in the wire message, or -1.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ns_name_uncompress(
    msg: *const c_void,
    eom: *const c_void,
    src: *const c_void,
    dst: *mut c_char,
    dstsiz: SizeT,
) -> c_int {
    // Stage 1: decompress → uncompressed wire labels.
    let mut wire_buf = [0u8; 256]; // NS_MAXCDNAME
    let consumed = unsafe {
        ns_name_unpack(
            msg,
            eom,
            src,
            wire_buf.as_mut_ptr() as *mut c_void,
            wire_buf.len(),
        )
    };
    if consumed < 0 {
        return -1;
    }
    // Stage 2: wire labels → dotted text.
    let text_ret = unsafe { ns_name_ntop(wire_buf.as_ptr() as *const c_void, dst, dstsiz) };
    if text_ret < 0 {
        return -1;
    }
    consumed
}

// __dn_* DNS name aliases — forward to our native implementations
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __dn_comp(
    exp_dn: *const c_char,
    comp_dn: *mut c_void,
    length: c_int,
    dnptrs: *mut *mut c_void,
    lastdnptr: *mut *mut c_void,
) -> c_int {
    unsafe {
        super::unistd_abi::dn_comp(
            exp_dn,
            comp_dn.cast(),
            length,
            dnptrs.cast(),
            lastdnptr.cast(),
        )
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __dn_expand(
    msg: *const c_void,
    eomorig: *const c_void,
    comp_dn: *const c_void,
    exp_dn: *mut c_char,
    length: c_int,
) -> c_int {
    unsafe {
        super::unistd_abi::dn_expand(msg.cast(), eomorig.cast(), comp_dn.cast(), exp_dn, length)
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __dn_skipname(comp_dn: *const c_void, eom: *const c_void) -> c_int {
    unsafe { super::unistd_abi::dn_skipname(comp_dn.cast(), eom.cast()) }
}

// ==========================================================================
// obstack (10 symbols) — native implementation
// ==========================================================================
// Obstack is a stack allocator: objects grow incrementally, finalize in LIFO order.
// Must match glibc's struct obstack binary layout for ABI compatibility.

// Chunk header — matches glibc's struct _obstack_chunk
#[repr(C)]
struct ObstackChunk {
    limit: *mut u8, // one past end of chunk
    prev: *mut ObstackChunk, // previous chunk in list
                    // contents follow (flexible array member)
}

// Must match glibc's struct obstack layout (x86_64)
#[repr(C)]
struct Obstack {
    chunk_size: i64,          // preferred chunk size
    chunk: *mut ObstackChunk, // current chunk
    object_base: *mut u8,     // start of current object
    next_free: *mut u8,       // next free byte
    chunk_limit: *mut u8,     // end of current chunk
    temp: i64,                // temporary (union of ptrdiff_t and void*)
    alignment_mask: i32,      // alignment mask for each object
    // 4 bytes padding (repr(C))
    chunkfun: *mut c_void,  // allocation function pointer
    freefun: *mut c_void,   // deallocation function pointer
    extra_arg: *mut c_void, // first arg for chunk alloc/dealloc
    flags: u32,             // bit 0: use_extra_arg, bit 1: maybe_empty_object, bit 2: alloc_failed
}

const OBSTACK_FLAG_USE_EXTRA_ARG: u32 = 1;
const OBSTACK_FLAG_MAYBE_EMPTY: u32 = 2;
const OBSTACK_FLAG_ALLOC_FAILED: u32 = 4;
const OBSTACK_CHUNK_OVERHEAD: usize = std::mem::size_of::<ObstackChunk>();
const OBSTACK_DEFAULT_SIZE: usize = 4096 - OBSTACK_CHUNK_OVERHEAD;
const OBSTACK_MAX_ALIGNMENT: usize = 1usize << 30;
const OBSTACK_MAX_CHUNK_SIZE: usize = i32::MAX as usize;

const OBSTACK_DEFAULT_ALIGNMENT: usize = {
    let ptr_align = std::mem::size_of::<*mut c_void>();
    if ptr_align < 16 { 16 } else { ptr_align }
};

fn obstack_normalized_alignment(alignment: c_int) -> Option<usize> {
    if alignment < 0 {
        return None;
    }
    let align = if alignment == 0 {
        OBSTACK_DEFAULT_ALIGNMENT
    } else {
        (alignment as usize).checked_next_power_of_two()?
    };
    (align <= OBSTACK_MAX_ALIGNMENT).then_some(align)
}

unsafe extern "C" fn obstack_print_and_abort() {
    const MSG: &[u8] = b"memory exhausted\n";
    let _ = unsafe { raw_syscall::sys_write(2, MSG.as_ptr(), MSG.len()) };
    let code = unsafe { std::ptr::read_volatile(std::ptr::addr_of!(obstack_exit_failure)) };
    unsafe { crate::stdlib_abi::exit(code) };
}

unsafe fn obstack_call_alloc_failed_handler() {
    let raw = unsafe { std::ptr::read_volatile(std::ptr::addr_of!(obstack_alloc_failed_handler)) };
    if !raw.is_null() {
        let handler: unsafe extern "C-unwind" fn() = unsafe { std::mem::transmute(raw) };
        unsafe { handler() };
    } else {
        unsafe { obstack_print_and_abort() };
    }
}

fn obstack_chunk_total(payload_size: usize, align: usize) -> Option<usize> {
    payload_size
        .checked_add(OBSTACK_CHUNK_OVERHEAD)?
        .checked_add(align.checked_sub(1)?)
}

fn obstack_align_addr(addr: usize, align: usize) -> Option<usize> {
    Some(addr.checked_add(align.checked_sub(1)?)? & !(align - 1))
}

fn obstack_normalized_chunk_size(size: c_int) -> Option<usize> {
    if size < 0 {
        return None;
    }
    let chunk_size = if size == 0 {
        OBSTACK_DEFAULT_SIZE
    } else {
        size as usize
    };
    (chunk_size <= OBSTACK_MAX_CHUNK_SIZE).then_some(chunk_size)
}

unsafe fn obstack_call_chunkfun(h: *const Obstack, size: usize) -> *mut u8 {
    type ChunkFn = unsafe extern "C-unwind" fn(usize) -> *mut u8;
    type ChunkFnExtra = unsafe extern "C-unwind" fn(*mut c_void, usize) -> *mut u8;
    unsafe {
        // Copy fields into locals before invoking the foreign callback so no
        // shared `&Obstack` reference stays live across user code or C-unwind.
        let flags = (*h).flags;
        let chunkfun = (*h).chunkfun;
        let extra_arg = (*h).extra_arg;
        if flags & OBSTACK_FLAG_USE_EXTRA_ARG != 0 {
            let f: ChunkFnExtra = std::mem::transmute(chunkfun);
            f(extra_arg, size)
        } else {
            let f: ChunkFn = std::mem::transmute(chunkfun);
            f(size)
        }
    }
}

unsafe fn obstack_call_freefun(h: *const Obstack, ptr: *mut u8) {
    type FreeFn = unsafe extern "C-unwind" fn(*mut u8);
    type FreeFnExtra = unsafe extern "C-unwind" fn(*mut c_void, *mut u8);
    unsafe {
        let flags = (*h).flags;
        let freefun = (*h).freefun;
        let extra_arg = (*h).extra_arg;
        if flags & OBSTACK_FLAG_USE_EXTRA_ARG != 0 {
            let f: FreeFnExtra = std::mem::transmute(freefun);
            f(extra_arg, ptr);
        } else {
            let f: FreeFn = std::mem::transmute(freefun);
            f(ptr);
        }
    }
}

unsafe fn obstack_begin_common(
    h: *mut c_void,
    size: c_int,
    alignment: c_int,
    chunkfun: *mut c_void,
    freefun: *mut c_void,
    extra_arg: Option<*mut c_void>,
) -> c_int {
    if h.is_null() || chunkfun.is_null() || freefun.is_null() {
        return 0;
    }
    let h = h as *mut Obstack;
    let Some(align) = obstack_normalized_alignment(alignment) else {
        return 0;
    };
    let Some(chunk_size) = obstack_normalized_chunk_size(size) else {
        return 0;
    };
    let Some(total) = obstack_chunk_total(chunk_size, align) else {
        return 0;
    };

    unsafe {
        (*h).chunk_size = chunk_size as i64;
        (*h).alignment_mask = (align - 1) as i32;
        (*h).chunk = std::ptr::null_mut();
        (*h).object_base = std::ptr::null_mut();
        (*h).next_free = std::ptr::null_mut();
        (*h).chunk_limit = std::ptr::null_mut();
        (*h).chunkfun = chunkfun;
        (*h).freefun = freefun;
        if let Some(arg) = extra_arg {
            (*h).extra_arg = arg;
            (*h).flags = OBSTACK_FLAG_USE_EXTRA_ARG;
        } else {
            (*h).extra_arg = std::ptr::null_mut();
            (*h).flags = 0;
        }

        // Allocate first chunk (after `extra_arg`, `use_extra_arg`, and null
        // chunk pointers are set so a C-unwind or cleanup call to `_obstack_free`
        // never observes uninitialized stack pointers).
        let raw = obstack_call_chunkfun(h, total);
        if raw.is_null() {
            (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED;
            obstack_call_alloc_failed_handler();
            return 0;
        }
        let chunk = raw as *mut ObstackChunk;
        (*chunk).limit = raw.add(total);
        (*chunk).prev = std::ptr::null_mut();
        let contents = raw.add(OBSTACK_CHUNK_OVERHEAD);
        // Align contents before publishing `(*h).chunk` so error-path `freefun`
        // (and any C-unwind out of it) never leaves a dangling chunk pointer.
        let Some(aligned_addr) = obstack_align_addr(contents as usize, align) else {
            (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED;
            obstack_call_freefun(h, raw);
            return 0;
        };
        let aligned = aligned_addr as *mut u8;
        if aligned >= (*chunk).limit {
            (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED;
            obstack_call_freefun(h, raw);
            return 0;
        }
        (*h).chunk = chunk;
        (*h).object_base = aligned;
        (*h).next_free = aligned;
        (*h).chunk_limit = (*chunk).limit;
    }
    1 // success
}

// _obstack_begin: initialize obstack with malloc/free-style allocators
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _obstack_begin(
    h: *mut c_void,
    size: c_int,
    alignment: c_int,
    chunkfun: *mut c_void,
    freefun: *mut c_void,
) -> c_int {
    unsafe { obstack_begin_common(h, size, alignment, chunkfun, freefun, None) }
}

// _obstack_begin_1: like _obstack_begin but with extra_arg for chunkfun/freefun
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _obstack_begin_1(
    h: *mut c_void,
    size: c_int,
    alignment: c_int,
    chunkfun: *mut c_void,
    freefun: *mut c_void,
    arg: *mut c_void,
) -> c_int {
    unsafe { obstack_begin_common(h, size, alignment, chunkfun, freefun, Some(arg)) }
}

// _obstack_newchunk: allocate a new chunk when current is full
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _obstack_newchunk(h: *mut c_void, length: c_int) {
    if h.is_null() {
        return;
    }
    let h = h as *mut Obstack;
    let Ok(length) = usize::try_from(length) else {
        unsafe { (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED };
        return;
    };
    unsafe {
        let Some(obj_size) = ((*h).next_free as usize).checked_sub((*h).object_base as usize)
        else {
            (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED;
            return;
        };
        let Some(needed_payload) = obj_size.checked_add(length) else {
            (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED;
            return;
        };
        let chunk_size = usize::try_from((*h).chunk_size).unwrap_or(0);
        // Geometric growth matching glibc `malloc/obstack.c`:
        // `obj_size + length + (obj_size >> 3) + 100` (minimum `chunk_size`).
        let geometric_payload = needed_payload
            .saturating_add(obj_size >> 3)
            .saturating_add(100);
        let new_size = geometric_payload.max(chunk_size);
        let Some(align) = usize::try_from((*h).alignment_mask)
            .ok()
            .and_then(|mask| mask.checked_add(1))
        else {
            (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED;
            return;
        };
        let Some(total) = obstack_chunk_total(new_size, align)
            .or_else(|| obstack_chunk_total(needed_payload.max(chunk_size), align))
        else {
            (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED;
            return;
        };

        let raw = obstack_call_chunkfun(h, total);
        if raw.is_null() {
            (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED;
            obstack_call_alloc_failed_handler();
            return;
        }
        let new_chunk = raw as *mut ObstackChunk;
        let old_chunk = (*h).chunk;
        (*new_chunk).limit = raw.add(total);
        (*new_chunk).prev = old_chunk;

        let contents = raw.add(OBSTACK_CHUNK_OVERHEAD);
        let Some(aligned_addr) = obstack_align_addr(contents as usize, align) else {
            obstack_call_freefun(h, raw);
            (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED;
            return;
        };
        let aligned = aligned_addr as *mut u8;
        let Some(aligned_end_addr) = aligned_addr.checked_add(obj_size) else {
            obstack_call_freefun(h, raw);
            (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED;
            return;
        };
        if aligned_end_addr > (*new_chunk).limit as usize {
            obstack_call_freefun(h, raw);
            (*h).flags |= OBSTACK_FLAG_ALLOC_FAILED;
            return;
        }

        // Copy existing object data to new chunk
        if obj_size > 0 {
            std::ptr::copy_nonoverlapping((*h).object_base, aligned, obj_size);
        }

        // If the object being moved was the ONLY object in `old_chunk` (and
        // `maybe_empty_object` is clear, meaning no earlier zero-length object
        // could sit at the same base), unlink and free `old_chunk` to avoid
        // O(N^2) chunk leaks while growing large objects.
        let old_contents_aligned = (!old_chunk.is_null())
            .then(|| {
                let old_contents = (old_chunk as *mut u8).add(OBSTACK_CHUNK_OVERHEAD);
                obstack_align_addr(old_contents as usize, align)
            })
            .flatten();
        if ((*h).flags & OBSTACK_FLAG_MAYBE_EMPTY == 0)
            && old_contents_aligned == Some((*h).object_base as usize)
        {
            (*new_chunk).prev = (*old_chunk).prev;
            (*h).chunk = new_chunk;
            (*h).object_base = aligned;
            (*h).next_free = aligned.add(obj_size);
            (*h).chunk_limit = (*new_chunk).limit;
            // Free `old_chunk` only AFTER linking `new_chunk` into `*h`, so a
            // C++ exception unwinding through `freefun` never leaves `(*h).chunk`
            // dangling at `old_chunk` (or leaks `new_chunk`).
            obstack_call_freefun(h, old_chunk as *mut u8);
            return;
        }
        (*h).flags &= !OBSTACK_FLAG_MAYBE_EMPTY;

        (*h).chunk = new_chunk;
        (*h).object_base = aligned;
        (*h).next_free = aligned.add(obj_size);
        (*h).chunk_limit = (*new_chunk).limit;
    }
}

// _obstack_free: free objects allocated after `obj` (LIFO). If obj is NULL, free everything.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn _obstack_free(h: *mut c_void, obj: *mut c_void) {
    if h.is_null() {
        return;
    }
    let h = h as *mut Obstack;
    unsafe {
        let obj = obj as *mut u8;
        let mut chunk = (*h).chunk;

        // Walk chunks, freeing any that don't contain obj
        while !chunk.is_null() {
            let chunk_start = (chunk as *mut u8).add(OBSTACK_CHUNK_OVERHEAD);
            let chunk_end = (*chunk).limit;
            if !obj.is_null() && obj >= chunk_start && obj <= chunk_end {
                // obj is in this chunk — stop here
                (*h).object_base = obj;
                (*h).next_free = obj;
                (*h).chunk_limit = chunk_end;
                (*h).chunk = chunk;
                (*h).flags |= OBSTACK_FLAG_MAYBE_EMPTY;
                return;
            }
            let prev = (*chunk).prev;
            // Unlink `chunk` from `*h` and mark `maybe_empty_object` BEFORE
            // calling `freefun`, matching glibc and ensuring a C++ unwind never
            // leaves `(*h).chunk` dangling at an already-freed chunk.
            (*h).chunk = prev;
            (*h).flags |= OBSTACK_FLAG_MAYBE_EMPTY;
            if prev.is_null() {
                (*h).object_base = std::ptr::null_mut();
                (*h).next_free = std::ptr::null_mut();
                (*h).chunk_limit = std::ptr::null_mut();
            } else {
                let prev_limit = (*prev).limit;
                (*h).object_base = prev_limit;
                (*h).next_free = prev_limit;
                (*h).chunk_limit = prev_limit;
            }
            obstack_call_freefun(h, chunk as *mut u8);
            chunk = prev;
        }

        // If we freed everything (obj was NULL or not found), reset to empty state
        (*h).chunk = std::ptr::null_mut();
        (*h).object_base = std::ptr::null_mut();
        (*h).next_free = std::ptr::null_mut();
        (*h).chunk_limit = std::ptr::null_mut();
    }
}

// _obstack_allocated_p: return 1 if obj is within any chunk of this obstack
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _obstack_allocated_p(h: *mut c_void, obj: *const c_void) -> c_int {
    if h.is_null() || obj.is_null() {
        return 0;
    }
    let h = h as *const Obstack;
    let obj = obj as *const u8;
    unsafe {
        let mut chunk = (*h).chunk;
        while !chunk.is_null() {
            let chunk_start = (chunk as *const u8).add(OBSTACK_CHUNK_OVERHEAD);
            let chunk_end = (*chunk).limit as *const u8;
            if obj >= chunk_start && obj <= chunk_end {
                return 1;
            }
            chunk = (*chunk).prev;
        }
    }
    0
}

// _obstack_memory_used: total bytes in all chunks
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _obstack_memory_used(h: *mut c_void) -> c_int {
    if h.is_null() {
        return 0;
    }
    let h = h as *const Obstack;
    let mut total: usize = 0;
    unsafe {
        let mut chunk = (*h).chunk;
        while !chunk.is_null() {
            total = total.saturating_add(((*chunk).limit as usize).saturating_sub(chunk as usize));
            chunk = (*chunk).prev;
        }
    }
    total as c_int
}

// __obstack_printf_chk / __obstack_vprintf_chk: fortified printf to obstack.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __obstack_printf_chk(
    h: *mut c_void,
    flag: c_int,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    unsafe { crate::fortify_abi::fortify_check_format_narrow(flag, fmt) };
    let ap = (&mut args) as *mut _ as *mut c_void;
    unsafe { super::unistd_abi::obstack_vprintf(h, fmt, ap) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __obstack_vprintf_chk(
    h: *mut c_void,
    flag: c_int,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    unsafe { crate::fortify_abi::fortify_check_format_narrow(flag, fmt) };
    unsafe { super::unistd_abi::obstack_vprintf(h, fmt, ap) }
}

// obstack globals
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut obstack_alloc_failed_handler: *mut c_void =
    obstack_print_and_abort as unsafe extern "C" fn() as *const () as *mut c_void;

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut obstack_exit_failure: c_int = 1;

// ==========================================================================
// inet6_opt_* / inet6_option_* / inet6_rth_* (19 symbols)
// ==========================================================================
// ---------------------------------------------------------------------------
// inet6_opt_* — IPv6 hop-by-hop/destination option extension header helpers
// (RFC 3542 section 10). Pure buffer manipulation, no syscalls.
// ---------------------------------------------------------------------------

// IPv6 extension header: [next_hdr: u8, hdr_ext_len: u8, options...]
// Options are TLV: [type: u8, len: u8, value: [u8; len]]
// Pad1 (type 0): single 0x00 byte (no length/value)
// PadN (type 1): [0x01, N-2, 0x00 * (N-2)]

/// Compute padding needed to reach alignment `align` at offset `off`.
fn inet6_opt_pad(off: usize, align: usize) -> usize {
    if align <= 1 {
        return 0;
    }
    let rem = off % align;
    if rem == 0 { 0 } else { align - rem }
}

/// Write padding bytes into buffer at `off`. Pad1 for 1 byte, PadN for 2+.
fn inet6_opt_write_pad(buf: &mut [u8], off: usize, padlen: usize) {
    if padlen == 0 {
        return;
    }
    if padlen == 1 {
        buf[off] = 0; // Pad1
    } else {
        buf[off] = 1; // PadN type
        buf[off + 1] = (padlen - 2) as u8;
        for i in 2..padlen {
            buf[off + i] = 0;
        }
    }
}

/// `inet6_opt_init` — initialize a hop-by-hop/destination options extension header.
///
/// If extbuf is NULL, returns the initial header size (2).
/// Otherwise initializes the 2-byte header and returns 2.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_init(extbuf: *mut c_void, extlen: c_int) -> c_int {
    if extbuf.is_null() {
        return 2; // sizeof(struct ip6_hbh)
    }
    // glibc requires a positive multiple of 8, at most 256*8 bytes.
    if extlen <= 0 || extlen % 8 != 0 || extlen > 256 * 8 {
        return -1;
    }
    if tracked_output_too_short(extbuf, 2) {
        return -1;
    }
    // Header Ext Length, in 8-octet units minus the first 8. glibc bases this on
    // the BUFFER length (not the eventual used length) and leaves the next-header
    // byte (ip6h_nxt) untouched.
    unsafe {
        *(extbuf as *mut u8).add(1) = (extlen / 8 - 1) as u8;
    }
    2
}

/// `inet6_opt_append` — append an option to the extension header buffer.
///
/// Adds padding for alignment, then the option type+length header.
/// Returns new offset, or -1 on error. Sets `*databufp` to where the caller
/// should write option data.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_append(
    extbuf: *mut c_void,
    extlen: c_int,
    offset: c_int,
    typ: u8,
    // glibc's prototype types this `socklen_t` (32-bit), NOT size_t — declaring
    // it `usize` would read the undefined upper 32 bits of the argument register.
    len: u32,
    align: u8,
    databufp: *mut *mut c_void,
) -> c_int {
    // glibc rejects align > len as well (an option cannot be aligned more
    // strictly than its own data length).
    if offset < 2
        || len > 255
        || align == 0
        || (align & (align - 1)) != 0
        || align > 8
        || align as u32 > len
    {
        return -1;
    }
    // Types 0 and 1 are reserved for padding.
    if typ == 0 || typ == 1 {
        return -1;
    }
    let off = offset as usize;
    let al = align as usize;
    // glibc aligns the option DATA, which starts after the 2-byte ip6_opt header:
    // npad = (align - (offset + 2) % align) & (align - 1).
    let padlen = inet6_opt_pad(off + 2, al);
    let needed = padlen + 2 + len as usize; // 2 for type+length bytes
    let new_off = off + needed;

    if extbuf.is_null() {
        return new_off as c_int;
    }
    if extlen < 0 {
        return -1;
    }
    let effective_extlen = effective_output_len(extbuf, extlen as usize);
    if new_off > effective_extlen {
        return -1;
    }
    let buf = unsafe { std::slice::from_raw_parts_mut(extbuf as *mut u8, effective_extlen) };
    inet6_opt_write_pad(buf, off, padlen);
    let opt_start = off + padlen;
    buf[opt_start] = typ;
    buf[opt_start + 1] = len as u8;
    if !databufp.is_null() {
        unsafe { *databufp = buf.as_mut_ptr().add(opt_start + 2) as *mut c_void };
    }
    new_off as c_int
}

/// `inet6_opt_finish` — finalize extension header with trailing padding.
///
/// Pads to 8-byte boundary and updates the Header Ext Length field.
/// Returns total header length, or -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_finish(
    extbuf: *mut c_void,
    extlen: c_int,
    offset: c_int,
) -> c_int {
    if offset < 2 {
        return -1;
    }
    let off = offset as usize;
    let padlen = inet6_opt_pad(off, 8);
    let total = off + padlen;

    if extbuf.is_null() {
        return total as c_int;
    }
    if extlen < 0 {
        return -1;
    }
    let effective_extlen = effective_output_len(extbuf, extlen as usize);
    if total > effective_extlen {
        return -1;
    }
    let buf = unsafe { std::slice::from_raw_parts_mut(extbuf as *mut u8, effective_extlen) };
    inet6_opt_write_pad(buf, off, padlen);
    // glibc's inet6_opt_finish only appends trailing padding; it does NOT touch
    // the Header Ext Length field (that was set by inet6_opt_init from the buffer
    // size). Writing it here would diverge from glibc.
    total as c_int
}

/// `inet6_opt_set_val` — copy value into option data area.
///
/// Returns offset + vallen.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_set_val(
    databuf: *mut c_void,
    offset: c_int,
    val: *const c_void,
    vallen: c_int,
) -> c_int {
    if databuf.is_null() || val.is_null() || offset < 0 || vallen < 0 {
        return -1;
    }
    let off = offset as usize;
    let len = vallen as usize;
    let Some(data_addr) = (databuf as usize).checked_add(off) else {
        return -1;
    };
    if tracked_region_too_short_addr(data_addr, len)
        || tracked_region_too_short_addr(val as usize, len)
    {
        return -1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(val as *const u8, (databuf as *mut u8).add(off), len);
    }
    offset + vallen
}

/// `inet6_opt_get_val` — copy value from option data area.
///
/// Returns offset + vallen.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_get_val(
    databuf: *mut c_void,
    offset: c_int,
    val: *mut c_void,
    vallen: c_int,
) -> c_int {
    if databuf.is_null() || val.is_null() || offset < 0 || vallen < 0 {
        return -1;
    }
    let off = offset as usize;
    let len = vallen as usize;
    let Some(data_addr) = (databuf as usize).checked_add(off) else {
        return -1;
    };
    if tracked_region_too_short_addr(data_addr, len)
        || tracked_region_too_short_addr(val as usize, len)
    {
        return -1;
    }
    unsafe {
        std::ptr::copy_nonoverlapping((databuf as *const u8).add(off), val as *mut u8, len);
    }
    offset + vallen
}

/// `inet6_opt_next` — iterate to the next option in the extension header.
///
/// Skips padding options (Pad1/PadN). Returns new offset, or -1 if no more.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_next(
    extbuf: *mut c_void,
    extlen: c_int,
    offset: c_int,
    typep: *mut u8,
    // glibc's prototype types this `socklen_t *` (32-bit) — using `*mut usize`
    // here would write 8 bytes into a caller's 4-byte socklen_t, corrupting the
    // adjacent 4 bytes.
    lenp: *mut u32,
    databufp: *mut *mut c_void,
) -> c_int {
    if extbuf.is_null() || offset < 2 || extlen < 2 {
        return -1;
    }
    if tracked_region_too_short_addr(extbuf as usize, extlen as usize)
        || (!typep.is_null()
            && tracked_region_too_short_addr(typep as usize, core::mem::size_of::<u8>()))
        || (!lenp.is_null()
            && tracked_region_too_short_addr(lenp as usize, core::mem::size_of::<u32>()))
        || (!databufp.is_null()
            && tracked_region_too_short_addr(
                databufp as usize,
                core::mem::size_of::<*mut c_void>(),
            ))
    {
        return -1;
    }
    let buf = unsafe { std::slice::from_raw_parts(extbuf as *const u8, extlen as usize) };
    let mut pos = offset as usize;

    loop {
        if pos >= buf.len() {
            return -1;
        }
        let t = buf[pos];
        if t == 0 {
            // Pad1.
            pos += 1;
            continue;
        }
        if pos + 1 >= buf.len() {
            return -1;
        }
        let l = buf[pos + 1] as usize;
        if pos + 2 + l > buf.len() {
            return -1;
        }
        if t == 1 {
            // PadN — skip.
            pos += 2 + l;
            continue;
        }
        // Real option found.
        if !typep.is_null() {
            unsafe { *typep = t };
        }
        if !lenp.is_null() {
            unsafe { *lenp = l as u32 };
        }
        if !databufp.is_null() {
            unsafe { *databufp = (extbuf as *mut u8).add(pos + 2) as *mut c_void };
        }
        return (pos + 2 + l) as c_int;
    }
}

/// `inet6_opt_find` — find the next option of a specific type.
///
/// Calls inet6_opt_next repeatedly until the requested type is found.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_opt_find(
    extbuf: *mut c_void,
    extlen: c_int,
    offset: c_int,
    typ: u8,
    lenp: *mut u32, // socklen_t * (see inet6_opt_next)
    databufp: *mut *mut c_void,
) -> c_int {
    let mut cur_off = offset;
    let mut found_type: u8 = 0;
    loop {
        let next =
            unsafe { inet6_opt_next(extbuf, extlen, cur_off, &mut found_type, lenp, databufp) };
        if next < 0 {
            return -1;
        }
        if found_type == typ {
            return next;
        }
        cur_off = next;
    }
}

// ---------------------------------------------------------------------------
// inet6_option_* — deprecated RFC 2292 option helpers (superseded by inet6_opt_*)
// These operate on cmsghdr-based ancillary data. Return -1 / NULL to deny usage
// of deprecated API without breaking linkage.
// ---------------------------------------------------------------------------

// RFC 2292 IPv6 Hop-by-Hop / Destination option helpers. Faithful port of
// glibc's inet/inet6_option.c (deprecated by RFC 3542 but still shipped and
// fully functional). The cmsghdr layout on this target is
// `{ size_t cmsg_len; int cmsg_level; int cmsg_type; }` (16 bytes, the data
// area follows at offset 16); `struct ip6_ext { u8 ip6e_nxt; u8 ip6e_len; }`.
const I6O_CMSG_HDR: usize = 16; // CMSG_LEN(0) / CMSG_DATA offset
const I6O_IP6_EXT: usize = 2; // sizeof(struct ip6_ext)
const I6O_PAD1: u8 = 0; // IP6OPT_PAD1
const I6O_PADN: u8 = 1; // IP6OPT_PADN
const I6O_IPPROTO_IPV6: c_int = 41;
const I6O_HOPOPTS: c_int = 54; // IPV6_HOPOPTS
const I6O_DSTOPTS: c_int = 59; // IPV6_DSTOPTS

#[inline]
unsafe fn i6o_cmsg_len(cmsg: *const u8) -> usize {
    unsafe { (cmsg as *const usize).read() }
}
#[inline]
unsafe fn i6o_set_cmsg_len(cmsg: *mut u8, v: usize) {
    unsafe { (cmsg as *mut usize).write(v) };
}

/// glibc `add_pad`: writes a Pad1/PadN option of `len` bytes at the current end
/// of the option area and grows `cmsg_len` by `len`.
unsafe fn i6o_add_pad(cmsg: *mut u8, len: usize) {
    unsafe {
        let clen = i6o_cmsg_len(cmsg);
        // p = CMSG_DATA(cmsg) + (cmsg_len - CMSG_LEN(0)) = cmsg + cmsg_len.
        let p = cmsg.add(clen);
        if len == 1 {
            *p = I6O_PAD1;
        } else if len != 0 {
            *p = I6O_PADN;
            *p.add(1) = (len - 2) as u8;
            core::ptr::write_bytes(p.add(2), 0, len - 2);
        }
        i6o_set_cmsg_len(cmsg, clen + len);
    }
}

/// glibc `option_alloc`: reserve `datalen` bytes (aligned `multx`n + `plusy`)
/// for a new option and update the extension-header length. Returns the start of
/// the reserved option space, or NULL on a bad alignment / overflow.
unsafe fn i6o_option_alloc(cmsg: *mut u8, datalen: c_int, multx: c_int, plusy: c_int) -> *mut u8 {
    unsafe {
        if (multx != 1 && multx != 2 && multx != 4 && multx != 8) || !(0..=7).contains(&plusy) {
            return core::ptr::null_mut();
        }
        let mut dsize = i6o_cmsg_len(cmsg) - I6O_CMSG_HDR;
        if dsize == 0 {
            i6o_set_cmsg_len(cmsg, i6o_cmsg_len(cmsg) + I6O_IP6_EXT);
            dsize = I6O_IP6_EXT;
        }
        let m = multx as usize;
        i6o_add_pad(cmsg, ((m - (dsize & (m - 1))) & (m - 1)) + plusy as usize);

        // result = CMSG_DATA + (cmsg_len - CMSG_LEN(0)) = cmsg + cmsg_len.
        let result = cmsg.add(i6o_cmsg_len(cmsg));
        i6o_set_cmsg_len(cmsg, i6o_cmsg_len(cmsg) + datalen as usize);

        dsize = i6o_cmsg_len(cmsg) - I6O_CMSG_HDR;
        i6o_add_pad(cmsg, (8 - (dsize & 7)) & 7);

        let len8b = (i6o_cmsg_len(cmsg) - I6O_CMSG_HDR) / 8 - 1;
        if len8b >= 256 {
            return core::ptr::null_mut();
        }
        // ie->ip6e_len = len8b (second byte of the ip6_ext at CMSG_DATA).
        *cmsg.add(I6O_CMSG_HDR + 1) = len8b as u8;
        result
    }
}

/// glibc `get_opt_end`: given the start of an option, store the address just
/// past it in `*result`. Returns 0 on success or -1 if the option runs past
/// `endp` (a Pad1 is one byte; every other option is `len`+2 bytes).
unsafe fn i6o_get_opt_end(result: &mut *const u8, startp: *const u8, endp: *const u8) -> c_int {
    unsafe {
        if startp >= endp {
            return -1;
        }
        if *startp == I6O_PAD1 {
            *result = startp.add(1);
            return 0;
        }
        if startp.add(2) > endp || startp.add((*startp.add(1)) as usize + 2) > endp {
            return -1;
        }
        *result = startp.add((*startp.add(1)) as usize + 2);
        0
    }
}

/// `inet6_option_space` (RFC 2292 6.3.1): bytes needed to hold an option as
/// ancillary data — `CMSG_SPACE(roundup(nbytes + sizeof(ip6_ext), 8))`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_option_space(nbytes: c_int) -> c_int {
    // glibc applies no negative guard; reproduce its arithmetic directly.
    let n = nbytes as isize + I6O_IP6_EXT as isize;
    let roundup = (n + 7) & !7;
    // CMSG_SPACE(l) = CMSG_ALIGN(sizeof(cmsghdr)) + CMSG_ALIGN(l); roundup is
    // already 8-aligned, so CMSG_ALIGN(roundup) == roundup.
    (I6O_CMSG_HDR as isize + roundup) as c_int
}

/// `inet6_option_init` (RFC 2292 6.3.2): initialise a cmsghdr for Hop-by-Hop or
/// Destination options. `cmsgp` is `struct cmsghdr **` (an OUT pointer).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_option_init(
    bp: *mut c_void,
    cmsgp: *mut *mut c_void,
    typ: c_int,
) -> c_int {
    if typ != I6O_HOPOPTS && typ != I6O_DSTOPTS {
        return -1;
    }
    let newp = bp.cast::<u8>();
    unsafe {
        i6o_set_cmsg_len(newp, I6O_CMSG_HDR); // CMSG_LEN(0)
        *(newp.add(8) as *mut c_int) = I6O_IPPROTO_IPV6; // cmsg_level
        *(newp.add(12) as *mut c_int) = typ; // cmsg_type
        *cmsgp = bp;
    }
    0
}

/// `inet6_option_append` (RFC 2292 6.3.3): append the option pointed to by
/// `typep` (type byte, length byte, then data) to a cmsg.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_option_append(
    cmsg: *mut c_void,
    typep: *const u8,
    multx: c_int,
    plusy: c_int,
) -> c_int {
    unsafe {
        let len = if *typep == I6O_PAD1 {
            1
        } else {
            *typep.add(1) as c_int + 2
        };
        let ptr = i6o_option_alloc(cmsg.cast::<u8>(), len, multx, plusy);
        if ptr.is_null() {
            return -1;
        }
        core::ptr::copy_nonoverlapping(typep, ptr, len as usize);
        0
    }
}

/// `inet6_option_alloc` (RFC 2292 6.3.4): reserve room for an option and return
/// a pointer to its (caller-filled) type byte, or NULL on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_option_alloc(
    cmsg: *mut c_void,
    datalen: c_int,
    multx: c_int,
    plusy: c_int,
) -> *mut u8 {
    unsafe { i6o_option_alloc(cmsg.cast::<u8>(), datalen, multx, plusy) }
}

/// `inet6_option_next` (RFC 2292 6.3.5): advance `*tptrp` to the next option.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_option_next(cmsg: *const c_void, tptrp: *mut *mut u8) -> c_int {
    unsafe {
        let c = cmsg.cast::<u8>();
        let level = *(c.add(8) as *const c_int);
        let typ = *(c.add(12) as *const c_int);
        if level != I6O_IPPROTO_IPV6 || (typ != I6O_HOPOPTS && typ != I6O_DSTOPTS) {
            return -1;
        }
        let clen = i6o_cmsg_len(c);
        let ip6e = c.add(I6O_CMSG_HDR); // CMSG_DATA
        let ip6e_len = *ip6e.add(1) as usize;
        if clen < I6O_CMSG_HDR + I6O_IP6_EXT || clen < I6O_CMSG_HDR + (ip6e_len + 1) * 8 {
            return -1;
        }
        let endp = ip6e.add((ip6e_len + 1) * 8);
        let first = ip6e.add(I6O_IP6_EXT); // ip6e + 1
        let mut result: *const u8;
        if (*tptrp).is_null() {
            result = first;
        } else {
            if (*tptrp as *const u8) < first {
                return -1;
            }
            result = core::ptr::null();
            if i6o_get_opt_end(&mut result, *tptrp as *const u8, endp) != 0 {
                return -1;
            }
        }
        *tptrp = result as *mut u8;
        // Verify the option we landed on is itself fully in-bounds (glibc returns
        // this directly); use a throwaway out-pointer since only the rc matters.
        let start = result;
        let mut tail: *const u8 = core::ptr::null();
        i6o_get_opt_end(&mut tail, start, endp)
    }
}

/// `inet6_option_find` (RFC 2292 6.3.6): like `inet6_option_next` but scans for
/// the option whose type byte equals `typ`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_option_find(
    cmsg: *const c_void,
    tptrp: *mut *mut u8,
    typ: c_int,
) -> c_int {
    unsafe {
        let c = cmsg.cast::<u8>();
        let level = *(c.add(8) as *const c_int);
        let ctyp = *(c.add(12) as *const c_int);
        if level != I6O_IPPROTO_IPV6 || (ctyp != I6O_HOPOPTS && ctyp != I6O_DSTOPTS) {
            return -1;
        }
        let clen = i6o_cmsg_len(c);
        let ip6e = c.add(I6O_CMSG_HDR);
        let ip6e_len = *ip6e.add(1) as usize;
        if clen < I6O_CMSG_HDR + I6O_IP6_EXT || clen < I6O_CMSG_HDR + (ip6e_len + 1) * 8 {
            return -1;
        }
        let endp = ip6e.add((ip6e_len + 1) * 8);
        let mut next: *const u8;
        if (*tptrp).is_null() {
            next = ip6e.add(I6O_IP6_EXT);
        } else {
            if (*tptrp as *const u8) < ip6e.add(I6O_IP6_EXT) {
                return -1;
            }
            next = core::ptr::null();
            if i6o_get_opt_end(&mut next, *tptrp as *const u8, endp) != 0 {
                return -1;
            }
        }
        let mut result: *const u8;
        loop {
            result = next;
            if i6o_get_opt_end(&mut next, result, endp) != 0 {
                return -1;
            }
            if *result == typ as u8 {
                break;
            }
        }
        *tptrp = result as *mut u8;
        0
    }
}

// ---------------------------------------------------------------------------
// inet6_rth_* — IPv6 routing header manipulation (RFC 3542 section 7).
// Type 0 routing header layout:
//   [next_hdr: u8][hdr_ext_len: u8][type: u8][segleft: u8][reserved: u32]
//   followed by segments × in6_addr (16 bytes each)
// ---------------------------------------------------------------------------

const IN6_ADDR_SIZE: usize = 16;
const RTH0_HDR_SIZE: usize = 8;
// Type 2 (Mobile IPv6) is also standardized.
const IPV6_RTHDR_TYPE_0: c_int = 0;

/// `inet6_rth_space` — return bytes needed for a routing header.
///
/// Type 0: 8 + segments * 16. Returns 0 if type is unsupported or segments < 0.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_rth_space(typ: c_int, segments: c_int) -> c_int {
    if typ != IPV6_RTHDR_TYPE_0 || !(0..=127).contains(&segments) {
        return 0;
    }
    (RTH0_HDR_SIZE + segments as usize * IN6_ADDR_SIZE) as c_int
}

/// `inet6_rth_init` — initialize a routing header buffer.
///
/// Returns bp on success, NULL if bp_len is too small or type is unsupported.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_rth_init(
    bp: *mut c_void,
    bp_len: c_int,
    typ: c_int,
    segments: c_int,
) -> *mut c_void {
    if bp.is_null() || typ != IPV6_RTHDR_TYPE_0 || !(0..=127).contains(&segments) {
        return std::ptr::null_mut();
    }
    let needed = RTH0_HDR_SIZE + segments as usize * IN6_ADDR_SIZE;
    if (bp_len as usize) < needed {
        return std::ptr::null_mut();
    }
    let hdr = bp as *mut u8;
    unsafe {
        *hdr = 0; // Next Header (filled by kernel).
        *hdr.add(1) = (segments * 2) as u8; // Hdr Ext Len in 8-octet units.
        *hdr.add(2) = typ as u8; // Routing type.
        *hdr.add(3) = 0; // Segments left (filled as addresses are added).
        // Reserved field (4 bytes) = 0.
        std::ptr::write_bytes(hdr.add(4), 0, 4);
    }
    bp
}

/// `inet6_rth_add` — add an address to the routing header.
///
/// Increments segments_left and copies the in6_addr. Returns 0 on success, -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_rth_add(bp: *mut c_void, addr: *const c_void) -> c_int {
    if bp.is_null() || addr.is_null() {
        return -1;
    }
    let hdr = bp as *mut u8;
    let hdr_ext_len = unsafe { *hdr.add(1) } as usize;
    let max_segments = hdr_ext_len / 2;
    let seg_left = unsafe { *hdr.add(3) } as usize;
    if seg_left >= max_segments {
        return -1; // No room.
    }
    // Copy address to slot[seg_left].
    let dest = unsafe { hdr.add(RTH0_HDR_SIZE + seg_left * IN6_ADDR_SIZE) };
    unsafe {
        std::ptr::copy_nonoverlapping(addr as *const u8, dest, IN6_ADDR_SIZE);
        *hdr.add(3) = (seg_left + 1) as u8; // Increment segments left.
    }
    0
}

/// `inet6_rth_segments` — return the number of segments in the routing header.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_rth_segments(bp: *const c_void) -> c_int {
    if bp.is_null() {
        return -1;
    }
    let hdr = bp as *const u8;
    let hdr_ext_len = unsafe { *hdr.add(1) } as c_int;
    hdr_ext_len / 2
}

/// `inet6_rth_getaddr` — return pointer to address at given index.
///
/// Returns NULL if index is out of range.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_rth_getaddr(bp: *const c_void, index: c_int) -> *const c_void {
    if bp.is_null() || index < 0 {
        return std::ptr::null();
    }
    let hdr = bp as *const u8;
    let hdr_ext_len = unsafe { *hdr.add(1) } as usize;
    let max_segments = hdr_ext_len / 2;
    if index as usize >= max_segments {
        return std::ptr::null();
    }
    unsafe { hdr.add(RTH0_HDR_SIZE + index as usize * IN6_ADDR_SIZE) as *const c_void }
}

/// `inet6_rth_reverse` — reverse the routing header.
///
/// Copies addresses in reverse order. inp and outp may be the same buffer.
/// Returns 0 on success, -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet6_rth_reverse(inp: *const c_void, outp: *mut c_void) -> c_int {
    if inp.is_null() || outp.is_null() {
        return -1;
    }
    let in_hdr = inp as *const u8;
    let hdr_ext_len = unsafe { *in_hdr.add(1) } as usize;
    let nseg = hdr_ext_len / 2;
    let total_size = RTH0_HDR_SIZE + nseg * IN6_ADDR_SIZE;

    // If inp != outp, copy the header first.
    if inp as *const u8 != outp as *const u8 {
        unsafe { std::ptr::copy_nonoverlapping(in_hdr, outp as *mut u8, RTH0_HDR_SIZE) };
    }

    // Reverse addresses using a temp buffer.
    let mut addrs = vec![[0u8; IN6_ADDR_SIZE]; nseg];
    for (i, addr) in addrs.iter_mut().enumerate().take(nseg) {
        unsafe {
            std::ptr::copy_nonoverlapping(
                in_hdr.add(RTH0_HDR_SIZE + i * IN6_ADDR_SIZE),
                addr.as_mut_ptr(),
                IN6_ADDR_SIZE,
            );
        }
    }
    let out_hdr = outp as *mut u8;
    for (i, addr) in addrs.iter().rev().enumerate().take(nseg) {
        unsafe {
            std::ptr::copy_nonoverlapping(
                addr.as_ptr(),
                out_hdr.add(RTH0_HDR_SIZE + i * IN6_ADDR_SIZE),
                IN6_ADDR_SIZE,
            );
        }
    }
    // Update segments_left to nseg.
    unsafe { *out_hdr.add(3) = nseg as u8 };
    let _ = total_size;
    0
}

// inet legacy (8 symbols)
// inet_lnaof: native — extract local (host) part of IPv4 address
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet_lnaof(inp: c_uint) -> c_uint {
    let a = inp.to_be();
    if a >> 24 < 128 {
        a & 0x00FF_FFFF
    }
    // class A
    else if a >> 24 < 192 {
        a & 0x0000_FFFF
    }
    // class B
    else {
        a & 0x0000_00FF
    } // class C
}
// inet_makeaddr: native — combine net + host into IPv4 address
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet_makeaddr(net: c_uint, host: c_uint) -> c_uint {
    // Per glibc inet_makeaddr semantics, the four ranges are:
    //   net < 128       (class A): (net << 24) | (host & 0x00FF_FFFF)
    //   net < 65536     (class B): (net << 16) | (host & 0x0000_FFFF)
    //   net < 16777216  (class C): (net << 8)  | (host & 0x0000_00FF)
    //   net >= 16777216 (full):    net | host  (already a 32-bit address)
    //
    // The fourth case matters because a left shift by 8 of any net value
    // >= 0x0100_0000 overflows the low byte off the top of u32, mangling
    // the supposedly-passthrough address. Earlier this branch was missing.
    let addr = if net < 128 {
        (net << 24) | (host & 0x00FF_FFFF)
    } else if net < 0x1_0000 {
        (net << 16) | (host & 0x0000_FFFF)
    } else if net < 0x0100_0000 {
        (net << 8) | (host & 0x0000_00FF)
    } else {
        net | host
    };
    addr.to_be()
}
// inet_netof: native — extract network part of IPv4 address
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet_netof(inp: c_uint) -> c_uint {
    let a = inp.to_be();
    if a >> 24 < 128 {
        a >> 24
    }
    // class A
    else if a >> 24 < 192 {
        a >> 16
    }
    // class B
    else {
        a >> 8
    } // class C
}

fn parse_inet_network_component(component: &[u8]) -> Option<u32> {
    if component.is_empty() {
        return None;
    }
    let (base, digits) =
        if component.len() >= 2 && component[0] == b'0' && component[1].eq_ignore_ascii_case(&b'x')
        {
            (16u32, &component[2..])
        } else if component.len() > 1 && component[0] == b'0' {
            (8u32, &component[1..])
        } else {
            (10u32, component)
        };
    if digits.is_empty() {
        return None;
    }

    let mut value = 0u32;
    for &b in digits {
        let digit = match b {
            b'0'..=b'7' => (b - b'0') as u32,
            b'8'..=b'9' if base == 10 => (b - b'0') as u32,
            b'a'..=b'f' if base == 16 => (b - b'a' + 10) as u32,
            b'A'..=b'F' if base == 16 => (b - b'A' + 10) as u32,
            _ => return None,
        };
        if digit >= base {
            return None;
        }
        value = value.checked_mul(base)?.checked_add(digit)?;
        if value > 0xFF {
            return None;
        }
    }
    Some(value)
}

// inet_network: native — parse dotted-decimal to host-order network number
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet_network(cp: *const c_char) -> c_uint {
    let Some(bytes) = (unsafe { bounded_c_string_bytes(cp, INET_TEXT_SCAN_LIMIT) }) else {
        return u32::MAX;
    };
    let mut end = bytes.len();
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let bytes = &bytes[..end];
    if bytes.is_empty() {
        return u32::MAX;
    }

    let mut result: u32 = 0;
    for (parts, component) in bytes.split(|&b| b == b'.').enumerate() {
        if parts >= 4 {
            return u32::MAX;
        }
        let Some(value) = parse_inet_network_component(component) else {
            return u32::MAX;
        };
        result = (result << 8) | value;
    }
    // glibc does NOT left-pad partial dotted-quads. inet_network("127")
    // returns 0x0000007f, not 0x7f000000 — the result is the parsed
    // network number value as-is, so the previous `for _ in parts..3:
    // result <<= 8` shifted it to the wrong bit position whenever
    // fewer than 4 octets were supplied.
    result
}
// inet_nsap_addr: convert hex NSAP address string to binary
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet_nsap_addr(
    cp: *const c_char,
    buf: *mut c_void,
    buflen: c_int,
) -> c_uint {
    if cp.is_null() || buf.is_null() || buflen <= 0 {
        return 0;
    }
    let Some(text) = (unsafe { bounded_c_string_bytes(cp, NSAP_TEXT_SCAN_LIMIT) }) else {
        return 0;
    };
    let effective_buflen = effective_output_len(buf, buflen as usize);
    let dst = unsafe { std::slice::from_raw_parts_mut(buf as *mut u8, effective_buflen) };
    frankenlibc_core::inet::nsap::parse_nsap_addr(&text, dst) as c_uint
}
// inet_nsap_ntoa: convert binary NSAP address to hex string
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet_nsap_ntoa(
    len: c_int,
    cp: *const c_void,
    buf: *mut c_char,
) -> *mut c_char {
    // Static fallback buffer when caller passes NULL buf — preserves
    // glibc semantics. 512 bytes accommodates any reasonable NSAP
    // address (up to 20 bytes -> 59 char output + NUL).
    //
    // Hold the MutexGuard for the entire function body when the static
    // buffer is in use; previously the guard was scoped to the if-arm
    // and dropped before dst was written, racing the static buffer
    // across concurrent NULL-buf callers (bd-o15jc).
    static NSAP_BUF: std::sync::Mutex<[u8; 512]> = std::sync::Mutex::new([0u8; 512]);
    let mut nsap_guard: Option<std::sync::MutexGuard<'_, [u8; 512]>> = if buf.is_null() {
        Some(crate::runtime_policy::lock_std_mutex_preserving_errno(
            &NSAP_BUF,
        ))
    } else {
        None
    };
    let dst = if let Some(b) = nsap_guard.as_mut() {
        b.as_mut_ptr() as *mut c_char
    } else {
        buf
    };
    if cp.is_null() || len < 0 {
        unsafe { *dst = 0 };
        return dst;
    }
    if tracked_region_too_short_addr(cp as usize, len as usize) {
        unsafe { *dst = 0 };
        return dst;
    }
    let src = unsafe { std::slice::from_raw_parts(cp as *const u8, len as usize) };
    let formatted = frankenlibc_core::inet::nsap::format_nsap_addr(src);
    if !buf.is_null() && tracked_output_too_short(buf.cast(), formatted.len() + 1) {
        unsafe { *dst = 0 };
        return dst;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(formatted.as_ptr(), dst as *mut u8, formatted.len());
        *dst.add(formatted.len()) = 0;
    }
    dst
}
// __inet_ntop_chk: fortified inet_ntop with buffer size validation
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __inet_ntop_chk(
    af: c_int,
    src: *const c_void,
    dst: *mut c_char,
    size: c_uint,
    dstsize: usize,
) -> *const c_char {
    if dstsize != usize::MAX && (size as usize) > dstsize {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    unsafe { super::inet_abi::inet_ntop(af, src, dst, size) }
}
// __inet_pton_chk: fortified inet_pton with buffer size validation
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __inet_pton_chk(
    af: c_int,
    src: *const c_char,
    dst: *mut c_void,
    dstsize: usize,
) -> c_int {
    // Validate dst buffer is large enough for the address family
    let needed = match af {
        libc::AF_INET => 4usize,
        libc::AF_INET6 => 16,
        _ => 0,
    };
    if needed > 0 && dstsize != usize::MAX && dstsize < needed {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    unsafe { super::inet_abi::inet_pton(af, src, dst) }
}

// ==========================================================================
// Misc POSIX/glibc syscall wrappers (aliases for functions we export)
// ==========================================================================
// __adjtimex: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __adjtimex(buf: *mut c_void) -> c_int {
    match unsafe { raw_syscall::sys_adjtimex(buf as *mut u8) } {
        Ok(v) => v,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// __arch_prctl: native syscall (x86_64 only)
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __arch_prctl(code: c_int, addr: c_ulong) -> c_int {
    match unsafe { raw_syscall::sys_arch_prctl(code, addr as usize) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// __arch_prctl stub for non-x86_64
#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __arch_prctl(_code: c_int, _addr: c_ulong) -> c_int {
    unsafe { set_abi_errno(libc::ENOSYS) };
    -1
}
// GNU's internal variadic alias shares the native vasprintf implementation,
// including registered callbacks and their unwind-safe buffer ownership.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __asprintf(
    strp: *mut *mut c_char,
    fmt: *const c_char,
    mut args: ...
) -> c_int {
    // SAFETY: the C variadic ABI supplies the same live va_list representation
    // consumed by the ordinary asprintf and fortified alias entrypoints.
    unsafe { super::stdio_abi::vasprintf(strp, fmt, (&mut args) as *mut _ as *mut c_void) }
}
// __backtrace: native — forward to our backtrace
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __backtrace(buffer: *mut *mut c_void, size: c_int) -> c_int {
    unsafe { super::unistd_abi::backtrace(buffer, size) }
}
// __backtrace_symbols: native — forward to our backtrace_symbols
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __backtrace_symbols(
    buffer: *const *mut c_void,
    size: c_int,
) -> *mut *mut c_char {
    unsafe { super::unistd_abi::backtrace_symbols(buffer, size) }
}
// __backtrace_symbols_fd: native — forward to our backtrace_symbols_fd
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __backtrace_symbols_fd(
    buffer: *const *mut c_void,
    size: c_int,
    fd: c_int,
) {
    unsafe { super::unistd_abi::backtrace_symbols_fd(buffer, size, fd) }
}
/// __bsd_getpgrp: native — getpgid alias (raw syscall)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __bsd_getpgrp(pid: c_int) -> c_int {
    match raw_syscall::sys_getpgid(pid) {
        Ok(pgid) => pgid,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// __check_rhosts_file is a global variable, defined below as a static
// `__clone` is glibc's strong internal name for the same variadic machine ABI
// exposed publicly as weak `clone`. Keep both front doors on one fixed helper
// so x86_64, aarch64, and future host architectures use glibc's own
// stack-switching trampoline and the same positional tail-slot rule.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __clone(
    fn_ptr: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    stack: *mut c_void,
    flags: c_int,
    arg: *mut c_void,
    mut args: ...
) -> c_int {
    let tail_count = crate::unistd_abi::clone_tail_arity(flags);
    let mut tail = [std::ptr::null_mut(); 3];
    for slot in &mut tail[..tail_count] {
        *slot = unsafe { args.next_arg::<*mut c_void>() };
    }
    unsafe { crate::unistd_abi::clone_with_tail(fn_ptr, stack, flags, arg, tail, tail_count) }
}
// __close: `close`, a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __close(fd: c_int) -> c_int {
    unsafe { crate::unistd_abi::close_cp(fd) }
}
// __cmsg_nxthdr: native — navigate to next CMSG header
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __cmsg_nxthdr(mhdr: *mut c_void, cmsg: *mut c_void) -> *mut c_void {
    // CMSG_NXTHDR: advance past current cmsg, check bounds against msg_controllen
    if mhdr.is_null() || cmsg.is_null() {
        return std::ptr::null_mut();
    }
    unsafe {
        let mhdr = mhdr as *mut libc::msghdr;
        let cmsg = cmsg as *mut libc::cmsghdr;
        // Native CMSG_NXTHDR implementation:
        // 1. Get current cmsg_len and align to size_t boundary
        // 2. Calculate next cmsg pointer
        // 3. Verify it fits within msg_controllen
        let cmsg_len = (*cmsg).cmsg_len;
        if cmsg_len < core::mem::size_of::<libc::cmsghdr>() {
            return std::ptr::null_mut();
        }
        // CMSG_ALIGN: round up to size_t alignment
        const ALIGN: usize = core::mem::size_of::<usize>();
        let aligned_len = (cmsg_len + ALIGN - 1) & !(ALIGN - 1);
        let next = (cmsg as *mut u8).add(aligned_len) as *mut libc::cmsghdr;
        // Check if next cmsg header fits within control buffer
        let control_start = (*mhdr).msg_control as *mut u8;
        let control_end = control_start.add((*mhdr).msg_controllen);
        let next_end = (next as *mut u8).add(core::mem::size_of::<libc::cmsghdr>());
        if next_end > control_end {
            return std::ptr::null_mut();
        }
        next as *mut c_void
    }
}
// __connect: `connect`, a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __connect(
    sockfd: c_int,
    addr: *const c_void,
    addrlen: c_uint,
) -> c_int {
    unsafe { crate::socket_abi::connect_cp(sockfd, addr.cast(), addrlen) }
}
// __cyg_profile_func_enter/exit: GCC -finstrument-functions hooks — no-op
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __cyg_profile_func_enter(this_fn: *mut c_void, call_site: *mut c_void) {
    let _ = (this_fn, call_site);
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __cyg_profile_func_exit(this_fn: *mut c_void, call_site: *mut c_void) {
    let _ = (this_fn, call_site);
}
// __dup2: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __dup2(oldfd: c_int, newfd: c_int) -> c_int {
    match raw_syscall::sys_dup2(oldfd, newfd) {
        Ok(fd) => fd,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}
// __endmntent: native — close mount table (libc forwarding)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __endmntent(fp: *mut c_void) -> c_int {
    unsafe { crate::unistd_abi::endmntent(fp) }
}
// --- stdio_ext.h functions: native stream queries ---
// A host-owned FILE keeps its pending bytes, buffer and access mode in the
// provider. Resolve only the requested operation and never pass a native
// handle (including a retired one) to that provider.
macro_rules! host_stdio_ext {
    ($stream:expr, $name:ident, $result:ty, $fallback:expr) => {{
        #[cfg(not(feature = "standalone"))]
        {
            static SYMBOL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
            if let Some(address) =
                crate::stdio_abi::host_stream_extension($stream, &SYMBOL, stringify!($name))
            {
                // SAFETY: the symbol has the named stdio_ext.h signature and
                // the caller supplied a live FILE owned by the host.
                let call: unsafe extern "C" fn(*mut c_void) -> $result =
                    unsafe { std::mem::transmute(address) };
                return unsafe { call($stream) };
            }
        }
        $fallback
    }};
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fbufsize(fp: *mut c_void) -> SizeT {
    // Report the stream's actual buffer capacity (reflects setvbuf), not a
    // constant. bd-bap2cl.
    match crate::stdio_abi::stream_ext_info(fp) {
        Some(i) => i.buf_size as SizeT,
        None => host_stdio_ext!(fp, __fbufsize, SizeT, libc::BUFSIZ as SizeT),
    }
}
// __fcntl: glibc's internal name for fcntl, variadic like it. It used to drop
// the third argument and pass 0.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __fcntl(fd: c_int, cmd: c_int, mut args: ...) -> c_int {
    let arg: c_long = unsafe { args.next_arg::<c_long>() };
    unsafe { crate::io_abi::fcntl_cp(fd, cmd, arg) }
}
// __fdelt_warn: FD_SET overflow check — return d if valid, abort via __chk_fail otherwise
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fdelt_warn(d: c_long) -> c_long {
    if !(0..libc::FD_SETSIZE as c_long).contains(&d) {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    d / (8 * std::mem::size_of::<c_long>() as c_long)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __flbf(fp: *mut c_void) -> c_int {
    // Nonzero iff the stream is line-buffered. bd-bap2cl.
    match crate::stdio_abi::stream_ext_info(fp) {
        Some(i) => i.line_buffered as c_int,
        None => host_stdio_ext!(fp, __flbf, c_int, 0),
    }
}
// __fork: glibc-internal alias of fork() — must run pthread_atfork handlers,
// the membrane pipeline atfork_prepare guard, and acquire ENVIRON_LOCK before
// the clone, identical to the public `fork` entry point. Forwarding to
// `process_abi::fork` keeps the two symbols on a single prep path. (Same
// hazard class as bd-sq7ae and the round-4 fork() ENVIRON_LOCK fix.)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fork() -> c_int {
    unsafe { crate::process_abi::fork() as c_int }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fpending(fp: *mut c_void) -> SizeT {
    // Number of bytes buffered for output but not yet flushed. bd-bap2cl.
    match crate::stdio_abi::stream_ext_info(fp) {
        Some(i) => i.pending as SizeT,
        None => host_stdio_ext!(fp, __fpending, SizeT, 0),
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fpurge(fp: *mut c_void) {
    if !crate::stdio_abi::stream_purge(fp) {
        host_stdio_ext!(fp, __fpurge, (), ());
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __freadable(fp: *mut c_void) -> c_int {
    // Nonzero iff the stream was opened for reading. bd-bap2cl.
    match crate::stdio_abi::stream_ext_info(fp) {
        Some(i) => i.readable as c_int,
        None => host_stdio_ext!(fp, __freadable, c_int, 1),
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __freading(fp: *mut c_void) -> c_int {
    // Nonzero iff the stream is read-only or its last operation was a read.
    // bd-2x73ye.
    match crate::stdio_abi::stream_ext_info(fp) {
        Some(i) => i.reading as c_int,
        None => host_stdio_ext!(fp, __freading, c_int, 0),
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fsetlocking(fp: *mut c_void, typ: c_int) -> c_int {
    // FSETLOCKING_QUERY(0) reports the current mode; INTERNAL(1)/BYCALLER(2) set
    // it. Returns the mode in effect before the call. fl previously ignored
    // `typ` and the stream, always returning 2 (BYCALLER) — wrong default (glibc
    // streams default to INTERNAL=1) and never honoring a set. bd-zwtrcz.
    unsafe { crate::stdio_abi::stream_set_locking(fp, typ) }.unwrap_or(1)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fwritable(fp: *mut c_void) -> c_int {
    // Nonzero iff the stream was opened for writing. bd-bap2cl.
    match crate::stdio_abi::stream_ext_info(fp) {
        Some(i) => i.writable as c_int,
        None => host_stdio_ext!(fp, __fwritable, c_int, 1),
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fwriting(fp: *mut c_void) -> c_int {
    // Nonzero iff the stream is write-only or its last operation was a write.
    // bd-2x73ye.
    match crate::stdio_abi::stream_ext_info(fp) {
        Some(i) => i.writing as c_int,
        None => host_stdio_ext!(fp, __fwriting, c_int, 0),
    }
}
// __getauxval: native — read from /proc/self/auxv
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __getauxval(typ: c_ulong) -> c_ulong {
    unsafe { crate::stdlib_abi::getauxval(typ) }
}
// __getdelim: native — forward to our getdelim
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __getdelim(
    lineptr: *mut *mut c_char,
    n: *mut SizeT,
    delim: c_int,
    stream: *mut c_void,
) -> SSizeT {
    unsafe {
        super::stdio_abi::getdelim_for_caller(
            lineptr,
            n,
            delim,
            stream,
            core::intrinsics::return_address() as usize,
        )
    }
}
// __getmntent_r: native — forward to our getmntent_r
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __getmntent_r(
    fp: *mut c_void,
    mntbuf: *mut c_void,
    buf: *mut c_char,
    buflen: c_int,
) -> *mut c_void {
    unsafe { super::unistd_abi::getmntent_r(fp, mntbuf, buf, buflen) }
}
// __getpagesize: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __getpagesize() -> c_int {
    unsafe { crate::unistd_abi::sysconf(libc::_SC_PAGESIZE) as c_int }
}
/// __getpgid: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __getpgid(pid: c_int) -> c_int {
    match raw_syscall::sys_getpgid(pid) {
        Ok(pgid) => pgid,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// __getpid: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __getpid() -> c_int {
    raw_syscall::sys_getpid()
}
/// __gettimeofday: native syscall (x86_64: gettimeofday, aarch64: clock_gettime)
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gettimeofday(tv: *mut c_void, tz: *mut c_void) -> c_int {
    match unsafe { raw_syscall::sys_gettimeofday(tv as *mut u8, tz as *mut u8) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gettimeofday(tv: *mut c_void, _tz: *mut c_void) -> c_int {
    // aarch64 doesn't have gettimeofday syscall, use clock_gettime
    if tv.is_null() {
        return 0;
    }
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    match unsafe {
        raw_syscall::sys_clock_gettime(libc::CLOCK_REALTIME, &mut ts as *mut _ as *mut u8)
    } {
        Ok(()) => {
            let tvp = tv as *mut libc::timeval;
            unsafe {
                (*tvp).tv_sec = ts.tv_sec;
                (*tvp).tv_usec = ts.tv_nsec / 1000;
            }
            0
        }
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// __ivaliduser: validate remote user against .rhosts — deny-all for security
// .rhosts-based authentication is deprecated and dangerous.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ivaliduser(
    _hostf: *mut c_void,
    _raddr: c_uint,
    _luser: *const c_char,
    _ruser: *const c_char,
) -> c_int {
    -1 // Always deny
}
// __lseek: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __lseek(fd: c_int, offset: i64, whence: c_int) -> i64 {
    match raw_syscall::sys_lseek(fd, offset, whence) {
        Ok(pos) => pos,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}
// Internal aliases share the public converters' locale and restartable state.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mbrlen(s: *const c_char, n: SizeT, ps: *mut c_void) -> SizeT {
    // SAFETY: this alias preserves the public input and mbstate_t contract.
    unsafe { crate::wchar_abi::mbrlen(s, n, ps) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mbrtowc(
    pwc: *mut WcharT,
    s: *const c_char,
    n: SizeT,
    ps: *mut c_void,
) -> SizeT {
    // SAFETY: this alias preserves the public optional output, input bounds,
    // and restartable conversion-state contract.
    unsafe { crate::wchar_abi::mbrtowc(pwc, s, n, ps) }
}
// __monstartup: profiling — no-op stub
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __monstartup(lowpc: c_ulong, highpc: c_ulong) {
    let _ = (lowpc, highpc);
}
// __nanosleep: `nanosleep`, a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __nanosleep(rqtp: *const c_void, rmtp: *mut c_void) -> c_int {
    unsafe { crate::time_abi::nanosleep_cp(rqtp.cast(), rmtp.cast()) }
}
// __open/__open64: glibc's internal aliases of open, which is variadic: the
// mode is the third argument with O_CREAT/O_TMPFILE. It is taken as a fixed
// third parameter, as `open` does (the same register on x86_64); these used
// to pass mode 0, creating files with no permissions.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __open(
    pathname: *const c_char,
    flags: c_int,
    mode: libc::mode_t,
) -> c_int {
    unsafe { crate::unistd_abi::open_cp(pathname, flags, mode) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __open64(
    pathname: *const c_char,
    flags: c_int,
    mode: libc::mode_t,
) -> c_int {
    unsafe { crate::unistd_abi::open_cp(pathname, flags, mode) }
}
// __overflow: glibc stdio vtable helper — native file overflow bridge
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __overflow(fp: *mut c_void, c: c_int) -> c_int {
    let caller = core::intrinsics::return_address() as usize;
    if fp.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return libc::EOF;
    }
    // glibc's putc_unlocked/putchar_unlocked macros call __overflow whenever
    // `_IO_write_ptr == _IO_write_end`, which for fl handles is EVERY call
    // (the buffer lives in the registry stream). Flushing first, as a literal
    // "buffer full" handler would, cost one write(2) per character. Our
    // buffer is not full, so just append through the buffered path.
    if c == libc::EOF {
        return if unsafe { crate::stdio_abi::fflush_unlocked_for_caller(fp, caller) } == 0 {
            0
        } else {
            libc::EOF
        };
    }
    let rc = unsafe { crate::stdio_abi::fputc_unlocked_for_caller(c, fp, caller) };
    // Publish the write window again (fputc's fast path clears it), so the
    // following inline putc_unlocked calls store straight into the buffer
    // until it fills -- the write-side twin of __uflow's republish.
    crate::stdio_abi::republish_read_window(fp);
    rc
}
// __poll: `poll`, a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __poll(fds: *mut c_void, nfds: c_ulong, timeout: c_int) -> c_int {
    unsafe { crate::poll_abi::poll_cp(fds.cast::<libc::pollfd>(), nfds as libc::nfds_t, timeout) }
}
// __posix_getopt → getopt (POSIX semantics — same as getopt)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __posix_getopt(
    argc: c_int,
    argv: *const *mut c_char,
    optstring: *const c_char,
) -> c_int {
    unsafe { super::unistd_abi::getopt(argc, argv, optstring) }
}
// __pread64/__pwrite64: `pread`/`pwrite`, cancellation points as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __pread64(
    fd: c_int,
    buf: *mut c_void,
    count: SizeT,
    offset: i64,
) -> SSizeT {
    unsafe { crate::io_abi::pread_cp(fd, buf, count, offset) }
}
/// GNU floating-point output helper used by custom printf handlers.
///
/// Arguments follow the printf callback ABI: `args[0]` points to a double or
/// long double, rather than holding its value. Reuse the native formatter and
/// FILE writers so extended precision, rounding, locale and stream ownership
/// agree with the ordinary printf family. A cookie write can unwind through
/// this helper, just as through printf_size.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __printf_fp(
    fp: *mut c_void,
    info: *const c_void,
    args: *const *const c_void,
) -> c_int {
    use frankenlibc_core::stdio::printf::{
        FormatFlags, FormatSpec, LengthMod, Precision, Width, format_float, take_render_failure,
    };

    if fp.is_null() || info.is_null() || args.is_null() {
        // SAFETY: only the calling thread's errno is modified.
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }
    // SAFETY: the callback contract supplies a live printf_info and one
    // argument-address slot. Its type is selected by the GNU flag fields.
    let info = unsafe { &*info.cast::<PrintfInfo>() };
    // SAFETY: args has at least one initialized pointer slot.
    let arg = unsafe { *args };
    if arg.is_null()
        || !u8::try_from(info.spec)
            .is_ok_and(|spec| matches!(spec, b'e' | b'E' | b'f' | b'F' | b'g' | b'G'))
    {
        // SAFETY: reject malformed callback metadata before reading the value.
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }

    let extended = info.flags & (1 | (1 << 12)) != 0;
    let spec = FormatSpec::new(
        FormatFlags {
            force_sign: info.flags & (1 << 6) != 0,
            space_sign: info.flags & (1 << 4) != 0,
            alt_form: info.flags & (1 << 3) != 0,
            group: info.flags & (1 << 7) != 0,
            i18n: info.flags & (1 << 11) != 0,
            ..FormatFlags::default()
        },
        Width::None,
        if info.precision < 0 {
            Precision::None
        } else {
            Precision::Fixed(info.precision as usize)
        },
        if extended {
            LengthMod::BigL
        } else {
            LengthMod::None
        },
        info.spec as u8,
        None,
    );
    let mut output = Vec::new();
    let _ = take_render_failure();
    if extended {
        if cfg!(target_arch = "x86_64") && info.flags & (1 << 12) == 0 {
            let mut bytes = [0u8; 10];
            // SAFETY: an x87 long double has ten significant readable bytes.
            unsafe { std::ptr::copy_nonoverlapping(arg.cast::<u8>(), bytes.as_mut_ptr(), 10) };
            spec.render_long_double_arg(&bytes, &mut output);
        } else {
            // SAFETY: binary128 arguments occupy sixteen bytes. Reading the
            // bits avoids narrowing the value or changing its NaN payload.
            let bits = unsafe { std::ptr::read_unaligned(arg.cast::<u128>()) };
            spec.render_binary128_arg(bits, &mut output);
        }
    } else {
        // SAFETY: an ordinary callback argument points to a double.
        let value = unsafe { std::ptr::read_unaligned(arg.cast::<f64>()) };
        format_float(value, &spec, &mut output);
    }
    let failure = take_render_failure();
    if failure != 0 {
        // SAFETY: propagate the formatter's thread-local error before output.
        unsafe { set_abi_errno(failure) };
        return -1;
    }

    let wide = info.flags & (1 << 10) != 0;
    let characters = match std::str::from_utf8(&output) {
        Ok(text) => text.chars().count(),
        Err(_) if !wide => output.len(),
        Err(_) => {
            // SAFETY: wide output must represent complete characters.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return -1;
        }
    };
    let length = if wide { characters } else { output.len() };
    let width = info.width.max(0) as usize;
    // GNU float field widths count localized separator/radix characters,
    // while a narrow callback returns the number of bytes actually written.
    let padding = width.saturating_sub(characters);
    let Ok(count) = c_int::try_from(length.saturating_add(padding)) else {
        // SAFETY: the return value cannot represent this output length.
        unsafe { set_abi_errno(libc::EOVERFLOW) };
        return -1;
    };
    // Callback metadata permits left alignment with zero padding and padding
    // characters other than space/zero. Ordinary printf flag normalization
    // would erase these distinctions. Special values always use spaces.
    let special = [b"inf", b"INF", b"nan", b"NAN"]
        .iter()
        .any(|suffix| output.ends_with(*suffix));
    let pad = if special { b' ' as WcharT } else { info.pad };
    let left = info.flags & (1 << 5) != 0;
    let zero = pad == b'0' as WcharT;
    let sign_len = usize::from(zero && output.first().is_some_and(|b| b"-+ ".contains(b)));
    let write_padding = || {
        // GNU narrows the padding field to C char even for wide output, but
        // tests the original wchar value when deciding zero/sign placement.
        let byte = pad as c_char;
        // SAFETY: each write uses the caller's live stream and initialized
        // padding. Ordinary ASCII padding shares the bounded writer.
        unsafe {
            if !wide || (byte as u8).is_ascii() {
                printf_size_padding(fp, wide, byte as u8, padding)
            } else {
                (0..padding)
                    .all(|_| crate::wchar_abi::fputwc(byte as WcharT as u32, fp) != u32::MAX)
            }
        }
    };
    // SAFETY: initialized slices remain live throughout synchronous output.
    // For right zero padding, the sign precedes the zeroes; left padding
    // always follows the complete number, including an exponent if present.
    let ok = unsafe {
        (left || zero || write_padding())
            && printf_size_write(fp, wide, &output[..sign_len])
            && (left || !zero || write_padding())
            && printf_size_write(fp, wide, &output[sign_len..])
            && (!left || write_padding())
    };
    if ok { count } else { -1 }
}
/// `__profile_frequency` — the sampling rate `profil`/`sprofil` report.
///
/// DERIVED from `sysconf(_SC_CLK_TCK)`, not hardcoded. glibc's implementation is
/// exactly that, and the two agree on this host — measured on glibc 2.42:
///
/// ```text
///   __profile_frequency()     = 100
///   sysconf(_SC_CLK_TCK)      = 100
///   sprofil period {0, 1000000/f} = {0, 10000}
/// ```
///
/// The previous body was a literal `100` with the comment "default HZ", which
/// happens to be right on every Linux port that uses the usual `USER_HZ` of 100
/// and wrong on one that does not (alpha's is 1024). More to the point, it made
/// this function and `sysconf` two independent sources for one number: changing
/// `sysconf`'s answer would have left this one behind, and `sprofil`'s reported
/// period is computed from it, so the two would disagree with no test between
/// them.
///
/// The fallback exists because this returns `c_int` and has no error channel: a
/// non-positive `sysconf` would otherwise produce a zero or negative frequency
/// that `1000000 / f` turns into a division fault in the caller.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __profile_frequency() -> c_int {
    // SAFETY: `sysconf` takes a scalar selector and touches no caller memory.
    let ticks = unsafe { crate::unistd_abi::sysconf(libc::_SC_CLK_TCK) };
    if ticks > 0 && ticks <= c_int::MAX as i64 {
        ticks as c_int
    } else {
        100
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __pwrite64(
    fd: c_int,
    buf: *const c_void,
    count: SizeT,
    offset: i64,
) -> SSizeT {
    unsafe { crate::io_abi::pwrite_cp(fd, buf, count, offset) }
}
// __rcmd_errstr: glibc exports this as an 8-byte data object (`extern const char *__rcmd_errstr;`).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __rcmd_errstr: *const c_char = std::ptr::null();
// __read: glibc's exported `__read` is `read`, a cancellation point (the
// non-cancelling variant is the GLIBC_PRIVATE `__read_nocancel`).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __read(fd: c_int, buf: *mut c_void, count: SizeT) -> SSizeT {
    unsafe { crate::unistd_abi::read_cp(fd, buf, count) }
}
// __register_atfork: preserve the DSO token used to withdraw callbacks at unload.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __register_atfork(
    prepare: *mut c_void,
    parent: *mut c_void,
    child: *mut c_void,
    dso_handle: *mut c_void,
) -> c_int {
    // SAFETY: function pointers are transmuted from c_void; caller guarantees validity
    let prepare_fn: Option<unsafe extern "C" fn()> = if prepare.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute::<*mut c_void, unsafe extern "C" fn()>(prepare) })
    };
    let parent_fn: Option<unsafe extern "C" fn()> = if parent.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute::<*mut c_void, unsafe extern "C" fn()>(parent) })
    };
    let child_fn: Option<unsafe extern "C" fn()> = if child.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute::<*mut c_void, unsafe extern "C" fn()>(child) })
    };
    super::pthread_abi::register_atfork(prepare_fn, parent_fn, child_fn, dso_handle)
}
// __sbrk: forward to libc::sbrk
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sbrk(increment: isize) -> *mut c_void {
    unsafe { crate::unistd_abi::sbrk(increment) }
}
// __secure_getenv: native — return null if AT_SECURE, else getenv
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __secure_getenv(name: *const c_char) -> *mut c_char {
    unsafe { crate::stdlib_abi::secure_getenv(name) }
}
// __select: `select`, a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __select(
    nfds: c_int,
    readfds: *mut c_void,
    writefds: *mut c_void,
    exceptfds: *mut c_void,
    timeout: *mut c_void,
) -> c_int {
    unsafe {
        crate::poll_abi::select_cp(
            nfds,
            readfds.cast::<libc::fd_set>(),
            writefds.cast::<libc::fd_set>(),
            exceptfds.cast::<libc::fd_set>(),
            timeout.cast::<libc::timeval>(),
        )
    }
}
// __send: `send`, a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __send(
    sockfd: c_int,
    buf: *const c_void,
    len: SizeT,
    flags: c_int,
) -> SSizeT {
    unsafe { crate::socket_abi::send_cp(sockfd, buf, len, flags) }
}
// __setmntent: native — forward to our setmntent
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __setmntent(filename: *const c_char, typ: *const c_char) -> *mut c_void {
    unsafe { super::unistd_abi::setmntent(filename, typ) }
}
/// __setpgid: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __setpgid(pid: c_int, pgid: c_int) -> c_int {
    match raw_syscall::sys_setpgid(pid, pgid) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// __sigaction: native via signal_abi
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sigaction(
    signum: c_int,
    act: *const c_void,
    oldact: *mut c_void,
) -> c_int {
    unsafe { crate::signal_abi::sigaction(signum, act.cast(), oldact.cast()) }
}
// __sigaddset/__sigdelset/__sigismember: native bit manipulation on sigset_t
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sigaddset(set: *mut c_void, signum: c_int) -> c_int {
    if set.is_null() || !(1..=64).contains(&signum) {
        return -1;
    }
    let bits = set.cast::<u64>();
    unsafe {
        *bits |= 1u64 << (signum - 1) as u64;
    }
    0
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sigdelset(set: *mut c_void, signum: c_int) -> c_int {
    if set.is_null() || !(1..=64).contains(&signum) {
        return -1;
    }
    let bits = set.cast::<u64>();
    unsafe {
        *bits &= !(1u64 << (signum - 1) as u64);
    }
    0
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sigismember(set: *const c_void, signum: c_int) -> c_int {
    if set.is_null() || !(1..=64).contains(&signum) {
        return -1;
    }
    let bits = unsafe { *set.cast::<u64>() };
    if bits & (1u64 << (signum - 1) as u64) != 0 {
        1
    } else {
        0
    }
}
// __sigpause: glibc 2-arg dispatcher (`is_sig != 0` -> XPG signal number; else BSD mask).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __sigpause(sig_or_mask: c_int, is_sig: c_int) -> c_int {
    if is_sig != 0 {
        unsafe { super::unistd_abi::xpg_sigpause_cp(sig_or_mask) }
    } else {
        unsafe { super::unistd_abi::sigpause_cp(sig_or_mask) }
    }
}
// __sigsetjmp: NOT exported — setjmp-family functions must save the
// caller's CPU context and cannot work through a trampoline.
pub unsafe extern "C" fn __sigsetjmp(env: *mut c_void, savesigs: c_int) -> c_int {
    unsafe { super::setjmp_abi::sigsetjmp(env, savesigs) }
}
// __sigsuspend: `sigsuspend`, a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __sigsuspend(set: *const c_void) -> c_int {
    unsafe { crate::signal_abi::sigsuspend_cp(set.cast()) }
}
/// __statfs: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __statfs(path: *const c_char, buf: *mut c_void) -> c_int {
    match unsafe { raw_syscall::sys_statfs(path as *const u8, buf.cast::<raw_syscall::StatFs>()) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// __sysconf: native — forward to libc
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sysconf(name: c_int) -> c_long {
    unsafe { crate::unistd_abi::sysconf(name) }
}
// __sysctl: deprecated syscall (removed in Linux 5.5) — return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sysctl(_args: *mut c_void) -> c_int {
    unsafe { crate::errno_abi::set_abi_errno(libc::ENOSYS) };
    -1
}
// __sysv_signal: native — System V signal semantics (one-shot)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __sysv_signal(signum: c_int, handler: *mut c_void) -> *mut c_void {
    unsafe { crate::unistd_abi::sysv_signal(signum, handler as libc::sighandler_t) as *mut c_void }
}
// Both names must return directly to the C caller: a Rust wrapper frame
// would live on the stack shared with the child until it exits or execs.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[unsafe(naked)]
pub unsafe extern "C" fn __vfork() -> c_int {
    #[cfg(target_arch = "x86_64")]
    core::arch::naked_asm!("jmp {entry}", entry = sym super::process_abi::vfork_entry);
    #[cfg(target_arch = "aarch64")]
    core::arch::naked_asm!("b {entry}", entry = sym super::process_abi::vfork_entry);
}
// __vfscanf: native — forward to our vfscanf
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vfscanf(
    stream: *mut c_void,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    unsafe {
        super::stdio_abi::vfscanf_for_caller(
            stream,
            fmt,
            ap,
            core::intrinsics::return_address() as usize,
        )
    }
}
// __vsnprintf: native — forward to our vsnprintf
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __vsnprintf(
    buf: *mut c_char,
    size: SizeT,
    fmt: *const c_char,
    ap: *mut c_void,
) -> c_int {
    unsafe { super::stdio_abi::vsnprintf(buf, size, fmt, ap) }
}
// __vsscanf: native — forward to our vsscanf
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __vsscanf(s: *const c_char, fmt: *const c_char, ap: *mut c_void) -> c_int {
    unsafe { super::stdio_abi::vsscanf(s, fmt, ap) }
}
// __wait: `wait`, a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __wait(status: *mut c_int) -> c_int {
    unsafe { crate::process_abi::waitpid_cp(-1, status, 0) }
}
// __waitpid: `waitpid`, a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int {
    unsafe { crate::process_abi::waitpid_cp(pid, status, options) }
}
// __write: `write`, a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __write(fd: c_int, buf: *const c_void, count: SizeT) -> SSizeT {
    unsafe { crate::unistd_abi::write_cp(fd, buf, count) }
}
// __xmknod: native — forward to mknodat syscall with AT_FDCWD (ignoring ver)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __xmknod(
    ver: c_int,
    pathname: *const c_char,
    mode: c_uint,
    dev: *mut c_void,
) -> c_int {
    let _ = ver;
    match unsafe {
        raw_syscall::sys_mknodat(
            libc::AT_FDCWD,
            pathname as *const u8,
            mode,
            *(dev.cast::<u64>()),
        )
    } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// __xmknodat: native — forward to mknodat syscall (ignoring ver)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __xmknodat(
    ver: c_int,
    dirfd: c_int,
    pathname: *const c_char,
    mode: c_uint,
    dev: *mut c_void,
) -> c_int {
    let _ = ver;
    match unsafe {
        raw_syscall::sys_mknodat(dirfd, pathname as *const u8, mode, *(dev.cast::<u64>()))
    } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// __xpg_sigpause: native — XPG sigpause validates sig, removes it from mask, then sigsuspend
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __xpg_sigpause(sig: c_int) -> c_int {
    unsafe { super::unistd_abi::xpg_sigpause_cp(sig) }
}
// --- Native math: long-double classification (long double = f64 in this ABI) ---
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __signbitl(x: f64) -> c_int {
    (x.to_bits() >> 63) as c_int
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __isinfl(x: f64) -> c_int {
    if x == f64::INFINITY {
        1
    } else if x == f64::NEG_INFINITY {
        -1
    } else {
        0
    }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __isnanl(x: f64) -> c_int {
    x.is_nan() as c_int
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __finitel(x: f64) -> c_int {
    x.is_finite() as c_int
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __isnanf128(x: f128) -> c_int {
    let b = x.to_bits();
    (((b >> 112) & 0x7fff) == 0x7fff && (b & ((1u128 << 112) - 1)) != 0) as c_int
}

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
))]
core::arch::global_asm!(
    ".globl __frankenlibc_isnanf128_v226",
    ".set __frankenlibc_isnanf128_v226, __isnanf128",
    ".symver __frankenlibc_isnanf128_v226, __isnanf128@GLIBC_2.26, remove",
    ".symver __isnanf128, __isnanf128@@GLIBC_2.34, remove",
);

/// glibc `__fpclassifyf128(x)` — classify _Float128 (bit-exact).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fpclassifyf128(x: f128) -> c_int {
    // Linux: FP_NAN=0, FP_INFINITE=1, FP_ZERO=2, FP_SUBNORMAL=3, FP_NORMAL=4.
    let b = x.to_bits();
    let exp = (b >> 112) & 0x7fff;
    let mant = b & ((1u128 << 112) - 1);
    if exp == 0x7fff {
        if mant == 0 { 1 } else { 0 }
    } else if exp == 0 {
        if mant == 0 { 2 } else { 3 }
    } else {
        4
    }
}

/// glibc `__isinff128(x)` — _Float128 isinf. +1/-1/0.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __isinff128(x: f128) -> c_int {
    let b = x.to_bits();
    if ((b >> 112) & 0x7fff) == 0x7fff && (b & ((1u128 << 112) - 1)) == 0 {
        if (b >> 127) == 1 { -1 } else { 1 }
    } else {
        0
    }
}

/// glibc `__signbitf128(x)` — _Float128 signbit predicate. glibc returns the
/// sign bit kept at position 3 (i.e. nonzero value 8 for negative, 0 otherwise),
/// not normalized to 1; match that encoding for byte-exact parity.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __signbitf128(x: f128) -> c_int {
    ((x.to_bits() >> 124) & 8) as c_int
}

// ==========================================================================
// __fortify_chk extras not covered by fortify_abi.rs (8 symbols)
// ==========================================================================
// Fortified _chk functions: abort via `__chk_fail` if size overflows destination buffer,
// then forward to the canonical native SIMD/TSM implementations.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mempcpy_chk(
    dest: *mut c_void,
    src: *const c_void,
    n: SizeT,
    destlen: SizeT,
) -> *mut c_void {
    if destlen != usize::MAX && n > destlen {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    unsafe { crate::string_abi::mempcpy(dest, src, n) }
}
// __mempcpy_small: native — inline small mempcpy (up to 16 bytes via register args)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mempcpy_small(
    dest: *mut c_void,
    src: c_ulong,
    src2: c_ulong,
) -> *mut c_void {
    // glibc __mempcpy_small: copies up to 16 bytes from register arguments
    // src holds first 8 bytes, src2 holds next 8 bytes
    let d = dest as *mut u8;
    unsafe {
        std::ptr::write_unaligned(d as *mut u64, src);
        std::ptr::write_unaligned(d.add(8) as *mut u64, src2);
    }
    unsafe { d.add(16) as *mut c_void }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __strlcat_chk(
    dest: *mut c_char,
    src: *const c_char,
    size: SizeT,
    destlen: SizeT,
) -> SizeT {
    if destlen != usize::MAX && size > destlen {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    if dest.is_null() || src.is_null() {
        return unsafe { crate::string_abi::strlcat(dest, src, size) };
    }
    let (src_len, terminated) = unsafe {
        crate::util::scan_c_string(src, crate::malloc_abi::known_remaining(src as usize))
    };
    if terminated {
        return unsafe { crate::string_abi::strlcat(dest, src, size) };
    }
    let dst_bound = crate::malloc_abi::known_remaining(dest as usize).map_or(size, |r| r.min(size));
    let dst_len = unsafe { crate::string_abi::strnlen(dest, dst_bound) };
    if dst_len < dst_bound {
        let copy_len = src_len.min(dst_bound - dst_len - 1);
        unsafe {
            if copy_len > 0 {
                // Use `ptr::copy` so overlapping caller buffers on the repair
                // path never trigger Rust UB.
                std::ptr::copy(src.cast::<u8>(), dest.cast::<u8>().add(dst_len), copy_len);
            }
            *dest.add(dst_len + copy_len) = 0;
        }
    }
    dst_len.saturating_add(src_len)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __strlcpy_chk(
    dest: *mut c_char,
    src: *const c_char,
    size: SizeT,
    destlen: SizeT,
) -> SizeT {
    if destlen != usize::MAX && size > destlen {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    if dest.is_null() || src.is_null() {
        return unsafe { crate::string_abi::strlcpy(dest, src, size) };
    }
    let (src_len, terminated) = unsafe {
        crate::util::scan_c_string(src, crate::malloc_abi::known_remaining(src as usize))
    };
    if terminated {
        return unsafe { crate::string_abi::strlcpy(dest, src, size) };
    }
    let dst_bound = crate::malloc_abi::known_remaining(dest as usize).map_or(size, |r| r.min(size));
    if dst_bound > 0 {
        let copy_len = src_len.min(dst_bound - 1);
        unsafe {
            if copy_len > 0 {
                // Use `ptr::copy` so overlapping caller buffers on the repair
                // path never trigger Rust UB.
                std::ptr::copy(src.cast::<u8>(), dest.cast::<u8>(), copy_len);
            }
            *dest.add(copy_len) = 0;
        }
    }
    src_len
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcpcpy_chk(
    dest: *mut WcharT,
    src: *const WcharT,
    destlen: SizeT,
) -> *mut WcharT {
    if dest.is_null() || src.is_null() {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    if destlen != usize::MAX {
        let len = unsafe { crate::wchar_abi::wcsnlen(src, destlen) };
        if len >= destlen {
            unsafe { crate::fortify_abi::__chk_fail() }
        }
    } else {
        let (_len, terminated) = unsafe { bounded_wide_string_scan(src) };
        if !terminated {
            unsafe { crate::fortify_abi::__chk_fail() }
        }
    }
    unsafe { crate::wchar_abi::wcpcpy(dest.cast::<u32>(), src.cast::<u32>()).cast::<WcharT>() }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcpncpy_chk(
    dest: *mut WcharT,
    src: *const WcharT,
    n: SizeT,
    destlen: SizeT,
) -> *mut WcharT {
    if destlen != usize::MAX && n > destlen {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    unsafe { crate::wchar_abi::wcpncpy(dest.cast::<u32>(), src.cast::<u32>(), n).cast::<WcharT>() }
}
// __wcrtomb_chk: fortified wcrtomb with exact glibc buffer size validation
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcrtomb_chk(
    s: *mut c_char,
    wc: WcharT,
    ps: *mut c_void,
    buflen: SizeT,
) -> SizeT {
    // When `s` is NULL (shift-state reset) or `buflen >= 6` (max encoded UTF-8/C
    // width), delegate directly; `wcrtomb` also enforces hardened TSM clamping.
    if s.is_null() || buflen == usize::MAX || buflen >= 6 {
        return unsafe { super::wchar_abi::wcrtomb(s, wc, ps) };
    }
    // Host glibc encodes into a scratch buffer when `buflen < MB_CUR_MAX` and
    // calls `__chk_fail()` iff the actual encoded byte length exceeds `buflen`.
    let mut scratch = [0u8; 6];
    let n = unsafe { super::wchar_abi::wcrtomb(scratch.as_mut_ptr().cast(), wc, ps) };
    if n == usize::MAX {
        return usize::MAX;
    }
    if n > buflen {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    if !crate::runtime_policy::strict_passthrough_active()
        && crate::runtime_policy::mode().heals_enabled()
        && let Some(rem) = crate::string_abi::known_remaining_for_write(s as usize, n)
        && rem < n
    {
        // Match `wchar_abi::wcrtomb`: refuse to write a truncated multibyte
        // sequence or report an unclamped byte count past the tracked buffer.
        frankenlibc_membrane::heal::global_healing_policy().record(
            "wide_string",
            "__wcrtomb_chk",
            &frankenlibc_membrane::heal::HealingAction::ClampSize {
                requested: n,
                clamped: 0,
            },
            frankenlibc_membrane::heal::RepairLogContext::new(0, Some(s as usize)),
        );
        unsafe { set_abi_errno(libc::EILSEQ) };
        return usize::MAX;
    }
    if n > 0 {
        unsafe {
            std::ptr::copy_nonoverlapping(scratch.as_ptr(), s.cast::<u8>(), n);
        }
    }
    n
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcslcat_chk(
    dest: *mut WcharT,
    src: *const WcharT,
    size: SizeT,
    destlen: SizeT,
) -> SizeT {
    if destlen != usize::MAX && size > destlen {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    unsafe { crate::wchar_abi::wcslcat(dest, src, size) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wcslcpy_chk(
    dest: *mut WcharT,
    src: *const WcharT,
    size: SizeT,
    destlen: SizeT,
) -> SizeT {
    if destlen != usize::MAX && size > destlen {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    unsafe { crate::wchar_abi::wcslcpy(dest, src, size) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __wmempcpy_chk(
    dest: *mut WcharT,
    src: *const WcharT,
    n: SizeT,
    destlen: SizeT,
) -> *mut WcharT {
    if destlen != usize::MAX && n > destlen {
        unsafe { crate::fortify_abi::__chk_fail() }
    }
    unsafe { wmempcpy(dest, src, n) }
}
// __syslog_chk: fortified syslog — flag validates priority, then forwards
// Note: This is variadic in glibc but the passthrough only captures fmt
// Keep as dlsym since we can't forward variadic args to our variadic syslog
// __syslog_chk: now exported from fortify_abi.rs (native, variadic)
// __mq_open_2: fortified mq_open — aborts if O_CREAT set without mode/attr
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mq_open_2(name: *const c_char, oflag: c_int) -> c_int {
    if oflag & libc::O_CREAT != 0 {
        unsafe {
            crate::fortify_abi::__fortify_fail(
                c"invalid mq_open call: O_CREAT without mode and attr".as_ptr(),
            )
        }
    }
    // The public frontend validates the POSIX name and removes its leading
    // slash for Linux's internal mqueue mount, just as an ordinary open does.
    // No variadic arguments are needed after rejecting O_CREAT above.
    unsafe { crate::unistd_abi::mq_open(name, oflag) }
}

// ==========================================================================
// argp globals (4 symbols)
// ==========================================================================
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
// glibc's default is EX_USAGE (64).
pub static mut argp_err_exit_status: c_int = 64;

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut argp_program_bug_address: *const c_char = std::ptr::null();

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut argp_program_version: *const c_char = std::ptr::null();

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut argp_program_version_hook: *mut c_void = std::ptr::null_mut();

// ==========================================================================
// error/getopt globals (6 symbols)
// ==========================================================================

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut error_one_per_line: c_int = 0;

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut error_print_progname: *mut c_void = std::ptr::null_mut();

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut optarg: *mut c_char = std::ptr::null_mut();

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut opterr: c_int = 1;

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut optind: c_int = 1;

/// '?' before the first getopt call, as glibc initialises it (programs get this
/// value through their copy relocation).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut optopt: c_int = b'?' as c_int;

// ==========================================================================
// sys_* error/signal tables (7 symbols)
// ==========================================================================
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _sys_nerr: c_int = 135;
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut sys_nerr: c_int = 135;
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut h_nerr: c_int = 5;

// sys_sigabbrev: native signal abbreviation table (65 slots matching glibc NSIG)
// Use static mut since raw pointers are not Sync
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut sys_sigabbrev: [*const c_char; 65] = {
    const fn s(b: &[u8]) -> *const c_char {
        b.as_ptr().cast()
    }
    let mut table = [std::ptr::null(); 65];
    table[1] = s(b"HUP\0");
    table[2] = s(b"INT\0");
    table[3] = s(b"QUIT\0");
    table[4] = s(b"ILL\0");
    table[5] = s(b"TRAP\0");
    table[6] = s(b"ABRT\0");
    table[7] = s(b"BUS\0");
    table[8] = s(b"FPE\0");
    table[9] = s(b"KILL\0");
    table[10] = s(b"USR1\0");
    table[11] = s(b"SEGV\0");
    table[12] = s(b"USR2\0");
    table[13] = s(b"PIPE\0");
    table[14] = s(b"ALRM\0");
    table[15] = s(b"TERM\0");
    table[16] = s(b"STKFLT\0");
    table[17] = s(b"CHLD\0");
    table[18] = s(b"CONT\0");
    table[19] = s(b"STOP\0");
    table[20] = s(b"TSTP\0");
    table[21] = s(b"TTIN\0");
    table[22] = s(b"TTOU\0");
    table[23] = s(b"URG\0");
    table[24] = s(b"XCPU\0");
    table[25] = s(b"XFSZ\0");
    table[26] = s(b"VTALRM\0");
    table[27] = s(b"PROF\0");
    table[28] = s(b"WINCH\0");
    table[29] = s(b"POLL\0");
    table[30] = s(b"PWR\0");
    table[31] = s(b"SYS\0");
    table
};

const fn build_sys_errlist() -> [*const c_char; 135] {
    [
        c"Success".as_ptr(),
        c"Operation not permitted".as_ptr(),
        c"No such file or directory".as_ptr(),
        c"No such process".as_ptr(),
        c"Interrupted system call".as_ptr(),
        c"Input/output error".as_ptr(),
        c"No such device or address".as_ptr(),
        c"Argument list too long".as_ptr(),
        c"Exec format error".as_ptr(),
        c"Bad file descriptor".as_ptr(),
        c"No child processes".as_ptr(),
        c"Resource temporarily unavailable".as_ptr(),
        c"Cannot allocate memory".as_ptr(),
        c"Permission denied".as_ptr(),
        c"Bad address".as_ptr(),
        c"Block device required".as_ptr(),
        c"Device or resource busy".as_ptr(),
        c"File exists".as_ptr(),
        c"Invalid cross-device link".as_ptr(),
        c"No such device".as_ptr(),
        c"Not a directory".as_ptr(),
        c"Is a directory".as_ptr(),
        c"Invalid argument".as_ptr(),
        c"Too many open files in system".as_ptr(),
        c"Too many open files".as_ptr(),
        c"Inappropriate ioctl for device".as_ptr(),
        c"Text file busy".as_ptr(),
        c"File too large".as_ptr(),
        c"No space left on device".as_ptr(),
        c"Illegal seek".as_ptr(),
        c"Read-only file system".as_ptr(),
        c"Too many links".as_ptr(),
        c"Broken pipe".as_ptr(),
        c"Numerical argument out of domain".as_ptr(),
        c"Numerical result out of range".as_ptr(),
        c"Resource deadlock avoided".as_ptr(),
        c"File name too long".as_ptr(),
        c"No locks available".as_ptr(),
        c"Function not implemented".as_ptr(),
        c"Directory not empty".as_ptr(),
        c"Too many levels of symbolic links".as_ptr(),
        std::ptr::null(),
        c"No message of desired type".as_ptr(),
        c"Identifier removed".as_ptr(),
        c"Channel number out of range".as_ptr(),
        c"Level 2 not synchronized".as_ptr(),
        c"Level 3 halted".as_ptr(),
        c"Level 3 reset".as_ptr(),
        c"Link number out of range".as_ptr(),
        c"Protocol driver not attached".as_ptr(),
        c"No CSI structure available".as_ptr(),
        c"Level 2 halted".as_ptr(),
        c"Invalid exchange".as_ptr(),
        c"Invalid request descriptor".as_ptr(),
        c"Exchange full".as_ptr(),
        c"No anode".as_ptr(),
        c"Invalid request code".as_ptr(),
        c"Invalid slot".as_ptr(),
        std::ptr::null(),
        c"Bad font file format".as_ptr(),
        c"Device not a stream".as_ptr(),
        c"No data available".as_ptr(),
        c"Timer expired".as_ptr(),
        c"Out of streams resources".as_ptr(),
        c"Machine is not on the network".as_ptr(),
        c"Package not installed".as_ptr(),
        c"Object is remote".as_ptr(),
        c"Link has been severed".as_ptr(),
        c"Advertise error".as_ptr(),
        c"Srmount error".as_ptr(),
        c"Communication error on send".as_ptr(),
        c"Protocol error".as_ptr(),
        c"Multihop attempted".as_ptr(),
        c"RFS specific error".as_ptr(),
        c"Bad message".as_ptr(),
        c"Value too large for defined data type".as_ptr(),
        c"Name not unique on network".as_ptr(),
        c"File descriptor in bad state".as_ptr(),
        c"Remote address changed".as_ptr(),
        c"Can not access a needed shared library".as_ptr(),
        c"Accessing a corrupted shared library".as_ptr(),
        c".lib section in a.out corrupted".as_ptr(),
        c"Attempting to link in too many shared libraries".as_ptr(),
        c"Cannot exec a shared library directly".as_ptr(),
        c"Invalid or incomplete multibyte or wide character".as_ptr(),
        c"Interrupted system call should be restarted".as_ptr(),
        c"Streams pipe error".as_ptr(),
        c"Too many users".as_ptr(),
        c"Socket operation on non-socket".as_ptr(),
        c"Destination address required".as_ptr(),
        c"Message too long".as_ptr(),
        c"Protocol wrong type for socket".as_ptr(),
        c"Protocol not available".as_ptr(),
        c"Protocol not supported".as_ptr(),
        c"Socket type not supported".as_ptr(),
        c"Operation not supported".as_ptr(),
        c"Protocol family not supported".as_ptr(),
        c"Address family not supported by protocol".as_ptr(),
        c"Address already in use".as_ptr(),
        c"Cannot assign requested address".as_ptr(),
        c"Network is down".as_ptr(),
        c"Network is unreachable".as_ptr(),
        c"Network dropped connection on reset".as_ptr(),
        c"Software caused connection abort".as_ptr(),
        c"Connection reset by peer".as_ptr(),
        c"No buffer space available".as_ptr(),
        c"Transport endpoint is already connected".as_ptr(),
        c"Transport endpoint is not connected".as_ptr(),
        c"Cannot send after transport endpoint shutdown".as_ptr(),
        c"Too many references: cannot splice".as_ptr(),
        c"Connection timed out".as_ptr(),
        c"Connection refused".as_ptr(),
        c"Host is down".as_ptr(),
        c"No route to host".as_ptr(),
        c"Operation already in progress".as_ptr(),
        c"Operation now in progress".as_ptr(),
        c"Stale file handle".as_ptr(),
        c"Structure needs cleaning".as_ptr(),
        c"Not a XENIX named type file".as_ptr(),
        c"No XENIX semaphores available".as_ptr(),
        c"Is a named type file".as_ptr(),
        c"Remote I/O error".as_ptr(),
        c"Disk quota exceeded".as_ptr(),
        c"No medium found".as_ptr(),
        c"Wrong medium type".as_ptr(),
        c"Operation canceled".as_ptr(),
        c"Required key not available".as_ptr(),
        c"Key has expired".as_ptr(),
        c"Key has been revoked".as_ptr(),
        c"Key was rejected by service".as_ptr(),
        c"Owner died".as_ptr(),
        c"State not recoverable".as_ptr(),
        c"Operation not possible due to RF-kill".as_ptr(),
        c"Memory page has hardware error".as_ptr(),
        std::ptr::null(),
    ]
}

// Populated glibc-exact error message tables (135 * 8 = 1080 bytes on LP64).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _sys_errlist: [*const c_char; 135] = build_sys_errlist();
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut sys_errlist: [*const c_char; 135] = build_sys_errlist();
// h_errlist is defined below as a populated array

// ==========================================================================
// environ / timezone globals (8 symbols)
// ==========================================================================
//
// glibc's `environ`, `_environ` and `__environ` are ONE variable under three
// names, and programs write it: coreutils `env -i` assigns `environ =
// dummy_environ` and then calls putenv. As three separate statics, that write
// landed in `environ` while fl's environment functions kept reading
// `__environ`, so `env -i A=1 cmd` handed cmd the whole inherited environment
// and `env -i PATH=/usr/bin cmd` handed it nothing. The deployed library
// therefore defines the storage once, as `__environ`, and exports the other
// two names as versioned aliases of the same address (glibc's GLIBC_2.2.5;
// the node is in version_scripts/fromfp.map / libc.map). Test binaries keep
// three Rust statics, whose names are not exported and cannot shadow the host's.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __environ: *mut *mut c_char = std::ptr::null_mut();
#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
)))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _environ: *mut *mut c_char = std::ptr::null_mut();
#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
)))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut environ: *mut *mut c_char = std::ptr::null_mut();
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
))]
pub use self::{__environ as _environ, __environ as environ};
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
))]
core::arch::global_asm!(
    ".symver __environ, environ@@GLIBC_2.2.5",
    ".symver __environ, _environ@@GLIBC_2.2.5",
);

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __timezone: c_long = 0;
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut timezone: c_long = 0;
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __daylight: c_int = 0;
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut daylight: c_int = 0;
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __tzname: [*mut c_char; 2] = [c"GMT".as_ptr().cast_mut(); 2];
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut tzname: [*mut c_char; 2] = [c"GMT".as_ptr().cast_mut(); 2];

// __progname_full (program_invocation_name is in startup_helpers)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __progname_full: *const c_char = std::ptr::null();

// malloc hooks (deprecated but some old programs reference them)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __free_hook: *mut c_void = std::ptr::null_mut();
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __malloc_hook: *mut c_void = std::ptr::null_mut();
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __realloc_hook: *mut c_void = std::ptr::null_mut();
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __memalign_hook: *mut c_void = std::ptr::null_mut();
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __malloc_initialize_hook: *mut c_void = std::ptr::null_mut();
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __after_morecore_hook: *mut c_void = std::ptr::null_mut();
/// glibc `__default_morecore(increment)` (`STT_FUNC`, `@GLIBC_2.2.5`):
/// calls `sbrk(increment)` and translates `(void *)-1` to `NULL`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __default_morecore(increment: isize) -> *mut c_void {
    let result = unsafe { crate::unistd_abi::sbrk(increment) };
    if result == (-1isize) as *mut c_void {
        std::ptr::null_mut()
    } else {
        result
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __morecore: *mut c_void =
    __default_morecore as unsafe extern "C" fn(isize) -> *mut c_void as *const () as *mut c_void;
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __curbrk: *mut c_void = std::ptr::null_mut();
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __fpu_control: u32 = 0;
#[cfg(not(target_arch = "aarch64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __fpu_control: u16 = 0x037F; // default x87 fpu_control_t (2 bytes)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut mallwatch: *mut c_void = std::ptr::null_mut();

// ==========================================================================
// _dl_*, _flushlbf, _libc_intl_domainname, getdate_err, _res (5 symbols)
// ==========================================================================
// _dl_find_object: glibc 2.35+ dynamic linker API for unwinding.
// Used by libgcc_s unwinder to find .eh_frame for a given PC address.
//
// libgcc (GCC >= 12 on glibc >= 2.35) does NOT fall back to dl_iterate_phdr
// when this symbol exists and fails: `_Unwind_Find_FDE` returns "no FDE" and
// every C++ `throw` ends in std::terminate. The previous `-1` stub therefore
// aborted every C++ exception under preload (bd-rc0923-epic-eeuy4f.2). In
// interpose builds the host dynamic linker owns the link map of every object
// it loaded, so delegate to its implementation. Objects mapped by fl's native
// loader are not in that map; query their published atomic metadata first.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _dl_find_object(address: *mut c_void, result: *mut c_void) -> c_int {
    // SAFETY: this public veneer and the native imports share the hidden body.
    unsafe { find_object_impl(address, result) }
}

// Keep native bindings independent of ELF preemption of the public veneer.
pub(crate) unsafe extern "C" fn find_object_impl(
    address: *mut c_void,
    result: *mut c_void,
) -> c_int {
    if address.is_null()
        || result.is_null()
        || !(result as usize).is_multiple_of(std::mem::align_of::<usize>())
    {
        return -1;
    }
    // Native dlopen objects first, so C++ unwinding sees plugins. The
    // find-object index then covers objects published without the loader lock.
    if unsafe { crate::dlfcn_abi::native_find_object(address.cast_const(), result.cast()) } {
        return 0;
    }
    if unsafe { crate::dlfcn_abi::find_native_object(address, result) } {
        return 0;
    }
    #[cfg(feature = "standalone")]
    {
        if unsafe { crate::dlfcn_abi::standalone_find_object(address.cast_const(), result.cast()) }
        {
            return 0;
        }
    }
    #[cfg(not(feature = "standalone"))]
    {
        type HostDlFindObject = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;
        static HOST_DL_FIND_OBJECT: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let mut addr = HOST_DL_FIND_OBJECT.load(std::sync::atomic::Ordering::Acquire);
        if addr == 0 {
            // glibc exports it from libc.so.6 (GLIBC_2.35), implemented over
            // ld.so's link map.
            if let Some(resolved) = crate::host_resolve::resolve_host_symbol_raw("_dl_find_object")
            {
                HOST_DL_FIND_OBJECT.store(resolved, std::sync::atomic::Ordering::Release);
                addr = resolved;
            }
        }
        if addr != 0 {
            // SAFETY: resolved from the already-loaded host dynamic linker,
            // which exports `_dl_find_object(void *, struct dl_find_object *)`.
            // Raw ELF resolution bypasses preemption; comparing against the
            // exported veneer could mistake the host address for our own.
            let host: HostDlFindObject = unsafe { core::mem::transmute(addr) };
            return unsafe { host(address, result) };
        }
    }
    -1
}
// _dl_mcount_wrapper: profiling callback — no-op when profiling disabled
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _dl_mcount_wrapper(_selfpc: c_ulong) {}
// _dl_mcount_wrapper_check: profiling callback — no-op when profiling disabled
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _dl_mcount_wrapper_check(_selfpc: c_ulong) {}
// _flushlbf: native — flush all line-buffered streams
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _flushlbf() {
    unsafe { crate::stdio_abi::flush_line_buffered_streams() };
}

// _libc_intl_domainname
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static _libc_intl_domainname: [u8; 5] = *b"libc\0";

// getdate_err
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut getdate_err: c_int = 0;

// _res (resolver state)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _res: [u8; 600] = [0u8; 600]; // opaque __res_state
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _res_hconf: [u8; 72] = [0u8; 72]; // opaque _res_hconf_t (glibc st_size = 72)

// ==========================================================================
// Legacy/misc functions
// ==========================================================================
// _tolower/_toupper: native — direct table lookup
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _tolower(c: c_int) -> c_int {
    if !(-128..=255).contains(&c) {
        return c;
    }
    unsafe { *crate::ctype_abi::tolower_table_ptr().offset(c as isize) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _toupper(c: c_int) -> c_int {
    if !(-128..=255).contains(&c) {
        return c;
    }
    unsafe { *crate::ctype_abi::toupper_table_ptr().offset(c as isize) }
}
/// glibc `<bits/platform/x86.h>` `struct cpuid_feature` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CpuidFeature {
    pub cpuid_array: [u32; 4],
    pub active_array: [u32; 4],
}

static ZERO_CPUID_FEATURE: CpuidFeature = CpuidFeature {
    cpuid_array: [0; 4],
    active_array: [0; 4],
};

#[cfg(target_arch = "x86_64")]
static X86_CPUID_FEATURE_LEAVES: std::sync::OnceLock<[CpuidFeature; 10]> =
    std::sync::OnceLock::new();

#[cfg(target_arch = "x86_64")]
#[inline]
fn x86_cpuid_raw(leaf: u32, subleaf: u32) -> [u32; 4] {
    let (eax, ebx, ecx, edx): (u32, u32, u32, u32);
    // SAFETY: baseline x86-64 guarantees CPUID support; rbx is preserved
    // manually because LLVM reserves it.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            ebx_out = lateout(reg) ebx,
            inout("ecx") subleaf => ecx,
            lateout("edx") edx,
        );
    }
    [eax, ebx, ecx, edx]
}

#[cfg(target_arch = "x86_64")]
fn init_x86_cpuid_feature_leaves() -> [CpuidFeature; 10] {
    let mut leaves = [ZERO_CPUID_FEATURE; 10];
    let max_basic = x86_cpuid_raw(0, 0)[0];
    let max_ext = x86_cpuid_raw(0x8000_0000, 0)[0];

    if max_basic >= 1 {
        leaves[0].cpuid_array = x86_cpuid_raw(1, 0);
    }
    if max_basic >= 7 {
        leaves[1].cpuid_array = x86_cpuid_raw(7, 0);
        if leaves[1].cpuid_array[0] >= 1 {
            leaves[6].cpuid_array = x86_cpuid_raw(7, 1);
        }
    }
    if max_ext >= 0x8000_0001 {
        leaves[2].cpuid_array = x86_cpuid_raw(0x8000_0001, 0);
    }
    if max_basic >= 0x0d {
        leaves[3].cpuid_array = x86_cpuid_raw(0x0d, 1);
    }
    if max_ext >= 0x8000_0007 {
        leaves[4].cpuid_array = x86_cpuid_raw(0x8000_0007, 0);
    }
    if max_ext >= 0x8000_0008 {
        leaves[5].cpuid_array = x86_cpuid_raw(0x8000_0008, 0);
    }
    if max_basic >= 0x19 {
        leaves[7].cpuid_array = x86_cpuid_raw(0x19, 0);
    }
    if max_basic >= 0x14 {
        leaves[8].cpuid_array = x86_cpuid_raw(0x14, 0);
    }
    if max_basic >= 0x24 {
        leaves[9].cpuid_array = x86_cpuid_raw(0x24, 0);
    }

    // Use `std::arch::is_x86_feature_detected!` (allowlisted in
    // `scripts/check_baseline_isa.sh`) to observe OSXSAVE/XCR0 state without
    // emitting an inline `xgetbv` instruction in baseline x86-64 code.
    let avx_usable = std::arch::is_x86_feature_detected!("avx");
    let avx512_usable = avx_usable && std::arch::is_x86_feature_detected!("avx512f");
    let osxsave = (leaves[0].cpuid_array[2] & (1 << 27)) != 0;

    // CPUID_INDEX_1 (leaf 1, subleaf 0)
    let ecx1_mask = 0x4ed8_2203u32 | if avx_usable { 0x3000_1000u32 } else { 0 };
    leaves[0].active_array[2] = leaves[0].cpuid_array[2] & ecx1_mask;
    leaves[0].active_array[3] = leaves[0].cpuid_array[3] & 0x1788_8110u32;

    // CPUID_INDEX_7 (leaf 7, subleaf 0)
    let ebx7_mask = 0x218c_0b19u32
        | if avx_usable { 1 << 5 } else { 0 }
        | if avx512_usable { 0xdc23_0000u32 } else { 0 };
    leaves[1].active_array[1] = leaves[1].cpuid_array[1] & ebx7_mask;

    let ospke = (leaves[1].cpuid_array[2] & (1 << 4)) != 0;
    let ecx7_mask = 0x3a40_0131u32
        | if ospke { 1 << 3 } else { 0 }
        | if avx_usable { (1 << 9) | (1 << 10) } else { 0 }
        | if avx512_usable { 0x5842u32 } else { 0 };
    leaves[1].active_array[2] = leaves[1].cpuid_array[2] & ecx7_mask;

    let edx7_mask = ((1 << 4) | (1 << 14) | (1 << 16) | (1 << 18))
        | if avx512_usable {
            (1 << 2) | (1 << 3) | (1 << 8) | (1 << 23)
        } else {
            0
        };
    leaves[1].active_array[3] = leaves[1].cpuid_array[3] & edx7_mask;

    // CPUID_INDEX_80000001
    let ecx_ext_mask = 0x0020_0161u32 | if avx_usable { (1 << 11) | (1 << 16) } else { 0 };
    leaves[2].active_array[2] = leaves[2].cpuid_array[2] & ecx_ext_mask;
    leaves[2].active_array[3] = leaves[2].cpuid_array[3] & (1 << 27);

    // CPUID_INDEX_D_ECX_1
    if osxsave {
        leaves[3].active_array[0] = leaves[3].cpuid_array[0] & 0x7;
    }

    // CPUID_INDEX_80000008
    leaves[5].active_array[1] = leaves[5].cpuid_array[1] & (1 << 9);

    // CPUID_INDEX_7_ECX_1
    let eax7_1_mask = ((1 << 3) | (1 << 7) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 22))
        | if avx_usable { (1 << 4) | (1 << 23) } else { 0 }
        | if avx512_usable { 1 << 5 } else { 0 };
    leaves[6].active_array[0] = leaves[6].cpuid_array[0] & eax7_1_mask;
    let edx7_1_mask = (1 << 14)
        | if avx_usable { (1 << 4) | (1 << 5) } else { 0 }
        | if avx512_usable { 1 << 19 } else { 0 };
    leaves[6].active_array[3] = leaves[6].cpuid_array[3] & edx7_1_mask;

    // CPUID_INDEX_19 (Key Locker)
    if (leaves[1].cpuid_array[2] & (1 << 23)) != 0 {
        leaves[7].active_array[1] = leaves[7].cpuid_array[1] & ((1 << 0) | (1 << 2));
    }

    // CPUID_INDEX_14_ECX_0 (PTWRITE)
    leaves[8].active_array[1] = leaves[8].cpuid_array[1] & (1 << 4);

    // CPUID_INDEX_24_ECX_0 (AVX10_XMM / AVX10_YMM / AVX10_ZMM)
    if (leaves[6].active_array[3] & (1 << 19)) != 0 {
        leaves[9].active_array[1] = leaves[9].cpuid_array[1] & ((1 << 16) | (1 << 17) | (1 << 18));
    }

    leaves
}

/// glibc `<sys/platform/x86.h>` `__x86_get_cpuid_feature_leaf(index)`:
/// takes `CPUID_INDEX_*` (`0..=9`) and returns a pointer to the 32-byte
/// `struct cpuid_feature` (or a static zeroed struct when `index > 9`).
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __x86_get_cpuid_feature_leaf(index: c_uint) -> *const CpuidFeature {
    let leaves = X86_CPUID_FEATURE_LEAVES.get_or_init(init_x86_cpuid_feature_leaves);
    match leaves.get(index as usize) {
        Some(entry) => std::ptr::from_ref(entry),
        None => std::ptr::from_ref(&ZERO_CPUID_FEATURE),
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __x86_get_cpuid_feature_leaf(_index: c_uint) -> *const CpuidFeature {
    std::ptr::from_ref(&ZERO_CPUID_FEATURE)
}
// __fentry__: GCC -pg function entry hook — no-op stub
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fentry__() {}
// __uflow/__underflow/__w*flow: glibc stdio vtable helpers
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __uflow(fp: *mut c_void) -> c_int {
    if fp.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return libc::EOF;
    }
    // The inlined getc_unlocked calls this when its read window is empty:
    // after the refill, publish the new window so the following bytes are
    // read inline (bd-ygc3li).
    let ch = unsafe {
        crate::stdio_abi::fgetc_unlocked_for_caller(fp, core::intrinsics::return_address() as usize)
    };
    crate::stdio_abi::republish_read_window(fp);
    ch
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __underflow(fp: *mut c_void) -> c_int {
    if fp.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return libc::EOF;
    }
    let ch = unsafe {
        crate::stdio_abi::fgetc_unlocked_for_caller(fp, core::intrinsics::return_address() as usize)
    };
    if ch != libc::EOF {
        // Underflow peeks rather than consuming the byte. The cancellation
        // window, if needed, has already closed before the stream is changed.
        let _ = unsafe { crate::stdio_abi::ungetc_without_lock(ch, fp) };
    }
    crate::stdio_abi::republish_read_window(fp);
    ch
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __woverflow(fp: *mut c_void, wc: WcharT) -> WcharT {
    if fp.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return usize::MAX as WcharT;
    }
    let caller = core::intrinsics::return_address() as usize;
    if wc as u32 == u32::MAX {
        return if unsafe { crate::stdio_abi::fflush_unlocked_for_caller(fp, caller) } == 0 {
            0
        } else {
            u32::MAX as WcharT
        };
    }
    unsafe { crate::wchar_abi::fputwc_unlocked_for_caller(wc as u32, fp, caller) as WcharT }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __wuflow(fp: *mut c_void) -> WcharT {
    if fp.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return usize::MAX as WcharT;
    }
    unsafe {
        crate::wchar_abi::fgetwc_unlocked_for_caller(
            fp,
            core::intrinsics::return_address() as usize,
        ) as WcharT
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __wunderflow(fp: *mut c_void) -> WcharT {
    if fp.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return usize::MAX as WcharT;
    }
    let wc = unsafe {
        crate::wchar_abi::fgetwc_unlocked_for_caller(
            fp,
            core::intrinsics::return_address() as usize,
        )
    };
    if wc != u32::MAX {
        let _ = unsafe { crate::wchar_abi::ungetwc_without_lock(wc, fp) };
    }
    wc as WcharT
}

// Profiling — no-op stubs (profiling data is unused in frankenlibc)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _mcleanup() {}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _mcount() {}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mcount() {}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn moncontrol(mode: c_int) {
    let _ = mode;
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn monstartup(lowpc: c_ulong, highpc: c_ulong) {
    let _ = (lowpc, highpc);
}
const PROFIL_MAX_REGIONS: usize = 64;
const PROFIL_SA_RESTORER: usize = 0x0400_0000;
const PROF_UINT_FLAG: c_uint = 1 << 0;
const PROF_FAST_FLAG: c_uint = 1 << 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct SprofilRegion {
    pr_base: *mut c_void,
    pr_size: SizeT,
    pr_off: SizeT,
    pr_scale: c_ulong,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProfilKernelSigaction {
    sa_handler: usize,
    sa_flags: usize,
    sa_restorer: usize,
    sa_mask: c_ulong,
}

impl ProfilKernelSigaction {
    const fn zeroed() -> Self {
        Self {
            sa_handler: 0,
            sa_flags: 0,
            sa_restorer: 0,
            sa_mask: 0,
        }
    }
}

struct ProfilSlot {
    base: AtomicUsize,
    size: AtomicUsize,
    off: AtomicUsize,
    scale: AtomicUsize,
}

impl ProfilSlot {
    const fn new() -> Self {
        Self {
            base: AtomicUsize::new(0),
            size: AtomicUsize::new(0),
            off: AtomicUsize::new(0),
            scale: AtomicUsize::new(0),
        }
    }
}

static PROFIL_SLOTS: [ProfilSlot; PROFIL_MAX_REGIONS] =
    [const { ProfilSlot::new() }; PROFIL_MAX_REGIONS];
static PROFIL_ACTIVE_COUNT: AtomicUsize = AtomicUsize::new(0);
static PROFIL_IN_HANDLER: AtomicUsize = AtomicUsize::new(0);
static PROFIL_USE_UINT32: AtomicBool = AtomicBool::new(false);
static PROFIL_STATE_LOCK: AtomicBool = AtomicBool::new(false);
static PROFIL_SIGPROF_INSTALLED: AtomicBool = AtomicBool::new(false);
static PROFIL_SAVED_SIGACTION: [AtomicUsize; 4] = [const { AtomicUsize::new(0) }; 4];

struct ProfilHandlerGuard;

impl ProfilHandlerGuard {
    #[inline]
    fn enter() -> Self {
        PROFIL_IN_HANDLER.fetch_add(1, Ordering::AcqRel);
        Self
    }
}

impl Drop for ProfilHandlerGuard {
    #[inline]
    fn drop(&mut self) {
        PROFIL_IN_HANDLER.fetch_sub(1, Ordering::Release);
    }
}

#[inline]
fn profil_wait_handlers_idle() {
    while PROFIL_IN_HANDLER.load(Ordering::Acquire) != 0 {
        core::hint::spin_loop();
    }
}

struct ProfilLockGuard;

impl ProfilLockGuard {
    fn acquire() -> Self {
        while PROFIL_STATE_LOCK
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        Self
    }
}

impl Drop for ProfilLockGuard {
    fn drop(&mut self) {
        PROFIL_STATE_LOCK.store(false, Ordering::Release);
    }
}

/// Fork-safety guard for `profil`/`sprofil` state (`PROFIL_STATE_LOCK` +
/// `PROFIL_IN_HANDLER` + `PROFIL_ACTIVE_COUNT`).
///
/// Linux clears `ITIMER_PROF` across `fork()` while preserving `SIGPROF`'s
/// disposition. Holding `PROFIL_STATE_LOCK` across `fork()` and resetting
/// `PROFIL_IN_HANDLER`/`PROFIL_ACTIVE_COUNT` in the child prevents permanent
/// spin-deadlock if a sibling thread in the parent held the lock or was
/// executing `profil_sigprof_handler` at the instant of `fork()`.
#[cfg(not(test))]
pub(crate) struct ProfilForkGuard {
    _lock: Option<ProfilLockGuard>,
}

#[cfg(not(test))]
pub(crate) fn lock_profil_for_fork() -> ProfilForkGuard {
    ProfilForkGuard {
        _lock: Some(ProfilLockGuard::acquire()),
    }
}

#[cfg(not(test))]
impl ProfilForkGuard {
    pub(crate) fn adopt_and_unlock_in_fork_child(&mut self) {
        PROFIL_IN_HANDLER.store(0, Ordering::Release);
        PROFIL_ACTIVE_COUNT.store(0, Ordering::Release);
        self._lock = None;
    }
}

#[cfg(target_arch = "x86_64")]
#[inline]
unsafe fn profil_extract_pc(uctx: *const c_void) -> Option<usize> {
    if uctx.is_null() {
        return None;
    }
    // SAFETY: Linux passes a valid `ucontext_t` to `SA_SIGINFO` signal handlers.
    let uc = unsafe { &*(uctx as *const libc::ucontext_t) };
    Some(uc.uc_mcontext.gregs[libc::REG_RIP as usize] as usize)
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn profil_extract_pc(uctx: *const c_void) -> Option<usize> {
    if uctx.is_null() {
        return None;
    }
    // SAFETY: Linux passes a valid `ucontext_t` to `SA_SIGINFO` signal handlers.
    let uc = unsafe { &*(uctx as *const libc::ucontext_t) };
    Some(uc.uc_mcontext.pc as usize)
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[inline]
unsafe fn profil_extract_pc(_uctx: *const c_void) -> Option<usize> {
    None
}

#[inline]
unsafe fn profil_bump_bin(base: usize, idx: usize, use_uint32: bool) {
    if use_uint32 {
        let ptr = (base as *mut u32).wrapping_add(idx);
        // SAFETY: caller registered `[base, base + size)` for profiling samples
        // and `idx < size / 4`; `read_unaligned`/`write_unaligned` handles
        // arbitrarily aligned `char *` buffers without alignment UB.
        unsafe {
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            let cur = ptr.read_unaligned();
            ptr.write_unaligned(cur.saturating_add(1));
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
        }
    } else {
        let ptr = (base as *mut u16).wrapping_add(idx);
        // SAFETY: caller registered `[base, base + size)` for profiling samples
        // and `idx < size / 2`; `read_unaligned`/`write_unaligned` handles
        // arbitrarily aligned `char *` buffers without alignment UB.
        unsafe {
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
            let cur = ptr.read_unaligned();
            ptr.write_unaligned(cur.saturating_add(1));
            core::sync::atomic::compiler_fence(Ordering::SeqCst);
        }
    }
}

unsafe extern "C" fn profil_sigprof_handler(_signo: c_int, _info: *mut c_void, uctx: *mut c_void) {
    let _in_handler = ProfilHandlerGuard::enter();
    let count = PROFIL_ACTIVE_COUNT.load(Ordering::Acquire);
    if count == 0 {
        return;
    }
    let Some(pc) = (unsafe { profil_extract_pc(uctx) }) else {
        return;
    };
    let use_uint32 = PROFIL_USE_UINT32.load(Ordering::Relaxed);
    let elem_size = if use_uint32 { 4usize } else { 2usize };
    // Per glibc `sysdeps/posix/sprofil.c`, `pr_scale = 0x10000` is a 1:1 byte
    // ratio between text and histogram buffer: 2 bytes/u16 (`>> 17`) for
    // `PROF_USHORT` and 4 bytes/u32 (`>> 18`) for `PROF_UINT`.
    let shift = if use_uint32 { 18u32 } else { 17u32 };
    let limit = count.min(PROFIL_MAX_REGIONS);
    let mut overflow_base = 0usize;

    for slot in &PROFIL_SLOTS[..limit] {
        let base = slot.base.load(Ordering::Relaxed);
        let size = slot.size.load(Ordering::Relaxed);
        let off = slot.off.load(Ordering::Relaxed);
        let scale = slot.scale.load(Ordering::Relaxed);
        if base == 0 || size < elem_size || scale < 2 {
            continue;
        }
        // Per glibc/Irix `sprofil`: `pr_off == 0 && pr_scale == 2` designates
        // the overflow bin that captures unmatched PCs.
        if off == 0 && scale == 2 {
            if overflow_base == 0 {
                overflow_base = base;
            }
            continue;
        }
        if pc < off {
            continue;
        }
        let delta = pc - off;
        let idx_u128 = if scale == 2 {
            0u128
        } else {
            ((delta as u128).saturating_mul(scale as u128)) >> shift
        };
        let max_bins = size / elem_size;
        if idx_u128 < max_bins as u128 {
            // SAFETY: `idx_u128 < size / elem_size` within the registered buffer.
            unsafe { profil_bump_bin(base, idx_u128 as usize, use_uint32) };
            return;
        }
    }

    if overflow_base != 0 {
        // SAFETY: overflow slot was validated with `size >= elem_size`.
        unsafe { profil_bump_bin(overflow_base, 0, use_uint32) };
    }
}

fn profil_disable_locked() -> Result<(), c_int> {
    let was_active = PROFIL_ACTIVE_COUNT.swap(0, Ordering::AcqRel);
    let was_installed = PROFIL_SIGPROF_INSTALLED.swap(false, Ordering::AcqRel);
    if was_active == 0 && !was_installed {
        return Ok(());
    }
    let sigprof_mask: u64 = 1u64 << ((libc::SIGPROF as u32) - 1);
    let mut old_mask: u64 = 0;
    let masked = unsafe {
        raw_syscall::sys_rt_sigprocmask(
            libc::SIG_BLOCK,
            (&raw const sigprof_mask).cast::<u8>(),
            (&raw mut old_mask).cast::<u8>(),
            std::mem::size_of::<u64>(),
        )
        .is_ok()
    };
    let zero_timer = libc::itimerval {
        it_interval: libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
        it_value: libc::timeval {
            tv_sec: 0,
            tv_usec: 0,
        },
    };
    let _ = unsafe {
        frankenlibc_core::syscall::sys_setitimer(
            libc::ITIMER_PROF,
            (&raw const zero_timer).cast::<u8>(),
            std::ptr::null_mut(),
        )
    };
    profil_wait_handlers_idle();
    // Consume any queued SIGPROF generated just before `setitimer(0)` so
    // restoring a `SIG_DFL` disposition cannot terminate the process.
    let zero_ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    for _ in 0..8 {
        if unsafe {
            raw_syscall::sys_rt_sigtimedwait(
                (&raw const sigprof_mask).cast::<u8>(),
                std::ptr::null_mut(),
                (&raw const zero_ts).cast::<u8>(),
                std::mem::size_of::<u64>(),
            )
            .is_err()
        } {
            break;
        }
    }
    if was_installed {
        let saved = ProfilKernelSigaction {
            sa_handler: PROFIL_SAVED_SIGACTION[0].load(Ordering::Relaxed),
            sa_flags: PROFIL_SAVED_SIGACTION[1].load(Ordering::Relaxed),
            sa_restorer: PROFIL_SAVED_SIGACTION[2].load(Ordering::Relaxed),
            sa_mask: PROFIL_SAVED_SIGACTION[3].load(Ordering::Relaxed) as c_ulong,
        };
        let _ = unsafe {
            raw_syscall::sys_rt_sigaction(
                libc::SIGPROF,
                (&raw const saved).cast::<u8>(),
                std::ptr::null_mut(),
                std::mem::size_of::<c_ulong>(),
            )
        };
    }
    if masked {
        let _ = unsafe {
            raw_syscall::sys_rt_sigprocmask(
                libc::SIG_SETMASK,
                (&raw const old_mask).cast::<u8>(),
                std::ptr::null_mut(),
                std::mem::size_of::<u64>(),
            )
        };
    }
    Ok(())
}

unsafe fn sprofil_native_impl(
    profp: *mut c_void,
    profcnt: c_int,
    tvp: *mut c_void,
    flags: c_uint,
) -> c_int {
    if profcnt < 0 || (flags & !(PROF_UINT_FLAG | PROF_FAST_FLAG)) != 0 {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }
    let freq = unsafe { __profile_frequency() }.max(1) as i64;
    let period_usec = (1_000_000i64 / freq).max(1);
    if !tvp.is_null() {
        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: period_usec as _,
        };
        // SAFETY: caller supplied a writable `struct timeval` pointer.
        unsafe { std::ptr::write_unaligned(tvp.cast::<libc::timeval>(), tv) };
    }
    if profcnt == 0 {
        let _guard = ProfilLockGuard::acquire();
        let _ = profil_disable_locked();
        return 0;
    }
    if profp.is_null() {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }
    let count = (profcnt as usize).min(PROFIL_MAX_REGIONS);
    let regions_ptr = profp.cast::<SprofilRegion>();

    let _guard = ProfilLockGuard::acquire();
    // Pause sampling and wait for any in-flight `SIGPROF` handler to finish
    // before mutating the descriptor table so old buffers cannot be touched.
    PROFIL_ACTIVE_COUNT.store(0, Ordering::Release);
    core::sync::atomic::fence(Ordering::SeqCst);
    profil_wait_handlers_idle();

    let use_uint32 = (flags & PROF_UINT_FLAG) != 0;
    let elem_size = if use_uint32 { 4usize } else { 2usize };
    let mut active = 0usize;
    for i in 0..count {
        // SAFETY: caller supplied `profcnt` contiguous `struct prof` entries.
        let r = unsafe { std::ptr::read_unaligned(regions_ptr.add(i)) };
        if r.pr_base.is_null() || r.pr_size < elem_size || r.pr_scale < 2 {
            continue;
        }
        let slot = &PROFIL_SLOTS[active];
        slot.base.store(r.pr_base as usize, Ordering::Relaxed);
        slot.size.store(r.pr_size, Ordering::Relaxed);
        slot.off.store(r.pr_off, Ordering::Relaxed);
        slot.scale.store(r.pr_scale as usize, Ordering::Relaxed);
        active += 1;
    }
    PROFIL_USE_UINT32.store(use_uint32, Ordering::Relaxed);

    if active == 0 {
        let _ = profil_disable_locked();
        return 0;
    }

    if !PROFIL_SIGPROF_INSTALLED.load(Ordering::Acquire) {
        let mut act = ProfilKernelSigaction::zeroed();
        act.sa_handler = profil_sigprof_handler as *const () as usize;
        act.sa_flags = (libc::SA_SIGINFO | libc::SA_RESTART) as usize;
        #[cfg(target_arch = "x86_64")]
        {
            act.sa_flags |= PROFIL_SA_RESTORER;
            act.sa_restorer = crate::signal_abi::signal_restorer_trampoline_addr();
        }
        let mut old = ProfilKernelSigaction::zeroed();
        if let Err(err) = unsafe {
            raw_syscall::sys_rt_sigaction(
                libc::SIGPROF,
                (&raw const act).cast::<u8>(),
                (&raw mut old).cast::<u8>(),
                std::mem::size_of::<c_ulong>(),
            )
        } {
            unsafe { set_abi_errno(err) };
            return -1;
        }
        PROFIL_SAVED_SIGACTION[0].store(old.sa_handler, Ordering::Relaxed);
        PROFIL_SAVED_SIGACTION[1].store(old.sa_flags, Ordering::Relaxed);
        PROFIL_SAVED_SIGACTION[2].store(old.sa_restorer, Ordering::Relaxed);
        PROFIL_SAVED_SIGACTION[3].store(old.sa_mask as usize, Ordering::Relaxed);
        PROFIL_SIGPROF_INSTALLED.store(true, Ordering::Release);
    }

    PROFIL_ACTIVE_COUNT.store(active, Ordering::Release);

    let timer = libc::itimerval {
        it_interval: libc::timeval {
            tv_sec: 0,
            tv_usec: period_usec as _,
        },
        it_value: libc::timeval {
            tv_sec: 0,
            tv_usec: period_usec as _,
        },
    };
    if let Err(err) = unsafe {
        frankenlibc_core::syscall::sys_setitimer(
            libc::ITIMER_PROF,
            (&raw const timer).cast::<u8>(),
            std::ptr::null_mut(),
        )
    } {
        let _ = profil_disable_locked();
        unsafe { set_abi_errno(err) };
        return -1;
    }
    0
}

/// `profil` — native `ITIMER_PROF` + `SIGPROF` PC-sample profiling engine.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn profil(
    buf: *mut c_void,
    bufsiz: SizeT,
    offset: SizeT,
    scale: c_uint,
) -> c_int {
    if buf.is_null() || bufsiz == 0 || scale < 2 {
        return unsafe { sprofil_native_impl(std::ptr::null_mut(), 0, std::ptr::null_mut(), 0) };
    }
    let mut region = SprofilRegion {
        pr_base: buf,
        pr_size: bufsiz,
        pr_off: offset,
        pr_scale: scale as c_ulong,
    };
    unsafe {
        sprofil_native_impl(
            (&raw mut region).cast::<c_void>(),
            1,
            std::ptr::null_mut(),
            0,
        )
    }
}

/// `sprofil` — native multi-region `ITIMER_PROF` + `SIGPROF` PC-sample profiling engine.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sprofil(
    profp: *mut c_void,
    profcnt: c_int,
    tvp: *mut c_void,
    flags: c_uint,
) -> c_int {
    unsafe { sprofil_native_impl(profp, profcnt, tvp, flags) }
}

// Misc POSIX functions

#[inline]
fn timeval_to_offset_micros(tv: libc::timeval) -> Option<c_long> {
    let micros = i128::from(tv.tv_sec)
        .checked_mul(1_000_000)?
        .checked_add(i128::from(tv.tv_usec))?;
    c_long::try_from(micros).ok()
}

#[inline]
fn offset_micros_to_timeval(offset: c_long) -> libc::timeval {
    libc::timeval {
        tv_sec: offset.div_euclid(1_000_000) as _,
        tv_usec: offset.rem_euclid(1_000_000) as _,
    }
}

#[inline]
unsafe fn write_remaining_adjtime(olddelta: *mut c_void) -> Result<(), c_int> {
    if olddelta.is_null() {
        return Ok(());
    }
    let mut timex: libc::timex = unsafe { std::mem::zeroed() };
    timex.modes = libc::ADJ_OFFSET_SS_READ as _;
    match unsafe { raw_syscall::sys_adjtimex(&mut timex as *mut _ as *mut u8) } {
        Ok(_) => {
            unsafe {
                *(olddelta as *mut libc::timeval) =
                    offset_micros_to_timeval(timex.offset as c_long);
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

// adjtime: native via adjtimex single-shot offset mode
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn adjtime(delta: *const c_void, olddelta: *mut c_void) -> c_int {
    if let Err(err) = unsafe { write_remaining_adjtime(olddelta) } {
        unsafe { crate::errno_abi::set_abi_errno(err) };
        return -1;
    }
    if delta.is_null() {
        return 0;
    }

    let offset = match timeval_to_offset_micros(unsafe { *(delta as *const libc::timeval) }) {
        Some(offset) => offset,
        None => {
            unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
            return -1;
        }
    };

    let mut timex: libc::timex = unsafe { std::mem::zeroed() };
    timex.modes = libc::ADJ_OFFSET_SINGLESHOT as _;
    timex.offset = offset as _;
    match unsafe { raw_syscall::sys_adjtimex(&mut timex as *mut _ as *mut u8) } {
        Ok(_) => 0,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

#[inline]
unsafe fn timeval_pair_to_timespecs(tv: *const c_void) -> Option<[libc::timespec; 2]> {
    if tv.is_null() {
        return None;
    }
    let tv = tv as *const libc::timeval;
    Some([
        libc::timespec {
            tv_sec: unsafe { (*tv).tv_sec },
            tv_nsec: unsafe { (*tv).tv_usec * 1_000 },
        },
        libc::timespec {
            tv_sec: unsafe { (*tv.add(1)).tv_sec },
            tv_nsec: unsafe { (*tv.add(1)).tv_usec * 1_000 },
        },
    ])
}

#[inline]
unsafe fn utimbuf_to_timespecs(times: *const c_void) -> Option<[libc::timespec; 2]> {
    if times.is_null() {
        return None;
    }
    let times = times as *const libc::utimbuf;
    Some([
        libc::timespec {
            tv_sec: unsafe { (*times).actime },
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: unsafe { (*times).modtime },
            tv_nsec: 0,
        },
    ])
}

/// Test hook (bd-xh08pf): `adjtime`'s microsecond conversions, as plain
/// integers.
///
/// These two helpers had inline `#[test]`s in a `#[cfg(test)]` block right here,
/// and `lib.rs` declares this module `#[cfg(not(test))]`, so they had never run.
/// They are the LAST of the 54 stranded tests that bead enumerated, and the only
/// ones that could not simply be rewritten against the public entry point:
/// `timeval_to_offset_micros` is on the SETTING side of `adjtime`, and the only
/// way to reach it with a delta the conversion accepts is to actually ask the
/// kernel to slew the clock. These tests run on shared rch build workers.
/// Skewing one to cover an arithmetic conversion is not a trade worth making,
/// and on an unprivileged worker the syscall fails with EPERM anyway, which
/// would make the assertion depend on whether the runner happens to be root
/// (the trap recorded in bd-aykfv1's triage: root and unprivileged workers flip
/// which rows fail).
///
/// So the conversions are exposed instead. They are pure integer arithmetic with
/// no unsafe surface, and the signature deliberately takes and returns plain
/// `i64`s rather than `libc::timeval`, so the hook adds no type to this module's
/// public shape — the same reasoning as the address-based pthread handoff hook.
///
/// What IS reachable through the public `adjtime` is gated differentially
/// against live glibc in `tests/conformance_diff_adjtime.rs`: the overflow
/// rejection (which returns EINVAL before any clock syscall) and the read-only
/// `adjtime(NULL, &old)` query.
#[doc(hidden)]
#[must_use]
pub fn adjtime_timeval_to_offset_micros_for_tests(tv_sec: i64, tv_usec: i64) -> Option<i64> {
    timeval_to_offset_micros(libc::timeval {
        tv_sec: tv_sec as _,
        tv_usec: tv_usec as _,
    })
}

/// Test hook (bd-xh08pf): the reading half of the same pair. Returns
/// `(tv_sec, tv_usec)`. See [`adjtime_timeval_to_offset_micros_for_tests`].
#[doc(hidden)]
#[must_use]
pub fn adjtime_offset_micros_to_timeval_for_tests(offset: i64) -> (i64, i64) {
    let tv = offset_micros_to_timeval(offset as _);
    (tv.tv_sec, tv.tv_usec)
}

// arch_prctl: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn arch_prctl(code: c_int, addr: c_ulong) -> c_int {
    unsafe { __arch_prctl(code, addr) }
}
// bdflush: deprecated Linux syscall (removed in 2.6) — return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn bdflush(func: c_int, data: c_long) -> c_int {
    let _ = (func, data);
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// Rust-visible forwarding helpers for callers that use this module directly.
// The public C symbols are exported once by termios_abi.
pub unsafe extern "C" fn cfgetibaud(termios_p: *const c_void) -> c_uint {
    unsafe { crate::termios_abi::cfgetibaud(termios_p.cast()) }
}
pub unsafe extern "C" fn cfgetobaud(termios_p: *const c_void) -> c_uint {
    unsafe { crate::termios_abi::cfgetobaud(termios_p.cast()) }
}
// cfsetbaud: set BOTH input and output baud to the same value. glibc's prototype
// is `int cfsetbaud(struct termios *, baud_t baud)` — a SINGLE baud argument
// (<termios.h>:82), NOT a separate (ibaud, obaud) pair. The old 3-argument form
// was an ABI mismatch: a C caller passing the documented 2 arguments left fl
// reading a garbage register for the phantom `obaud`.
pub unsafe extern "C" fn cfsetbaud(termios_p: *mut c_void, baud: c_uint) -> c_int {
    // Delegates to the *baud* implementation, NOT cfset*speed: the speed family
    // takes a Bxxx code and rejects a raw baud number with EINVAL. bd-lmhxt4.
    unsafe { crate::termios_abi::cfsetbaud(termios_p.cast(), baud) }
}
pub unsafe extern "C" fn cfsetibaud(termios_p: *mut c_void, baud: c_uint) -> c_int {
    unsafe { crate::termios_abi::cfsetibaud(termios_p.cast(), baud) }
}
pub unsafe extern "C" fn cfsetobaud(termios_p: *mut c_void, baud: c_uint) -> c_int {
    unsafe { crate::termios_abi::cfsetobaud(termios_p.cast(), baud) }
}
// chflags: BSD — not supported on Linux, return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn chflags(path: *const c_char, flags: c_ulong) -> c_int {
    let _ = (path, flags);
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// copysignl: native — copy sign of y to x
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn copysignl(x: f64, y: f64) -> f64 {
    f64::from_bits((x.to_bits() & 0x7FFF_FFFF_FFFF_FFFF) | (y.to_bits() & 0x8000_0000_0000_0000))
}
// create_module: legacy syscall (removed in Linux 2.6) — return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn create_module(name: *const c_char, size: SizeT) -> c_long {
    let _ = (name, size);
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// delete_module: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn delete_module(name: *const c_char, flags: c_uint) -> c_int {
    match unsafe { raw_syscall::sys_delete_module(name as *const u8, flags) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
/// `dladdr1` — extended dladdr with extra info (ELF symbol/header).
///
/// Owned objects expose stable link maps and validated mapped ELF symbols.
/// Host-owned objects retain the existing cached host resolver path.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dladdr1(
    addr: *const c_void,
    info: *mut c_void,
    extra_info: *mut *mut c_void,
    flags: c_int,
) -> c_int {
    // Native metadata must be selected before the host path: ld.so neither
    // owns these mappings nor knows their public ELF symbol records.
    if unsafe { crate::dlfcn_abi::native_address_info_extra(addr, info.cast(), extra_info, flags) }
    {
        return 1;
    }
    // The host knows every object it loaded and returns its link_map /
    // ElfW(Sym) for RTLD_DL_LINKMAP / RTLD_DL_SYMENT. Callers dereference
    // them on success: CPython's faulthandler reads map->l_addr, and
    // segfaulted on the NULL left here before.
    #[cfg(not(feature = "standalone"))]
    if !addr.is_null()
        && !info.is_null()
        && let Some(host) = crate::host_resolve::host_dladdr1_cached()
    {
        type Dladdr1Fn =
            unsafe extern "C" fn(*const c_void, *mut c_void, *mut *mut c_void, c_int) -> c_int;
        // SAFETY: the cache holds the host's dladdr1, of this C signature.
        let host_fn: Dladdr1Fn = unsafe { std::mem::transmute(host) };
        let rc = unsafe { host_fn(addr, info, extra_info, flags) };
        if rc != 0 {
            return rc;
        }
    }
    // Standalone builds resolve startup/mapped ELF objects directly, supplying
    // real mapped `Elf64_Sym *` (`RTLD_DL_SYMENT`) and pinned `link_map *`
    // (`RTLD_DL_LINKMAP`) pointers instead of returning NULL on success.
    #[cfg(feature = "standalone")]
    {
        if !addr.is_null()
            && !info.is_null()
            && unsafe {
                crate::dlfcn_abi::standalone_process_address_info_extra(
                    addr,
                    info.cast(),
                    extra_info,
                    flags,
                )
            }
        {
            return 1;
        }
        // Matching glibc `dladdr1`, leave `*extra_info` untouched on failure.
        0
    }
    // Retain the existing self/builtin fallback for otherwise unmatched addresses.
    // Matching glibc `dladdr1`, leave `*extra_info` untouched on failure.
    #[cfg(not(feature = "standalone"))]
    {
        let rc = unsafe { crate::dlfcn_abi::dladdr(addr, info) };
        if rc != 0 && !extra_info.is_null() {
            unsafe { *extra_info = std::ptr::null_mut() };
        }
        rc
    }
}

// ---------------------------------------------------------------------------
// dlinfo — dynamic linker information (bd-olgi)
// ---------------------------------------------------------------------------

/// RTLD_DI_LINKMAP request code: write `struct link_map *` to info.
const RTLD_DI_LINKMAP: c_int = 2;
/// RTLD_DI_ORIGIN request code: write directory path string to info.
const RTLD_DI_ORIGIN: c_int = 6;

/// Cached self-identification: (base_addr, lib_path).
static SELF_LIB_INFO: std::sync::OnceLock<Option<(usize, String)>> = std::sync::OnceLock::new();

/// Find our own library in /proc/self/maps by looking for "frankenlibc".
fn resolve_self_lib_info() -> Option<(usize, String)> {
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let range = parts.next()?;
        let _perms = parts.next()?;
        let _offset = parts.next()?;
        let _dev = parts.next()?;
        let _inode = parts.next()?;
        let path = parts.next().unwrap_or("");
        if path.contains("frankenlibc") {
            let start_hex = range.split('-').next()?;
            let base = usize::from_str_radix(start_hex, 16).ok()?;
            return Some((base, path.to_string()));
        }
    }
    None
}

fn self_lib_info() -> &'static Option<(usize, String)> {
    SELF_LIB_INFO.get_or_init(resolve_self_lib_info)
}

/// Minimal `link_map` struct matching glibc's `<link.h>` layout.
#[repr(C)]
struct LinkMap {
    l_addr: usize,         // Base address
    l_name: *const c_char, // Absolute pathname
    l_ld: *mut c_void,     // Dynamic section (null for us)
    l_next: *mut LinkMap,  // Next in chain
    l_prev: *mut LinkMap,  // Previous in chain
}

/// Wrapper to make *const LinkMap Sync-safe (the pointer is immutable after init).
struct SyncLinkMapPtr(*const LinkMap);
// SAFETY: The leaked LinkMap is never mutated after initialization.
unsafe impl Send for SyncLinkMapPtr {}
unsafe impl Sync for SyncLinkMapPtr {}

/// Static link_map for our own library (leaked on first use).
static SELF_LINK_MAP: std::sync::OnceLock<SyncLinkMapPtr> = std::sync::OnceLock::new();

fn self_link_map() -> *const LinkMap {
    SELF_LINK_MAP
        .get_or_init(|| {
            let Some((base, ref path)) = *self_lib_info() else {
                return SyncLinkMapPtr(std::ptr::null());
            };
            let name_cstr = std::ffi::CString::new(path.as_str()).unwrap_or_default();
            let name_ptr = name_cstr.into_raw() as *const c_char; // intentional leak
            let lm = Box::new(LinkMap {
                l_addr: base,
                l_name: name_ptr,
                l_ld: std::ptr::null_mut(),
                l_next: std::ptr::null_mut(),
                l_prev: std::ptr::null_mut(),
            });
            SyncLinkMapPtr(Box::into_raw(lm) as *const LinkMap) // intentional leak
        })
        .0
}

/// `dlinfo` — get dynamic linker information about a loaded object (bd-olgi).
///
/// Preserve the legacy null/self LINKMAP/ORIGIN extension. Live native and
/// synthetic-main handles are inspected by the owning loader, never passed
/// to host ld.so as tagged IDs. Non-null failures are reported via dlerror.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dlinfo(handle: *mut c_void, request: c_int, info: *mut c_void) -> c_int {
    if !handle.is_null() {
        // The native router also translates our synthetic main handle and
        // delegates genuinely host-owned handles without either loader lock.
        return unsafe { crate::dlfcn_abi::query_object_info(handle, request, info) };
    }
    if info.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }

    // `handle` was checked null above, so NULL / RTLD_DEFAULT (0) = self.
    match request {
        RTLD_DI_LINKMAP => {
            let lm = self_link_map();
            if lm.is_null() {
                unsafe { crate::errno_abi::set_abi_errno(libc::ENOENT) };
                return -1;
            }
            // Write link_map* into info (info points to a link_map**).
            unsafe { *(info as *mut *const LinkMap) = lm };
            0
        }
        RTLD_DI_ORIGIN => {
            let Some((_, ref path)) = *self_lib_info() else {
                unsafe { crate::errno_abi::set_abi_errno(libc::ENOENT) };
                return -1;
            };
            // Extract dirname: "/usr/lib/libfoo.so" -> "/usr/lib"
            // Special case: "/libfoo.so" -> "/" (root directory).
            let dir = match path.rfind('/') {
                Some(0) => "/",
                Some(pos) => &path[..pos],
                None => ".",
            };
            let dir_bytes = dir.as_bytes();
            let dst = info as *mut u8;
            unsafe {
                std::ptr::copy_nonoverlapping(dir_bytes.as_ptr(), dst, dir_bytes.len());
                *dst.add(dir_bytes.len()) = 0; // NUL terminate
            };
            0
        }
        _ => {
            // Unsupported request code.
            unsafe { crate::errno_abi::set_abi_errno(libc::ENOSYS) };
            -1
        }
    }
}

/// `dlmopen` — open a shared object in the requested link-map namespace.
///
/// Base-namespace loads retain the native loader path. Interpose builds use
/// the host loader for isolated namespaces; standalone builds report those
/// namespaces unavailable until the owned loader implements them.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dlmopen(
    lmid: c_long,
    filename: *const c_char,
    flags: c_int,
) -> *mut c_void {
    // SAFETY: forward the caller's GNU dlmopen arguments unchanged.
    unsafe { crate::dlfcn_abi::open_namespace(lmid, filename, flags) }
}
// NOTE: dlvsym is defined in dlfcn_abi.rs with a full implementation.
// dysize: native — returns 366 for leap years, 365 otherwise
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dysize(year: c_int) -> c_int {
    if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
        366
    } else {
        365
    }
}
// fattach/fdetach: STREAMS — not supported on Linux, return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fattach(fd: c_int, path: *const c_char) -> c_int {
    let _ = (fd, path);
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// fchflags: BSD — not supported on Linux, return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fchflags(fd: c_int, flags: c_ulong) -> c_int {
    let _ = flags;
    if fd < 0 {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fdetach(path: *const c_char) -> c_int {
    let _ = path;
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// frexpl: native — decompose into significand * 2^exp (0.5 <= |frac| < 1.0)
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn frexpl(x: f64, exp: *mut c_int) -> f64 {
    if x == 0.0 || x.is_nan() || x.is_infinite() {
        if !exp.is_null() {
            unsafe { *exp = 0 };
        }
        return x;
    }
    let bits = x.to_bits();
    let biased = ((bits >> 52) & 0x7FF) as i32;
    let sign = bits & 0x8000_0000_0000_0000;
    let mantissa = bits & 0x000F_FFFF_FFFF_FFFF;
    if biased == 0 {
        // subnormal: normalize by multiplying by 2^64
        let norm = x * ((1u64 << 63) as f64 * 2.0);
        let nb = norm.to_bits();
        let ne = ((nb >> 52) & 0x7FF) as i32;
        if !exp.is_null() {
            unsafe { *exp = ne - 1022 - 64 };
        }
        return f64::from_bits((nb & 0x000F_FFFF_FFFF_FFFF) | sign | 0x3FE0_0000_0000_0000);
    }
    if !exp.is_null() {
        unsafe { *exp = biased - 1022 };
    }
    f64::from_bits(mantissa | sign | 0x3FE0_0000_0000_0000)
}
// ftime: native — fill timeb struct via clock_gettime
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ftime(tp: *mut c_void) -> c_int {
    if tp.is_null() {
        return -1;
    }
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe {
        raw_syscall::sys_clock_gettime(libc::CLOCK_REALTIME, (&mut ts) as *mut _ as *mut u8)
    }
    .is_err()
    {
        return -1;
    }
    // struct timeb layout: time_t(8), millitm(u16), timezone(i16), dstflag(i16)
    let p = tp.cast::<u8>();
    unsafe {
        *(p as *mut i64) = ts.tv_sec;
        *(p.add(8) as *mut u16) = (ts.tv_nsec / 1_000_000) as u16;
        *(p.add(10) as *mut i16) = 0; // timezone
        *(p.add(12) as *mut i16) = 0; // dstflag
    }
    0
}
// futimes: native — forward to libc
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn futimes(fd: c_int, tv: *const c_void) -> c_int {
    let times = unsafe { timeval_pair_to_timespecs(tv) };
    let times_ptr = times.as_ref().map_or(std::ptr::null(), |buf| buf.as_ptr());
    unsafe { crate::unistd_abi::futimens(fd, times_ptr) }
}
// futimesat: native syscall (x86_64 only; aarch64 doesn't have it, use utimensat)
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn futimesat(
    dirfd: c_int,
    pathname: *const c_char,
    tv: *const c_void,
) -> c_int {
    match unsafe { raw_syscall::sys_futimesat(dirfd, pathname as *const u8, tv as *const u8) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn futimesat(
    dirfd: c_int,
    pathname: *const c_char,
    tv: *const c_void,
) -> c_int {
    // aarch64 doesn't have futimesat, convert timeval to timespec and use utimensat
    let times = unsafe { timeval_pair_to_timespecs(tv) };
    let times_ptr = times.as_ref().map_or(std::ptr::null(), |buf| buf.as_ptr());
    unsafe { crate::unistd_abi::utimensat(dirfd, pathname, times_ptr as *const _, 0) }
}
// fwide: native orientation for owned streams, host dispatch for foreign FILEs.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fwide(stream: *mut c_void, mode: c_int) -> c_int {
    // open_wmemstream streams are wide-oriented by construction (and sticky).
    if let Some(orientation) = crate::wchar_abi::fwide_orientation(stream) {
        return orientation;
    }
    // Otherwise apply `mode` to the stream's orientation (sets it if still
    // unset and mode != 0; sticky thereafter) and return the result. Previously
    // `mode` was ignored entirely, so fwide(s, +1)/fwide(s, -1) never oriented
    // the stream and always returned 0. bd-ifu9ll.
    if let Some(orientation) = crate::stdio_abi::stream_set_orientation(stream, mode) {
        return orientation;
    }
    #[cfg(not(feature = "standalone"))]
    if !stream.is_null() {
        type HostFwide = unsafe extern "C" fn(*mut c_void, c_int) -> c_int;
        static HOST_FWIDE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let mut raw = HOST_FWIDE.load(std::sync::atomic::Ordering::Acquire);
        if raw == 0
            && let Some(resolved) = crate::host_resolve::resolve_host_symbol_raw("fwide")
            && resolved != 0
        {
            HOST_FWIDE.store(resolved, std::sync::atomic::Ordering::Release);
            raw = resolved;
        }
        if raw != 0 {
            // SAFETY: owned streams were handled above; `raw` is glibc's non-null
            // `fwide` entry point matching `HostFwide`.
            let host_fwide: HostFwide = unsafe { core::mem::transmute::<usize, HostFwide>(raw) };
            return unsafe { host_fwide(stream, mode) };
        }
    }
    0
}
// get_kernel_syms: removed in Linux 2.6 — return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn get_kernel_syms(table: *mut c_void) -> c_int {
    let _ = table;
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// getdirentries/getdirentries64: native via getdents64 + lseek
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getdirentries(
    fd: c_int,
    buf: *mut c_char,
    nbytes: SizeT,
    basep: *mut c_long,
) -> SSizeT {
    let mut effective_nbytes = nbytes;
    if !buf.is_null()
        && effective_nbytes > 0
        && !crate::runtime_policy::strict_passthrough_active()
        && crate::runtime_policy::mode().heals_enabled()
        && let Some(rem) =
            crate::string_abi::known_remaining_for_write(buf as usize, effective_nbytes)
        && rem < effective_nbytes
    {
        frankenlibc_membrane::heal::global_healing_policy().record(
            "dirent",
            "getdirentries",
            &frankenlibc_membrane::heal::HealingAction::ClampSize {
                requested: effective_nbytes,
                clamped: rem,
            },
            frankenlibc_membrane::heal::RepairLogContext::new(0, Some(buf as usize)),
        );
        effective_nbytes = rem;
    }
    // glibc captures the pre-read offset but writes *basep ONLY on a successful
    // read; on error the caller's *basep must stay untouched.
    let base = if basep.is_null() {
        0
    } else {
        raw_syscall::sys_lseek(fd, 0, libc::SEEK_CUR).unwrap_or(0)
    };
    match unsafe { raw_syscall::sys_getdents64(fd, buf as *mut u8, effective_nbytes) } {
        Ok(n) => {
            if !basep.is_null() {
                unsafe { *basep = base as c_long };
            }
            n as SSizeT
        }
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getdirentries64(
    fd: c_int,
    buf: *mut c_char,
    nbytes: SizeT,
    basep: *mut i64,
) -> SSizeT {
    let mut effective_nbytes = nbytes;
    if !buf.is_null()
        && effective_nbytes > 0
        && !crate::runtime_policy::strict_passthrough_active()
        && crate::runtime_policy::mode().heals_enabled()
        && let Some(rem) =
            crate::string_abi::known_remaining_for_write(buf as usize, effective_nbytes)
        && rem < effective_nbytes
    {
        frankenlibc_membrane::heal::global_healing_policy().record(
            "dirent",
            "getdirentries64",
            &frankenlibc_membrane::heal::HealingAction::ClampSize {
                requested: effective_nbytes,
                clamped: rem,
            },
            frankenlibc_membrane::heal::RepairLogContext::new(0, Some(buf as usize)),
        );
        effective_nbytes = rem;
    }
    let base = if basep.is_null() {
        0
    } else {
        raw_syscall::sys_lseek(fd, 0, libc::SEEK_CUR).unwrap_or(0)
    };
    match unsafe { raw_syscall::sys_getdents64(fd, buf as *mut u8, effective_nbytes) } {
        Ok(n) => {
            if !basep.is_null() {
                unsafe { *basep = base };
            }
            n as SSizeT
        }
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}
// getipv4sourcefilter: get multicast source filter via getsockopt(IP_MSFILTER)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getipv4sourcefilter(
    s: c_int,
    interface_: c_uint,
    group: c_uint,
    fmode: *mut c_uint,
    numsrc: *mut c_uint,
    slist: *mut c_void,
) -> c_int {
    // IP_MSFILTER = 41 on Linux
    const IP_MSFILTER: c_int = 41;
    // struct ip_msfilter layout: imsf_multiaddr(4), imsf_interface(4), imsf_fmode(4), imsf_numsrc(4), imsf_slist[0](4...)
    let max_src = if numsrc.is_null() {
        0u32
    } else {
        unsafe { *numsrc }
    };
    let buf_size = 16 + (max_src as usize) * 4;
    let mut buf = vec![0u8; buf_size];
    // Fill request: multiaddr + interface
    unsafe {
        std::ptr::write_unaligned(buf.as_mut_ptr() as *mut u32, group);
        std::ptr::write_unaligned(buf.as_mut_ptr().add(4) as *mut u32, interface_);
    }
    let mut optlen: u32 = buf_size as u32;
    let rc = unsafe {
        crate::socket_abi::getsockopt(
            s,
            libc::IPPROTO_IP,
            IP_MSFILTER,
            buf.as_mut_ptr() as *mut c_void,
            &mut optlen,
        )
    };
    if rc < 0 {
        return -1;
    }
    // Extract fmode and numsrc from response
    if !fmode.is_null() {
        unsafe { *fmode = std::ptr::read_unaligned(buf.as_ptr().add(8) as *const u32) };
    }
    let returned_numsrc = unsafe { std::ptr::read_unaligned(buf.as_ptr().add(12) as *const u32) };
    if !numsrc.is_null() {
        unsafe { *numsrc = returned_numsrc };
    }
    // Copy source list
    if !slist.is_null() && returned_numsrc > 0 {
        let copy_count = std::cmp::min(returned_numsrc, max_src) as usize;
        unsafe {
            std::ptr::copy_nonoverlapping(buf.as_ptr().add(16), slist as *mut u8, copy_count * 4);
        }
    }
    0
}
// getmsg/getpmsg: STREAMS — not supported on Linux
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getmsg(
    fd: c_int,
    ctlptr: *mut c_void,
    dataptr: *mut c_void,
    flags: *mut c_int,
) -> c_int {
    let _ = (fd, ctlptr, dataptr, flags);
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getpmsg(
    fd: c_int,
    ctlptr: *mut c_void,
    dataptr: *mut c_void,
    bandp: *mut c_int,
    flags: *mut c_int,
) -> c_int {
    let _ = (fd, ctlptr, dataptr, bandp, flags);
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// getpw: deprecated — writes "name:passwd:uid:gid:gecos:dir:shell" to buf
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getpw(uid: c_uint, buf: *mut c_char) -> c_int {
    if buf.is_null() {
        return -1;
    }
    let pw = unsafe { crate::pwd_abi::getpwuid(uid as libc::uid_t) };
    if pw.is_null() {
        return -1;
    }
    let pw = unsafe { &*pw };
    let Some(name) = (unsafe { bounded_c_string_bytes(pw.pw_name, PASSWD_FIELD_SCAN_LIMIT) })
    else {
        return -1;
    };
    let Some(passwd) = (unsafe { bounded_c_string_bytes(pw.pw_passwd, PASSWD_FIELD_SCAN_LIMIT) })
    else {
        return -1;
    };
    let Some(gecos) = (unsafe { bounded_c_string_bytes(pw.pw_gecos, PASSWD_FIELD_SCAN_LIMIT) })
    else {
        return -1;
    };
    let Some(dir) = (unsafe { bounded_c_string_bytes(pw.pw_dir, PASSWD_FIELD_SCAN_LIMIT) }) else {
        return -1;
    };
    let Some(shell) = (unsafe { bounded_c_string_bytes(pw.pw_shell, PASSWD_FIELD_SCAN_LIMIT) })
    else {
        return -1;
    };
    let uid: c_uint = pw.pw_uid;
    let gid: c_uint = pw.pw_gid;
    let mut line = Vec::with_capacity(
        name.len() + passwd.len() + gecos.len() + dir.len() + shell.len() + 6 + 20,
    );
    line.extend_from_slice(&name);
    line.push(b':');
    line.extend_from_slice(&passwd);
    line.push(b':');
    line.extend_from_slice(uid.to_string().as_bytes());
    line.push(b':');
    line.extend_from_slice(gid.to_string().as_bytes());
    line.push(b':');
    line.extend_from_slice(&gecos);
    line.push(b':');
    line.extend_from_slice(&dir);
    line.push(b':');
    line.extend_from_slice(&shell);
    unsafe {
        std::ptr::copy_nonoverlapping(line.as_ptr(), buf as *mut u8, line.len());
        *buf.add(line.len()) = 0;
    }
    0
}
// gettid: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn gettid() -> c_int {
    raw_syscall::sys_gettid()
}

/// glibc reserved-namespace alias for [`gettid`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gettid() -> c_int {
    unsafe { gettid() }
}
// getwd: deprecated — forward to getcwd syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getwd(buf: *mut c_char) -> *mut c_char {
    if buf.is_null() {
        unsafe { set_abi_errno(libc::EINVAL) };
        return std::ptr::null_mut();
    }

    // PATH_MAX is typically 4096 on Linux; clamp to tracked allocation capacity in hardened mode.
    let cap = if !crate::runtime_policy::strict_passthrough_active()
        && crate::runtime_policy::mode().heals_enabled()
    {
        match crate::string_abi::known_remaining_for_write(buf as usize, 4096) {
            Some(rem) if rem < 4096 => {
                frankenlibc_membrane::heal::global_healing_policy().record(
                    "unistd",
                    "getwd",
                    &frankenlibc_membrane::heal::HealingAction::ClampSize {
                        requested: 4096,
                        clamped: rem,
                    },
                    frankenlibc_membrane::heal::RepairLogContext::new(0, Some(buf as usize)),
                );
                rem
            }
            _ => 4096,
        }
    } else {
        4096
    };
    if cap == 0 {
        unsafe { set_abi_errno(libc::ERANGE) };
        return std::ptr::null_mut();
    }
    match unsafe { raw_syscall::sys_getcwd(buf as *mut u8, cap) } {
        Ok(_) => buf,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            std::ptr::null_mut()
        }
    }
}
// group_member: native — check if current process is in supplementary group
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn group_member(gid: c_uint) -> c_int {
    if raw_syscall::sys_getegid() == gid {
        return 1;
    }
    // Query actual group count first, then allocate dynamically.
    // This avoids the old hard-coded 64-group limit which silently
    // truncated membership for users in many groups.
    let n = match unsafe { raw_syscall::sys_getgroups(0, std::ptr::null_mut()) } {
        Ok(n) => n,
        Err(_) => return 0,
    };
    if n <= 0 {
        return 0;
    }
    let mut groups = vec![0 as libc::gid_t; n as usize];
    let actual = match unsafe { raw_syscall::sys_getgroups(n, groups.as_mut_ptr()) } {
        Ok(n) => n,
        Err(_) => return 0,
    };
    if actual < 0 {
        return 0;
    }
    for g in groups.iter().take(actual as usize) {
        if *g == gid {
            return 1;
        }
    }
    0
}
// gtty: legacy V7 — return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn gtty(fd: c_int, params: *mut c_void) -> c_int {
    let _ = fd;
    // glibc validates the PARAMS POINTER before reporting the function
    // unimplemented, and the two answers are different errnos. Probed on host
    // glibc 2.42, isolated one call per process because a first pass that shared
    // a process gave an inconsistent reading:
    //
    //   gtty(-1, NULL) -> -1 EINVAL      stty(-1, NULL) -> -1 EINVAL
    //   gtty(-1, &buf) -> -1 ENOSYS      stty(-1, &buf) -> -1 ENOSYS
    //   gtty( 0, NULL) -> -1 EINVAL      stty( 0, NULL) -> -1 EINVAL
    //
    // The fd is not consulted at all — a valid descriptor gives the same answers
    // — so this is a pointer check, not the negative-fd check `fchflags` needed.
    if params.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// init_module: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn init_module(
    module_image: *mut c_void,
    len: c_ulong,
    param_values: *const c_char,
) -> c_int {
    match unsafe {
        raw_syscall::sys_init_module(
            module_image as *const u8,
            len as usize,
            param_values as *const u8,
        )
    } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// Netgroup membership shares the configured source and nested-group traversal
// with enumeration, but owns an independent cursor and stops at the first
// matching triple.

/// Match a concrete field or a NULL wildcard without conflating empty strings.
fn netgroup_field_matches(
    entry: Option<&[u8]>,
    query: Option<&[u8]>,
    case_insensitive: bool,
) -> bool {
    match (entry, query) {
        // A NULL caller argument or provider field is a wildcard. A provider's
        // non-NULL empty string remains a concrete empty value.
        (None, _) | (_, None) => true,
        (Some(entry), Some(wanted)) if case_insensitive => entry.eq_ignore_ascii_case(wanted),
        (Some(entry), Some(wanted)) => entry == wanted,
    }
}

/// Test membership through the configured NSS source. GNU stops at the first
/// source that knows the group, even with SUCCESS=continue. Host and domain
/// matching is ASCII case-insensitive; the user field is case-sensitive.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn innetgr(
    netgroup: *const c_char,
    host: *const c_char,
    user: *const c_char,
    domain: *const c_char,
) -> c_int {
    if netgroup.is_null() {
        return 0;
    }
    // SAFETY: bounded scan of a caller-supplied C string.
    let Some(group) = (unsafe { bounded_c_string_bytes(netgroup, PASSWD_FIELD_SCAN_LIMIT) }) else {
        return 0;
    };
    // NULL means "any", but an UNREADABLE string must not. bounded_c_string_bytes
    // returns None for both, and collapsing them would turn a malformed argument
    // into a wildcard — the fail-OPEN direction this function must not have. So
    // the null check is explicit and a non-null-but-unscannable argument denies.
    let read_query = |ptr: *const c_char| -> Result<Option<Vec<u8>>, ()> {
        if ptr.is_null() {
            return Ok(None);
        }
        // SAFETY: non-null caller pointer, bounded scan.
        match unsafe { bounded_c_string_bytes(ptr, PASSWD_FIELD_SCAN_LIMIT) } {
            Some(bytes) => Ok(Some(bytes)),
            None => Err(()),
        }
    };
    let (Ok(wanted_host), Ok(wanted_user), Ok(wanted_domain)) =
        (read_query(host), read_query(user), read_query(domain))
    else {
        return 0;
    };

    let mut session = match crate::nss_module::NetgroupSession::open(&group, true) {
        Ok(Some(session)) => session,
        Ok(None) => return 0,
        Err(error) => {
            unsafe { set_abi_errno(error) };
            return 0;
        }
    };
    // A matching prefix is decisive even if a later provider read would fail.
    // A read failure never selects a different source or grants membership.
    loop {
        let triple = match session.next() {
            Ok(Some(triple)) => triple,
            Ok(None) => return 0,
            Err(error) => {
                unsafe { set_abi_errno(error) };
                return 0;
            }
        };
        if netgroup_field_matches(triple.host.as_deref(), wanted_host.as_deref(), true)
            && netgroup_field_matches(triple.user.as_deref(), wanted_user.as_deref(), false)
            && netgroup_field_matches(triple.domain.as_deref(), wanted_domain.as_deref(), true)
        {
            return 1;
        }
    }
}
// ioperm: x86_64 only
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ioperm(from: c_ulong, num: c_ulong, turn_on: c_int) -> c_int {
    match raw_syscall::sys_ioperm(from as usize, num as usize, turn_on) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ioperm(_from: c_ulong, _num: c_ulong, _turn_on: c_int) -> c_int {
    unsafe { set_abi_errno(libc::ENOSYS) };
    -1
}
// iopl: x86_64 only
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iopl(level: c_int) -> c_int {
    match raw_syscall::sys_iopl(level) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iopl(_level: c_int) -> c_int {
    unsafe { set_abi_errno(libc::ENOSYS) };
    -1
}
// iruserok/iruserok_af: .rhosts-based remote user auth — deny-all for security
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iruserok(
    _raddr: c_uint,
    _superuser: c_int,
    _ruser: *const c_char,
    _luser: *const c_char,
) -> c_int {
    -1
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn iruserok_af(
    _raddr: *const c_void,
    _superuser: c_int,
    _ruser: *const c_char,
    _luser: *const c_char,
    _af: c_int,
) -> c_int {
    -1
}
// isastream: STREAMS not supported on Linux — always return 0
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn isastream(fd: c_int) -> c_int {
    // Linux has no STREAMS, so the answer is always "no" — but glibc still
    // VALIDATES the descriptor first and fails on a bad one. fl ignored `fd`
    // entirely and reported success for anything, including -1.
    //
    // Measured on live glibc 2.42 (dlvsym'd, since isastream is compat-only):
    //   isastream(-1) -> -1, errno 9 (EBADF)
    //   isastream(0)  ->  0, errno 0
    //   isastream(1)  ->  0, errno 0
    // bd-86hcwh.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if let Err(e) = unsafe { raw_syscall::sys_fstat(fd, (&mut stat) as *mut _ as *mut u8) } {
        unsafe { crate::errno_abi::set_abi_errno(e) };
        return -1;
    }
    0
}
// isctype: native — same as __isctype
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn isctype(c: c_int, mask: c_int) -> c_int {
    unsafe { __isctype(c, mask) }
}
// isfdtype: native — check file descriptor type via fstat syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn isfdtype(fd: c_int, fdtype: c_int) -> c_int {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    if let Err(e) = unsafe { raw_syscall::sys_fstat(fd, (&mut stat) as *mut _ as *mut u8) } {
        unsafe { crate::errno_abi::set_abi_errno(e) };
        return -1;
    }
    ((stat.st_mode & libc::S_IFMT) == fdtype as u32) as c_int
}
// --- Native math: float/long-double classification ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn isinff(x: f32) -> c_int {
    if x == f32::INFINITY {
        1
    } else if x == f32::NEG_INFINITY {
        -1
    } else {
        0
    }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn isinfl(x: f64) -> c_int {
    if x == f64::INFINITY {
        1
    } else if x == f64::NEG_INFINITY {
        -1
    } else {
        0
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn isnanf(x: f32) -> c_int {
    x.is_nan() as c_int
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn isnanl(x: f64) -> c_int {
    x.is_nan() as c_int
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn finitel(x: f64) -> c_int {
    x.is_finite() as c_int
}
// klogctl: native syscall (syslog)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn klogctl(typ: c_int, bufp: *mut c_char, len: c_int) -> c_int {
    match unsafe { raw_syscall::sys_syslog(typ, bufp as *mut u8, len) } {
        Ok(v) => v,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// lchmod: native — fchmodat with AT_SYMLINK_NOFOLLOW
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lchmod(pathname: *const c_char, mode: c_uint) -> c_int {
    // lchmod must NOT follow symlinks. The classic fchmodat syscall has no flags
    // argument, so the previous direct call silently dropped AT_SYMLINK_NOFOLLOW
    // and chmod'd the symlink TARGET. Delegate to the flag-aware fchmodat ABI
    // wrapper (routes AT_SYMLINK_NOFOLLOW through the fchmodat2 syscall; the
    // kernel returns EOPNOTSUPP for chmod-on-symlink, matching glibc). bd-f29d1s.
    unsafe {
        crate::unistd_abi::fchmodat(
            libc::AT_FDCWD,
            pathname,
            mode as libc::mode_t,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    }
}
// ldexpl: native — x * 2^exp via repeated doubling/halving
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ldexpl(x: f64, exp: c_int) -> f64 {
    native_ldexp(x, exp)
}
// llseek: alias for lseek on 64-bit
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llseek(fd: c_int, offset: i64, whence: c_int) -> i64 {
    match raw_syscall::sys_lseek(fd, offset, whence) {
        Ok(pos) => pos,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}
// lutimes: native — forward to libc
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lutimes(filename: *const c_char, tv: *const c_void) -> c_int {
    let times = unsafe { timeval_pair_to_timespecs(tv) };
    let times_ptr = times.as_ref().map_or(std::ptr::null(), |buf| buf.as_ptr());
    unsafe {
        crate::unistd_abi::utimensat(
            libc::AT_FDCWD,
            filename,
            times_ptr,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    }
}
// mkostemp64/mkostemps64/mkstemp64/mkstemps64: forward to libc (64-bit aliases)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mkostemp64(template: *mut c_char, flags: c_int) -> c_int {
    unsafe { crate::stdlib_abi::mkostemp(template, flags) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mkostemps64(
    template: *mut c_char,
    suffixlen: c_int,
    flags: c_int,
) -> c_int {
    unsafe { crate::stdlib_abi::mkostemps(template, suffixlen, flags) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mkstemp64(template: *mut c_char) -> c_int {
    unsafe { crate::stdlib_abi::mkstemps(template, 0) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn mkstemps64(template: *mut c_char, suffixlen: c_int) -> c_int {
    unsafe { crate::stdlib_abi::mkstemps(template, suffixlen) }
}
// modfl: native — split into integer + fractional parts
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn modfl(x: f64, iptr: *mut f64) -> f64 {
    if x.is_nan() || x.is_infinite() {
        if !iptr.is_null() {
            unsafe { *iptr = x };
        }
        return if x.is_infinite() {
            0.0_f64.copysign(x)
        } else {
            x
        };
    }
    let int_part = frankenlibc_core::math::trunc(x);
    if !iptr.is_null() {
        unsafe { *iptr = int_part };
    }
    x - int_part
}
/// modify_ldt: Linux x86_64 `arch/x86/kernel/ldt.c` returns zero-extended
/// `0x0000_0000_ffff_ffda` (`-ENOSYS` as `u32`), which bypasses the standard
/// `[-4095..-1]` error range in both glibc and `syscall_result` (`Ok(-38)`,
/// `errno` untouched), while seccomp/kernel `-errno` returns (and non-x86_64
/// `ENOSYS`) take the standard `Err(e) => { set_abi_errno(e); -1 }` path.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn modify_ldt(func: c_int, ptr: *mut c_void, bytecount: c_ulong) -> c_int {
    match unsafe { raw_syscall::sys_modify_ldt(func, ptr as *mut u8, bytecount as usize) } {
        Ok(v) => v,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn modify_ldt(_func: c_int, _ptr: *mut c_void, _bytecount: c_ulong) -> c_int {
    unsafe { set_abi_errno(libc::ENOSYS) };
    -1
}
// parse_printf_format: introspect printf format string to get argument types
// glibc PA_* type constants
const PA_INT: c_int = 0;
const PA_CHAR: c_int = 1;
const PA_WCHAR: c_int = 2;
const PA_STRING: c_int = 3;
const PA_WSTRING: c_int = 4;
const PA_POINTER: c_int = 5;
const PA_DOUBLE: c_int = 7;
const PA_FLAG_LONG_DOUBLE: c_int = 0x100;
const PA_FLAG_LONG: c_int = 0x200;
const PA_FLAG_SHORT: c_int = 0x400;
const PA_FLAG_PTR: c_int = 0x800;

fn printf_decimal(bytes: &[u8], pos: &mut usize) -> usize {
    let mut value = 0usize;
    while let Some(digit) = bytes.get(*pos).filter(|c| c.is_ascii_digit()) {
        value = value
            .saturating_mul(10)
            .saturating_add((digit - b'0') as usize);
        *pos += 1;
    }
    value
}

fn printf_position(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let start = *pos;
    let value = printf_decimal(bytes, pos);
    if *pos > start && bytes.get(*pos) == Some(&b'$') {
        *pos += 1;
        (value <= c_int::MAX as usize).then_some(value)
    } else {
        *pos = start;
        None
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn parse_printf_format(
    fmt: *const c_char,
    n: SizeT,
    argtypes: *mut c_int,
) -> SizeT {
    if fmt.is_null() {
        return 0;
    }
    // SAFETY: the caller supplies a terminated C format. The allocation-aware
    // scan retains the existing ABI's protection for tracked unterminated data.
    let len = unsafe { bounded_c_string_len(fmt) };
    // SAFETY: the scan established these len readable bytes in the C string.
    let bytes = unsafe { std::slice::from_raw_parts(fmt.cast::<u8>(), len) };
    if crate::stdio_abi::printf_extensions_active() {
        // SAFETY: the same format and caller-provided output capacity are
        // consumed by the registered arginfo path without holding its lock.
        return unsafe { crate::stdio_abi::parse_printf_extensions(bytes, n, argtypes) };
    }
    let mut pos = 0;
    let mut next = 0usize;
    let mut count = 0usize;
    let mut record = |index: usize, kind: Option<c_int>| {
        count = count.max(index.saturating_add(1));
        if index < n
            && !argtypes.is_null()
            && let Some(kind) = kind
        {
            // SAFETY: n is the caller's writable array capacity. Unreferenced
            // positional holes deliberately retain the caller's original bytes.
            unsafe { *argtypes.add(index) = kind };
        }
    };
    while pos < bytes.len() {
        if bytes[pos] != b'%' {
            pos += 1;
            continue;
        }
        pos += 1;
        let value_position = printf_position(bytes, &mut pos);
        if value_position == Some(0) {
            break;
        }
        if let Some(position) = value_position {
            // GNU counts an explicit reference even for a conversion which
            // consumes no value (%m, %% or an unregistered custom character).
            record(position - 1, None);
        }
        while bytes.get(pos).is_some_and(|b| b"-+0 #'I".contains(b)) {
            pos += 1;
        }
        for precision in [false, true] {
            if precision {
                if bytes.get(pos) != Some(&b'.') {
                    break;
                }
                pos += 1;
            }
            if bytes.get(pos) == Some(&b'*') {
                pos += 1;
                let index = match printf_position(bytes, &mut pos) {
                    Some(position) if position > 0 => position - 1,
                    _ => {
                        let index = next;
                        next = next.saturating_add(1);
                        index
                    }
                };
                record(index, Some(PA_INT));
            } else {
                printf_decimal(bytes, &mut pos);
            }
        }
        let mut integer_type = PA_INT;
        let mut long_double = false;
        match bytes.get(pos) {
            Some(b'h') => {
                pos += 1;
                integer_type = if bytes.get(pos) == Some(&b'h') {
                    pos += 1;
                    PA_CHAR
                } else {
                    PA_INT | PA_FLAG_SHORT
                };
            }
            Some(b'l') => {
                pos += 1;
                if bytes.get(pos) == Some(&b'l') {
                    pos += 1;
                    long_double = true;
                }
                // On the supported LP64 ABI long and long long have the same
                // argument representation; glibc reports PA_FLAG_LONG for both.
                integer_type = PA_INT | PA_FLAG_LONG;
            }
            Some(b'j' | b'z' | b't') => {
                pos += 1;
                integer_type = PA_INT | PA_FLAG_LONG;
            }
            Some(b'L' | b'q') => {
                pos += 1;
                long_double = true;
            }
            Some(b'w') => {
                pos += 1;
                let fast = bytes.get(pos) == Some(&b'f');
                pos += usize::from(fast);
                integer_type = match (fast, printf_decimal(bytes, &mut pos)) {
                    (_, 8) => PA_CHAR,
                    (false, 16) => PA_INT | PA_FLAG_SHORT,
                    (false, 32) => PA_INT,
                    (_, 64) | (true, 16 | 32) => PA_INT | PA_FLAG_LONG,
                    _ => break,
                };
            }
            _ => {}
        }
        let Some(&conversion) = bytes.get(pos) else {
            break;
        };
        pos += 1;
        let kind = match conversion {
            b'd' | b'i' | b'o' | b'u' | b'x' | b'X' | b'b' | b'B' => integer_type,
            b'e' | b'E' | b'f' | b'F' | b'g' | b'G' | b'a' | b'A' => {
                PA_DOUBLE | if long_double { PA_FLAG_LONG_DOUBLE } else { 0 }
            }
            b'c' => PA_CHAR,
            b'C' => PA_WCHAR,
            b's' => PA_STRING,
            b'S' => PA_WSTRING,
            b'p' => PA_POINTER,
            b'n' => PA_INT | PA_FLAG_PTR,
            _ => continue,
        };
        let index = value_position.map(|p| p - 1).unwrap_or_else(|| {
            let index = next;
            next = next.saturating_add(1);
            index
        });
        record(index, Some(kind));
    }
    count
}
/// pidfd_getpid: native syscall (Linux 6.9+)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pidfd_getpid(pidfd: c_int) -> c_int {
    match raw_syscall::sys_pidfd_getpid(pidfd) {
        Ok(pid) => pid,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
// pidfd_spawn: atomically spawn with a pidfd via clone3(CLONE_PIDFD).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pidfd_spawn(
    pidfd: *mut c_int,
    path: *const c_char,
    file_actions: *const c_void,
    attrp: *const c_void,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    unsafe {
        crate::process_abi::pidfd_spawn_impl(pidfd, path, file_actions, attrp, argv, envp, false)
    }
}

// pidfd_spawnp: like pidfd_spawn but searches PATH for `file`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pidfd_spawnp(
    pidfd: *mut c_int,
    file: *const c_char,
    file_actions: *const c_void,
    attrp: *const c_void,
    argv: *const *mut c_char,
    envp: *const *mut c_char,
) -> c_int {
    unsafe {
        crate::process_abi::pidfd_spawn_impl(pidfd, file, file_actions, attrp, argv, envp, true)
    }
}
// preadv64v2: `preadv2` (LFS alias), a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn preadv64v2(
    fd: c_int,
    iov: *const c_void,
    iovcnt: c_int,
    offset: i64,
    flags: c_int,
) -> SSizeT {
    unsafe { crate::io_abi::preadv2_cp(fd, iov.cast(), iovcnt, offset, flags) }
}
// putgrent: native — write group entry to file
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn putgrent(grp: *const c_void, fp: *mut c_void) -> c_int {
    if grp.is_null() || fp.is_null() {
        return -1;
    }
    let g = grp as *const libc::group;
    let Some(name) = (unsafe { bounded_c_string_bytes((*g).gr_name, GROUP_FIELD_SCAN_LIMIT) })
    else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    };
    let passwd = if unsafe { (*g).gr_passwd }.is_null() {
        b"x".to_vec()
    } else if let Some(bytes) =
        unsafe { bounded_c_string_bytes((*g).gr_passwd, GROUP_FIELD_SCAN_LIMIT) }
    {
        bytes
    } else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    };
    let gid = unsafe { (*g).gr_gid };

    let mut member_storage: Vec<Vec<u8>> = Vec::new();
    let mut mem_ptr = unsafe { (*g).gr_mem };
    if !mem_ptr.is_null() {
        let tracked_slots = known_remaining(mem_ptr as usize)
            .map(|remaining| remaining / std::mem::size_of::<*mut c_char>());
        let max_slots = tracked_slots.unwrap_or(GROUP_MEMBER_POINTER_SCAN_LIMIT);
        let mut found_terminator = false;
        for _ in 0..max_slots {
            let member_ptr = unsafe { *mem_ptr };
            if member_ptr.is_null() {
                found_terminator = true;
                break;
            }
            let Some(member) =
                (unsafe { bounded_c_string_bytes(member_ptr, GROUP_FIELD_SCAN_LIMIT) })
            else {
                unsafe { set_abi_errno(libc::EINVAL) };
                return -1;
            };
            member_storage.push(member);
            mem_ptr = unsafe { mem_ptr.add(1) };
        }
        if !found_terminator {
            unsafe { set_abi_errno(libc::EINVAL) };
            return -1;
        }
    }

    let members: Vec<&[u8]> = member_storage.iter().map(Vec::as_slice).collect();
    let mut line = Vec::with_capacity(64 + name.len() + passwd.len());
    frankenlibc_core::grp::format_group_line(&name, &passwd, gid, &members, &mut line);
    let written = unsafe { crate::stdio_abi::fwrite(line.as_ptr().cast(), 1, line.len(), fp) };
    if written == line.len() { 0 } else { -1 }
}
// putmsg/putpmsg: STREAMS — not supported on Linux
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn putmsg(
    fd: c_int,
    ctlptr: *const c_void,
    dataptr: *const c_void,
    flags: c_int,
) -> c_int {
    let _ = (fd, ctlptr, dataptr, flags);
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn putpmsg(
    fd: c_int,
    ctlptr: *const c_void,
    dataptr: *const c_void,
    band: c_int,
    flags: c_int,
) -> c_int {
    let _ = (fd, ctlptr, dataptr, band, flags);
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// putpwent: native — write passwd entry to file
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn putpwent(pw: *const c_void, fp: *mut c_void) -> c_int {
    if pw.is_null() || fp.is_null() {
        return -1;
    }
    let p = pw as *const libc::passwd;
    let cstr_or_fallback = |ptr: *const c_char, fallback: &'static [u8]| -> Option<Vec<u8>> {
        if ptr.is_null() {
            Some(fallback.to_vec())
        } else {
            unsafe { bounded_c_string_bytes(ptr, PASSWD_FIELD_SCAN_LIMIT) }
        }
    };
    let Some(name) = cstr_or_fallback(unsafe { (*p).pw_name }, b"") else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    };
    let Some(passwd) = cstr_or_fallback(unsafe { (*p).pw_passwd }, b"x") else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    };
    let Some(gecos) = cstr_or_fallback(unsafe { (*p).pw_gecos }, b"") else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    };
    let Some(dir) = cstr_or_fallback(unsafe { (*p).pw_dir }, b"") else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    };
    let Some(shell) = cstr_or_fallback(unsafe { (*p).pw_shell }, b"") else {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    };

    let mut line =
        Vec::with_capacity(64 + name.len() + passwd.len() + gecos.len() + dir.len() + shell.len());
    frankenlibc_core::pwd::format_passwd_line(
        frankenlibc_core::pwd::PasswdLineFields {
            name: &name,
            passwd: &passwd,
            uid: unsafe { (*p).pw_uid },
            gid: unsafe { (*p).pw_gid },
            gecos: &gecos,
            dir: &dir,
            shell: &shell,
        },
        &mut line,
    );
    let written = unsafe { crate::stdio_abi::fwrite(line.as_ptr().cast(), 1, line.len(), fp) };
    if written == line.len() { 0 } else { -1 }
}
// pwritev64v2: `pwritev2` (LFS alias), a cancellation point as in glibc.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn pwritev64v2(
    fd: c_int,
    iov: *const c_void,
    iovcnt: c_int,
    offset: i64,
    flags: c_int,
) -> SSizeT {
    unsafe { crate::io_abi::pwritev2_cp(fd, iov.cast(), iovcnt, offset, flags) }
}
// query_module: removed in Linux 2.6 — return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn query_module(
    name: *const c_char,
    which: c_int,
    buf: *mut c_void,
    bufsize: SizeT,
    ret: *mut SizeT,
) -> c_int {
    let _ = (name, which, buf, bufsize, ret);
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// rcmd/rcmd_af: rsh remote command — disabled for security (rsh protocol is insecure)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rcmd(
    _ahost: *mut *mut c_char,
    _rport: c_int,
    _locuser: *const c_char,
    _remuser: *const c_char,
    _cmd: *const c_char,
    _fd2p: *mut c_int,
) -> c_int {
    unsafe { crate::errno_abi::set_abi_errno(libc::ENOSYS) };
    -1
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rcmd_af(
    _ahost: *mut *mut c_char,
    _rport: c_int,
    _locuser: *const c_char,
    _remuser: *const c_char,
    _cmd: *const c_char,
    _fd2p: *mut c_int,
    _af: c_int,
) -> c_int {
    unsafe { crate::errno_abi::set_abi_errno(libc::ENOSYS) };
    -1
}
// GNU printf callbacks are consumed by the opt-in native formatting path.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn register_printf_function(
    spec: c_int,
    render: *mut c_void,
    arginfo: *mut c_void,
) -> c_int {
    crate::stdio_abi::register_printf_conversion(spec, render, arginfo, false)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn register_printf_modifier(str: *const WcharT) -> c_int {
    // SAFETY: GNU's registration contract supplies a terminated wide string.
    unsafe { crate::stdio_abi::register_printf_modifier_impl(str) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn register_printf_specifier(
    spec: c_int,
    render: *mut c_void,
    arginfo: *mut c_void,
) -> c_int {
    crate::stdio_abi::register_printf_conversion(spec, render, arginfo, true)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn register_printf_type(fct: *mut c_void) -> c_int {
    crate::stdio_abi::register_printf_type_impl(fct)
}
// revoke: BSD — not implemented on Linux
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn revoke(file: *const c_char) -> c_int {
    let _ = file;
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// rexec/rexec_af: remote exec with cleartext auth — disabled for security
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rexec(
    _ahost: *mut *mut c_char,
    _rport: c_int,
    _user: *const c_char,
    _passwd: *const c_char,
    _cmd: *const c_char,
    _fd2p: *mut c_int,
) -> c_int {
    unsafe { crate::errno_abi::set_abi_errno(libc::ENOSYS) };
    -1
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rexec_af(
    _ahost: *mut *mut c_char,
    _rport: c_int,
    _user: *const c_char,
    _passwd: *const c_char,
    _cmd: *const c_char,
    _fd2p: *mut c_int,
    _af: c_int,
) -> c_int {
    unsafe { crate::errno_abi::set_abi_errno(libc::ENOSYS) };
    -1
}
// rpmatch: match the selected LC_MESSAGES expressions, affirmative first.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rpmatch(response: *const c_char) -> c_int {
    if response.is_null() {
        return -1;
    }
    if let Some(patterns) = crate::locale_abi::named_response_patterns() {
        use frankenlibc_core::string::regex::{
            REG_EXTENDED, REG_NOSUB, regex_is_match_bytes_checked,
        };
        let (len, terminated) =
            unsafe { scan_c_string(response, known_remaining(response as usize)) };
        if !terminated {
            return -1;
        }
        let bytes = unsafe { std::slice::from_raw_parts(response.cast::<u8>(), len) };
        for (pattern, result) in patterns.into_iter().zip([1, 0]) {
            if let Some(pattern) = pattern {
                let Ok(compiled) =
                    crate::string_abi::compile_posix_regex(pattern, REG_EXTENDED | REG_NOSUB)
                else {
                    return -1;
                };
                // A failed affirmative evaluation cannot establish a negative
                // response. rpmatch reports compilation/execution errors as -1.
                match regex_is_match_bytes_checked(&compiled, bytes, 0) {
                    Ok(true) => return result,
                    Ok(false) => {}
                    Err(_) => return -1,
                }
            }
        }
        return -1;
    }
    let c = unsafe { *response.cast::<u8>() };
    match c {
        b'y' | b'Y' => 1,
        b'n' | b'N' => 0,
        _ => -1,
    }
}
// rresvport: reserve a privileged port for RPC (like bindresvport but returns socket)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rresvport(port: *mut c_int) -> c_int {
    // SAFETY: forward the caller's port pointer and its ABI preconditions.
    unsafe { rresvport_af(port, libc::AF_INET as libc::sa_family_t) }
}

// rresvport_af: reserve a privileged port for the given address family
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rresvport_af(port: *mut c_int, af: libc::sa_family_t) -> c_int {
    let af = c_int::from(af);
    if !matches!(af, libc::AF_INET | libc::AF_INET6) {
        // SAFETY: errno is the current thread's writable ABI cell.
        unsafe { set_abi_errno(libc::EAFNOSUPPORT) };
        return -1;
    }
    let sock_type = libc::SOCK_STREAM;
    let fd = match raw_syscall::sys_socket(af, sock_type, 0) {
        Ok(fd) => fd,
        Err(e) => {
            // SAFETY: errno is the current thread's writable ABI cell.
            unsafe { crate::errno_abi::set_abi_errno(e) };
            return -1;
        }
    };
    // Preserve the existing null-pointer fallback; a non-null ABI argument
    // points to a live int. The core clamps its signed value without truncation.
    let start_port = if port.is_null() {
        1023
    } else {
        // SAFETY: the caller supplies a readable/writable int at non-null port.
        unsafe { *port }
    };
    for p in frankenlibc_core::socket::reserved_port_candidates(start_port) {
        let rc = if af == libc::AF_INET {
            let addr = libc::sockaddr_in {
                sin_family: libc::AF_INET as u16,
                sin_port: p.to_be(),
                sin_addr: libc::in_addr { s_addr: 0 },
                sin_zero: [0; 8],
            };
            // SAFETY: addr is a complete, aligned IPv4 sockaddr, live for bind.
            unsafe {
                crate::socket_abi::bind(
                    fd,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as u32,
                )
            }
        } else {
            let addr = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as u16,
                sin6_port: p.to_be(),
                sin6_flowinfo: 0,
                sin6_addr: libc::in6_addr { s6_addr: [0; 16] },
                sin6_scope_id: 0,
            };
            // SAFETY: af was checked above; addr is a complete live IPv6 sockaddr.
            unsafe {
                crate::socket_abi::bind(
                    fd,
                    &addr as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as u32,
                )
            }
        };
        if rc == 0 {
            if !port.is_null() {
                // SAFETY: the caller supplies a writable int at non-null port.
                unsafe { *port = p as c_int };
            }
            return fd;
        }
        // SAFETY: bind recorded its error in this thread's valid errno cell.
        let error = unsafe { *crate::errno_abi::__errno_location() };
        if error != libc::EADDRINUSE {
            let _ = raw_syscall::sys_close(fd);
            // SAFETY: restore the actual bind error after releasing our socket.
            unsafe { set_abi_errno(error) };
            return -1;
        }
    }
    let _ = raw_syscall::sys_close(fd);
    // SAFETY: all 512 candidates were occupied; errno is this thread's ABI cell.
    unsafe { crate::errno_abi::set_abi_errno(libc::EAGAIN) };
    -1
}
// ruserok/ruserok_af: .rhosts hostname-based auth — deny-all for security
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ruserok(
    _rhost: *const c_char,
    _superuser: c_int,
    _ruser: *const c_char,
    _luser: *const c_char,
) -> c_int {
    -1
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ruserok_af(
    _rhost: *const c_char,
    _superuser: c_int,
    _ruser: *const c_char,
    _luser: *const c_char,
    _af: c_int,
) -> c_int {
    -1
}
// ruserpass: .netrc credential parser — return -1 (no .netrc support for security)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ruserpass(
    _host: *const c_char,
    aname: *mut *const c_char,
    apass: *mut *const c_char,
) -> c_int {
    if !aname.is_null() {
        unsafe { *aname = std::ptr::null() };
    }
    if !apass.is_null() {
        unsafe { *apass = std::ptr::null() };
    }
    -1
}
// scalbnl: native — x * 2^n (same as ldexp)
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn scalbnl(x: f64, n: c_int) -> f64 {
    native_ldexp(x, n)
}
// scandirat: native — scan directory relative to fd
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn scandirat(
    dirfd: c_int,
    dirp: *const c_char,
    namelist: *mut *mut *mut c_void,
    filter: *mut c_void,
    compar: *mut c_void,
) -> c_int {
    // Open the directory relative to dirfd using openat + fdopendir
    let fd = unsafe {
        crate::unistd_abi::openat(
            dirfd,
            dirp,
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return -1;
    }
    let dir = unsafe { crate::dirent_abi::fdopendir(fd) }.cast::<crate::dirent_abi::DIR>();
    if dir.is_null() {
        let _ = raw_syscall::sys_close(fd);
        return -1;
    }
    type FilterFn = unsafe extern "C-unwind" fn(*const libc::dirent) -> c_int;
    type ComparFn =
        unsafe extern "C-unwind" fn(*mut *const libc::dirent, *mut *const libc::dirent) -> c_int;
    // SAFETY: NULL maps to None; otherwise the caller passed C function
    // pointers of these scandir callback types.
    let filter_fn = (!filter.is_null())
        .then(|| unsafe { std::mem::transmute::<*mut c_void, FilterFn>(filter) });
    let compar_fn = (!compar.is_null())
        .then(|| unsafe { std::mem::transmute::<*mut c_void, ComparFn>(compar) });
    unsafe { crate::dirent_abi::scandir_dir(dir, namelist.cast(), filter_fn, compar_fn) }
}
// scandirat64: on 64-bit Linux, identical to scandirat
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn scandirat64(
    dirfd: c_int,
    dirp: *const c_char,
    namelist: *mut *mut *mut c_void,
    filter: *mut c_void,
    compar: *mut c_void,
) -> c_int {
    unsafe { scandirat(dirfd, dirp, namelist, filter, compar) }
}
// sem_clockwait: timed semaphore wait with specified clock
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn sem_clockwait(
    sem: *mut c_void,
    clockid: c_int,
    abstime: *const c_void,
) -> c_int {
    unsafe { crate::semaphore_wait::timed_cp(sem, clockid, abstime.cast(), false) }
}
/// Select and rewind the configured aliases enumeration providers.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setaliasent() {
    crate::aliases_abi::setent();
}
/// setfsgid/setfsuid: native syscalls
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setfsgid(fsgid: c_uint) -> c_int {
    raw_syscall::sys_setfsgid(fsgid)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setfsuid(fsuid: c_uint) -> c_int {
    raw_syscall::sys_setfsuid(fsuid)
}

#[inline]
fn hostid_to_i32(hostid: c_long) -> Result<i32, c_int> {
    i32::try_from(hostid).map_err(|_| libc::EOVERFLOW)
}

unsafe fn write_hostid_file(hostid: i32) -> Result<(), c_int> {
    let fd = unsafe {
        raw_syscall::sys_openat(
            libc::AT_FDCWD,
            HOSTID_PATH.as_ptr(),
            libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC,
            0o644,
        )
    }?;

    let hostid_bytes = hostid.to_ne_bytes();
    let mut written = 0usize;
    while written < hostid_bytes.len() {
        match unsafe {
            raw_syscall::sys_write(
                fd,
                hostid_bytes[written..].as_ptr(),
                hostid_bytes.len() - written,
            )
        } {
            Ok(0) => {
                let _ = raw_syscall::sys_close(fd);
                return Err(libc::EIO);
            }
            Ok(count) => written += count,
            Err(err) => {
                let _ = raw_syscall::sys_close(fd);
                return Err(err);
            }
        }
    }

    raw_syscall::sys_close(fd)
}

// sethostid: native via /etc/hostid file, matching Linux glibc behavior
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sethostid(hostid: c_long) -> c_int {
    let hostid = match hostid_to_i32(hostid) {
        Ok(hostid) => hostid,
        Err(err) => {
            unsafe { crate::errno_abi::set_abi_errno(err) };
            return -1;
        }
    };

    match unsafe { write_hostid_file(hostid) } {
        Ok(()) => 0,
        Err(err) => {
            unsafe { crate::errno_abi::set_abi_errno(err) };
            -1
        }
    }
}

// BURNED DOWN (bd-xh08pf). `glibc_internal_abi` is `#[cfg(not(test))] pub mod`
// in lib.rs, so the `#[cfg(test)] mod hostid_abi_tests` that stood here could
// compile in neither configuration; its two tests had never run.
//
// Rewritten against the PUBLIC entry point rather than relocated, because the
// originals drove the private `hostid_to_i32` directly:
//   tests/conformance_diff_hostname_id.rs::
//     sethostid_rejects_out_of_32_bit_range_like_glibc
// It compares (rc, errno) against LIVE glibc — which applies the same check,
// `if (id != (int) id) { __set_errno (EOVERFLOW); return -1; }` — over six
// out-of-range values, and separately asserts what the oracle produced so the
// gate cannot pass by both sides agreeing to stop checking.
//
// The ACCEPT side is deliberately not exercised: `sethostid` writes
// /etc/hostid once the value passes, and these tests run on shared rch workers,
// some as root. The boundary pins it instead — 0x7fff_ffff is the largest
// accepted value exactly because 0x8000_0000 is the smallest rejected one.

// setipv4sourcefilter: set multicast source filter via setsockopt(IP_MSFILTER)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setipv4sourcefilter(
    s: c_int,
    interface_: c_uint,
    group: c_uint,
    fmode: c_uint,
    numsrc: c_uint,
    slist: *const c_void,
) -> c_int {
    const IP_MSFILTER: c_int = 41;
    let buf_size = 16 + (numsrc as usize) * 4;
    let mut buf = vec![0u8; buf_size];
    unsafe {
        std::ptr::write_unaligned(buf.as_mut_ptr() as *mut u32, group);
        std::ptr::write_unaligned(buf.as_mut_ptr().add(4) as *mut u32, interface_);
        std::ptr::write_unaligned(buf.as_mut_ptr().add(8) as *mut u32, fmode);
        std::ptr::write_unaligned(buf.as_mut_ptr().add(12) as *mut u32, numsrc);
    }
    if !slist.is_null() && numsrc > 0 {
        unsafe {
            std::ptr::copy_nonoverlapping(
                slist as *const u8,
                buf.as_mut_ptr().add(16),
                numsrc as usize * 4,
            );
        }
    }
    unsafe {
        crate::socket_abi::setsockopt(
            s,
            libc::IPPROTO_IP,
            IP_MSFILTER,
            buf.as_ptr() as *const c_void,
            buf_size as u32,
        )
    }
}
// setlogin: BSD — not supported on Linux, return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setlogin(name: *const c_char) -> c_int {
    let _ = name;
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
/// glibc's `__get_sol`: pick the protocol socket level for an MCAST_MSFILTER
/// operation from the group address family and its length. Mirrors glibc's
/// `sol_map` exactly — a `grouplen == struct-size` match is required, a family
/// match wins outright, otherwise the FIRST size match is used (table order
/// matters); no match returns -1. (MCAST_MSFILTER lives at the protocol level,
/// NOT SOL_SOCKET.)
fn mcast_get_sol(af: u16, len: u32) -> c_int {
    // (sol, family, sizeof(sockaddr_*)) in glibc's array order.
    const SOL_MAP: [(c_int, u16, u32); 7] = [
        (0, 2, 16),    // SOL_IP,     AF_INET,       sockaddr_in
        (41, 10, 28),  // SOL_IPV6,   AF_INET6,      sockaddr_in6
        (257, 3, 16),  // SOL_AX25,   AF_AX25,       sockaddr_ax25
        (256, 4, 16),  // SOL_IPX,    AF_IPX,        sockaddr_ipx
        (258, 5, 16),  // SOL_ATALK,  AF_APPLETALK,  sockaddr_at
        (260, 11, 28), // SOL_ROSE,   AF_ROSE,       sockaddr_rose
        (263, 17, 20), // SOL_PACKET, AF_PACKET,     sockaddr_ll
    ];
    let mut first_size_sol: c_int = -1;
    for (sol, family, size) in SOL_MAP {
        if len == size {
            if af == family {
                return sol;
            }
            if first_size_sol == -1 {
                first_size_sol = sol;
            }
        }
    }
    first_size_sol
}

// setsourcefilter: AF-independent multicast source filter via setsockopt(MCAST_MSFILTER)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setsourcefilter(
    s: c_int,
    interface_: c_uint,
    group: *const c_void,
    grouplen: c_uint,
    fmode: c_uint,
    numsrc: c_uint,
    slist: *const c_void,
) -> c_int {
    // MCAST_MSFILTER = 48 on Linux, SOL_SOCKET level
    // struct group_filter: gf_interface(u32), pad(u32), gf_group(sockaddr_storage=128), gf_fmode(u32), gf_numsrc(u32), gf_slist[0](sockaddr_storage...)
    const MCAST_MSFILTER: c_int = 48;
    let ss_size = std::mem::size_of::<libc::sockaddr_storage>();
    let header_size = 4 + 4 + ss_size + 4 + 4; // 136 + 8 = 144
    let buf_size = header_size + (numsrc as usize) * ss_size;
    let mut buf = vec![0u8; buf_size];
    unsafe {
        std::ptr::write_unaligned(buf.as_mut_ptr() as *mut u32, interface_);
        // Copy group address into gf_group (at offset 8)
        let copy_len = std::cmp::min(grouplen as usize, ss_size);
        std::ptr::copy_nonoverlapping(group as *const u8, buf.as_mut_ptr().add(8), copy_len);
        // fmode at offset 8+ss_size, numsrc at offset 8+ss_size+4
        std::ptr::write_unaligned(buf.as_mut_ptr().add(8 + ss_size) as *mut u32, fmode);
        std::ptr::write_unaligned(buf.as_mut_ptr().add(8 + ss_size + 4) as *mut u32, numsrc);
        // Copy source list
        if !slist.is_null() && numsrc > 0 {
            std::ptr::copy_nonoverlapping(
                slist as *const u8,
                buf.as_mut_ptr().add(header_size),
                numsrc as usize * ss_size,
            );
        }
        // MCAST_MSFILTER lives at the protocol level (SOL_IP / SOL_IPV6 / ...),
        // selected from the group family + grouplen exactly like glibc; SOL_SOCKET
        // would be rejected by the kernel.
        let family = (group as *const u16).read_unaligned();
        let sol = mcast_get_sol(family, grouplen);
        if sol == -1 {
            crate::errno_abi::set_abi_errno(libc::EINVAL);
            return -1;
        }
        crate::socket_abi::setsockopt(
            s,
            sol,
            MCAST_MSFILTER,
            buf.as_ptr() as *const c_void,
            buf_size as u32,
        )
    }
}

// getsourcefilter: AF-independent multicast source filter via getsockopt(MCAST_MSFILTER)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getsourcefilter(
    s: c_int,
    interface_: c_uint,
    group: *const c_void,
    grouplen: c_uint,
    fmode: *mut c_uint,
    numsrc: *mut c_uint,
    slist: *mut c_void,
) -> c_int {
    const MCAST_MSFILTER: c_int = 48;
    let ss_size = std::mem::size_of::<libc::sockaddr_storage>();
    let header_size = 4 + 4 + ss_size + 4 + 4;
    let max_src = if numsrc.is_null() {
        0u32
    } else {
        unsafe { *numsrc }
    };
    let buf_size = header_size + (max_src as usize) * ss_size;
    let mut buf = vec![0u8; buf_size];
    unsafe {
        std::ptr::write_unaligned(buf.as_mut_ptr() as *mut u32, interface_);
        let copy_len = std::cmp::min(grouplen as usize, ss_size);
        std::ptr::copy_nonoverlapping(group as *const u8, buf.as_mut_ptr().add(8), copy_len);
    }
    // Protocol-level select (see setsourcefilter); SOL_SOCKET is wrong here.
    let family = unsafe { (group as *const u16).read_unaligned() };
    let sol = mcast_get_sol(family, grouplen);
    if sol == -1 {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }
    let mut optlen: u32 = buf_size as u32;
    let rc = unsafe {
        crate::socket_abi::getsockopt(
            s,
            sol,
            MCAST_MSFILTER,
            buf.as_mut_ptr() as *mut c_void,
            &mut optlen,
        )
    };
    if rc < 0 {
        return -1;
    }
    if !fmode.is_null() {
        unsafe { *fmode = std::ptr::read_unaligned(buf.as_ptr().add(8 + ss_size) as *const u32) };
    }
    let returned_numsrc =
        unsafe { std::ptr::read_unaligned(buf.as_ptr().add(8 + ss_size + 4) as *const u32) };
    if !numsrc.is_null() {
        unsafe { *numsrc = returned_numsrc };
    }
    if !slist.is_null() && returned_numsrc > 0 {
        let copy_count = std::cmp::min(returned_numsrc, max_src) as usize;
        unsafe {
            std::ptr::copy_nonoverlapping(
                buf.as_ptr().add(header_size),
                slist as *mut u8,
                copy_count * ss_size,
            );
        }
    }
    0
}
// settimeofday: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn settimeofday(tv: *const c_void, tz: *const c_void) -> c_int {
    match unsafe { raw_syscall::sys_settimeofday(tv as *const u8, tz as *const u8) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}
// sgetspent: native — parse shadow password entry from string
struct SgetspentState {
    buf: Vec<u8>,
    sp: libc::spwd,
}

#[cfg(feature = "owned-tls-cache")]
unsafe impl Send for SgetspentState {}

#[cfg(feature = "owned-tls-cache")]
static SGETSPENT_OWNED_TLS: crate::owned_tls_cache::OwnedTlsCache<SgetspentState> =
    crate::owned_tls_cache::OwnedTlsCache::new(empty_sgetspent_state);

fn empty_sgetspent_state() -> SgetspentState {
    SgetspentState {
        buf: Vec::new(),
        sp: unsafe { std::mem::zeroed() },
    }
}

#[cfg(not(feature = "owned-tls-cache"))]
thread_local! {
    static SGETSPENT_TLS: crate::util::TlsHeapCell<std::cell::RefCell<SgetspentState>> =
        const { crate::util::TlsHeapCell::new() };
}

#[inline]
fn with_sgetspent_state<R>(callback: impl FnOnce(&mut Vec<u8>, &mut libc::spwd) -> R) -> R {
    #[cfg(feature = "owned-tls-cache")]
    {
        SGETSPENT_OWNED_TLS.with(|state| callback(&mut state.buf, &mut state.sp))
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        SGETSPENT_TLS.with(|slot| {
            slot.with_init(
                || std::cell::RefCell::new(empty_sgetspent_state()),
                |cell| {
                    let mut state = cell.borrow_mut();
                    let SgetspentState { buf, sp } = &mut *state;
                    callback(buf, sp)
                },
            )
        })
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sgetspent(s: *const c_char) -> *mut c_void {
    if s.is_null() {
        return std::ptr::null_mut();
    }
    with_sgetspent_state(|buf, sp| {
        buf.resize(1024, 0);
        let mut result: *mut libc::spwd = std::ptr::null_mut();
        let rc = unsafe {
            sgetspent_r(
                s,
                sp as *mut _ as *mut c_void,
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
                &mut result as *mut _ as *mut *mut c_void,
            )
        };
        if rc == 0 && !result.is_null() {
            result as *mut c_void
        } else {
            std::ptr::null_mut()
        }
    })
}
// sgetspent_r: native — reentrant shadow password parser
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sgetspent_r(
    s: *const c_char,
    spbuf: *mut c_void,
    buf: *mut c_char,
    buflen: SizeT,
    spbufp: *mut *mut c_void,
) -> c_int {
    if s.is_null() || spbuf.is_null() || buf.is_null() || spbufp.is_null() {
        return libc::EINVAL;
    }
    unsafe { *(spbufp as *mut *mut libc::spwd) = std::ptr::null_mut() };
    let Some(line) = (unsafe { bounded_c_string_bytes(s, SHADOW_LINE_SCAN_LIMIT) }) else {
        return libc::EINVAL;
    };
    let line_str = match std::str::from_utf8(&line) {
        Ok(s) => s,
        Err(_) => return libc::EINVAL,
    };
    // Format: name:passwd:lastchg:min:max:warn:inact:expire:flag
    let fields: Vec<&str> = line_str.splitn(9, ':').collect();
    // EIGHT fields minimum, not two. /etc/shadow has nine, and the flag field
    // is the only optional one. Measured against host sgetspent:
    //     "u:x"                  -> NULL
    //     "u:x:1"                -> NULL
    //     "u:x:1:2:3:4:5"        -> NULL   (seven fields)
    //     "u:x:1:2:3:4:5:6"      -> accepted, flag = ~0UL
    //     "u:x:1:2:3:4:5:6:7"    -> accepted
    // A two-field minimum let short lines through as entries whose numeric
    // fields were all the -1 "unset" sentinel, which glibc never produces from
    // a truncated line -- it refuses the line outright.
    if fields.len() < 8 {
        return libc::EINVAL;
    }
    // Check buffer space
    let name_len = fields[0].len() + 1;
    let passwd_len = fields.get(1).map_or(1, |s| s.len() + 1);
    if name_len + passwd_len > buflen {
        return libc::ERANGE;
    }
    let sp = spbuf as *mut libc::spwd;
    let buf_u8 = buf as *mut u8;
    // Copy name
    unsafe {
        std::ptr::copy_nonoverlapping(fields[0].as_ptr(), buf_u8, fields[0].len());
        *buf_u8.add(fields[0].len()) = 0;
        (*sp).sp_namp = buf as *mut c_char;
    }
    let mut off = name_len;
    // Copy password
    let pw = fields.get(1).copied().unwrap_or("");
    unsafe {
        std::ptr::copy_nonoverlapping(pw.as_ptr(), buf_u8.add(off), pw.len());
        *buf_u8.add(off + pw.len()) = 0;
        (*sp).sp_pwdp = buf.add(off) as *mut c_char;
    }
    off += passwd_len;
    let _ = off;
    // Parse numeric fields the way glibc does (strtoul, whole-field consumed):
    // an empty/absent field is the -1 "unset" sentinel, but a present non-empty
    // field must be a non-negative decimal (a leading '+'/whitespace is allowed).
    // A garbage field ("abc"), a literal "-1", or trailing junk ("5x") rejects
    // the entire entry — glibc returns NULL there, not a -1 fallback.
    fn shadow_strtoul(s: &str) -> Option<u64> {
        let mut b = s.as_bytes();
        while let [first, rest @ ..] = b {
            if *first == b' ' || (0x09..=0x0D).contains(first) {
                b = rest;
            } else {
                break;
            }
        }
        if let [b'+', rest @ ..] = b {
            b = rest;
        }
        if b.is_empty() || !b.iter().all(u8::is_ascii_digit) {
            return None;
        }
        core::str::from_utf8(b).ok()?.parse::<u64>().ok()
    }
    let parse_long = |idx: usize| -> Option<c_long> {
        match fields.get(idx) {
            None | Some(&"") => Some(-1),
            Some(s) => shadow_strtoul(s).map(|v| v as c_long),
        }
    };
    let (Some(lstchg), Some(min), Some(max), Some(warn), Some(inact), Some(expire)) = (
        parse_long(2),
        parse_long(3),
        parse_long(4),
        parse_long(5),
        parse_long(6),
        parse_long(7),
    ) else {
        return libc::EINVAL;
    };
    let flag = match fields.get(8) {
        None | Some(&"") => c_ulong::MAX,
        Some(s) => match shadow_strtoul(s) {
            Some(v) => v as c_ulong,
            None => return libc::EINVAL,
        },
    };
    unsafe {
        (*sp).sp_lstchg = lstchg;
        (*sp).sp_min = min;
        (*sp).sp_max = max;
        (*sp).sp_warn = warn;
        (*sp).sp_inact = inact;
        (*sp).sp_expire = expire;
        (*sp).sp_flag = flag;
        *(spbufp as *mut *mut libc::spwd) = sp;
    }
    0
}
// stime: deprecated (removed glibc 2.31) — set system time via clock_settime
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn stime(t: *const c_long) -> c_int {
    if t.is_null() {
        return -1;
    }
    let ts = libc::timespec {
        tv_sec: unsafe { *t },
        tv_nsec: 0,
    };
    match unsafe {
        raw_syscall::sys_clock_settime(libc::CLOCK_REALTIME, (&ts) as *const _ as *const u8)
    } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}
// stty: legacy V7 — return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn stty(fd: c_int, params: *const c_void) -> c_int {
    let _ = fd;
    // Same contract as `gtty` above, probed the same way: a NULL params pointer
    // is EINVAL and anything else is ENOSYS, with the fd never consulted.
    if params.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}
// sysctl: deprecated syscall removed from modern Linux/glibc — return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sysctl(
    args: *mut c_int,
    nlen: c_int,
    oldval: *mut c_void,
    oldlenp: *mut SizeT,
    newval: *mut c_void,
    newlen: SizeT,
) -> c_int {
    let _ = (args, nlen, oldval, oldlenp, newval, newlen);
    unsafe { crate::errno_abi::set_abi_errno(libc::ENOSYS) };
    -1
}
/// times: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn times(buf: *mut c_void) -> c_long {
    match unsafe { raw_syscall::sys_times(buf as *mut u8) } {
        Ok(v) => v as c_long,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

/// glibc reserved-namespace alias for [`times`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __times(buf: *mut c_void) -> c_long {
    unsafe { times(buf) }
}
// tr_break: obsolete regex debugging hook — no-op
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tr_break() {}
// ttyslot: legacy — glibc returns 0 when no utmp slot is found.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ttyslot() -> c_int {
    // glibc (misc/ttyslot.c, 4.3BSD) scans fds 0,1,2 for a terminal name via
    // ttyname_r and looks it up in the /etc/ttys database (getttyent), returning
    // the 1-based slot index, or 0 when the terminal is not found. Linux has no
    // /etc/ttys (getttyent yields nothing), so glibc always returns 0 here. fl
    // previously returned -1 (wrong on the documented not-found contract). Mirror
    // the fd probe — so the residual errno from a non-tty descriptor matches
    // glibc (ENOTTY when there is no controlling terminal) — then return 0 since
    // fl has no ttyent database to search.
    let mut name = [0 as c_char; 32]; // _SC_TTY_NAME_MAX + 1
    let mut last_err = 0;
    for fd in 0..3 {
        // fl's ttyname_r is the POSIX `_r` form: it RETURNS the error code and
        // does not set errno. glibc's internal __ttyname_r sets errno as a side
        // effect, so the last failing probe leaves errno = ENOTTY when there is
        // no controlling terminal. Replicate that residual errno below.
        let rc = unsafe { crate::unistd_abi::ttyname_r(fd, name.as_mut_ptr(), name.len()) };
        if rc == 0 {
            // glibc would search /etc/ttys for this name; fl has no such table,
            // so the lookup finds nothing and we fall through to 0.
            return 0;
        }
        last_err = rc;
    }
    if last_err != 0 {
        unsafe { crate::errno_abi::set_abi_errno(last_err) };
    }
    0
}
// NetBSD uabs(3) family: take a SIGNED integer and return its absolute value as
// the corresponding UNSIGNED type. The whole point is that the unsigned return
// can represent |INT_MIN| (etc.) without the signed-abs UB. The previous code
// mistakenly treated these as "abs for unsigned types" — an identity over an
// unsigned arg — so e.g. uabs(-5) returned 4294967291 instead of 5.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn uabs(j: c_int) -> c_uint {
    j.unsigned_abs()
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn uimaxabs(j: i64) -> u64 {
    j.unsigned_abs()
}
/// C23 `umaxabs(j)` — glibc 2.43 canonical name for unsigned `intmax_t` absolute value.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn umaxabs(j: i64) -> u64 {
    j.unsigned_abs()
}
/// C23 `memalignment(p)` — return the largest power-of-two alignment of `p`, or `0` if null.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn memalignment(p: *const c_void) -> SizeT {
    let addr = p as usize;
    if addr == 0 {
        0
    } else {
        1usize << addr.trailing_zeros()
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ulabs(j: c_long) -> c_ulong {
    j.unsigned_abs()
}
// ulimit: native — legacy POSIX resource limit
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ulimit(cmd: c_int, newlimit: c_long) -> c_long {
    const UL_GETFSIZE: c_int = 1;
    const UL_SETFSIZE: c_int = 2;
    match cmd {
        UL_GETFSIZE => {
            let mut rlim: libc::rlimit = unsafe { std::mem::zeroed() };
            if unsafe { crate::resource_abi::getrlimit(libc::RLIMIT_FSIZE as c_int, &mut rlim) } < 0
            {
                return -1;
            }
            // ulimit returns in 512-byte blocks
            if rlim.rlim_cur == libc::RLIM_INFINITY {
                c_long::MAX
            } else {
                (rlim.rlim_cur / 512) as c_long
            }
        }
        UL_SETFSIZE => {
            let rlim = libc::rlimit {
                rlim_cur: (newlimit as u64) * 512,
                rlim_max: (newlimit as u64) * 512,
            };
            if unsafe { crate::resource_abi::setrlimit(libc::RLIMIT_FSIZE as c_int, &rlim) } < 0 {
                return -1;
            }
            newlimit
        }
        _ => {
            unsafe {
                crate::errno_abi::set_abi_errno(libc::EINVAL);
            }
            -1
        }
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ullabs(j: i64) -> u64 {
    j.unsigned_abs()
}
/// uselib: deprecated Linux syscall (x86_64 only)
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn uselib(library: *const c_char) -> c_int {
    match unsafe { raw_syscall::sys_uselib(library as *const u8) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn uselib(_library: *const c_char) -> c_int {
    unsafe { set_abi_errno(libc::ENOSYS) };
    -1
}
/// `ustat` — legacy per-device filesystem statistics.
///
/// glibc dropped this from its headers in 2.28 but still ships the compat
/// symbol, and it is still a plain wrapper over the live `ustat` syscall
/// (`fs/statfs.c`). Measured on glibc 2.42 / Linux 6.17: `ustat(0, buf)` is
/// `-1/EINVAL` because device 0 has no mounted superblock — NOT `ENOSYS`.
/// The syscall is absent from the aarch64 generic ABI, where `ENOSYS` is right.
///
/// The kernel writes a 32-byte `struct ustat`, so a tracked destination that
/// cannot hold one is refused with `EFAULT` rather than letting the kernel
/// write past it.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ustat(dev: libc::dev_t, ubuf: *mut c_void) -> c_int {
    const USTAT_SIZE: usize = 32;
    if !ubuf.is_null() && tracked_output_too_short(ubuf, USTAT_SIZE) {
        unsafe { crate::errno_abi::set_abi_errno(libc::EFAULT) };
        return -1;
    }
    match unsafe { raw_syscall::sys_ustat(dev as usize, ubuf.cast::<u8>()) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ustat(_dev: libc::dev_t, _ubuf: *mut c_void) -> c_int {
    unsafe { crate::errno_abi::set_abi_errno(libc::ENOSYS) };
    -1
}
// utime: forward to libc
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn utime(filename: *const c_char, times: *const c_void) -> c_int {
    let times = unsafe { utimbuf_to_timespecs(times) };
    let times_ptr = times.as_ref().map_or(std::ptr::null(), |buf| buf.as_ptr());
    unsafe { crate::unistd_abi::utimensat(libc::AT_FDCWD, filename, times_ptr, 0) }
}
// utimes: forward to libc
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn utimes(filename: *const c_char, tv: *const c_void) -> c_int {
    let times = unsafe { timeval_pair_to_timespecs(tv) };
    let times_ptr = times.as_ref().map_or(std::ptr::null(), |buf| buf.as_ptr());
    unsafe { crate::unistd_abi::utimensat(libc::AT_FDCWD, filename, times_ptr, 0) }
}
/// vhangup: native syscall
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn vhangup() -> c_int {
    match raw_syscall::sys_vhangup() {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}
#[inline]
fn vlimit_resource_to_rlimit(resource: c_int) -> Option<c_int> {
    match resource {
        1 => Some(libc::RLIMIT_CPU as c_int),
        2 => Some(libc::RLIMIT_FSIZE as c_int),
        3 => Some(libc::RLIMIT_DATA as c_int),
        4 => Some(libc::RLIMIT_STACK as c_int),
        5 => Some(libc::RLIMIT_CORE as c_int),
        6 => Some(libc::RLIMIT_RSS as c_int),
        _ => None,
    }
}

// vlimit: obsolete BSD interface; set the mapped RLIMIT soft limit.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn vlimit(resource: c_int, value: c_int) -> c_int {
    let Some(resource) = vlimit_resource_to_rlimit(resource) else {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    };

    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { crate::resource_abi::getrlimit(resource, &mut limit) } < 0 {
        return -1;
    }
    limit.rlim_cur = value as libc::rlim_t;
    unsafe { crate::resource_abi::setrlimit(resource, &limit) }
}
/// `struct vtimes` is ten 32-bit fields (40 bytes). glibc fills only eight of
/// them from `getrusage`; word 3 (`vm_ixrss`) and word 4 (`vm_maxrss`) are
/// declared but never assigned, so whatever the caller left there survives.
const VTIMES_WORDS: usize = 10;
const VTIMES_SIZE: usize = VTIMES_WORDS * 4;

/// Convert a `timeval` to vtimes' unit.
///
/// The header calls these "units of 1/HZ seconds", which is wrong: measured
/// against live glibc 2.42 on a CLK_TCK=100 host, the unit is 1/60 s. Bracketing
/// 84 successive carry points of `vm_utime` against `getrusage` located every
/// one of them at `k * 1000000/60` microseconds to within a few microseconds —
/// e.g. k=31 fell in [516664, 516666] where 1e6*31/60 = 516666.7, while the
/// 16667-per-unit and 16666-per-unit variants predict 516677 and 516646.
#[inline]
fn timeval_to_vtimes(sec: i64, usec: i64) -> i32 {
    (sec * 60 + (usec * 60) / 1_000_000) as i32
}

/// `vtimes` — obsolete BSD process resource usage.
///
/// NOT an ENOSYS stub, which is what fl returned while this arm was dark: glibc
/// keeps it as a live wrapper that samples `getrusage` into the caller's
/// `struct vtimes`. Measured on glibc 2.42: `vtimes(NULL, NULL)` returns 0 with
/// errno untouched, and a filled struct leaves words 3 and 4 exactly as the
/// caller had them.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn vtimes(current: *mut c_void, child: *mut c_void) -> c_int {
    unsafe fn fill(dest: *mut c_void, who: c_int) -> Result<(), i32> {
        if tracked_output_too_short(dest, VTIMES_SIZE) {
            return Err(libc::EFAULT);
        }
        let mut usage = unsafe { std::mem::zeroed::<libc::rusage>() };
        unsafe {
            raw_syscall::sys_getrusage(who, (&raw mut usage).cast::<u8>())?;
        }
        let words = dest.cast::<i32>();
        unsafe {
            words.write(timeval_to_vtimes(
                usage.ru_utime.tv_sec as i64,
                usage.ru_utime.tv_usec as i64,
            ));
            words.add(1).write(timeval_to_vtimes(
                usage.ru_stime.tv_sec as i64,
                usage.ru_stime.tv_usec as i64,
            ));
            words.add(2).write(usage.ru_idrss as i32);
            // Words 3 (vm_ixrss) and 4 (vm_maxrss) are deliberately skipped —
            // glibc never assigns them, and a test that fills the buffer with a
            // sentinel can see the difference.
            words.add(5).write(usage.ru_majflt as i32);
            words.add(6).write(usage.ru_minflt as i32);
            words.add(7).write(usage.ru_nswap as i32);
            words.add(8).write(usage.ru_inblock as i32);
            words.add(9).write(usage.ru_oublock as i32);
        }
        Ok(())
    }

    let mut result = Ok(());
    if !current.is_null() {
        result = unsafe { fill(current, libc::RUSAGE_SELF) };
    }
    if result.is_ok() && !child.is_null() {
        result = unsafe { fill(child, libc::RUSAGE_CHILDREN) };
    }
    match result {
        Ok(()) => 0,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

// Legacy BSD/V7 regex (re_comp/re_exec) — shared compiled-pattern state. These
// route through the GNU `re_compile_pattern`/`re_search` engine (which honours
// the GNU syntax, e.g. bare `+`/`?` are quantifiers) — NOT POSIX regcomp BRE
// where `+` is literal — so they match glibc, e.g. re_comp("[0-9]+");
// re_exec("abc123") == 1. The 256-byte buffer holds a re_pattern_buffer.
//
// ALIGNMENT IS LOAD-BEARING here, not decoration. The bytes below are handed to
// `re_compile_pattern`, which reinterprets them as a `RegexBufferLayout` — a
// struct of pointers and longs needing 8-byte alignment — and `re_comp` itself
// reads the first field as a `usize`. A bare `[u8; 256]` has alignment 1, and
// `Mutex<T>` is free to place an align-1 payload at ANY offset after its own
// state word, including an odd one. That is what happened: this gate aborted
// with `misaligned pointer dereference: address must be a multiple of 0x8 but
// is 0x…869` — an ODD address, which no 4-aligned static could produce — before
// its first assertion ran. Wrapping the array in an `align(8)` newtype pins the
// payload's alignment regardless of how the Mutex lays itself out.
#[repr(align(8))]
struct ReCompiledBuf([u8; 256]);

static RE_COMPILED_BUF: std::sync::Mutex<ReCompiledBuf> =
    std::sync::Mutex::new(ReCompiledBuf([0u8; 256]));

/// Translate a V7/BSD re_comp pattern (default GNU syntax: bare `+`/`?` are
/// quantifiers) into the equivalent POSIX BRE that fl's engine compiles: a bare
/// `+` quantifying a preceding atom becomes `\{1,\}`, `?` becomes `\{0,1\}`.
/// A `+`/`?` that is inside a bracket expression, backslash-escaped, or has no
/// preceding atom (start / after `\(` / `\|`) stays literal — matching glibc.
fn v7_pattern_to_bre(pat: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(pat.len() + 8);
    let mut i = 0;
    let mut prev_atom = false; // a quantifiable atom immediately precedes here
    while i < pat.len() {
        match pat[i] {
            b'\\' => {
                if i + 1 < pat.len() {
                    let n = pat[i + 1];
                    // glibc's syntax 0 has bare +/? as quantifiers and no
                    // intervals, so escaped \+ \? \{ \} are all LITERAL. fl's BRE
                    // has the opposite convention (\+ quantifies, \{ opens an
                    // interval), but its BARE +/?/{/} are literal — so drop the
                    // backslash to get the glibc-literal meaning.
                    if matches!(n, b'+' | b'?' | b'{' | b'}') {
                        out.push(n);
                    } else {
                        out.push(b'\\');
                        out.push(n);
                    }
                    // \( opens a group / \| alternates -> no atom yet; everything
                    // else leaves a quantifiable atom in place.
                    prev_atom = !matches!(n, b'(' | b'|');
                    i += 2;
                } else {
                    out.push(b'\\');
                    i += 1;
                }
            }
            b'[' => {
                // Copy the whole bracket expression verbatim (incl. a leading ^
                // and/or ], and POSIX [: :] / [= =] / [. .] sub-brackets).
                out.push(b'[');
                i += 1;
                if i < pat.len() && pat[i] == b'^' {
                    out.push(b'^');
                    i += 1;
                }
                if i < pat.len() && pat[i] == b']' {
                    out.push(b']');
                    i += 1;
                }
                while i < pat.len() && pat[i] != b']' {
                    if pat[i] == b'['
                        && i + 1 < pat.len()
                        && matches!(pat[i + 1], b':' | b'=' | b'.')
                    {
                        let kind = pat[i + 1];
                        out.push(b'[');
                        out.push(kind);
                        i += 2;
                        while i + 1 < pat.len() && !(pat[i] == kind && pat[i + 1] == b']') {
                            out.push(pat[i]);
                            i += 1;
                        }
                        if i + 1 < pat.len() {
                            out.push(kind);
                            out.push(b']');
                            i += 2;
                        }
                    } else {
                        out.push(pat[i]);
                        i += 1;
                    }
                }
                if i < pat.len() {
                    out.push(b']');
                    i += 1;
                }
                prev_atom = true;
            }
            b'+' if prev_atom => {
                out.extend_from_slice(b"\\{1,\\}");
                i += 1;
            }
            b'?' if prev_atom => {
                out.extend_from_slice(b"\\{0,1\\}");
                i += 1;
            }
            c @ b'^' => {
                out.push(c);
                prev_atom = false;
                i += 1;
            }
            c => {
                out.push(c);
                // +/? with no preceding atom are literal; *, ., $, literals are atoms.
                prev_atom = true;
                i += 1;
            }
        }
    }
    out
}

/// re_comp: compile `pattern`; NULL on success, or a static error string. A
/// NULL pattern reuses the previously compiled one (error if none yet).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn re_comp(pattern: *const c_char) -> *mut c_char {
    let mut buf = crate::runtime_policy::lock_std_mutex_preserving_errno(&RE_COMPILED_BUF);
    let buf_ptr = buf.0.as_mut_ptr() as *mut c_void;
    if pattern.is_null() {
        // GNU: reuse the previous pattern. The re_pattern_buffer's first field
        // is the compiled-handle pointer; a zero means nothing was compiled.
        let has_prev = unsafe { *(buf_ptr as *const usize) } != 0;
        return if has_prev {
            std::ptr::null_mut()
        } else {
            c"No previous regular expression".as_ptr() as *mut c_char
        };
    }
    let raw = unsafe { std::ffi::CStr::from_ptr(pattern).to_bytes() };
    let bre = v7_pattern_to_bre(raw);
    let err = unsafe {
        super::string_abi::re_compile_pattern(bre.as_ptr() as *const c_char, bre.len(), buf_ptr)
    };
    err.cast_mut()
}

/// re_exec: match the last compiled pattern against `string`. Returns 1 on
/// match, 0 on no match, -1 on error (glibc semantics).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn re_exec(string: *const c_char) -> c_int {
    if string.is_null() {
        return -1;
    }
    let buf = crate::runtime_policy::lock_std_mutex_preserving_errno(&RE_COMPILED_BUF);
    let buf_ptr = buf.0.as_ptr() as *const c_void;
    let len = unsafe { std::ffi::CStr::from_ptr(string).to_bytes().len() } as c_int;
    // re_search returns the match offset (>=0), -1 (no match) or -2 (error).
    let r =
        unsafe { super::string_abi::re_search(buf_ptr, string, len, 0, len, std::ptr::null_mut()) };
    if r >= 0 {
        1
    } else if r == -1 {
        0
    } else {
        -1
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut re_syntax_options: c_ulong = 0;
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut re_max_failures: c_int = 0;

// __argz_* (3 symbols)
// __argz_count: native — count NUL-separated entries
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __argz_count(argz: *const c_char, argz_len: SizeT) -> SizeT {
    if argz.is_null() || argz_len == 0 {
        return 0;
    }
    if argz_len > isize::MAX as usize
        || (argz as usize).checked_add(argz_len).is_none()
        || tracked_region_too_short_addr(argz as usize, argz_len)
    {
        return 0;
    }
    let slice = unsafe { std::slice::from_raw_parts(argz.cast::<u8>(), argz_len) };
    slice.iter().filter(|&&b| b == 0).count()
}
// __argz_next: native — advance to next entry in argz vector
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __argz_next(
    argz: *const c_char,
    argz_len: SizeT,
    entry: *const c_char,
) -> *mut c_char {
    if argz.is_null() || argz_len == 0 {
        return std::ptr::null_mut();
    }
    let base_addr = argz as usize;
    let Some(end_addr) = base_addr.checked_add(argz_len) else {
        return std::ptr::null_mut();
    };
    if argz_len > isize::MAX as usize || tracked_region_too_short_addr(base_addr, argz_len) {
        return std::ptr::null_mut();
    }
    let end = unsafe { argz.add(argz_len) };
    if entry.is_null() {
        return argz as *mut c_char;
    }
    let entry_addr = entry as usize;
    if entry_addr < base_addr || entry_addr >= end_addr {
        return std::ptr::null_mut();
    }
    // Find NUL after current entry, then advance past it
    let mut p = entry;
    while p < end && unsafe { *p } != 0 {
        p = unsafe { p.add(1) };
    }
    if p < end {
        p = unsafe { p.add(1) };
    } // skip NUL
    if p >= end {
        std::ptr::null_mut()
    } else {
        p as *mut c_char
    }
}
// __argz_stringify: native — replace NULs with sep
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __argz_stringify(argz: *mut c_char, argz_len: SizeT, sep: c_int) {
    if argz.is_null() || argz_len < 2 {
        return;
    }
    if argz_len > isize::MAX as usize
        || (argz as usize).checked_add(argz_len).is_none()
        || tracked_region_too_short_addr(argz as usize, argz_len)
    {
        return;
    }
    let slice = unsafe { std::slice::from_raw_parts_mut(argz.cast::<u8>(), argz_len) };
    // Replace all NULs except the final one with sep
    for b in &mut slice[..argz_len - 1] {
        if *b == 0 {
            *b = sep as u8;
        }
    }
}

// NL internals
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _nl_default_dirname: [u8; 18] = *b"/usr/share/locale\0";
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _nl_domain_bindings: *mut c_void = std::ptr::null_mut();
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _nl_msg_cat_cntr: c_int = 0;

// h_errlist — rarely used, programs normally call hstrerror()
// Skipped: cannot export *const *const c_char as Rust static (not Sync).
// Programs will resolve this from glibc's data segment directly.

/// `__h_errno` — compatibility TLS object for legacy resolver errors.
///
/// Normal C callers use `__h_errno_location()`, which stays backed by
/// FrankenLibC's owned TLS cache in standalone mode. Rust code must not touch
/// this exported object in that lane because direct access reintroduces a host
/// `__tls_get_addr` dependency. The symbol exists so direct-link toolchains
/// that compare libc symbol types see a TLS object rather than a function.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[thread_local]
pub static mut __h_errno: c_int = 0;

// in6addr globals
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static in6addr_any: [u8; 16] = [0u8; 16]; // ::
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static in6addr_loopback: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]; // ::1

// Misc old BSD regex variable
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut loc1: *mut c_char = std::ptr::null_mut();
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut loc2: *mut c_char = std::ptr::null_mut();
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut locs: *mut c_char = std::ptr::null_mut();

// advance/step (legacy regex)
// advance/step: obsolete V8 regex — return 0 (no match)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn advance(string: *const c_char, expbuf: *const c_char) -> c_int {
    let _ = (string, expbuf);
    0
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn step(string: *const c_char, expbuf: *const c_char) -> c_int {
    let _ = (string, expbuf);
    0
}

// sstk
// sstk: obsolete stack segment — return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sstk(increment: c_int) -> c_int {
    let _ = increment;
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}

// rexecoptions global
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut rexecoptions: c_int = 0;

// __check_rhosts_file global
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __check_rhosts_file: c_int = 0;

// _obstack global
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _obstack: *mut c_void = std::ptr::null_mut();

// ==========================================================================
// Final remaining glibc public symbols (13)
// ==========================================================================

// __stpcpy_small: optimized small-string stpcpy

// GNU printf_info's bitfield storage on the supported Linux LP64 targets.
// Keep the pad after the two 16-bit fields: treating the flags as a u32 with
// no user field silently reads a different wide/pad contract.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct PrintfInfo {
    pub(crate) precision: c_int,
    pub(crate) width: c_int,
    pub(crate) spec: WcharT,
    pub(crate) flags: u16,
    pub(crate) user: u16,
    pub(crate) pad: WcharT,
}

unsafe fn printf_size_write(fp: *mut c_void, wide: bool, bytes: &[u8]) -> bool {
    if wide {
        let Ok(text) = std::str::from_utf8(bytes) else {
            // SAFETY: setting the calling thread's ABI errno owns no FILE data.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return false;
        };
        for ch in text.chars() {
            // SAFETY: the caller owns the FILE and requests wide output. The
            // existing wide writer handles orientation, encoding, and errors.
            if unsafe { crate::wchar_abi::fputwc(ch as u32, fp) } == u32::MAX {
                return false;
            }
        }
        true
    } else {
        // SAFETY: bytes is live for this synchronous native FILE write.
        let written =
            unsafe { crate::stdio_abi::fwrite(bytes.as_ptr().cast(), 1, bytes.len(), fp) };
        written == bytes.len()
    }
}

unsafe fn printf_size_padding(fp: *mut c_void, wide: bool, byte: u8, mut n: usize) -> bool {
    let chunk = [byte; 128];
    while n > 0 {
        let len = n.min(chunk.len());
        // SAFETY: same live FILE and bounded initialized chunk as the caller.
        if !unsafe { printf_size_write(fp, wide, &chunk[..len]) } {
            return false;
        }
        n -= len;
    }
    true
}

// Positive normal values only: printf_size scales only values >= the unit.
// Dividing a 64/113-bit significand by 1000 needs at most 123 numerator bits,
// so integer division gives the exact rounding remainder without double
// rounding through the compiler's always-nearest binary128 arithmetic.
fn printf_size_divide(bits: u128, binary_unit: bool, x87: bool) -> u128 {
    use frankenlibc_core::float128::RoundingMode;
    if binary_unit {
        return bits - (10u128 << 112);
    }
    let precision = if x87 { 64 } else { 113 };
    let significand = ((bits & ((1u128 << 112) - 1)) | (1u128 << 112)) >> (113 - precision);
    let shift = if (significand << 10) / 1000 >= 1u128 << precision {
        9
    } else {
        10
    };
    let numerator = significand << shift;
    let mut quotient = numerator / 1000;
    let remainder = numerator % 1000;
    let increment = match RoundingMode::current() {
        RoundingMode::Nearest => remainder > 500 || (remainder == 500 && quotient & 1 != 0),
        RoundingMode::Upward => remainder != 0,
        RoundingMode::Downward | RoundingMode::TowardZero => false,
    };
    quotient += u128::from(increment);
    let mut exponent = ((bits >> 112) & 0x7fff) - shift;
    if quotient >= 1u128 << precision {
        quotient >>= 1;
        exponent += 1;
    }
    (exponent << 112) | ((quotient - (1u128 << (precision - 1))) << (113 - precision))
}

/// Native GNU size callback, also callable directly before registering it.
/// Registration and custom-conversion dispatch remain separate work.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn printf_size(
    fp: *mut c_void,
    info: *const c_void,
    args: *const *const c_void,
) -> c_int {
    use frankenlibc_core::float128::RoundingMode;
    use frankenlibc_core::stdio::printf::{
        FormatFlags, FormatSpec, LengthMod, Precision, Width, format_float, take_render_failure,
    };
    if fp.is_null() || info.is_null() || args.is_null() {
        // SAFETY: this only updates the calling thread's errno.
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }
    // SAFETY: GNU's callback ABI supplies one live printf_info and an array of
    // addresses of arguments. No argument is read through a narrower type.
    let info = unsafe { &*info.cast::<PrintfInfo>() };
    // SAFETY: the callback ABI provides at least one argument-address slot.
    let arg = unsafe { *args };
    if arg.is_null() {
        // SAFETY: this only updates the calling thread's errno.
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }
    let precision = if info.precision < 0 {
        3
    } else {
        info.precision as usize
    };
    // Beyond this many fractional digits every supported binary float is
    // exact. Render a bounded prefix and stream the remaining zeroes, rather
    // than inheriting the f64 renderer's clamp or allocating precision bytes.
    let extra_precision = precision.saturating_sub(65_535);
    let binary128 = info.flags & (1 << 12) != 0;
    let extended = binary128 || info.flags & 1 != 0;
    let uppercase = (b'A' as libc::wchar_t..=b'Z' as libc::wchar_t).contains(&info.spec);
    let units = if uppercase {
        b" KMGTPEZY"
    } else {
        b" kmgtpezy"
    };
    let divisor = if uppercase { 1000.0 } else { 1024.0 };
    let mut unit = 0;
    let directed = RoundingMode::current() != RoundingMode::Nearest;
    let spec = FormatSpec::new(
        FormatFlags {
            force_sign: info.flags & (1 << 6) != 0,
            space_sign: info.flags & (1 << 4) != 0,
            alt_form: info.flags & (1 << 3) != 0,
            group: info.flags & (1 << 7) != 0,
            ..FormatFlags::default()
        },
        Width::None,
        Precision::Fixed(precision.min(65_535)),
        if extended || directed {
            LengthMod::BigL
        } else {
            LengthMod::None
        },
        b'f',
        None,
    );
    let mut body = Vec::new();
    let _ = take_render_failure();
    let finite;
    if extended {
        let x87 = !binary128 && cfg!(target_arch = "x86_64");
        let mut value = if x87 {
            let mut bytes = [0u8; 10];
            // SAFETY: an x87 argument has at least its ten significant bytes.
            unsafe { std::ptr::copy_nonoverlapping(arg.cast::<u8>(), bytes.as_mut_ptr(), 10) };
            f128::from_bits(frankenlibc_core::float128::x87_to_binary128(&bytes))
        } else {
            // SAFETY: IEEE binary128 arguments occupy sixteen bytes.
            unsafe { std::ptr::read_unaligned(arg.cast::<f128>()) }
        };
        finite = (value.to_bits() >> 112) & 0x7fff != 0x7fff;
        while finite && value >= divisor as f128 && unit + 1 < units.len() {
            value = f128::from_bits(printf_size_divide(value.to_bits(), !uppercase, x87));
            unit += 1;
        }
        spec.render_binary128_arg(value.to_bits(), &mut body);
    } else {
        // SAFETY: the ordinary callback argument is an address of a double.
        let mut value = unsafe { std::ptr::read_unaligned(arg.cast::<f64>()) };
        finite = value.is_finite();
        while finite && value >= divisor && unit + 1 < units.len() {
            value /= divisor;
            unit += 1;
        }
        if directed {
            spec.render_binary128_arg((value as f128).to_bits(), &mut body);
        } else {
            format_float(value, &spec, &mut body);
        }
    }
    let failure = take_render_failure();
    if failure != 0 {
        // SAFETY: propagate the current thread's recorded render error.
        unsafe { set_abi_errno(failure) };
        return -1;
    }
    let wide = info.flags & (1 << 10) != 0;
    let body_len = if wide {
        let Ok(text) = std::str::from_utf8(&body) else {
            // SAFETY: this only updates the calling thread's errno.
            unsafe { set_abi_errno(libc::EILSEQ) };
            return -1;
        };
        text.chars().count()
    } else {
        body.len()
    };
    let len = body_len + if finite { 1 + extra_precision } else { 0 };
    // GNU's special-value path uses precision as a minimum field width.
    let width = (info.width.max(0) as usize).max(if finite { 0 } else { precision });
    let count = width.max(len);
    if count > c_int::MAX as usize {
        // SAFETY: this only updates the calling thread's errno, before writing.
        unsafe { set_abi_errno(libc::EOVERFLOW) };
        return -1;
    }
    let padding = width.saturating_sub(len);
    let left = info.flags & (1 << 5) != 0;
    let zero = finite && info.pad == b'0' as WcharT;
    // Zeroes are always adjacent to the number and precede the suffix, even
    // for left alignment. Space padding goes after the suffix when left.
    let sign_len = usize::from(zero && body.first().is_some_and(|b| b"-+ ".contains(b)));
    // SAFETY: all writes share the caller's live FILE and initialized slices.
    let ok = unsafe {
        (left || zero || printf_size_padding(fp, wide, b' ', padding))
            && printf_size_write(fp, wide, &body[..sign_len])
            && (!zero || left || printf_size_padding(fp, wide, b'0', padding))
            && printf_size_write(fp, wide, &body[sign_len..])
            && (!finite || printf_size_padding(fp, wide, b'0', extra_precision))
            && (!zero || !left || printf_size_padding(fp, wide, b'0', padding))
            && (!finite || printf_size_write(fp, wide, &units[unit..unit + 1]))
            && (!left || zero || printf_size_padding(fp, wide, b' ', padding))
    };
    if ok { count as c_int } else { -1 }
}

// GNU's old-style arginfo callback returns int, not size_t.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn printf_size_info(
    info: *const c_void,
    n: SizeT,
    argtypes: *mut c_int,
) -> c_int {
    if n > 0 && !argtypes.is_null() && !info.is_null() {
        // SAFETY: n promises slot zero is writable; info uses the GNU layout.
        unsafe {
            let info = &*info.cast::<PrintfInfo>();
            *argtypes = PA_DOUBLE
                | if info.flags & 1 != 0 {
                    PA_FLAG_LONG_DOUBLE
                } else {
                    0
                };
        }
    }
    1
}

// nfsservctl: deprecated NFS server control
// nfsservctl: removed in Linux 3.1 — return ENOSYS
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nfsservctl(cmd: c_int, argp: *mut c_void, resp: *mut c_void) -> c_int {
    let _ = (cmd, argp, resp);
    unsafe {
        crate::errno_abi::set_abi_errno(libc::ENOSYS);
    }
    -1
}

// ===========================================================================
// Session 17 (RusticWolf): Missing glibc internal aliases — nocancel
// wrappers, VM/socket/file/tree-search/NaN/resolver/NPTL/gconv/IDNA stubs
// ===========================================================================

// ---------------------------------------------------------------------------
// Nocancel syscall wrappers: bypass pthread cancellation points.
// In FrankenLibC our syscalls have no cancellation semantics, so these
// are simple forwarding aliases.
// ---------------------------------------------------------------------------

/// `__close_nocancel` — close(2) without cancellation point.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __close_nocancel(fd: c_int) -> c_int {
    match raw_syscall::sys_close(fd) {
        Ok(()) => 0,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

/// `__close_nocancel_nostatus` — close without cancellation, ignore return.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __close_nocancel_nostatus(fd: c_int) {
    let _ = raw_syscall::sys_close(fd);
}

/// `__open_nocancel` — open(2) without cancellation point.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __open_nocancel(
    pathname: *const c_char,
    flags: c_int,
    mode: c_uint,
) -> c_int {
    match unsafe { raw_syscall::sys_openat(libc::AT_FDCWD, pathname as *const u8, flags, mode) } {
        Ok(fd) => fd,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

/// `__open64_nocancel` — open64 without cancellation point (same as __open_nocancel on 64-bit).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __open64_nocancel(
    pathname: *const c_char,
    flags: c_int,
    mode: c_uint,
) -> c_int {
    match unsafe { raw_syscall::sys_openat(libc::AT_FDCWD, pathname as *const u8, flags, mode) } {
        Ok(fd) => fd,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

/// `__read_nocancel` — read(2) without cancellation point.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __read_nocancel(fd: c_int, buf: *mut c_void, count: SizeT) -> SSizeT {
    if tracked_output_too_short(buf, count) {
        unsafe { set_abi_errno(libc::EFAULT) };
        return -1;
    }
    match unsafe { raw_syscall::sys_read(fd, buf as *mut u8, count) } {
        Ok(n) => n as SSizeT,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

/// `__write_nocancel` — write(2) without cancellation point.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __write_nocancel(fd: c_int, buf: *const c_void, count: SizeT) -> SSizeT {
    match unsafe { raw_syscall::sys_write(fd, buf as *const u8, count) } {
        Ok(n) => n as SSizeT,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

/// `__pread64_nocancel` — pread64 without cancellation point.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __pread64_nocancel(
    fd: c_int,
    buf: *mut c_void,
    count: SizeT,
    offset: i64,
) -> SSizeT {
    if tracked_output_too_short(buf, count) {
        unsafe { set_abi_errno(libc::EFAULT) };
        return -1;
    }
    match unsafe { raw_syscall::sys_pread64(fd, buf as *mut u8, count, offset) } {
        Ok(n) => n as SSizeT,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

// ---------------------------------------------------------------------------
// Internal VM aliases (__mmap, __mprotect, __munmap, __madvise)
// ---------------------------------------------------------------------------

/// `__mmap` — internal mmap alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mmap(
    addr: *mut c_void,
    length: SizeT,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    offset: i64,
) -> *mut c_void {
    match unsafe { raw_syscall::sys_mmap(addr as *mut u8, length, prot, flags, fd, offset) } {
        Ok(ptr) => ptr as *mut c_void,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            usize::MAX as *mut c_void
        }
    }
}

/// `__mprotect` — internal mprotect alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mprotect(addr: *mut c_void, length: SizeT, prot: c_int) -> c_int {
    match unsafe { raw_syscall::sys_mprotect(addr as *mut u8, length, prot) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

/// `__munmap` — internal munmap alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __munmap(addr: *mut c_void, length: SizeT) -> c_int {
    match unsafe { raw_syscall::sys_munmap(addr as *mut u8, length) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

/// `__madvise` — internal madvise alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __madvise(addr: *mut c_void, length: SizeT, advice: c_int) -> c_int {
    match unsafe { raw_syscall::sys_madvise(addr as *mut u8, length, advice) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

// ---------------------------------------------------------------------------
// Internal socket/network aliases
// ---------------------------------------------------------------------------

/// `__socket` — internal socket alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __socket(domain: c_int, sock_type: c_int, protocol: c_int) -> c_int {
    match raw_syscall::sys_socket(domain, sock_type, protocol) {
        Ok(fd) => fd,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

/// `__recv` — internal recv alias; a cancellation point as `recv` is.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __recv(
    sockfd: c_int,
    buf: *mut c_void,
    len: SizeT,
    flags: c_int,
) -> SSizeT {
    unsafe { crate::socket_abi::recv_cp(sockfd, buf, len, flags) }
}

/// `__sendmmsg` — internal sendmmsg alias; a cancellation point as `sendmmsg` is.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __sendmmsg(
    sockfd: c_int,
    msgvec: *mut c_void,
    vlen: c_uint,
    flags: c_int,
) -> c_int {
    unsafe { crate::unistd_abi::sendmmsg_cp(sockfd, msgvec, vlen, flags) }
}

// ---------------------------------------------------------------------------
// Internal file/resource aliases
// ---------------------------------------------------------------------------

/// `__fstat64` — internal fstat64 alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fstat64(fd: c_int, buf: *mut c_void) -> c_int {
    match unsafe { raw_syscall::sys_fstat(fd, buf as *mut u8) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

/// `__fseeko64` — internal fseeko64 alias routed through native stdio.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __fseeko64(
    stream: *mut c_void,
    offset: i64,
    whence: c_int,
) -> c_int {
    unsafe { crate::stdio_abi::fseeko64(stream, offset, whence) }
}

/// `__ftello64` — internal ftello64 alias routed through native stdio.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __ftello64(stream: *mut c_void) -> i64 {
    unsafe { crate::stdio_abi::ftello64(stream) }
}

/// `__getrlimit` — internal getrlimit alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __getrlimit(resource: c_int, rlim: *mut c_void) -> c_int {
    match unsafe {
        raw_syscall::sys_prlimit64(0, resource as u32, std::ptr::null(), rlim as *mut u8)
    } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

/// `__clock_gettime` — internal clock_gettime alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __clock_gettime(clock_id: c_int, tp: *mut c_void) -> c_int {
    match unsafe { raw_syscall::sys_clock_gettime(clock_id, tp as *mut u8) } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { crate::errno_abi::set_abi_errno(e) };
            -1
        }
    }
}

/// `__mktemp` — internal mktemp alias (native).
///
/// Replaces trailing `XXXXXX` in `template` with random characters.
/// Returns `template` on success, or `template` with first byte set to 0 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __mktemp(template: *mut c_char) -> *mut c_char {
    if template.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return template;
    }
    let len = unsafe { crate::string_abi::strlen(template) };
    if len < 6 {
        unsafe {
            *template = 0;
            crate::errno_abi::set_abi_errno(libc::EINVAL);
        }
        return template;
    }
    // Verify last 6 chars are 'X'
    let suffix_start = len - 6;
    for offset in 0..6 {
        if unsafe { *template.add(suffix_start + offset) } as u8 != b'X' {
            unsafe {
                *template = 0;
                crate::errno_abi::set_abi_errno(libc::EINVAL);
            }
            return template;
        }
    }
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    // Use getrandom for random bytes
    let mut rand_bytes = [0u8; 6];
    let got_random = unsafe { raw_syscall::sys_getrandom(rand_bytes.as_mut_ptr(), 6, 0) };
    if got_random != Ok(6) {
        // Fallback: use clock_gettime for entropy
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let _ = unsafe {
            raw_syscall::sys_clock_gettime(libc::CLOCK_MONOTONIC, &mut ts as *mut _ as *mut u8)
        };
        let mut seed = ts.tv_nsec as u64 ^ ts.tv_sec as u64;
        for b in &mut rand_bytes {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (seed >> 33) as u8;
        }
    }
    for (i, &rb) in rand_bytes.iter().enumerate() {
        let idx = (rb as usize) % CHARS.len();
        unsafe { *template.add(suffix_start + i) = CHARS[idx] as c_char };
    }
    // Check that the file doesn't exist (per mktemp spec)
    let mut statbuf: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        raw_syscall::sys_newfstatat(
            libc::AT_FDCWD,
            template as *const u8,
            &mut statbuf as *mut _ as *mut u8,
            0,
        )
    }
    .is_ok()
    {
        // File exists — set first byte to 0 and return error
        unsafe {
            *template = 0;
            crate::errno_abi::set_abi_errno(libc::EEXIST);
        }
    }
    template
}

/// `__sigtimedwait` — internal sigtimedwait alias; a cancellation point as
/// `sigtimedwait` is.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __sigtimedwait(
    set: *const c_void,
    info: *mut c_void,
    timeout: *const c_void,
) -> c_int {
    unsafe { crate::unistd_abi::sigtimedwait_cp(set, info, timeout.cast()) }
}

// ---------------------------------------------------------------------------
// Internal inet aliases
// ---------------------------------------------------------------------------

/// `__inet_aton_exact` — strict inet_aton (no trailing garbage).
///
/// Native implementation: uses frankenlibc-core's parse_ipv4 which already
/// rejects trailing characters, making it inherently "exact".
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __inet_aton_exact(cp: *const c_char, inp: *mut u32) -> c_int {
    if cp.is_null() || inp.is_null() {
        return 0;
    }
    let Some(src_bytes) = (unsafe { bounded_c_string_bytes(cp, INET_TEXT_SCAN_LIMIT) }) else {
        return 0;
    };
    match frankenlibc_core::inet::parse_ipv4(&src_bytes) {
        Some(octets) => {
            // Write as network-byte-order u32 (same as in_addr.s_addr)
            unsafe { *inp = u32::from_ne_bytes(octets) };
            1
        }
        None => 0,
    }
}

/// `__inet_pton_length` — inet_pton with explicit source length.
///
/// Native implementation: extracts a length-bounded slice from src,
/// then delegates to frankenlibc-core's inet_pton parser.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __inet_pton_length(
    af: c_int,
    src: *const c_char,
    srclen: SizeT,
    dst: *mut c_void,
) -> c_int {
    if src.is_null() || dst.is_null() {
        return -1;
    }
    if srclen > isize::MAX as usize || tracked_region_too_short_addr(src as usize, srclen) {
        return -1;
    }
    let dst_size = match af {
        2 /* AF_INET */ => 4usize,
        10 /* AF_INET6 */ => 16usize,
        _ => return -1,
    };
    if tracked_output_too_short(dst, dst_size) {
        return -1;
    }
    // Build a length-bounded byte slice from the source.
    let src_slice = unsafe { std::slice::from_raw_parts(src as *const u8, srclen) };
    let dst_slice = unsafe { std::slice::from_raw_parts_mut(dst as *mut u8, dst_size) };
    frankenlibc_core::inet::inet_pton(af, src_slice, dst_slice)
}

/// `__inet6_scopeid_pton` — parse IPv6 scope ID string to numeric scope_id.
///
/// Native implementation: parses numeric scope IDs directly, falls back to
/// `__inet6_scopeid_pton` — parse IPv6 scope ID string into `*result`.
///
/// Matches glibc's `GLIBC_PRIVATE` ABI:
/// `int __inet6_scopeid_pton(const struct in6_addr *address, const char *scope, uint32_t *result);`
///
/// For link-local (`fe80::/10`), interface-local multicast (`ff01::/16`, `ff11::/16`),
/// and link-local multicast (`ff02::/16`, `ff12::/16`) addresses, resolves interface names
/// via `if_nametoindex` first. Otherwise (or if interface resolution fails), parses a
/// strict unsigned base-10 `u32` (no leading sign or whitespace). Writes `*result` and
/// returns `0` on success; leaves `*result` untouched, sets `errno = EINVAL`, and returns
/// `-1` on failure.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __inet6_scopeid_pton(
    address: *const c_void,
    scope: *const c_char,
    result: *mut u32,
) -> c_int {
    if address.is_null() || scope.is_null() || result.is_null() {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }

    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };

    // SAFETY: `address` points to a 16-byte `struct in6_addr`.
    let addr = unsafe { *(address as *const [u8; 16]) };
    let is_linklocal = addr[0] == 0xfe && (addr[1] & 0xc0) == 0x80;
    let is_mc_nodelocal_or_linklocal = addr[0] == 0xff && matches!(addr[1] & 0x0f, 0x01 | 0x02);
    if is_linklocal || is_mc_nodelocal_or_linklocal {
        let idx = unsafe { crate::inet_abi::if_nametoindex(scope) };
        if idx != 0 {
            // SAFETY: `result` was checked non-null above; preserve caller errno.
            unsafe {
                *result = idx;
                set_abi_errno(saved_errno);
            }
            return 0;
        }
    }

    // Strict unsigned decimal u32 parse (no leading sign, no whitespace, full consumption).
    let (scope_len, terminated) =
        unsafe { crate::util::scan_c_string(scope, known_remaining(scope as usize)) };
    if !terminated || scope_len == 0 {
        unsafe { set_abi_errno(libc::EINVAL) };
        return -1;
    }
    // SAFETY: `scan_c_string` verified `scope[..scope_len]` is readable and NUL-terminated.
    let bytes = unsafe { std::slice::from_raw_parts(scope.cast::<u8>(), scope_len) };
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            unsafe { set_abi_errno(libc::EINVAL) };
            return -1;
        }
        let digit = u32::from(b - b'0');
        match val.checked_mul(10).and_then(|v| v.checked_add(digit)) {
            Some(next) => val = next,
            None => {
                unsafe { set_abi_errno(libc::EINVAL) };
                return -1;
            }
        }
    }

    // SAFETY: `result` was checked non-null above; restore caller errno so a
    // failed `if_nametoindex` probe does not leak `ENODEV` on numeric success.
    unsafe {
        *result = val;
        set_abi_errno(saved_errno);
    }
    0
}

// ---------------------------------------------------------------------------
// Internal tree-search aliases (__tsearch, __tfind, __tdelete, __twalk, __twalk_r)
// ---------------------------------------------------------------------------
type TreeCompareFn = unsafe extern "C-unwind" fn(*const c_void, *const c_void) -> c_int;

/// `__tsearch` — internal tsearch alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __tsearch(
    key: *const c_void,
    rootp: *mut *mut c_void,
    compar: TreeCompareFn,
) -> *mut c_void {
    unsafe { crate::search_abi::tsearch(key, rootp, compar) }
}

/// `__tfind` — internal tfind alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __tfind(
    key: *const c_void,
    rootp: *const *mut c_void,
    compar: TreeCompareFn,
) -> *mut c_void {
    unsafe { crate::search_abi::tfind(key, rootp, compar) }
}

/// `__tdelete` — internal tdelete alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __tdelete(
    key: *const c_void,
    rootp: *mut *mut c_void,
    compar: TreeCompareFn,
) -> *mut c_void {
    unsafe { crate::search_abi::tdelete(key, rootp, compar) }
}

/// `__twalk` — internal twalk alias.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __twalk(
    root: *const c_void,
    action: unsafe extern "C-unwind" fn(*const c_void, crate::search_abi::Visit, c_int),
) {
    unsafe { crate::search_abi::twalk(root, action) }
}

/// `__twalk_r` — reentrant tree walk with closure data (native).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __twalk_r(
    root: *const c_void,
    action: unsafe extern "C-unwind" fn(*const c_void, c_int, c_int, *mut c_void),
    closure: *mut c_void,
) {
    unsafe { crate::search_abi::twalk_r(root, action, closure) }
}

// ---------------------------------------------------------------------------
// NaN parsing internals (__strtod_nan, __strtof_nan, __strtold_nan, __strtof128_nan)
// ---------------------------------------------------------------------------

/// Shared glibc-exact `__strtoX_nan(const char *str, char **endptr, char stop)`
/// parser (`stdlib/strtod_nan_main.c`): scans ASCII `[A-Za-z0-9_]*`, writes
/// `*endptr` to the stopping byte, and if that byte equals `stop`, parses the
/// entire scanned token as an unsigned base-0 integer (`0x`/`0X` hex, leading
/// `0` octal, else decimal) saturating to `u64::MAX` on overflow.
#[inline]
unsafe fn parse_strto_nan_payload(
    str_ptr: *const c_char,
    endptr: *mut *mut c_char,
    stop: c_char,
) -> u64 {
    if str_ptr.is_null() {
        return 0;
    }
    let max_len = known_remaining(str_ptr as usize).unwrap_or(usize::MAX);
    let mut len = 0usize;
    loop {
        if len >= max_len {
            if !endptr.is_null() {
                // SAFETY: caller supplied writable `char **endptr`.
                unsafe { *endptr = str_ptr.add(len) as *mut c_char };
            }
            return 0;
        }
        // SAFETY: `len < max_len` (within tracked allocation bounds if known);
        // loop stops at NUL, non-n-char, or allocation bound.
        let b = unsafe { *str_ptr.add(len) as u8 };
        if b.is_ascii_alphanumeric() || b == b'_' {
            len += 1;
        } else {
            if !endptr.is_null() {
                // SAFETY: caller supplied writable `char **endptr`.
                unsafe { *endptr = str_ptr.add(len) as *mut c_char };
            }
            if b != (stop as u8) || len == 0 {
                return 0;
            }
            break;
        }
    }
    // SAFETY: `str_ptr[..len]` was just verified readable non-NUL ASCII bytes.
    let seq = unsafe { std::slice::from_raw_parts(str_ptr.cast::<u8>(), len) };
    let (radix, start): (u64, usize) =
        if seq.len() >= 2 && seq[0] == b'0' && (seq[1] | 0x20) == b'x' {
            if seq.len() == 2 {
                // Bare "0x" has no hex digits after prefix -> strtoull stops at 'x', not stop.
                return 0;
            }
            (16, 2)
        } else if seq[0] == b'0' {
            (8, 1)
        } else {
            (10, 0)
        };
    let mut acc: u64 = 0;
    let mut overflow = false;
    for &ch in &seq[start..] {
        let d = match ch {
            b'0'..=b'9' => (ch - b'0') as u64,
            b'a'..=b'f' => (ch - b'a' + 10) as u64,
            b'A'..=b'F' => (ch - b'A' + 10) as u64,
            _ => return 0,
        };
        if d >= radix {
            return 0;
        }
        match acc.checked_mul(radix).and_then(|v| v.checked_add(d)) {
            Some(v) => acc = v,
            None => overflow = true,
        }
    }
    if overflow { u64::MAX } else { acc }
}

/// `__strtod_nan` — parse NaN payload for `double` (`GLIBC_PRIVATE`).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __strtod_nan(
    tagb: *const c_char,
    endptr: *mut *mut c_char,
    stop: c_char,
) -> f64 {
    let payload = unsafe { parse_strto_nan_payload(tagb, endptr, stop) };
    frankenlibc_core::stdlib::conversion::nan_f64(payload, false)
}

/// `__strtof_nan` — parse NaN payload for `float` (`GLIBC_PRIVATE`).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __strtof_nan(
    tagb: *const c_char,
    endptr: *mut *mut c_char,
    stop: c_char,
) -> f32 {
    let payload = unsafe { parse_strto_nan_payload(tagb, endptr, stop) };
    f32::from_bits(0x7fc0_0000u32 | ((payload as u32) & 0x003f_ffff))
}

#[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
unsafe extern "C" fn strtold_nan_x87_helper(
    tagb: *const c_char,
    endptr: *mut *mut c_char,
    stop: c_char,
    out: *mut u8,
) {
    let payload = unsafe { parse_strto_nan_payload(tagb, endptr, stop) };
    let sig: u64 = 0xc000_0000_0000_0000u64 | (payload & 0x3fff_ffff_ffff_ffff);
    let mut bytes = [0u8; 10];
    bytes[..8].copy_from_slice(&sig.to_le_bytes());
    bytes[8..].copy_from_slice(&0x7fffu16.to_le_bytes());
    // SAFETY: `out` points to the 16-byte stack slot allocated by `__strtold_nan`.
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, 10) };
}

/// `__strtold_nan` — parse NaN payload for x87 80-bit `long double` on x86_64 (`ST(0)`).
#[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
#[unsafe(no_mangle)]
#[unsafe(naked)]
pub unsafe extern "C" fn __strtold_nan(
    _tagb: *const c_char,
    _endptr: *mut *mut c_char,
    _stop: c_char,
) -> f64 {
    std::arch::naked_asm!(
        "sub rsp, 24",
        "mov rcx, rsp",
        "call {h}",
        "fld tbyte ptr [rsp]",
        "add rsp, 24",
        "ret",
        h = sym strtold_nan_x87_helper,
    );
}

/// Debug/test-safe `x86_64` definition matching `x87_math_entry` gating so direct
/// Rust callers in debug/test builds do not corrupt `xmm0` or leak x87 `ST(0)`.
#[cfg(all(target_arch = "x86_64", any(debug_assertions, test)))]
pub unsafe extern "C" fn __strtold_nan(
    tagb: *const c_char,
    endptr: *mut *mut c_char,
    stop: c_char,
) -> f64 {
    let payload = unsafe { parse_strto_nan_payload(tagb, endptr, stop) };
    frankenlibc_core::stdlib::conversion::nan_f64(payload, false)
}

/// `__strtold_nan` — parse NaN payload for binary128 `long double` on non-x86_64 (e.g. aarch64).
#[cfg(not(target_arch = "x86_64"))]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __strtold_nan(
    tagb: *const c_char,
    endptr: *mut *mut c_char,
    stop: c_char,
) -> f128 {
    let payload = unsafe { parse_strto_nan_payload(tagb, endptr, stop) };
    f128::from_bits(0x7fff_8000_0000_0000_0000_0000_0000_0000u128 | (payload as u128))
}

/// `__strtof128_nan` — parse NaN payload for `_Float128` (`XMM0` binary128).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __strtof128_nan(
    tagb: *const c_char,
    endptr: *mut *mut c_char,
    stop: c_char,
) -> f128 {
    let payload = unsafe { parse_strto_nan_payload(tagb, endptr, stop) };
    f128::from_bits(0x7fff_8000_0000_0000_0000_0000_0000_0000u128 | (payload as u128))
}

// ---------------------------------------------------------------------------
// NPTL internals (thread debugging interface)
// ---------------------------------------------------------------------------

/// `__nptl_version` — NPTL version string (5 bytes matching glibc 2.43).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static __nptl_version: [u8; 5] = *b"2.43\0";

/// `__nptl_nthreads` — number of active threads.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __nptl_nthreads: c_int = 1;

/// `__nptl_last_event` — pointer to last thread event.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __nptl_last_event: *mut c_void = std::ptr::null_mut();

/// `__nptl_threads_events` — thread event mask.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __nptl_threads_events: c_ulong = 0;

/// `__nptl_rtld_global` — pointer to rtld_global (for thread debugging).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __nptl_rtld_global: *mut c_void = std::ptr::null_mut();

/// `__nptl_create_event` — thread creation event hook (GDB sets breakpoint here).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nptl_create_event() {}

/// `__nptl_death_event` — thread death event hook (GDB sets breakpoint here).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __nptl_death_event() {}

/// Size in bytes of glibc's `__pthread_keys[PTHREAD_KEYS_MAX]` table:
/// 1024 entries of `struct pthread_key_struct { uintptr_t seq; void (*destr)(void *); }`
/// (16,384 bytes on LP64, matching `/lib/x86_64-linux-gnu/libc.so.6` `OBJECT` size).
pub(crate) const GLIBC_PTHREAD_KEYS_USIZES: usize = 1024 * 2;

/// `__pthread_keys` — internal pthread key table (data symbol, not function).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __pthread_keys: [usize; GLIBC_PTHREAD_KEYS_USIZES] =
    [0usize; GLIBC_PTHREAD_KEYS_USIZES];

// ---------------------------------------------------------------------------
// Low-level locking primitives (futex-based)
// ---------------------------------------------------------------------------

/// `__lll_lock_wait_private` — glibc 3-state futex slow path (`0` = unlocked,
/// `1` = locked uncontended, `2` = locked with waiters).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __lll_lock_wait_private(futex: *mut c_int) {
    if futex.is_null()
        || !(futex as usize).is_multiple_of(core::mem::align_of::<std::sync::atomic::AtomicI32>())
    {
        return;
    }
    let atom = unsafe { &*(futex as *const std::sync::atomic::AtomicI32) };
    if atom.load(std::sync::atomic::Ordering::Relaxed) == 2
        && let Err(err) = unsafe {
            raw_syscall::sys_futex(
                futex as *const u32,
                libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
                2,
                0,
                0,
                0,
            )
        }
        && err != libc::EAGAIN
        && err != libc::EINTR
    {
        return;
    }
    while atom.swap(2, std::sync::atomic::Ordering::Acquire) != 0 {
        if let Err(err) = unsafe {
            raw_syscall::sys_futex(
                futex as *const u32,
                libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
                2,
                0,
                0,
                0,
            )
        } && err != libc::EAGAIN
            && err != libc::EINTR
        {
            return;
        }
    }
}

/// `__lll_lock_wake_private` — futex wake for private lock.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __lll_lock_wake_private(futex: *mut c_int) {
    if futex.is_null() {
        return;
    }
    let _ = unsafe {
        raw_syscall::sys_futex(
            futex as *const u32,
            libc::FUTEX_WAKE | libc::FUTEX_PRIVATE_FLAG,
            1,
            0,
            0,
            0,
        )
    };
}

// ---------------------------------------------------------------------------
// gconv (iconv internals) — GLIBC_PRIVATE
// ---------------------------------------------------------------------------

/// glibc's `struct gconv_spec` (glibc >= 2.32): what `__gconv_create_spec`
/// parses out of the `iconv_open`-style names. iconv(1) sets `ignore` itself
/// for `-c` before calling `__gconv_open`.
#[repr(C)]
struct GconvSpec {
    fromcode: *mut c_char,
    tocode: *mut c_char,
    translit: bool,
    ignore: bool,
}

/// Charset part of an iconv name (up to the first `//`; single slashes are
/// part of names like `ISO-10646/UCS4`), NUL-terminated, malloc'd (freed by
/// `__gconv_destroy_spec`).
unsafe fn gconv_spec_name(code: *const c_char) -> *mut c_char {
    let bytes = unsafe { std::ffi::CStr::from_ptr(code) }.to_bytes();
    let name = &bytes[..bytes
        .windows(2)
        .position(|w| w == b"//")
        .unwrap_or(bytes.len())];
    let p = unsafe { super::malloc_abi::malloc(name.len() + 1) }.cast::<c_char>();
    if !p.is_null() {
        unsafe {
            std::ptr::copy_nonoverlapping(name.as_ptr().cast::<c_char>(), p, name.len());
            *p.add(name.len()) = 0;
        }
    }
    p
}

/// `__gconv_create_spec(spec, fromcode, tocode)` — parse iconv names and
/// their `//TRANSLIT`/`//IGNORE` suffixes (from `tocode`, as glibc does)
/// into `spec`. Returns `spec`, or null on allocation failure. GLIBC_PRIVATE.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gconv_create_spec(
    spec: *mut c_void,
    fromcode: *const c_char,
    tocode: *const c_char,
) -> *mut c_void {
    if spec.is_null() || fromcode.is_null() || tocode.is_null() {
        return std::ptr::null_mut();
    }
    let to_bytes = unsafe { std::ffi::CStr::from_ptr(tocode) }.to_bytes();
    let mut translit = false;
    let mut ignore = false;
    if let Some(slash) = to_bytes.windows(2).position(|w| w == b"//") {
        for token in to_bytes[slash..].split(|&b| b == b'/' || b == b',') {
            translit |= token.eq_ignore_ascii_case(b"TRANSLIT");
            ignore |= token.eq_ignore_ascii_case(b"IGNORE");
        }
    }
    let from = unsafe { gconv_spec_name(fromcode) };
    let to = unsafe { gconv_spec_name(tocode) };
    if from.is_null() || to.is_null() {
        unsafe {
            super::malloc_abi::free(from.cast());
            super::malloc_abi::free(to.cast());
        }
        return std::ptr::null_mut();
    }
    unsafe {
        spec.cast::<GconvSpec>().write(GconvSpec {
            fromcode: from,
            tocode: to,
            translit,
            ignore,
        })
    };
    spec
}

/// `__gconv_destroy_spec` — free the names `__gconv_create_spec` allocated.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gconv_destroy_spec(spec: *mut c_void) {
    let Some(spec) = (unsafe { spec.cast::<GconvSpec>().as_mut() }) else {
        return;
    };
    unsafe {
        super::malloc_abi::free(spec.fromcode.cast());
        super::malloc_abi::free(spec.tocode.cast());
    }
    spec.fromcode = std::ptr::null_mut();
    spec.tocode = std::ptr::null_mut();
}

/// `__gconv_open(spec, &handle, flags)` — open a conversion for a parsed
/// spec. The handle is an fl `iconv_t`, so the program's later `iconv()` and
/// `iconv_close()` calls (which bind to fl) operate on it. GLIBC_PRIVATE.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gconv_open(
    spec: *mut c_void,
    handle: *mut *mut c_void,
    _flags: c_int,
) -> c_int {
    let Some(spec) = (unsafe { spec.cast::<GconvSpec>().as_ref() }) else {
        return GCONV_NOCONV;
    };
    if handle.is_null() || spec.fromcode.is_null() || spec.tocode.is_null() {
        return GCONV_NOCONV;
    }
    let mut to = unsafe { std::ffi::CStr::from_ptr(spec.tocode) }
        .to_bytes()
        .to_vec();
    to.extend_from_slice(b"//");
    if spec.translit {
        to.extend_from_slice(b"TRANSLIT,");
    }
    if spec.ignore {
        to.extend_from_slice(b"IGNORE");
    }
    to.push(0);
    let descriptor = unsafe { super::iconv_abi::iconv_open(to.as_ptr().cast(), spec.fromcode) };
    if descriptor as usize == ICONV_ERROR_VALUE {
        unsafe { *handle = std::ptr::null_mut() };
        return GCONV_NOCONV;
    }
    unsafe { *handle = descriptor };
    GCONV_OK
}

/// `__gconv_get_alias_db` — get alias database. GLIBC_PRIVATE.
///
/// Returns null: fl keeps no glibc alias tree. iconv(1) only walks it when
/// there is no gconv module cache (see `__gconv_get_cache`).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gconv_get_alias_db() -> *mut c_void {
    std::ptr::null_mut()
}

/// The system gconv module cache, mapped read-only, or null.
static GCONV_CACHE: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

/// `__gconv_get_cache` — the loaded gconv module cache. GLIBC_PRIVATE.
///
/// Like glibc: the system `gconv-modules.cache` mapped read-only (never
/// when `GCONV_PATH` is set), validated by its magic number, else null.
/// iconv(1) reads the charset names for `iconv -l` straight from it.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gconv_get_cache() -> *mut c_void {
    *GCONV_CACHE.get_or_init(|| {
        if !unsafe { super::stdlib_abi::native_getenv(b"GCONV_PATH") }.is_null() {
            return 0;
        }
        const GCONVCACHE_MAGIC: u32 = 0x2001_0324;
        let Ok(bytes) = std::fs::read("/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache")
            .or_else(|_| std::fs::read("/usr/lib64/gconv/gconv-modules.cache"))
            .or_else(|_| std::fs::read("/usr/lib/gconv/gconv-modules.cache"))
        else {
            return 0;
        };
        if bytes.len() < 12
            || u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) != GCONVCACHE_MAGIC
        {
            return 0;
        }
        // Process-lifetime, read-only after this point.
        Box::leak(bytes.into_boxed_slice()).as_ptr() as usize
    }) as *mut c_void
}

/// `__gconv_get_modules_db` — get modules database. GLIBC_PRIVATE.
///
/// Native safe-default: return null.  FrankenLibC does not maintain a gconv
/// modules database; encoding modules are not dynamically loaded.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gconv_get_modules_db() -> *mut c_void {
    std::ptr::null_mut()
}

/// `__gconv` — perform gconv character conversion step. GLIBC_PRIVATE.
///
/// Exact glibc 6-argument ABI:
/// `int __gconv(__gconv_t cd, const unsigned char **inbuf, const unsigned char *inbufend,
///              unsigned char **outbuf, unsigned char *outbufend, size_t *irreversible)`.
///
/// When `cd` is an owned conversion handle created by `__gconv_open` /
/// `iconv_open`, dispatches directly into FrankenLibC's native `iconv` engine
/// and maps outcomes to glibc `__GCONV_*` status codes. Unrecognized/null
/// handles fail closed with `GCONV_NOCONV` and `*irreversible = 0`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gconv(
    cd: *mut c_void,
    inbuf: *mut *const c_void,
    inbufend: *const c_void,
    outbuf: *mut *mut c_void,
    outbufend: *mut c_void,
    irreversible: *mut SizeT,
) -> c_int {
    const GCONV_FULL_OUTPUT: c_int = 5;
    const GCONV_ILLEGAL_INPUT: c_int = 6;
    const GCONV_INCOMPLETE_INPUT: c_int = 7;

    if !irreversible.is_null() {
        // SAFETY: caller-provided 6th-register pointer, initialize irreversible count to zero.
        unsafe { *irreversible = 0 };
    }
    if !super::iconv_abi::is_owned_handle(cd) {
        return GCONV_NOCONV;
    }

    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let mut in_ptr: *mut c_char = std::ptr::null_mut();
    let mut in_left: usize = 0;
    let has_in = !inbuf.is_null() && !unsafe { *inbuf }.is_null();
    if has_in {
        let start = unsafe { *inbuf } as usize;
        let end = inbufend as usize;
        if end < start {
            return GCONV_ILLEGAL_INPUT;
        }
        in_ptr = start as *mut c_char;
        in_left = end - start;
    }

    let mut out_ptr: *mut c_char = std::ptr::null_mut();
    let mut out_left: usize = 0;
    let has_out = !outbuf.is_null() && !unsafe { *outbuf }.is_null();
    if has_out {
        let start = unsafe { *outbuf } as usize;
        let end = outbufend as usize;
        if end < start {
            return GCONV_FULL_OUTPUT;
        }
        out_ptr = start as *mut c_char;
        out_left = end - start;
    }

    let inbuf_arg = if has_in {
        &mut in_ptr as *mut *mut c_char
    } else {
        std::ptr::null_mut()
    };
    let inleft_arg = if has_in {
        &mut in_left as *mut usize
    } else {
        std::ptr::null_mut()
    };
    let outbuf_arg = if has_out {
        &mut out_ptr as *mut *mut c_char
    } else {
        std::ptr::null_mut()
    };
    let outleft_arg = if has_out {
        &mut out_left as *mut usize
    } else {
        std::ptr::null_mut()
    };

    unsafe { set_abi_errno(0) };
    let rc = unsafe { super::iconv_abi::iconv(cd, inbuf_arg, inleft_arg, outbuf_arg, outleft_arg) };
    let conv_err = unsafe { *crate::errno_abi::__errno_location() };
    unsafe { set_abi_errno(saved_errno) };

    if has_in {
        unsafe { *inbuf = in_ptr.cast::<c_void>() };
    }
    if has_out {
        unsafe { *outbuf = out_ptr.cast::<c_void>() };
    }
    if rc != ICONV_ERROR_VALUE {
        if !irreversible.is_null() {
            unsafe { *irreversible = rc };
        }
        // glibc `__gconv()` translates internal `__GCONV_EMPTY_INPUT` to `__GCONV_OK`.
        return GCONV_OK;
    }
    match conv_err {
        libc::E2BIG => GCONV_FULL_OUTPUT,
        libc::EILSEQ => GCONV_ILLEGAL_INPUT,
        libc::EINVAL => GCONV_INCOMPLETE_INPUT,
        _ => GCONV_NOCONV,
    }
}

/// `__gconv_close` — close a gconv conversion descriptor. GLIBC_PRIVATE.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gconv_close(handle: *mut c_void) -> c_int {
    if handle.is_null() || handle as usize == ICONV_ERROR_VALUE {
        return GCONV_NOCONV;
    }
    if unsafe { super::iconv_abi::iconv_close(handle) } == 0 {
        GCONV_OK
    } else {
        GCONV_NOCONV
    }
}

/// `__gconv_transliterate` — transliterate an unrepresentable character for a
/// glibc `struct __gconv_step` module chain. GLIBC_PRIVATE.
///
/// Exact glibc 7-argument ABI:
/// `int __gconv_transliterate(struct __gconv_step *step,
///                            struct __gconv_step_data *step_data,
///                            const unsigned char *inbufstart,
///                            const unsigned char **inbufp,
///                            const unsigned char *inbufend,
///                            unsigned char **outbufstart,
///                            size_t *irreversible)`.
///
/// FrankenLibC performs `//TRANSLIT` conversion natively inside `iconv` /
/// `__gconv` rather than loading foreign glibc gconv module step structs, so
/// calls to this private module hook fail closed with `GCONV_NOCONV`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gconv_transliterate(
    _step: *mut c_void,
    _step_data: *mut c_void,
    _inbufstart: *const c_void,
    _inbufp: *mut *const c_void,
    _inbufend: *const c_void,
    _outbufstart: *mut *mut c_void,
    _irreversible: *mut SizeT,
) -> c_int {
    GCONV_NOCONV
}

// ---------------------------------------------------------------------------
// Resolver context internals — GLIBC_PRIVATE
// ---------------------------------------------------------------------------

const NATIVE_RESOLV_CTX_MAGIC: u64 = 0x464c_5245_5356_4354;

#[repr(C)]
struct NativeResolvContext {
    resp: *mut c_void,
    conf: *mut c_void,
    __refcount: SizeT,
    __from_res: u8,
    __pad: [u8; 7],
    __next: *mut NativeResolvContext,
    __magic: u64,
}

#[inline]
fn use_owned_resolv_context_tls() -> bool {
    #[cfg(feature = "owned-tls-cache")]
    {
        true
    }
    #[cfg(not(feature = "owned-tls-cache"))]
    {
        // Native admission cannot move another hosted thread's live context
        // stack. Keep hosted heads in their original compiler TLS and route
        // only native owners, including their final exit tail, to owned slots.
        crate::owned_tls_cache::uses_owned_tls()
    }
}

/// Extract `(statp, use_global_res)` from a `struct resolv_context *` (or `NULL`).
///
/// Validates `ctx` against the current thread's `RESOLV_CONTEXT_HEAD` chain first
/// (and our 64-bit `NATIVE_RESOLV_CTX_MAGIC` for tracked heap contexts) so an
/// arbitrary heap buffer or `struct __res_state *` is never confused for a
/// `NativeResolvContext`, and reads `__from_res` as `u8` (never invalid `bool`).
pub(crate) unsafe fn extract_resolv_context_statp(ctx: *mut c_void) -> Option<(*mut c_void, bool)> {
    if ctx.is_null() {
        return Some((unsafe { __res_state() }, true));
    }
    if !(ctx as usize).is_multiple_of(core::mem::align_of::<*mut c_void>()) {
        return None;
    }
    let found_in_thread_chain = with_resolv_context_head(|head| {
        let target = ctx.cast::<NativeResolvContext>();
        let mut current = *head as *mut NativeResolvContext;
        while !current.is_null() {
            if current == target {
                // SAFETY: `current` is a live `NativeResolvContext` owned by this thread's stack.
                let resp = unsafe { (*current).resp };
                let from_res = unsafe { (*current).__from_res != 0 };
                return Some((resp, from_res));
            }
            // SAFETY: `current` is a live node in this thread's stack.
            current = unsafe { (*current).__next };
        }
        None
    });
    if let Some((resp, from_res)) = found_in_thread_chain {
        if resp.is_null() {
            return None;
        }
        let is_global = from_res && resp == unsafe { __res_state() };
        return Some((resp, is_global));
    }
    if let Some(rem) = crate::malloc_abi::known_remaining(ctx as usize) {
        if rem < core::mem::size_of::<NativeResolvContext>() {
            return None;
        }
        let target = ctx.cast::<NativeResolvContext>();
        // SAFETY: `ctx` is pointer-aligned and tracked with `>= size_of::<NativeResolvContext>()`.
        let magic = unsafe { (*target).__magic };
        if magic != NATIVE_RESOLV_CTX_MAGIC {
            return None;
        }
        let resp = unsafe { (*target).resp };
        let from_res = unsafe { (*target).__from_res != 0 };
        if resp.is_null() {
            return None;
        }
        let is_global = from_res && resp == unsafe { __res_state() };
        return Some((resp, is_global));
    }
    // Foreign / untracked `resolv_context`: offset 0 is `struct __res_state *resp`.
    let resp = unsafe { *ctx.cast::<*mut c_void>() };
    if resp.is_null() {
        return None;
    }
    let is_global = resp == unsafe { __res_state() };
    Some((resp, is_global))
}

static RESOLV_CONTEXT_HEAD_OWNED_TLS: crate::owned_tls_cache::OwnedTlsCache<usize> =
    crate::owned_tls_cache::OwnedTlsCache::new(zero_usize);

#[cfg(not(feature = "owned-tls-cache"))]
std::thread_local! {
    static RESOLV_CONTEXT_HEAD: std::cell::Cell<*mut NativeResolvContext> =
        const { std::cell::Cell::new(std::ptr::null_mut()) };
}

#[inline]
fn with_resolv_context_head<R>(callback: impl FnOnce(&mut usize) -> R) -> R {
    #[cfg(not(feature = "owned-tls-cache"))]
    if !use_owned_resolv_context_tls() {
        return RESOLV_CONTEXT_HEAD.with(|head| {
            let mut value = head.get() as usize;
            let result = callback(&mut value);
            head.set(value as *mut NativeResolvContext);
            result
        });
    }
    RESOLV_CONTEXT_HEAD_OWNED_TLS.with(callback)
}

#[cfg(not(test))]
pub(crate) fn reclaim_native_thread_resolv_context(tid: i32) {
    if use_owned_resolv_context_tls() {
        RESOLV_CONTEXT_HEAD_OWNED_TLS.release_tid(tid);
    }
}

#[cfg(not(test))]
pub(crate) fn lock_resolv_context_tls_for_fork()
-> Option<crate::owned_tls_cache::OwnedTlsForkGuard<usize>> {
    use_owned_resolv_context_tls().then(|| RESOLV_CONTEXT_HEAD_OWNED_TLS.lock_for_fork())
}

unsafe fn alloc_native_resolv_context(
    resp: *mut c_void,
    from_res: bool,
    next: *mut NativeResolvContext,
) -> *mut NativeResolvContext {
    let raw = unsafe { crate::malloc_abi::raw_alloc(std::mem::size_of::<NativeResolvContext>()) }
        .cast::<NativeResolvContext>();
    if raw.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::ENOMEM) };
        return std::ptr::null_mut();
    }

    unsafe {
        raw.write(NativeResolvContext {
            resp,
            conf: std::ptr::null_mut(),
            __refcount: 1,
            __from_res: u8::from(from_res),
            __pad: [0; 7],
            __next: next,
            __magic: NATIVE_RESOLV_CTX_MAGIC,
        });
    }
    raw
}

/// `__resolv_context_get` — get resolver context.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __resolv_context_get() -> *mut c_void {
    with_resolv_context_head(|head| {
        let current = *head as *mut NativeResolvContext;
        if !current.is_null() && unsafe { (*current).__from_res != 0 } {
            unsafe {
                (*current).__refcount += 1;
            }
            return current.cast::<c_void>();
        }

        let resp = unsafe { __res_state() };
        let ctx = unsafe { alloc_native_resolv_context(resp, true, current) };
        if !ctx.is_null() {
            *head = ctx as usize;
        }
        ctx.cast::<c_void>()
    })
}

/// `__resolv_context_get_override` — get resolver context with override.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __resolv_context_get_override(statp: *mut c_void) -> *mut c_void {
    if statp.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return std::ptr::null_mut();
    }

    with_resolv_context_head(|head| {
        let ctx =
            unsafe { alloc_native_resolv_context(statp, false, *head as *mut NativeResolvContext) };
        if !ctx.is_null() {
            *head = ctx as usize;
        }
        ctx.cast::<c_void>()
    })
}

/// `__resolv_context_get_preinit` — get resolver pre-init context.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __resolv_context_get_preinit() -> *mut c_void {
    unsafe { __resolv_context_get() }
}

/// `__resolv_context_put` — release resolver context.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __resolv_context_put(ctx: *mut c_void) {
    if ctx.is_null() {
        return;
    }

    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let saved_h_errno = unsafe { *crate::resolv_abi::__h_errno_location() };
    let target = ctx.cast::<NativeResolvContext>();

    with_resolv_context_head(|head| {
        let mut prev = std::ptr::null_mut::<NativeResolvContext>();
        let mut current = *head as *mut NativeResolvContext;
        while !current.is_null() {
            if current == target {
                let should_free = unsafe {
                    if (*current).__from_res != 0 && (*current).__refcount > 1 {
                        (*current).__refcount -= 1;
                        false
                    } else {
                        true
                    }
                };

                if should_free {
                    let next = unsafe { (*current).__next };
                    if prev.is_null() {
                        *head = next as usize;
                    } else {
                        unsafe {
                            (*prev).__next = next;
                        }
                    }
                    unsafe { crate::malloc_abi::raw_free(current.cast()) };
                }
                break;
            }

            prev = current;
            current = unsafe { (*current).__next };
        }
    });

    unsafe {
        crate::errno_abi::set_abi_errno(saved_errno);
        *crate::resolv_abi::__h_errno_location() = saved_h_errno;
    }
}

/// `__resolv_context_freeres` — free resolver context resources. GLIBC_PRIVATE.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __resolv_context_freeres() {
    let saved_errno = unsafe { *crate::errno_abi::__errno_location() };
    let saved_h_errno = unsafe { *crate::resolv_abi::__h_errno_location() };

    with_resolv_context_head(|head| {
        let mut current = std::mem::replace(head, 0) as *mut NativeResolvContext;
        while !current.is_null() {
            let next = unsafe { (*current).__next };
            unsafe { crate::malloc_abi::raw_free(current.cast()) };
            current = next;
        }
    });

    unsafe {
        crate::errno_abi::set_abi_errno(saved_errno);
        *crate::resolv_abi::__h_errno_location() = saved_h_errno;
    }
}

/// `__resp` — pointer to per-thread resolver state.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[thread_local]
pub static mut __resp: *mut c_void = std::ptr::null_mut();

// ---------------------------------------------------------------------------
// IDNA internals — GLIBC_PRIVATE (native Punycode/IDNA implementation)
// ---------------------------------------------------------------------------

use frankenlibc_core::idna::punycode::decode as punycode_decode;

/// `__idna_to_dns_encoding` — encode hostname to DNS-safe ASCII (native).
///
/// Decode the active LC_CTYPE, apply native UTS #46/IDNA2008 processing, and
/// return the ASCII DNS form. Pure ASCII input is copied unchanged. The result
/// is malloc'd and must be freed by the caller through the matching allocator.
///
/// Returns 0 on success, EAI_IDN_ENCODE for conversion errors, EAI_MEMORY for
/// allocation failure, or EAI_FAIL for invalid pointers.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __idna_to_dns_encoding(
    name: *const c_char,
    result: *mut *mut c_char,
) -> c_int {
    if name.is_null() || result.is_null() {
        return libc::EAI_FAIL;
    }

    let name_bytes = match unsafe { dns_c_string_bytes(name) } {
        Some(bytes) => bytes,
        None => return libc::EAI_FAIL,
    };
    let output = match crate::resolv_abi::idn_name_to_dns(&name_bytes) {
        Ok(output) => output,
        Err(error) => return error,
    };

    // glibc IDNA contract: caller frees `*result` via free. Route through the
    // FrankenLibC allocator entrypoint so replacement mode has no direct host
    // call-through while keeping the public alloc/free pair matched.
    let buf = unsafe { crate::malloc_abi::malloc(output.len() + 1) } as *mut u8;
    if buf.is_null() {
        return libc::EAI_MEMORY;
    }
    // SAFETY: malloc reserved the complete output plus its terminating byte;
    // the source slice is separate and the caller supplied a valid result slot.
    unsafe { std::ptr::copy_nonoverlapping(output.as_ptr(), buf, output.len()) };
    unsafe { *buf.add(output.len()) = 0 };
    unsafe { *result = buf as *mut c_char };
    0
}

/// `__idna_from_dns_encoding` — decode hostname from DNS ASCII (native).
///
/// Converts an ACE-encoded hostname back to its Unicode representation.
/// Each `xn--` prefixed label is decoded from Punycode. The result is
/// malloc'd and must be freed by the caller.
///
/// Returns 0 on success, EAI_FAIL on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __idna_from_dns_encoding(
    name: *const c_char,
    result: *mut *mut c_char,
) -> c_int {
    if name.is_null() || result.is_null() {
        return libc::EAI_FAIL;
    }

    let name_bytes = match unsafe { dns_c_string_bytes(name) } {
        Some(bytes) => bytes,
        None => return libc::EAI_FAIL,
    };
    let name_str = match std::str::from_utf8(&name_bytes) {
        Ok(s) => s,
        Err(_) => return libc::EAI_FAIL,
    };

    if name_str.is_empty() {
        return libc::EAI_FAIL;
    }

    let mut decoded_parts: Vec<String> = Vec::new();
    for label in name_str.split('.') {
        if label.is_empty() {
            decoded_parts.push(String::new());
            continue;
        }

        // Check for ACE prefix (case-insensitive).
        let lower = label.to_ascii_lowercase();
        if let Some(puny) = lower.strip_prefix("xn--") {
            match punycode_decode(puny.as_bytes()) {
                Some(codepoints) => {
                    let mut s = String::new();
                    for cp in codepoints {
                        match char::from_u32(cp) {
                            Some(c) => s.push(c),
                            None => return libc::EAI_FAIL,
                        }
                    }
                    decoded_parts.push(s);
                }
                None => return libc::EAI_FAIL,
            }
        } else {
            decoded_parts.push(label.to_string());
        }
    }

    // Join with dots and encode as UTF-8.
    let output = decoded_parts.join(".");
    let output_bytes = output.as_bytes();
    let alloc_len = output_bytes.len() + 1; // +1 for NUL.

    // Same caller-frees contract as __idna_to_dns_encoding.
    let buf = unsafe { crate::malloc_abi::malloc(alloc_len) } as *mut u8;
    if buf.is_null() {
        return libc::EAI_FAIL;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(output_bytes.as_ptr(), buf, output_bytes.len());
        *buf.add(output_bytes.len()) = 0; // NUL terminator.
        *result = buf as *mut c_char;
    }
    0
}

// ---------------------------------------------------------------------------
// ns_name DNS name handling — native RFC 1035 implementation
// ---------------------------------------------------------------------------

/// Maximum length of a fully-qualified DNS name in wire format (RFC 1035).
const NS_MAXCDNAME: usize = 255;
// NS_MAXLABEL + NS_CMPRSFLGS moved to core::resolv::dns_name.

/// `__ns_name_ntop` — convert network (wire-format) DNS name to presentation (dotted) form.
///
/// Wire format: sequence of (length, label-bytes) ending with a zero-length label.
/// Returns the number of bytes written (including NUL), or -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_name_ntop(src: *const u8, dst: *mut c_char, dstsiz: SizeT) -> c_int {
    // SAFETY: the internal alias has the same input, output and errno contract.
    unsafe { ns_name_ntop(src.cast(), dst, dstsiz) }
}

/// `__ns_name_pton` — convert presentation (dotted) DNS name to wire format.
///
/// Returns 1 for an unescaped trailing root dot, 0 otherwise, or -1 with
/// errno EMSGSIZE for malformed presentation, wire-length or buffer errors.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_name_pton(src: *const c_char, dst: *mut u8, dstsiz: SizeT) -> c_int {
    // Glibc-internal __ns_name_pton uses the BSD return semantic
    // shared with the public ns_name_pton:
    //   -1 on error, 1 if the name was fully qualified (ends with `.`),
    //   0 if not fully qualified.
    // The wire-format bytes are written to `dst` in either success case.
    if src.is_null() || dst.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }
    if dstsiz == 0 {
        unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
        return -1;
    }
    let Some(name_bytes) = (unsafe { dns_c_string_bytes(src) }) else {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    };
    let effective_dstsiz = effective_output_len(dst.cast(), dstsiz);
    let out = unsafe { std::slice::from_raw_parts_mut(dst, effective_dstsiz) };
    match frankenlibc_core::resolv::dns_name::name_pton(&name_bytes, out) {
        // 1 = fully qualified (unescaped trailing dot), 0 = not. An escaped
        // trailing dot (e.g. "x\\.") is a literal label byte, not a root
        // separator, so it reports 0.
        Ok(_) => i32::from(dns_name_fully_qualified(&name_bytes)),
        Err(_) => {
            // GNU reports malformed escapes and invalid wire lengths using
            // the same error as an insufficient destination buffer.
            unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
            -1
        }
    }
}

/// `__ns_name_unpack` — unpack compressed DNS name from a message.
///
/// Follows RFC 1035 compression pointers (two-byte, top bits 0xC0).
/// Writes the uncompressed wire-format name to `dst`.
/// Returns the number of bytes consumed from `src`, or -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_name_unpack(
    msg: *const u8,
    eom: *const u8,
    src: *const u8,
    dst: *mut u8,
    dstsiz: SizeT,
) -> c_int {
    // Glibc-internal duplicate of ns_name_unpack — same shim logic.
    if msg.is_null() || eom.is_null() || src.is_null() || dst.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }
    let Some((msg_len, src_offset)) = dns_message_span_offsets(msg, eom, src) else {
        unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
        return -1;
    };
    let msg_slice = unsafe { std::slice::from_raw_parts(msg, msg_len) };
    let effective_dstsiz = effective_output_len(dst.cast(), dstsiz);
    let out = unsafe { std::slice::from_raw_parts_mut(dst, effective_dstsiz) };
    match frankenlibc_core::resolv::dns_name::name_unpack(msg_slice, src_offset, out) {
        Ok(n) => n as c_int,
        Err(_) => {
            unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
            -1
        }
    }
}

/// `__ns_name_pack` — pack DNS name into wire format with optional compression.
///
/// `src` is an uncompressed wire-format name (length-prefixed labels).
/// `dnptrs`/`lastdnptr` are the compression pointer table.
/// Returns number of bytes written to `dst`, or -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_name_pack(
    src: *const u8,
    dst: *mut u8,
    dstsiz: c_int,
    _dnptrs: *mut *const u8,
    _lastdnptr: *const *const u8,
) -> c_int {
    // Glibc-internal duplicate of ns_name_pack — same shim logic.
    if src.is_null() || dst.is_null() || dstsiz < 1 {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }
    let Some(src_len) = (unsafe {
        bounded_dns_wire_name_len(src, frankenlibc_core::resolv::dns_name::NS_MAXCDNAME)
    }) else {
        unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
        return -1;
    };
    let src_slice = unsafe { std::slice::from_raw_parts(src, src_len) };
    let effective_dstsiz = effective_output_len(dst.cast(), dstsiz as usize);
    let r = unsafe {
        crate::unistd_abi::pack_name_with_dnptrs(
            src_slice,
            dst,
            effective_dstsiz,
            _dnptrs as *mut *mut u8,
            _lastdnptr as *mut *mut u8,
        )
    };
    if r < 0 {
        unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
    }
    r
}

/// `__ns_name_uncompress` — uncompress DNS name (wrapper around unpack+ntop).
///
/// Returns the number of bytes consumed from src, or -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_name_uncompress(
    msg: *const u8,
    eom: *const u8,
    src: *const u8,
    dst: *mut c_char,
    dstsiz: SizeT,
) -> c_int {
    let mut tmp = [0u8; NS_MAXCDNAME];
    let consumed = unsafe { __ns_name_unpack(msg, eom, src, tmp.as_mut_ptr(), NS_MAXCDNAME) };
    if consumed < 0 {
        return -1;
    }
    let ret = unsafe { __ns_name_ntop(tmp.as_ptr(), dst, dstsiz) };
    if ret < 0 {
        return -1;
    }
    consumed
}

/// `__ns_name_compress` — compress DNS name (pton + pack).
///
/// Converts presentation name to wire format and packs it.
/// Returns number of bytes written, or -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_name_compress(
    src: *const c_char,
    dst: *mut u8,
    dstsiz: SizeT,
    dnptrs: *mut *const u8,
    lastdnptr: *const *const u8,
) -> c_int {
    let mut tmp = [0u8; NS_MAXCDNAME];
    let ret = unsafe { __ns_name_pton(src, tmp.as_mut_ptr(), NS_MAXCDNAME) };
    if ret < 0 {
        return -1;
    }
    unsafe { __ns_name_pack(tmp.as_ptr(), dst, dstsiz as c_int, dnptrs, lastdnptr) }
}

/// `__ns_name_skip` — skip over a compressed DNS name in a message.
///
/// Advances `*ptrptr` past the name. Returns 0 on success, -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_name_skip(ptrptr: *mut *const u8, eom: *const u8) -> c_int {
    // Glibc-internal duplicate of ns_name_skip — same shim logic.
    if ptrptr.is_null() || eom.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }
    let ptr = unsafe { *ptrptr };
    let ptr_addr = ptr as usize;
    let eom_addr = eom as usize;
    if ptr.is_null() || ptr_addr >= eom_addr {
        unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
        return -1;
    }
    let span_len = eom_addr - ptr_addr;
    if span_len > isize::MAX as usize || tracked_region_too_short_addr(ptr_addr, span_len) {
        unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
        return -1;
    }
    let buf = unsafe { std::slice::from_raw_parts(ptr, span_len) };
    match frankenlibc_core::resolv::dns_name::name_skip(buf) {
        Ok(n) => {
            unsafe { *ptrptr = ptr.add(n) };
            0
        }
        Err(_) => {
            unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
            -1
        }
    }
}

/// `__ns_name_uncompressed_p` — check if a DNS name has no compression pointers.
///
/// Returns 1 if the name at `src` contains no compression pointers, 0 otherwise.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_name_uncompressed_p(
    msg: *const u8,
    eom: *const u8,
    src: *const u8,
) -> c_int {
    // Glibc-internal predicate: 1 if `src..` reaches root with no
    // compression pointer, 0 otherwise. Delegates to core helper.
    if msg.is_null() || eom.is_null() || src.is_null() {
        return 0;
    }
    let msg_addr = msg as usize;
    let src_addr = src as usize;
    let eom_addr = eom as usize;
    if src_addr < msg_addr || src_addr >= eom_addr {
        return 0;
    }
    let span_len = eom_addr - src_addr;
    if span_len > isize::MAX as usize || tracked_region_too_short_addr(src_addr, span_len) {
        return 0;
    }
    let buf = unsafe { std::slice::from_raw_parts(src, span_len) };
    if frankenlibc_core::resolv::dns_name::is_uncompressed(buf) {
        1
    } else {
        0
    }
}

/// `__ns_samename` — compare two DNS names case-insensitively.
///
/// Returns 1 if same, 0 if different, -1 on error.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ns_samename(a: *const c_char, b: *const c_char) -> c_int {
    if a.is_null() || b.is_null() {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }
    // Compare presentation-form DNS names case-insensitively,
    // ignoring trailing dots.
    let mut ap = a;
    let mut bp = b;

    loop {
        let ac = unsafe { *ap } as u8;
        let bc = unsafe { *bp } as u8;

        // Handle end of both strings
        if ac == 0 && bc == 0 {
            return 1;
        }
        // Handle trailing dot normalization
        if ac == b'.' && unsafe { *ap.add(1) } as u8 == 0 && bc == 0 {
            return 1;
        }
        if bc == b'.' && unsafe { *bp.add(1) } as u8 == 0 && ac == 0 {
            return 1;
        }
        // Compare case-insensitively
        let ac_lower = if ac.is_ascii_uppercase() { ac + 32 } else { ac };
        let bc_lower = if bc.is_ascii_uppercase() { bc + 32 } else { bc };
        if ac_lower != bc_lower {
            return 0;
        }
        ap = unsafe { ap.add(1) };
        bp = unsafe { bp.add(1) };
    }
}

// ---------------------------------------------------------------------------
// File change detection — native implementation
// ---------------------------------------------------------------------------

/// Internal struct matching glibc's `struct file_change_detection`.
/// Fields: size, ino, dev, mtime (timespec).
#[repr(C)]
struct FileChangeDetection {
    size: i64,       // off_t
    ino: u64,        // ino_t
    dev: u64,        // dev_t
    mtime_sec: i64,  // struct timespec tv_sec
    mtime_nsec: i64, // struct timespec tv_nsec
}

/// Fill `FileChangeDetection` from a stat buffer.
unsafe fn file_change_detection_from_stat(result: *mut FileChangeDetection, st: *const libc::stat) {
    unsafe {
        (*result).size = (*st).st_size;
        (*result).ino = (*st).st_ino;
        (*result).dev = (*st).st_dev;
        (*result).mtime_sec = (*st).st_mtime;
        (*result).mtime_nsec = (*st).st_mtime_nsec;
    }
}

/// `__file_change_detection_for_path` — detect file changes by path (native).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __file_change_detection_for_path(
    result: *mut c_void,
    path: *const c_char,
) -> c_int {
    if result.is_null() || path.is_null() {
        return 0;
    }
    let fcd = result as *mut FileChangeDetection;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        raw_syscall::sys_newfstatat(
            libc::AT_FDCWD,
            path as *const u8,
            &mut st as *mut _ as *mut u8,
            0,
        )
    }
    .is_err()
    {
        // stat failed — zero out the detection struct
        unsafe { std::ptr::write_bytes(fcd, 0, 1) };
        return 0;
    }
    unsafe { file_change_detection_from_stat(fcd, &st) };
    1
}

/// `__file_change_detection_for_fp` — detect file changes for FILE* (native).
///
/// Uses fstat on the file descriptor backing the FILE*.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __file_change_detection_for_fp(
    result: *mut c_void,
    fp: *mut c_void,
) -> c_int {
    if result.is_null() || fp.is_null() {
        return 0;
    }
    let fcd = result as *mut FileChangeDetection;
    // Get fd from FILE* via fileno
    let fd = unsafe { crate::stdio_abi::fileno(fp) };
    if fd < 0 {
        unsafe { std::ptr::write_bytes(fcd, 0, 1) };
        return 0;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { crate::unistd_abi::fstat(fd, &mut st) } != 0 {
        unsafe { std::ptr::write_bytes(fcd, 0, 1) };
        return 0;
    }
    unsafe { file_change_detection_from_stat(fcd, &st) };
    1
}

/// `__file_change_detection_for_stat` — detect file changes from stat (native).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __file_change_detection_for_stat(
    result: *mut c_void,
    st: *const c_void,
) -> c_int {
    if result.is_null() || st.is_null() {
        return 0;
    }
    unsafe {
        file_change_detection_from_stat(result as *mut FileChangeDetection, st as *const libc::stat)
    };
    1
}

/// `__file_is_unchanged` — check if file changed since last detection (native).
///
/// Returns 1 if the file is unchanged (all fields match), 0 if changed.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __file_is_unchanged(prev: *const c_void, curr: *const c_void) -> c_int {
    if prev.is_null() || curr.is_null() {
        return 1; // assume unchanged if null
    }
    let p = prev as *const FileChangeDetection;
    let c = curr as *const FileChangeDetection;
    unsafe {
        if (*p).size == (*c).size
            && (*p).ino == (*c).ino
            && (*p).dev == (*c).dev
            && (*p).mtime_sec == (*c).mtime_sec
            && (*p).mtime_nsec == (*c).mtime_nsec
        {
            1
        } else {
            0
        }
    }
}

// ---------------------------------------------------------------------------
// Misc internals
// ---------------------------------------------------------------------------

/// `__ctype_init` — initialize ctype tables for current locale.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ctype_init() {
    // No-op: our ctype tables are statically initialized.
}

/// `__call_tls_dtors` — call TLS destructors (native).
///
/// Drains the per-thread destructor list populated by `__cxa_thread_atexit_impl`
/// in LIFO order, matching glibc semantics. No host glibc delegation needed
/// since we own the registration mechanism.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __call_tls_dtors() {
    crate::startup_abi::invoke_tls_dtors();
}

/// TLS index structure for `__tls_get_addr`.
#[repr(C)]
pub struct TlsIndex {
    /// Nonzero TLS module ID assigned by the owning loader.
    pub ti_module: u64,
    /// Offset within the module's TLS block.
    pub ti_offset: u64,
}

#[cfg(not(feature = "standalone"))]
type HostTlsGetAddr = unsafe extern "C" fn(*const TlsIndex) -> *mut c_void;

#[cfg(not(feature = "standalone"))]
static HOST_TLS_GET_ADDR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(not(feature = "standalone"))]
fn host_tls_get_addr() -> Option<HostTlsGetAddr> {
    let cached = HOST_TLS_GET_ADDR.load(std::sync::atomic::Ordering::Acquire);
    let addr = if cached == 0 {
        let resolved = crate::host_resolve::resolve_loader_symbol_raw("__tls_get_addr")?;
        HOST_TLS_GET_ADDR.store(resolved, std::sync::atomic::Ordering::Release);
        resolved
    } else {
        cached
    };
    // SAFETY: address is resolved from the already-loaded dynamic linker and
    // matches the platform `__tls_get_addr(tls_index*)` ABI.
    Some(unsafe { core::mem::transmute::<usize, HostTlsGetAddr>(addr) })
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[path = "startup_tls_resolver.rs"]
mod startup_tls_resolver;

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) use startup_tls_resolver::StartupMapObject;

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) unsafe fn resolve_startup_tls(index: *const [usize; 2]) -> *mut c_void {
    unsafe { startup_tls_resolver::resolve(index) }
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) unsafe fn owned_startup_map_head() -> *const StartupMapObject {
    unsafe { startup_tls_resolver::startup_map_head() }
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) unsafe fn owned_startup_map_provider() -> Option<(usize, *const StartupMapObject)> {
    unsafe { startup_tls_resolver::startup_map_provider() }
}

#[cfg(all(
    feature = "standalone",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) unsafe fn owned_startup_auxv() -> Option<*const usize> {
    unsafe { startup_tls_resolver::startup_auxv() }
}

#[cfg(any(feature = "standalone", feature = "conformance-testing"))]
unsafe fn owned_tls_get_addr(ti: *const TlsIndex) -> *mut c_void {
    if ti.is_null() {
        return std::ptr::null_mut();
    }
    // SAFETY: the caller supplies a readable module/offset pair. Reading it
    // unaligned also permits the GOT representation used by native TLS calls.
    let index = unsafe { std::ptr::read_unaligned(ti) };
    let (Ok(module), Ok(offset)) = (
        usize::try_from(index.ti_module),
        usize::try_from(index.ti_offset),
    ) else {
        return std::ptr::null_mut();
    };

    // Delegate uniformly to `native_tls_address` (which forwards startup
    // modules `0..=MAX_STATIC_TLS_MODULES` to `resolve_startup_tls` when an
    // owned ELF interpreter is active, falls back to the main executable's own
    // `PT_TLS` for `module == 1` under `LD_PRELOAD=standalone`, and returns
    // NULL for `module == 0` otherwise).
    crate::dlfcn_abi::native_tls_address(module, offset)
}

/// Exercise the standalone resolver body in hosted component conformance tests.
/// This deliberately accepts only native loader module IDs and does not qualify
/// the surrounding hosted process as a standalone runtime.
///
/// # Safety
/// `ti` must be null or point to a readable [`TlsIndex`]. The returned address
/// belongs to the calling thread and must not outlive its owning module.
#[cfg(feature = "conformance-testing")]
#[doc(hidden)]
pub unsafe extern "C" fn tls_get_addr_owned_for_conformance(ti: *const TlsIndex) -> *mut c_void {
    unsafe { owned_tls_get_addr(ti) }
}

/// `__tls_get_addr` — resolve TLS address for dynamic modules (bd-73h55.2.4).
///
/// Given a loader-assigned module ID and module-relative offset, resolves that
/// module's storage for the calling thread. Standalone builds share the native
/// loader's live registry, lazy template initialization and thread-exit cleanup.
/// Zero, unknown and retired native IDs, or offsets beyond the block's one-past
/// address, return null.
/// This does not establish an executable's static TLS or a new hardware TCB.
///
/// Exported only by the standalone build. glibc defines `__tls_get_addr` in
/// ld.so, not libc.so.6; with the host loader present this body is a pure
/// forward to it: host and native module IDs can overlap. Exporting it made
/// every general-dynamic TLS access in the process -- including this library's
/// own, bound here by -Bsymbolic-functions -- pay a second call (~19% of a
/// malloc/free pair).
#[cfg_attr(all(not(debug_assertions), feature = "standalone"), unsafe(no_mangle))]
pub unsafe extern "C" fn __tls_get_addr(ti: *const TlsIndex) -> *mut c_void {
    if ti.is_null() {
        return std::ptr::null_mut();
    }
    #[cfg(feature = "standalone")]
    {
        unsafe { owned_tls_get_addr(ti) }
    }
    #[cfg(not(feature = "standalone"))]
    {
        host_tls_get_addr()
            .map(|host_fn| unsafe { host_fn(ti) })
            .unwrap_or(std::ptr::null_mut())
    }
}

/// `__abort_msg` — pointer to abort message (data symbol).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __abort_msg: *mut c_char = std::ptr::null_mut();

/// `__copy_grp` — copy group entry into caller buffer (native).
///
/// Deep-copies a `struct group` from `src` to `dest`, placing all strings
/// in the scratch buffer `buf` of size `buflen`. On success, `*result` is
/// set to `dest` and returns 0. Returns ERANGE if buffer too small.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __copy_grp(
    dest: *mut c_void,
    src: *const c_void,
    buf: *mut c_char,
    buflen: SizeT,
    result: *mut *mut c_void,
) -> c_int {
    if dest.is_null() || src.is_null() || buf.is_null() || result.is_null() {
        return libc::EINVAL;
    }
    let dst = dest as *mut libc::group;
    let s = src as *const libc::group;
    let mut offset: usize = 0;

    unsafe {
        // Copy gid
        (*dst).gr_gid = (*s).gr_gid;

        // Copy gr_name
        let name_len = crate::string_abi::strlen((*s).gr_name) + 1;
        if offset + name_len > buflen {
            return libc::ERANGE;
        }
        crate::string_abi::memcpy(
            buf.add(offset) as *mut c_void,
            (*s).gr_name as *const c_void,
            name_len,
        );
        (*dst).gr_name = buf.add(offset);
        offset += name_len;

        // Copy gr_passwd
        let passwd_len = crate::string_abi::strlen((*s).gr_passwd) + 1;
        if offset + passwd_len > buflen {
            return libc::ERANGE;
        }
        crate::string_abi::memcpy(
            buf.add(offset) as *mut c_void,
            (*s).gr_passwd as *const c_void,
            passwd_len,
        );
        (*dst).gr_passwd = buf.add(offset);
        offset += passwd_len;

        // Count members
        let mut nmem: usize = 0;
        if !(*s).gr_mem.is_null() {
            while !(*(*s).gr_mem.add(nmem)).is_null() {
                nmem += 1;
            }
        }

        // Align offset for pointer array
        let align = std::mem::align_of::<*mut c_char>();
        offset = (offset + align - 1) & !(align - 1);

        // Allocate pointer array (nmem + 1 for NULL terminator)
        let ptrs_size = (nmem + 1) * std::mem::size_of::<*mut c_char>();
        if offset + ptrs_size > buflen {
            return libc::ERANGE;
        }
        let mem_array = buf.add(offset) as *mut *mut c_char;
        offset += ptrs_size;

        // Copy each member string
        for i in 0..nmem {
            let member = *(*s).gr_mem.add(i);
            let mlen = crate::string_abi::strlen(member) + 1;
            if offset + mlen > buflen {
                return libc::ERANGE;
            }
            crate::string_abi::memcpy(
                buf.add(offset) as *mut c_void,
                member as *const c_void,
                mlen,
            );
            *mem_array.add(i) = buf.add(offset);
            offset += mlen;
        }
        *mem_array.add(nmem) = std::ptr::null_mut();
        (*dst).gr_mem = mem_array;

        *result = dest;
    }
    0
}

/// `__merge_grp` — merge group entries (native).
///
/// Deep-copies `src` into `dest`, merging member lists from both groups.
/// Members from `dest` are kept, and new members from `src` (not already
/// in `dest`) are appended. Returns 0 on success, ERANGE if buffer too small.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __merge_grp(
    dest: *mut c_void,
    src: *const c_void,
    buf: *mut c_char,
    buflen: SizeT,
    result: *mut *mut c_void,
) -> c_int {
    if dest.is_null() || src.is_null() || buf.is_null() || result.is_null() {
        return libc::EINVAL;
    }
    let dst = dest as *mut libc::group;
    let s = src as *const libc::group;
    let mut offset: usize = 0;

    unsafe {
        // Collect existing dest members
        let mut dest_count: usize = 0;
        if !(*dst).gr_mem.is_null() {
            while !(*(*dst).gr_mem.add(dest_count)).is_null() {
                dest_count += 1;
            }
        }

        // Count src members not already in dest
        let mut src_count: usize = 0;
        let mut new_members: usize = 0;
        if !(*s).gr_mem.is_null() {
            while !(*(*s).gr_mem.add(src_count)).is_null() {
                let src_mem = *(*s).gr_mem.add(src_count);
                // Check if already in dest
                let mut found = false;
                for j in 0..dest_count {
                    if crate::string_abi::strcmp(*(*dst).gr_mem.add(j), src_mem) == 0 {
                        found = true;
                        break;
                    }
                }
                if !found {
                    new_members += 1;
                }
                src_count += 1;
            }
        }

        let total = dest_count + new_members;

        // Copy gr_name from src
        (*dst).gr_gid = (*s).gr_gid;
        let name_len = crate::string_abi::strlen((*s).gr_name) + 1;
        if offset + name_len > buflen {
            return libc::ERANGE;
        }
        crate::string_abi::memcpy(
            buf.add(offset) as *mut c_void,
            (*s).gr_name as *const c_void,
            name_len,
        );
        (*dst).gr_name = buf.add(offset);
        offset += name_len;

        // Copy gr_passwd from src
        let passwd_len = crate::string_abi::strlen((*s).gr_passwd) + 1;
        if offset + passwd_len > buflen {
            return libc::ERANGE;
        }
        crate::string_abi::memcpy(
            buf.add(offset) as *mut c_void,
            (*s).gr_passwd as *const c_void,
            passwd_len,
        );
        (*dst).gr_passwd = buf.add(offset);
        offset += passwd_len;

        // Align for pointer array
        let align = std::mem::align_of::<*mut c_char>();
        offset = (offset + align - 1) & !(align - 1);

        // Allocate merged pointer array
        let ptrs_size = (total + 1) * std::mem::size_of::<*mut c_char>();
        if offset + ptrs_size > buflen {
            return libc::ERANGE;
        }
        let mem_array = buf.add(offset) as *mut *mut c_char;
        offset += ptrs_size;

        // Copy existing dest members
        let mut idx = 0;
        for i in 0..dest_count {
            let member = *(*dst).gr_mem.add(i);
            let mlen = crate::string_abi::strlen(member) + 1;
            if offset + mlen > buflen {
                return libc::ERANGE;
            }
            crate::string_abi::memcpy(
                buf.add(offset) as *mut c_void,
                member as *const c_void,
                mlen,
            );
            *mem_array.add(idx) = buf.add(offset);
            offset += mlen;
            idx += 1;
        }

        // Add new members from src (not already present)
        for i in 0..src_count {
            let src_mem = *(*s).gr_mem.add(i);
            let mut found = false;
            for j in 0..dest_count {
                if crate::string_abi::strcmp(*(*dst).gr_mem.add(j), src_mem) == 0 {
                    found = true;
                    break;
                }
            }
            if !found {
                let mlen = crate::string_abi::strlen(src_mem) + 1;
                if offset + mlen > buflen {
                    return libc::ERANGE;
                }
                crate::string_abi::memcpy(
                    buf.add(offset) as *mut c_void,
                    src_mem as *const c_void,
                    mlen,
                );
                *mem_array.add(idx) = buf.add(offset);
                offset += mlen;
                idx += 1;
            }
        }
        *mem_array.add(idx) = std::ptr::null_mut();
        (*dst).gr_mem = mem_array;

        *result = dest;
    }
    0
}

/// `__shm_get_name` — construct POSIX shared memory path (native).
///
/// Constructs "/dev/shm/<name>" in `buf`. Returns 0 on success, or errno on error.
/// Per glibc convention, `name` must not be empty, must not contain '/',
/// and must not be "." or "..".
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __shm_get_name(
    buf: *mut c_void,
    buflen: SizeT,
    name: *const c_char,
) -> c_int {
    const SHM_DIR: &[u8] = b"/dev/shm/";

    if buf.is_null() || name.is_null() {
        return libc::EINVAL;
    }
    let name_len = unsafe { crate::string_abi::strlen(name) };
    if name_len == 0 {
        return libc::EINVAL;
    }
    // Reject "." and ".."
    if name_len == 1 && unsafe { *name } as u8 == b'.' {
        return libc::EINVAL;
    }
    if name_len == 2 && unsafe { *name } as u8 == b'.' && unsafe { *name.add(1) } as u8 == b'.' {
        return libc::EINVAL;
    }
    // Reject names containing '/'
    for i in 0..name_len {
        if unsafe { *name.add(i) } as u8 == b'/' {
            return libc::EINVAL;
        }
    }
    // Check that the full path fits
    let total_len = SHM_DIR.len() + name_len + 1; // +1 for NUL
    if total_len > buflen {
        return libc::ENAMETOOLONG;
    }
    let dst = buf as *mut u8;
    unsafe {
        std::ptr::copy_nonoverlapping(SHM_DIR.as_ptr(), dst, SHM_DIR.len());
        std::ptr::copy_nonoverlapping(name as *const u8, dst.add(SHM_DIR.len()), name_len);
        *dst.add(SHM_DIR.len() + name_len) = 0;
    }
    0
}

/// `__netlink_assert_response` — assert valid netlink response. GLIBC_PRIVATE.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __netlink_assert_response(fd: c_int, ssize: SSizeT) {
    let _ = (fd, ssize);
    // No-op: netlink response assertion used internally by glibc's NSS.
}

/// `_IO_enable_locks` — enable FILE stream locking. Exported by glibc for compat.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn _IO_enable_locks() {
    // No-op: our FILE operations are always thread-safe.
}

/// `errno` — compatibility TLS object for standalone / direct-link replacement.
///
/// Normal C callers use `__errno_location()`. In interpose mode
/// (`not(feature = "standalone")`), host `libc.so.6` owns the canonical
/// `errno@@GLIBC_PRIVATE` static TLS slot and `errno_abi.rs` addresses it via
/// `@GOTTPOFF`. Exporting an unversioned `errno` TLS symbol from the interpose
/// `.so` causes `ld.so` to self-bind `errno@GLIBC_PRIVATE` to FrankenLibC's own
/// `.tbss` under both `LD_PRELOAD` (splitting `errno` from host `libc.so.6`)
/// and `dlopen(..., RTLD_DEEPBIND)` (failing static TLS surplus allocation).
#[cfg_attr(all(not(debug_assertions), feature = "standalone"), unsafe(no_mangle))]
#[thread_local]
pub static mut errno: c_int = 0;

/// Register an existing RPC transport for service readiness dispatch.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn xprt_register(xprt: *mut c_void) {
    // SAFETY: the caller retains the live service transport.
    unsafe { crate::rpc_abi::register_transport(xprt) };
}
/// Stop service dispatch without closing or destroying the RPC transport.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn xprt_unregister(xprt: *mut c_void) {
    // SAFETY: the caller retains the live service transport.
    unsafe { crate::rpc_abi::unregister_transport(xprt) };
}

// RPC service data objects back the first RPC-state owner's accessors. Other
// threads use independent TLS slots; the first owner's poll backing storage
// has process lifetime even when that owner is a short-lived worker. Keep
// these exported data addresses preemptible for executable copy relocations.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
// SAFETY: fd_set contains only integer masks. Its ABI type also supplies the
// word alignment needed by FD_SET and by the native readiness publisher.
pub static mut svc_fdset: libc::fd_set = unsafe { std::mem::zeroed() };
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut svc_max_pollfd: c_int = 0;
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut svc_pollfd: *mut c_void = std::ptr::null_mut();
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut svcauthdes_stats: [libc::c_ulong; 3] = [0; 3]; // three LP64 counters
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
// LP64 opaque_auth is 24 bytes, including the pointer and trailing padding.
// Word storage preserves its eight-byte alignment and all-zero AUTH_NONE value.
pub static mut _null_auth: [u64; 3] = [0u64; 3];
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
// glibc LP64 rpc_createerr is 32 bytes and contains pointer-width-aligned
// rpc_err union members; a 16-byte byte array cannot back the public accessor.
pub static mut rpc_createerr: [u64; 4] = [0u64; 4];
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut h_errlist: [*mut c_char; 5] = [
    std::ptr::null_mut(),
    std::ptr::null_mut(),
    std::ptr::null_mut(),
    std::ptr::null_mut(),
    std::ptr::null_mut(),
];

// ===========================================================================
// __libc_* forwarding aliases
// ===========================================================================
//
// glibc exports __libc_<name> aliases for many functions. Programs and
// libraries sometimes call these directly (especially __libc_malloc etc.
// from sanitizers and profilers).

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_malloc(size: usize) -> *mut c_void {
    unsafe { crate::malloc_abi::malloc(size) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_calloc(nmemb: usize, size: usize) -> *mut c_void {
    unsafe { crate::malloc_abi::calloc(nmemb, size) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_realloc(ptr: *mut c_void, size: usize) -> *mut c_void {
    unsafe { crate::malloc_abi::realloc(ptr, size) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_free(ptr: *mut c_void) {
    unsafe { crate::malloc_abi::free(ptr) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_memalign(alignment: usize, size: usize) -> *mut c_void {
    unsafe { crate::malloc_abi::memalign(alignment, size) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_valloc(size: usize) -> *mut c_void {
    unsafe { crate::malloc_abi::valloc(size) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_pvalloc(size: usize) -> *mut c_void {
    unsafe { crate::malloc_abi::pvalloc(size) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_reallocarray(
    ptr: *mut c_void,
    nmemb: usize,
    size: usize,
) -> *mut c_void {
    unsafe { crate::stdlib_abi::reallocarray(ptr, nmemb, size) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_mallopt(param: c_int, value: c_int) -> c_int {
    unsafe { crate::malloc_abi::mallopt(param, value) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_fork() -> i32 {
    unsafe { crate::process_abi::fork() }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __libc_system(command: *const c_char) -> c_int {
    unsafe { crate::stdlib_abi::system_cp(command) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __libc_pread(
    fd: c_int,
    buf: *mut c_void,
    count: usize,
    offset: i64,
) -> isize {
    unsafe { crate::io_abi::pread_cp(fd, buf, count, offset) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __libc_pwrite(
    fd: c_int,
    buf: *const c_void,
    count: usize,
    offset: i64,
) -> isize {
    unsafe { crate::io_abi::pwrite_cp(fd, buf, count, offset) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_sigaction(
    signum: c_int,
    act: *const c_void,
    oldact: *mut c_void,
) -> c_int {
    unsafe { crate::signal_abi::sigaction(signum, act.cast(), oldact.cast()) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_secure_getenv(name: *const c_char) -> *mut c_char {
    unsafe { crate::stdlib_abi::secure_getenv(name) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __libc_msgrcv(
    msqid: c_int,
    msgp: *mut c_void,
    msgsz: usize,
    msgtyp: c_long,
    msgflg: c_int,
) -> isize {
    match unsafe {
        crate::pthread_abi::at_cancellation_point(|| {
            raw_syscall::sys_msgrcv(msqid, msgp as *mut u8, msgsz, msgtyp as isize, msgflg)
        })
    } {
        Ok(n) => n,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __libc_msgsnd(
    msqid: c_int,
    msgp: *const c_void,
    msgsz: usize,
    msgflg: c_int,
) -> c_int {
    match unsafe {
        crate::pthread_abi::at_cancellation_point(|| {
            raw_syscall::sys_msgsnd(msqid, msgp as *const u8, msgsz, msgflg)
        })
    } {
        Ok(()) => 0,
        Err(e) => {
            unsafe { set_abi_errno(e) };
            -1
        }
    }
}

// Resolver __libc_* aliases - forward to same-module functions
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_dn_expand(
    msg: *const u8,
    eom: *const u8,
    comp_dn: *const u8,
    exp_dn: *mut c_char,
    length: c_int,
) -> c_int {
    unsafe { crate::unistd_abi::dn_expand(msg, eom, comp_dn, exp_dn, length) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_dn_skipname(comp_dn: *const u8, eom: *const u8) -> c_int {
    unsafe { crate::unistd_abi::dn_skipname(comp_dn, eom) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_res_dnok(dn: *const c_char) -> c_int {
    unsafe { res_dnok(dn) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_res_hnok(dn: *const c_char) -> c_int {
    unsafe { res_hnok(dn) }
}

// ==========================================================================
// b64_ntop / b64_pton — BIND/libresolv RFC 4648 base64 encoder + decoder
// ==========================================================================
//
// Pure-byte logic lives in `frankenlibc_core::resolv::b64`. These shims own
// the C ABI: NULL guards, raw-pointer-to-slice conversion, and the libresolv
// return convention (encoded length / decoded length, or -1 on error).

/// BIND `b64_ntop(src, srclength, target, targsize)` — encode `srclength`
/// bytes from `src` into base64 in `target`, NUL-terminating it.
/// Returns the number of bytes written excluding the NUL, or -1 if
/// `target` is too small or any pointer contract is invalid.
///
/// # Safety
///
/// Caller must ensure `src` is valid for `srclength` bytes and
/// `target` is valid for `targsize` bytes (both writable).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn b64_ntop(
    src: *const u8,
    srclength: usize,
    target: *mut c_char,
    targsize: usize,
) -> c_int {
    let invalid_src = src.is_null() && srclength != 0;
    let (_, decision) = crate::runtime_policy::decide(
        ApiFamily::Resolver,
        src as usize,
        srclength,
        false,
        invalid_src,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }
    if target.is_null() {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }
    if invalid_src {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }
    if targsize > isize::MAX as usize {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }
    if let Some(remaining) = crate::malloc_abi::known_remaining(src as usize)
        && srclength > remaining
    {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }
    if let Some(remaining) = crate::malloc_abi::known_remaining(target as usize)
        && targsize > remaining
    {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }
    if srclength > ((c_int::MAX as usize) / 4) * 3 {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }

    let src_slice: &[u8] = if srclength == 0 {
        &[]
    } else {
        // SAFETY: non-null source and tracked allocation bounds were checked
        // above when the pointer belongs to FrankenLibC-managed memory.
        unsafe { std::slice::from_raw_parts(src, srclength) }
    };
    // SAFETY: target is non-null and caller-provided targsize bounds the write.
    let target_slice = unsafe { std::slice::from_raw_parts_mut(target as *mut u8, targsize) };
    match frankenlibc_core::resolv::b64::ntop(src_slice, target_slice) {
        Some(n) => match c_int::try_from(n) {
            Ok(rc) => {
                crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, false);
                rc
            }
            Err(_) => {
                crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
                -1
            }
        },
        None => {
            crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
            -1
        }
    }
}

/// BIND `b64_pton(src, target, targsize)` — decode the NUL-terminated
/// base64 ASCII string `src` into binary `target`. Returns the number
/// of bytes decoded, or -1 on any of: invalid source pointer, invalid base64
/// characters, mismatched padding, target buffer too small.
/// A NULL `target` asks for the decoded length without writing.
///
/// # Safety
///
/// Caller must ensure `src` is a valid NUL-terminated C string. If `target`
/// is non-NULL, it must be valid for `targsize` writable bytes.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn b64_pton(src: *const c_char, target: *mut u8, targsize: usize) -> c_int {
    let requested_output = if target.is_null() { 0 } else { targsize };
    let (_, decision) = crate::runtime_policy::decide(
        ApiFamily::Resolver,
        src as usize,
        requested_output,
        false,
        src.is_null(),
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }
    if src.is_null() {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }
    if !target.is_null() && targsize > isize::MAX as usize {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }
    if !target.is_null()
        && let Some(remaining) = crate::malloc_abi::known_remaining(target as usize)
        && targsize > remaining
    {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }

    // SAFETY: src is a C string. If it is a tracked allocation, the scan is
    // bounded by known_remaining and rejects unterminated inputs.
    let (src_len, terminated) = unsafe {
        crate::util::scan_c_string(src, crate::malloc_abi::known_remaining(src as usize))
    };
    if !terminated {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }
    if src_len > c_int::MAX as usize {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    }
    let Some(src_with_nul_len) = src_len.checked_add(1) else {
        crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
        return -1;
    };
    // SAFETY: scan_c_string found the trailing NUL at src_len.
    let src_bytes = unsafe { std::slice::from_raw_parts(src.cast::<u8>(), src_with_nul_len) };

    let decoded = if target.is_null() {
        frankenlibc_core::resolv::b64::decoded_len(src_bytes)
    } else {
        // SAFETY: target is non-null and targsize bounds caller-writable output.
        let target_slice = unsafe { std::slice::from_raw_parts_mut(target, targsize) };
        frankenlibc_core::resolv::b64::pton(src_bytes, target_slice)
    };
    match decoded {
        Some(n) => match c_int::try_from(n) {
            Ok(rc) => {
                crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, false);
                rc
            }
            Err(_) => {
                crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
                -1
            }
        },
        None => {
            crate::runtime_policy::observe(ApiFamily::Resolver, decision.profile, 10, true);
            -1
        }
    }
}

/// libresolv-internal `__b64_ntop` — same semantics as `b64_ntop`,
/// the underscore-prefixed name is what `libresolv.so.2` actually
/// exports.
///
/// # Safety
///
/// Same contract as [`b64_ntop`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __b64_ntop(
    src: *const u8,
    srclength: usize,
    target: *mut c_char,
    targsize: usize,
) -> c_int {
    unsafe { b64_ntop(src, srclength, target, targsize) }
}

/// libresolv-internal `__b64_pton` — same semantics as `b64_pton`.
///
/// # Safety
///
/// Same contract as [`b64_pton`].
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __b64_pton(src: *const c_char, target: *mut u8, targsize: usize) -> c_int {
    unsafe { b64_pton(src, target, targsize) }
}

// ==========================================================================
// inet_net_pton / inet_net_ntop — BIND/libresolv CIDR codec
// ==========================================================================

/// libresolv `inet_net_pton(af, src, dst, size)` — parse a CIDR-like
/// string into the leading bytes of `dst`. Returns the prefix length
/// in bits on success; -1 with errno on failure.
///
/// Currently AF_INET only (matches libbsd's inet_net_pton scope).
/// Anything else returns -1 with errno=EAFNOSUPPORT.
///
/// # Safety
///
/// Caller must ensure `src` is a valid NUL-terminated C string and
/// `dst` is valid for `size` writable bytes.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet_net_pton(
    af: c_int,
    src: *const c_char,
    dst: *mut c_void,
    size: usize,
) -> c_int {
    use frankenlibc_core::inet::net_pton as core_np;

    if af != libc::AF_INET {
        unsafe { crate::errno_abi::set_abi_errno(libc::EAFNOSUPPORT) };
        return -1;
    }
    if src.is_null() || (dst.is_null() && size != 0) {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    }
    let Some(src_bytes) = (unsafe { bounded_c_string_bytes(src, INET_TEXT_SCAN_LIMIT) }) else {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return -1;
    };
    let effective_size = effective_output_len(dst, size);
    // SAFETY: caller-supplied writable region capped to tracked allocation size.
    let dst_slice: &mut [u8] = if size == 0 {
        &mut []
    } else {
        unsafe { std::slice::from_raw_parts_mut(dst as *mut u8, effective_size) }
    };
    match core_np::parse(&src_bytes, dst_slice) {
        Ok(p) => p as c_int,
        Err(core_np::NetPtonError::BufferTooSmall) => {
            unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
            -1
        }
        Err(core_np::NetPtonError::Invalid) => {
            unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
            -1
        }
    }
}

/// libresolv `inet_net_ntop(af, src, bits, dst, size)` — render
/// `src[..⌈bits/8⌉]` plus the prefix into `dst` as a NUL-terminated
/// CIDR string. Returns `dst` on success; NULL with errno on failure.
///
/// Currently AF_INET only.
///
/// # Safety
///
/// Caller must ensure `src` is valid for `⌈bits/8⌉` readable bytes
/// and `dst` is valid for `size` writable bytes.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn inet_net_ntop(
    af: c_int,
    src: *const c_void,
    bits: c_int,
    dst: *mut c_char,
    size: usize,
) -> *mut c_char {
    use frankenlibc_core::inet::net_pton as core_np;

    if af != libc::AF_INET {
        unsafe { crate::errno_abi::set_abi_errno(libc::EAFNOSUPPORT) };
        return std::ptr::null_mut();
    }
    if !(0..=32).contains(&bits) {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return std::ptr::null_mut();
    }
    if dst.is_null() || size == 0 {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return std::ptr::null_mut();
    }
    let bytes_needed = (bits as usize).div_ceil(8);
    if src.is_null() && bytes_needed != 0 {
        unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
        return std::ptr::null_mut();
    }
    // SAFETY: caller contract guarantees `src` is valid for at least
    // `bytes_needed` bytes when `bytes_needed > 0`.
    let src_slice: &[u8] = if bytes_needed == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(src as *const u8, bytes_needed) }
    };

    let formatted = match core_np::format(src_slice, bits as u32) {
        Ok(v) => v,
        Err(_) => {
            unsafe { crate::errno_abi::set_abi_errno(libc::EINVAL) };
            return std::ptr::null_mut();
        }
    };

    let effective_size = effective_output_len(dst.cast(), size);
    let emit_count = (bits as usize).div_ceil(8).max(1);
    let required_size = formatted.len() + 1 + usize::from(emit_count == 1);
    if required_size > effective_size {
        unsafe { crate::errno_abi::set_abi_errno(libc::EMSGSIZE) };
        return std::ptr::null_mut();
    }

    // SAFETY: caller-supplied writable buffer of `size` bytes.
    unsafe {
        std::ptr::copy_nonoverlapping(formatted.as_ptr(), dst as *mut u8, formatted.len());
        *dst.add(formatted.len()) = 0;
    }
    dst
}

// ---------------------------------------------------------------------------
// __libc_alloca_cutoff / __libc_use_alloca (glibc internal alloca-safety)
// ---------------------------------------------------------------------------
//
// glibc-internal callers (NSS modules, locale parsers, sprintf width
// handling) consult these to decide whether `size` bytes can safely
// be allocated on the stack via alloca() or whether they must fall
// back to malloc. The threshold matches glibc's convention:
// `min(PTHREAD_STACK_MIN/4, 65536)`. PTHREAD_STACK_MIN on Linux
// x86_64 is 16384 → threshold = 4096; on aarch64 it's 131072 →
// threshold = 32768. We use 16384 as a safe portable upper bound.

const ALLOCA_CUTOFF: usize = {
    let stack_min_quarter = libc::PTHREAD_STACK_MIN / 4;
    if stack_min_quarter < 65536 {
        stack_min_quarter
    } else {
        65536
    }
};

/// glibc internal `__libc_alloca_cutoff(size)` — return non-zero
/// iff `size` bytes can safely be allocated on the current
/// thread's stack via alloca(). Threshold matches glibc's
/// `min(PTHREAD_STACK_MIN/4, 65536)`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_alloca_cutoff(size: usize) -> c_int {
    if size <= ALLOCA_CUTOFF { 1 } else { 0 }
}

/// glibc internal `__libc_use_alloca(size)` — alias for
/// [`__libc_alloca_cutoff`]. glibc exposes both names for
/// historical reasons; `__libc_use_alloca` is more commonly
/// referenced in inline-expanded macro form, but the symbol is
/// also exported for callers compiled without that header.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_use_alloca(size: usize) -> c_int {
    unsafe { __libc_alloca_cutoff(size) }
}

// ---------------------------------------------------------------------------
// __libc_fatal (glibc internal noreturn fatal-error helper)
// ---------------------------------------------------------------------------

/// glibc internal `__libc_fatal(message)` — write `message` to
/// stderr then abort. Called by ld.so internals, pthread setup
/// paths, and the malloc heap-corruption detector when something
/// is unrecoverable. Marked `-> !` because we never return.
///
/// glibc `__libc_csu_init(argc, argv, envp)` — startup-stub
/// no-op. Older glibc versions (<2.34) emitted this as the
/// program-entry helper that drives `.init_array` constructors
/// before main runs. Modern glibc inlines it into `_start`; we
/// have no need for it because constructors are driven through
/// our own startup machinery + the C++ `__cxa_atexit` path.
/// We accept the symbol as a no-op so statically-linked binaries
/// built with older toolchains still link.
///
/// # Safety
///
/// All arguments are accepted and ignored.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_csu_init(
    _argc: c_int,
    _argv: *mut *mut c_char,
    _envp: *mut *mut c_char,
) {
    // Intentionally empty.
}

/// glibc `__libc_csu_fini()` — startup-stub no-op. Companion of
/// [`__libc_csu_init`] that older glibc (<2.34) called via
/// `_start` to run `.fini_array` destructors after exit. Our
/// runtime handles destructors via `__cxa_finalize`; this shell
/// has nothing to do.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_csu_fini() {
    // Intentionally empty.
}

/// NULL `message` falls back to a generic "fatal: unknown error"
/// diagnostic to avoid faulting on the diagnostic itself.
///
/// # Safety
///
/// `message`, when non-NULL, is scanned under the membrane-owned allocation
/// bounds and a fixed limit before the process aborts.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_fatal(message: *const c_char) -> ! {
    let fallback = b"fatal: unknown error\n";
    let message_bytes = if message.is_null() {
        fallback.as_slice()
    } else {
        let bound = known_remaining(message as usize)
            .map_or(FATAL_MESSAGE_SCAN_LIMIT, |remaining| {
                remaining.min(FATAL_MESSAGE_SCAN_LIMIT)
            });
        let (len, terminated) = unsafe { scan_c_string(message, Some(bound)) };
        if terminated {
            // SAFETY: scan_c_string observed len readable bytes before the NUL.
            unsafe { std::slice::from_raw_parts(message.cast::<u8>(), len) }
        } else {
            fallback.as_slice()
        }
    };

    unsafe {
        let _ = raw_syscall::sys_write(2, message_bytes.as_ptr(), message_bytes.len());
        if message_bytes.last().copied() != Some(b'\n') {
            let _ = raw_syscall::sys_write(2, b"\n".as_ptr(), 1);
        }
        crate::stdlib_abi::abort();
    }
}

// ===========================================================================
// 4 GLIBC_PRIVATE / GLIBC_2.2.5 last-mile internal symbols (bd-kapb7)
// ===========================================================================
//
// glibc exposes a small set of "private" globals/functions that link-time
// consumers (the dynamic linker, libthread_db, internal printf, mallinfo
// users) expect to resolve. The other internal data symbols of this family
// (__abort_msg, __nptl_*, __pthread_keys, __resp) already exist elsewhere
// in this crate. The four below close the remaining gap.

/// `__libc_dlerror_result` — TLS slot holding the per-thread last
/// dlerror() result struct. Normal interpose builds must keep this as a TLS
/// export: host glibc's `__libc_dlerror_result_free` accesses it through the
/// thread pointer, and a plain object export corrupts that offset under
/// LD_PRELOAD interposition.
///
/// Direct-link replacement fixtures still link alongside host startup objects
/// while the L2 artifact is being proven, so this must remain a TLS object
/// there too. Rust code must not touch this symbol in the owned-TLS lane; the
/// runtime `dlerror()` state stays backed by `DLERROR_OWNED_TLS`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
#[thread_local]
pub static mut __libc_dlerror_result: *mut c_void = std::ptr::null_mut();

/// `_itoa_lower_digits` — 36-byte base-36 lower-case digit lookup table
/// matching glibc `stdio-common/_itoa.c` (`st_size = 36`).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static _itoa_lower_digits: [c_char; 36] = [
    b'0' as c_char,
    b'1' as c_char,
    b'2' as c_char,
    b'3' as c_char,
    b'4' as c_char,
    b'5' as c_char,
    b'6' as c_char,
    b'7' as c_char,
    b'8' as c_char,
    b'9' as c_char,
    b'a' as c_char,
    b'b' as c_char,
    b'c' as c_char,
    b'd' as c_char,
    b'e' as c_char,
    b'f' as c_char,
    b'g' as c_char,
    b'h' as c_char,
    b'i' as c_char,
    b'j' as c_char,
    b'k' as c_char,
    b'l' as c_char,
    b'm' as c_char,
    b'n' as c_char,
    b'o' as c_char,
    b'p' as c_char,
    b'q' as c_char,
    b'r' as c_char,
    b's' as c_char,
    b't' as c_char,
    b'u' as c_char,
    b'v' as c_char,
    b'w' as c_char,
    b'x' as c_char,
    b'y' as c_char,
    b'z' as c_char,
];

/// `__libc_fcntl64(fd, cmd, arg) -> int` — GLIBC_PRIVATE 64-bit
/// fcntl shim. Forwards to the host `fcntl` with the third
/// argument passed through verbatim (the only callers of this
/// internal entry are glibc's own LFS variants, which always
/// pass an integer-or-pointer-width arg).
///
/// # Safety
///
/// `fd` must be a valid file descriptor for the requested `cmd`.
/// `arg` must match the `cmd` contract per `fcntl(2)`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C-unwind" fn __libc_fcntl64(
    fd: c_int,
    cmd: c_int,
    arg: std::ffi::c_long,
) -> c_int {
    unsafe { crate::io_abi::fcntl_cp(fd, cmd, arg) }
}

/// `__libc_mallinfo() -> struct mallinfo` — GLIBC_2.2.5 alias for
/// `mallinfo()`. Reports FrankenLibC allocator counters without
/// re-entering host libc from replacement mode.
///
/// # Safety
///
/// Trivially safe at the FFI boundary; documented `unsafe extern "C"`
/// for symmetry with the rest of the GLIBC_PRIVATE shims.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __libc_mallinfo() -> libc::mallinfo {
    let info = unsafe { crate::malloc_abi::mallinfo() };
    libc::mallinfo {
        arena: info.arena,
        ordblks: info.ordblks,
        smblks: info.smblks,
        hblks: info.hblks,
        hblkhd: info.hblkhd,
        usmblks: info.usmblks,
        fsmblks: info.fsmblks,
        uordblks: info.uordblks,
        fordblks: info.fordblks,
        keepcost: info.keepcost,
    }
}

// ===========================================================================
// 51 GLIBC_PRIVATE _thread_db_* libthread_db.so.1 introspection constants
// (bd-qn6q1)
// ===========================================================================
//
// libthread_db.so.1 is loaded by gdb when it attaches to a process to walk
// the in-memory pthread structs. It reads a fixed set of size_t constants
// from the libc image (offsets/sizes within glibc's internal `struct
// pthread`, dtv slots, etc.). FrankenLibC owns its own thread state and
// does not expose a glibc-shaped `struct pthread`, so we ship zeroed
// placeholders. gdb's libthread_db will see all-zero offsets, decide it
// can't introspect the thread layout, and report "thread debugging not
// supported on this binary" — graceful degradation rather than crashing
// the loader.
//
// Each symbol matches glibc's read-only `R` linkage; consumers always
// treat them as `const size_t`.

macro_rules! td_const {
    ($($name:ident),* $(,)?) => {
        $(
            #[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
            #[allow(non_upper_case_globals)]
            pub static $name: usize = 0;
        )*
    };
}

td_const!(
    _thread_db___nptl_last_event,
    _thread_db___nptl_nthreads,
    _thread_db___nptl_rtld_global,
    _thread_db___pthread_keys,
    _thread_db_const_thread_area,
    _thread_db_dtv_dtv,
    _thread_db_dtv_slotinfo_gen,
    _thread_db_dtv_slotinfo_list_len,
    _thread_db_dtv_slotinfo_list_next,
    _thread_db_dtv_slotinfo_list_slotinfo,
    _thread_db_dtv_slotinfo_map,
    _thread_db_dtv_t_counter,
    _thread_db_dtv_t_pointer_val,
    _thread_db_link_map_l_tls_modid,
    _thread_db_link_map_l_tls_offset,
    _thread_db_list_t_next,
    _thread_db_list_t_prev,
    _thread_db_pthread_cancelhandling,
    _thread_db_pthread_dtvp,
    _thread_db_pthread_eventbuf,
    _thread_db_pthread_eventbuf_eventmask,
    _thread_db_pthread_eventbuf_eventmask_event_bits,
    _thread_db_pthread_key_data_data,
    _thread_db_pthread_key_data_level2_data,
    _thread_db_pthread_key_data_seq,
    _thread_db_pthread_key_struct_destr,
    _thread_db_pthread_key_struct_seq,
    _thread_db_pthread_list,
    _thread_db_pthread_nextevent,
    _thread_db_pthread_report_events,
    _thread_db_pthread_schedparam_sched_priority,
    _thread_db_pthread_schedpolicy,
    _thread_db_pthread_specific,
    _thread_db_pthread_start_routine,
    _thread_db_pthread_tid,
    _thread_db_rtld_global__dl_stack_used,
    _thread_db_rtld_global__dl_stack_user,
    _thread_db_rtld_global__dl_tls_dtv_slotinfo_list,
    _thread_db_sizeof_dtv_slotinfo,
    _thread_db_sizeof_dtv_slotinfo_list,
    _thread_db_sizeof_list_t,
    _thread_db_sizeof_pthread,
    _thread_db_sizeof_pthread_key_data,
    _thread_db_sizeof_pthread_key_data_level2,
    _thread_db_sizeof_pthread_key_struct,
    _thread_db_sizeof_td_eventbuf_t,
    _thread_db_sizeof_td_thr_events_t,
    _thread_db_td_eventbuf_t_eventdata,
    _thread_db_td_eventbuf_t_eventnum,
    _thread_db_td_thr_events_t_event_bits,
);
