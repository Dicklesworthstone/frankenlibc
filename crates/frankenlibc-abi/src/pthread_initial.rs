//! The initial thread has no clone handle or owned stack to reclaim. Keep its
//! join result and completion word alive for workers after it calls pthread_exit.
use super::{MAIN_THREAD_FL_NAME, raw_syscall, wait_for_native_exit};
use core::ffi::{c_int, c_void};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

const JOINABLE: i32 = 0;
const DETACHED: i32 = 1;
const JOINED: i32 = 2;
const CLONE_SURVIVOR: i32 = 3;

static OWNS_MAIN: AtomicBool = AtomicBool::new(cfg!(feature = "standalone"));
static STATE: AtomicI32 = AtomicI32::new(JOINABLE);
static ALIVE: AtomicI32 = AtomicI32::new(1);
static RESULT: AtomicUsize = AtomicUsize::new(0);

pub(super) fn matches(thread: libc::pthread_t) -> bool {
    // A forked native worker keeps its clone handle even as group leader.
    // Only an initial thread without such a handle uses a numeric name.
    if thread == 0 || thread > i32::MAX as libc::pthread_t || !OWNS_MAIN.load(Ordering::Acquire) {
        return false;
    }
    let name = MAIN_THREAD_FL_NAME.load(Ordering::Acquire);
    let name = if name == 0 {
        raw_syscall::sys_getpid() as usize
    } else {
        name
    };
    thread as usize == name && STATE.load(Ordering::Acquire) != CLONE_SURVIVOR
}

pub(super) fn enable_owned_main() {
    OWNS_MAIN.store(true, Ordering::Release);
}

pub(super) fn owns_caller(tid: i32) -> bool {
    OWNS_MAIN.load(Ordering::Acquire)
        && tid == raw_syscall::sys_getpid()
        && STATE.load(Ordering::Acquire) != CLONE_SURVIVOR
}

pub(super) fn reset_after_fork(native_worker: bool) {
    // A clone-created survivor keeps its original ThreadHandle. A fork by the
    // initial thread keeps its detach state and gets a fresh completion word.
    if native_worker {
        STATE.store(CLONE_SURVIVOR, Ordering::Release);
    } else {
        ALIVE.store(1, Ordering::Release);
    }
}

pub(super) fn record_result(result: *mut c_void) {
    RESULT.store(result as usize, Ordering::Release);
}

pub(super) fn detached() -> bool {
    STATE.load(Ordering::Acquire) == DETACHED
}

pub(super) fn detach() -> c_int {
    match STATE.compare_exchange(JOINABLE, DETACHED, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => 0,
        Err(DETACHED) => libc::EINVAL,
        Err(_) => libc::ESRCH,
    }
}

pub(super) unsafe fn join(
    result: *mut *mut c_void,
    caller: usize,
    deadline: Option<(c_int, *const libc::timespec)>,
    try_only: bool,
) -> c_int {
    match STATE.load(Ordering::Acquire) {
        DETACHED => return libc::EINVAL,
        JOINED => return libc::ESRCH,
        _ => {}
    }
    if try_only && ALIVE.load(Ordering::Acquire) != 0 {
        return libc::EBUSY;
    }
    // The futex wait and both cancellation checks finish before any claim.
    let rc = unsafe { wait_for_native_exit(&ALIVE, caller, deadline) };
    if rc != 0 {
        return rc;
    }
    match STATE.compare_exchange(JOINABLE, JOINED, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {
            if !result.is_null() {
                // SAFETY: the successful joiner owns the caller's output slot.
                unsafe { result.write(RESULT.load(Ordering::Acquire) as *mut c_void) };
            }
            0
        }
        Err(DETACHED) => libc::EINVAL,
        Err(_) => libc::ESRCH,
    }
}

/// Run after cleanup callbacks, immediately before SYS_exit. Preserve a
/// clear-TID address previously installed by the application. The normal
/// standalone leader has no such address, so let Linux publish its exit.
pub(super) fn arm_exit_wake() {
    // No application handler may run after publication, including when the
    // kernel clear-TID address belongs to the application and we wake directly.
    let blocked = u64::MAX;
    // SAFETY: Linux uses an eight-byte kernel sigset on the supported targets.
    let _ = unsafe {
        raw_syscall::sys_rt_sigprocmask(
            libc::SIG_SETMASK,
            (&raw const blocked).cast(),
            core::ptr::null_mut(),
            core::mem::size_of::<u64>(),
        )
    };
    let mut existing = 0usize;
    let queried = raw_syscall::sys_prctl(
        libc::PR_GET_TID_ADDRESS,
        (&raw mut existing) as usize,
        0,
        0,
        0,
    );
    if queried.is_ok()
        && existing == 0
        && raw_syscall::sys_set_tid_address(ALIVE.as_ptr() as usize) > 0
    {
        return;
    }
    // The kernel slot is occupied or unavailable. All user code and TSD
    // teardown have finished, and the initial stack is process-owned.
    // Wake every waiter so concurrent joiners cannot be stranded.
    ALIVE.store(0, Ordering::Release);
    // SAFETY: this process-lifetime, aligned word is still live after exit.
    let _ = unsafe {
        raw_syscall::sys_futex(
            ALIVE.as_ptr().cast(),
            libc::FUTEX_WAKE,
            i32::MAX as u32,
            0,
            0,
            0,
        )
    };
}
