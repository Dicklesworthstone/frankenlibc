#![cfg(target_os = "linux")]

//! Integration tests for `<spawn.h>` and process ABI entrypoints.
//!
//! Tests cover posix_spawn attribute and file action lifecycle:
//! init/destroy, flag get/set, signal set get/set, pgroup, sched params,
//! file actions (addclose, adddup2, addopen, addchdir_np, addfchdir_np).
//!
//! Fork/exec/wait tests are in separate integration test suites
//! because they require child process creation.

use std::ffi::{CString, c_char, c_int, c_void};
use std::os::unix::fs::symlink;
use std::os::unix::io::AsRawFd;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use frankenlibc_abi::glibc_internal_abi::{pidfd_spawn, pidfd_spawnp};
use frankenlibc_abi::malloc_abi::{free, malloc};
use frankenlibc_abi::process_abi::*;
use frankenlibc_abi::unistd_abi::{
    posix_spawn_file_actions_addclosefrom_np, posix_spawn_file_actions_addtcsetpgrp_np,
    posix_spawnattr_getcgroup_np, posix_spawnattr_setcgroup_np,
};

/// Serializes tests that fork+wait with pid=-1 (wait, wait3) to prevent
/// them from reaping children belonging to other concurrent tests. Acquire it
/// poison-tolerantly: one failing assertion panics while holding the guard, and a
/// poison-intolerant acquire would turn that single failure into a phantom failure in
/// every test that runs afterwards (bd-9ri7g1).
static FORK_WAIT_ANY_LOCK: Mutex<()> = Mutex::new(());

// Allocation-failure injection is a direct Rust-linked ABI test. Keep its
// allocator out of release binaries whose libc exports may be interposed.
#[cfg(debug_assertions)]
mod spawn_allocation_fault {
    use super::c_int;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicI32, AtomicIsize, AtomicUsize, Ordering};

    // Fail a real Rust allocation in exactly one test thread. Other tests and
    // libtest continue using System. The fault window includes only a single C
    // entrypoint, never assertion formatting or process-launch test machinery.
    static ALLOCATION_FAULT_TID: AtomicI32 = AtomicI32::new(0);
    static ALLOCATION_FAULT_AFTER: AtomicUsize = AtomicUsize::new(0);
    static ALLOCATION_FAULT_HITS: AtomicUsize = AtomicUsize::new(0);
    static ALLOCATION_FAULT_LIVE: AtomicIsize = AtomicIsize::new(0);

    struct SpawnFaultAllocator;

    fn allocation_fault_active() -> bool {
        let tid = ALLOCATION_FAULT_TID.load(Ordering::Acquire);
        tid != 0 && tid == frankenlibc_core::syscall::sys_gettid()
    }

    fn reject_spawn_allocation() -> bool {
        if !allocation_fault_active() {
            return false;
        }
        let remaining = ALLOCATION_FAULT_AFTER.load(Ordering::Relaxed);
        if remaining == 0 {
            ALLOCATION_FAULT_HITS.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            ALLOCATION_FAULT_AFTER.store(remaining - 1, Ordering::Relaxed);
            false
        }
    }

    // SAFETY: rejected allocations return null without altering existing storage.
    // Every other request is forwarded to System with the original arguments.
    unsafe impl GlobalAlloc for SpawnFaultAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if reject_spawn_allocation() {
                return std::ptr::null_mut();
            }
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() && allocation_fault_active() {
                ALLOCATION_FAULT_LIVE.fetch_add(1, Ordering::Relaxed);
            }
            ptr
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            if reject_spawn_allocation() {
                return std::ptr::null_mut();
            }
            let ptr = unsafe { System.alloc_zeroed(layout) };
            if !ptr.is_null() && allocation_fault_active() {
                ALLOCATION_FAULT_LIVE.fetch_add(1, Ordering::Relaxed);
            }
            ptr
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            if reject_spawn_allocation() {
                return std::ptr::null_mut();
            }
            unsafe { System.realloc(ptr, layout, size) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if allocation_fault_active() {
                ALLOCATION_FAULT_LIVE.fetch_sub(1, Ordering::Relaxed);
            }
            unsafe { System.dealloc(ptr, layout) };
        }
    }

    #[global_allocator]
    static ALLOCATOR: SpawnFaultAllocator = SpawnFaultAllocator;

    struct AllocationFault;

    impl Drop for AllocationFault {
        fn drop(&mut self) {
            ALLOCATION_FAULT_TID.store(0, Ordering::Release);
        }
    }

    pub(super) fn fail_allocation_after(
        allowed: usize,
        call: impl FnOnce() -> c_int,
    ) -> (c_int, usize, isize) {
        assert_eq!(ALLOCATION_FAULT_TID.load(Ordering::Acquire), 0);
        ALLOCATION_FAULT_AFTER.store(allowed, Ordering::Relaxed);
        ALLOCATION_FAULT_HITS.store(0, Ordering::Relaxed);
        ALLOCATION_FAULT_LIVE.store(0, Ordering::Relaxed);
        let tid = frankenlibc_core::syscall::sys_gettid();
        ALLOCATION_FAULT_TID.store(tid, Ordering::Release);
        let fault = AllocationFault;
        let result = call();
        drop(fault);
        (
            result,
            ALLOCATION_FAULT_HITS.load(Ordering::Relaxed),
            ALLOCATION_FAULT_LIVE.load(Ordering::Relaxed),
        )
    }
}

#[cfg(debug_assertions)]
use spawn_allocation_fault::fail_allocation_after;

// ===========================================================================
// posix_spawnattr lifecycle: init / destroy
// ===========================================================================

// The opaque posix_spawnattr_t struct needs enough space for magic + pointer.
// On glibc it's typically 336 bytes. We use 512 to be safe.
// Must be 8-byte aligned because process_abi writes u64 at offset 0.
#[repr(C, align(8))]
struct AlignedBuf([u8; 512]);

impl AlignedBuf {
    fn new() -> Self {
        Self([0u8; 512])
    }
    fn as_mut_ptr(&mut self) -> *mut u8 {
        self.0.as_mut_ptr()
    }
    fn as_ptr(&self) -> *const u8 {
        self.0.as_ptr()
    }
}

unsafe fn malloc_unterminated(bytes: &[u8]) -> *mut c_char {
    let ptr = unsafe { malloc(bytes.len()).cast::<c_char>() };
    assert!(!ptr.is_null());
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr.cast::<u8>(), bytes.len()) };
    ptr
}

fn pid_from_fdinfo(pidfd: c_int) -> Option<libc::pid_t> {
    let path = format!("/proc/self/fdinfo/{pidfd}");
    let fdinfo = std::fs::read_to_string(path).ok()?;
    fdinfo.lines().find_map(|line| {
        let value = line.strip_prefix("Pid:")?.trim();
        value.parse::<libc::pid_t>().ok().filter(|pid| *pid > 0)
    })
}

fn wait_for_pidfd_child(pidfd: c_int) {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::waitid(libc::P_PIDFD, pidfd as libc::id_t, &mut info, libc::WEXITED) };
    if rc == 0 {
        return;
    }

    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    let pid = match pid_from_fdinfo(pidfd) {
        Some(pid) => pid,
        None => {
            panic!(
                "waitid(P_PIDFD) failed with errno {err}, and fdinfo did not expose a child pid"
            );
        }
    };

    let mut status: c_int = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(
        waited, pid,
        "fallback waitpid({pid}) after waitid(P_PIDFD) errno {err} failed"
    );
}

#[test]
fn spawnattr_init_destroy() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    let rc = unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };
    assert_eq!(rc, 0, "init should succeed");

    let rc = unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
    assert_eq!(rc, 0, "destroy should succeed");
}

#[test]
fn spawnattr_init_null_returns_einval() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rc = unsafe { posix_spawnattr_init(std::ptr::null_mut()) };
    assert_eq!(rc, libc::EINVAL);
}

#[test]
fn spawnattr_destroy_null_returns_einval() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rc = unsafe { posix_spawnattr_destroy(std::ptr::null_mut()) };
    assert_eq!(rc, libc::EINVAL);
}

#[test]
fn spawnattr_destroy_uninitialized_returns_einval() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    let rc = unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
    assert_eq!(
        rc,
        libc::EINVAL,
        "destroy uninitialized should return EINVAL"
    );
}

// ===========================================================================
// posix_spawnattr flags
// ===========================================================================

#[test]
fn spawnattr_flags_default_zero() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    let mut flags: libc::c_short = -1;
    let rc = unsafe { posix_spawnattr_getflags(attr.as_ptr().cast(), &mut flags) };
    assert_eq!(rc, 0);
    assert_eq!(flags, 0, "default flags should be 0");

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

#[test]
/// Expectations are what live glibc 2.42 produced, via python3 ctypes against libc.so.6 with
/// explicit argtypes (`ldd (Ubuntu GLIBC 2.42-0ubuntu3.1) 2.42`):
///
/// ```text
/// setflags(0x1234) rc=22(EINVAL)  getflags -> 0x0000 (unchanged)
/// setflags(0x01ff) rc=0           getflags -> 0x01ff
/// setflags(0x0200) rc=22(EINVAL)  getflags -> 0x01ff (prior value intact)
/// setflags(0x0100) rc=0           getflags -> 0x0100
/// ```
///
/// Until bd-lkvixl fl stored any value, and this arm asserted that permissive behavior; it went
/// red when the fix landed rather than proving it. bd-o7fqu2.
fn spawnattr_flags_roundtrip() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    let read_flags = |attr: &AlignedBuf| {
        let mut flags: libc::c_short = -1;
        let rc = unsafe { posix_spawnattr_getflags(attr.as_ptr().cast(), &mut flags) };
        assert_eq!(rc, 0, "getflags on an initialized attr always succeeds");
        flags
    };

    // Accepted values roundtrip. 0x1FF is the full mask; 0x80 is SETSID and
    // 0x100 is SETCGROUP, the two highest bits, which a narrower mask would drop.
    for accepted in [0x0000, 0x007f, 0x0080, 0x0100, 0x01ff] {
        let rc = unsafe { posix_spawnattr_setflags(attr.as_mut_ptr().cast(), accepted) };
        assert_eq!(rc, 0, "setflags(0x{accepted:04x}) is inside ALL_FLAGS");
        assert_eq!(read_flags(&attr), accepted);
    }

    // Anything outside ALL_FLAGS is EINVAL, and — the part the old permissive
    // arm could not see — a rejected call must leave the stored value alone.
    let rc = unsafe { posix_spawnattr_setflags(attr.as_mut_ptr().cast(), 0x01ff) };
    assert_eq!(rc, 0);
    for rejected in [0x0200, 0x1234, 0x7fff] {
        let rc = unsafe { posix_spawnattr_setflags(attr.as_mut_ptr().cast(), rejected) };
        assert_eq!(
            rc,
            libc::EINVAL,
            "setflags(0x{rejected:04x}) has bits outside ALL_FLAGS (0x1FF)"
        );
        assert_eq!(
            read_flags(&attr),
            0x01ff,
            "a rejected setflags(0x{rejected:04x}) must not mutate the stored flags"
        );
    }

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

// ===========================================================================
// posix_spawnattr pgroup
// ===========================================================================

#[test]
fn spawnattr_pgroup_default_zero() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    let mut pgroup: libc::pid_t = -1;
    let rc = unsafe { posix_spawnattr_getpgroup(attr.as_ptr().cast(), &mut pgroup) };
    assert_eq!(rc, 0);
    assert_eq!(pgroup, 0, "default pgroup should be 0");

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

#[test]
fn spawnattr_pgroup_roundtrip() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    let rc = unsafe { posix_spawnattr_setpgroup(attr.as_mut_ptr().cast(), 42) };
    assert_eq!(rc, 0);

    let mut pgroup: libc::pid_t = 0;
    let rc = unsafe { posix_spawnattr_getpgroup(attr.as_ptr().cast(), &mut pgroup) };
    assert_eq!(rc, 0);
    assert_eq!(pgroup, 42);

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

// ===========================================================================
// posix_spawnattr sched policy
// ===========================================================================

#[test]
fn spawnattr_schedpolicy_default_zero() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    let mut policy: c_int = -1;
    let rc = unsafe { posix_spawnattr_getschedpolicy(attr.as_ptr().cast(), &mut policy) };
    assert_eq!(rc, 0);
    assert_eq!(policy, 0);

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

#[test]
fn spawnattr_schedpolicy_roundtrip() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    let rc = unsafe { posix_spawnattr_setschedpolicy(attr.as_mut_ptr().cast(), libc::SCHED_RR) };
    assert_eq!(rc, 0);

    let mut policy: c_int = 0;
    let rc = unsafe { posix_spawnattr_getschedpolicy(attr.as_ptr().cast(), &mut policy) };
    assert_eq!(rc, 0);
    assert_eq!(policy, libc::SCHED_RR);

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

// ===========================================================================
// posix_spawnattr schedparam
// ===========================================================================

#[test]
fn spawnattr_schedparam_roundtrip() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    let param_in = libc::sched_param { sched_priority: 10 };
    let rc = unsafe { posix_spawnattr_setschedparam(attr.as_mut_ptr().cast(), &param_in) };
    assert_eq!(rc, 0);

    let mut param_out: libc::sched_param = unsafe { std::mem::zeroed() };
    let rc = unsafe { posix_spawnattr_getschedparam(attr.as_ptr().cast(), &mut param_out) };
    assert_eq!(rc, 0);
    assert_eq!(param_out.sched_priority, 10);

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

// ===========================================================================
// posix_spawnattr signal sets
// ===========================================================================

#[test]
fn spawnattr_sigdefault_roundtrip() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    // Set SIGCHLD in sigdefault
    let mut sigset: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut sigset);
        libc::sigaddset(&mut sigset, libc::SIGCHLD);
    }
    let rc = unsafe { posix_spawnattr_setsigdefault(attr.as_mut_ptr().cast(), &sigset) };
    assert_eq!(rc, 0);

    // Read it back
    let mut out: libc::sigset_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { posix_spawnattr_getsigdefault(attr.as_ptr().cast(), &mut out) };
    assert_eq!(rc, 0);
    assert_eq!(
        unsafe { libc::sigismember(&out, libc::SIGCHLD) },
        1,
        "SIGCHLD should be in sigdefault"
    );
    assert_eq!(
        unsafe { libc::sigismember(&out, libc::SIGTERM) },
        0,
        "SIGTERM should NOT be in sigdefault"
    );

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

#[test]
fn spawnattr_sigmask_roundtrip() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    let mut sigset: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut sigset);
        libc::sigaddset(&mut sigset, libc::SIGUSR1);
        libc::sigaddset(&mut sigset, libc::SIGUSR2);
    }
    let rc = unsafe { posix_spawnattr_setsigmask(attr.as_mut_ptr().cast(), &sigset) };
    assert_eq!(rc, 0);

    let mut out: libc::sigset_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { posix_spawnattr_getsigmask(attr.as_ptr().cast(), &mut out) };
    assert_eq!(rc, 0);
    assert_eq!(unsafe { libc::sigismember(&out, libc::SIGUSR1) }, 1);
    assert_eq!(unsafe { libc::sigismember(&out, libc::SIGUSR2) }, 1);
    assert_eq!(unsafe { libc::sigismember(&out, libc::SIGINT) }, 0);

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

// ===========================================================================
// posix_spawn_file_actions lifecycle: init / destroy
// ===========================================================================

#[test]
fn file_actions_init_destroy() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    let rc = unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };
    assert_eq!(rc, 0);

    let rc = unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
    assert_eq!(rc, 0);
}

#[test]
fn file_actions_init_null_returns_einval() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rc = unsafe { posix_spawn_file_actions_init(std::ptr::null_mut()) };
    assert_eq!(rc, libc::EINVAL);
}

// ===========================================================================
// posix_spawn_file_actions_add*
// ===========================================================================

#[test]
fn file_actions_addclose() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    let rc = unsafe { posix_spawn_file_actions_addclose(fa.as_mut_ptr().cast(), 3) };
    assert_eq!(rc, 0, "addclose should succeed");

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

#[test]
fn file_actions_adddup2() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    let rc = unsafe { posix_spawn_file_actions_adddup2(fa.as_mut_ptr().cast(), 1, 2) };
    assert_eq!(rc, 0, "adddup2 should succeed");

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

#[test]
fn file_actions_addopen() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    let path = CString::new("/dev/null").unwrap();
    let rc = unsafe {
        posix_spawn_file_actions_addopen(
            fa.as_mut_ptr().cast(),
            3,
            path.as_ptr(),
            libc::O_RDONLY,
            0o644,
        )
    };
    assert_eq!(rc, 0, "addopen should succeed");

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

#[test]
fn file_actions_addchdir_np() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    let path = CString::new("/tmp").unwrap();
    let rc = unsafe { posix_spawn_file_actions_addchdir_np(fa.as_mut_ptr().cast(), path.as_ptr()) };
    assert_eq!(rc, 0, "addchdir_np should succeed");

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

#[test]
fn file_actions_addfchdir_np() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    let rc = unsafe { posix_spawn_file_actions_addfchdir_np(fa.as_mut_ptr().cast(), 0) };
    assert_eq!(rc, 0, "addfchdir_np should succeed");

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

#[test]
fn file_actions_addclosefrom_np() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    let rc = unsafe { posix_spawn_file_actions_addclosefrom_np(fa.as_mut_ptr().cast(), 5) };
    assert_eq!(rc, 0, "addclosefrom_np should succeed");

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

#[test]
fn file_actions_addtcsetpgrp_np() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    let rc = unsafe { posix_spawn_file_actions_addtcsetpgrp_np(fa.as_mut_ptr().cast(), 0) };
    assert_eq!(rc, 0, "addtcsetpgrp_np should succeed");

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

#[test]
fn file_actions_multiple() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    // Chain multiple actions
    let path = CString::new("/dev/null").unwrap();
    assert_eq!(
        unsafe { posix_spawn_file_actions_addclose(fa.as_mut_ptr().cast(), 3) },
        0
    );
    assert_eq!(
        unsafe { posix_spawn_file_actions_adddup2(fa.as_mut_ptr().cast(), 1, 2) },
        0
    );
    assert_eq!(
        unsafe {
            posix_spawn_file_actions_addopen(
                fa.as_mut_ptr().cast(),
                4,
                path.as_ptr(),
                libc::O_RDONLY,
                0,
            )
        },
        0
    );

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

// ===========================================================================
// Null safety for accessors
// ===========================================================================

#[test]
fn spawnattr_getflags_null_attr() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut flags: libc::c_short = 0;
    let rc = unsafe { posix_spawnattr_getflags(std::ptr::null(), &mut flags) };
    assert_eq!(rc, libc::EINVAL);
}

#[test]
fn spawnattr_getpgroup_null_out() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    let rc = unsafe { posix_spawnattr_getpgroup(attr.as_ptr().cast(), std::ptr::null_mut()) };
    assert_eq!(rc, libc::EINVAL);

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

#[test]
fn spawnattr_cgroup_default_and_roundtrip() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    let mut cgroup = 123;
    let rc = unsafe { posix_spawnattr_getcgroup_np(attr.as_ptr().cast(), &mut cgroup) };
    assert_eq!(rc, 0);
    // Independent GNU 2.41 accessor probe: init zeroes this attribute; the
    // SETCGROUP flag, not a sentinel descriptor, decides whether it is used.
    assert_eq!(
        cgroup, 0,
        "default cgroup fd should match GNU initialization"
    );

    let dev_null = std::fs::File::open("/dev/null").unwrap();
    let rc =
        unsafe { posix_spawnattr_setcgroup_np(attr.as_mut_ptr().cast(), dev_null.as_raw_fd()) };
    assert_eq!(rc, 0);

    let mut out = -1;
    let rc = unsafe { posix_spawnattr_getcgroup_np(attr.as_ptr().cast(), &mut out) };
    assert_eq!(rc, 0);
    assert_eq!(out, dev_null.as_raw_fd());

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

// ===========================================================================
// posix_spawnp (smoke test with /bin/true)
// ===========================================================================

#[test]
fn posix_spawnp_true() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cmd = CString::new("/bin/true").unwrap();
    let argv: [*const std::ffi::c_char; 2] = [cmd.as_ptr(), std::ptr::null()];
    let mut pid: libc::pid_t = 0;

    let rc = unsafe {
        posix_spawnp(
            &mut pid,
            cmd.as_ptr(),
            std::ptr::null(),     // file_actions
            std::ptr::null(),     // attrp
            argv.as_ptr().cast(), // argv
            std::ptr::null(),     // envp (inherit)
        )
    };
    assert_eq!(rc, 0, "posix_spawnp(/bin/true) should succeed");
    assert!(pid > 0, "child pid should be positive");

    // Wait for child
    let mut status: c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "child should exit 0"
    );
}

#[test]
fn posix_spawnp_missing_binary_returns_enoent() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let missing =
        CString::new("frankenlibc_nonexistent_spawn_binary_9f1e62f4b2c1478ab5f92cf0").unwrap();
    let argv: [*const c_char; 2] = [missing.as_ptr(), std::ptr::null()];
    let mut pid: libc::pid_t = -1;

    let rc = unsafe {
        posix_spawnp(
            &mut pid,
            missing.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            argv.as_ptr().cast(),
            std::ptr::null(),
        )
    };

    assert_eq!(
        rc,
        libc::ENOENT,
        "posix_spawnp should surface ENOENT when PATH search finds nothing"
    );
    assert_eq!(pid, -1, "pid must remain unchanged on spawn failure");
}

#[test]
fn posix_spawnp_skips_tracked_unterminated_path_env() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let missing =
        CString::new("frankenlibc_nonexistent_spawn_binary_526e67273888434d98d12286").unwrap();
    let argv: [*const c_char; 2] = [missing.as_ptr(), std::ptr::null()];
    let path_env = unsafe { malloc_unterminated(b"PATH=/definitely_missing_frankenlibc") };
    let envp: [*mut c_char; 2] = [path_env, std::ptr::null_mut()];
    let mut pid: libc::pid_t = -1;

    let rc = unsafe {
        posix_spawnp(
            &mut pid,
            missing.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            argv.as_ptr().cast(),
            envp.as_ptr().cast(),
        )
    };

    unsafe { free(path_env.cast::<c_void>()) };

    assert_eq!(rc, libc::ENOENT);
    assert_eq!(pid, -1, "pid must remain unchanged on spawn failure");
}

#[test]
fn posix_spawn_closefrom_np_closes_high_fd_in_child() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let file = std::fs::File::open("/dev/null").unwrap();
    let high_fd: c_int = 200;
    let dup_rc = unsafe { libc::dup2(file.as_raw_fd(), high_fd) };
    assert_eq!(
        dup_rc, high_fd,
        "dup2 should place test fd at a high descriptor"
    );

    let mut fa = AlignedBuf::new();
    assert_eq!(
        unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) },
        0
    );
    assert_eq!(
        unsafe { posix_spawn_file_actions_addclosefrom_np(fa.as_mut_ptr().cast(), high_fd) },
        0
    );

    let shell = CString::new("/bin/sh").unwrap();
    let script = CString::new(format!("test ! -e /proc/self/fd/{high_fd}")).unwrap();
    let argv: [*const c_char; 4] = [
        shell.as_ptr(),
        c"-c".as_ptr(),
        script.as_ptr(),
        std::ptr::null(),
    ];
    let mut pid: libc::pid_t = 0;
    let rc = unsafe {
        posix_spawn(
            &mut pid,
            shell.as_ptr(),
            fa.as_ptr().cast(),
            std::ptr::null(),
            argv.as_ptr().cast(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0, "posix_spawn with closefrom_np should succeed");

    let mut status = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "child should observe fd {high_fd} closed after closefrom_np"
    );

    assert_eq!(unsafe { libc::close(high_fd) }, 0);
    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

#[test]
fn execvp_continues_path_search_after_eacces() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!("frankenlibc_execvp_path_{uniq}"));
    let deny_dir = base.join("deny");
    let ok_dir = base.join("ok");
    std::fs::create_dir_all(&deny_dir).unwrap();
    std::fs::create_dir_all(&ok_dir).unwrap();

    let cmd_name = "frankenlibc_execvp_probe";
    let deny_cmd = deny_dir.join(cmd_name);
    std::fs::write(&deny_cmd, b"#!/bin/sh\nexit 66\n").unwrap();
    std::fs::set_permissions(
        &deny_cmd,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    )
    .unwrap();

    let ok_cmd = ok_dir.join(cmd_name);
    symlink("/bin/true", &ok_cmd).unwrap();

    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork should succeed in execvp path-search test");

    if pid == 0 {
        let path = CString::new(format!("{}:{}", deny_dir.display(), ok_dir.display())).unwrap();
        let key = CString::new("PATH").unwrap();
        unsafe { libc::setenv(key.as_ptr(), path.as_ptr(), 1) };

        let cmd = CString::new(cmd_name).unwrap();
        let argv: [*const c_char; 2] = [cmd.as_ptr(), std::ptr::null()];
        let rc = unsafe { execvp(cmd.as_ptr(), argv.as_ptr()) };
        let err = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };
        let code = if rc == -1 { 100 + (err & 0x7f) } else { 127 };
        unsafe { libc::_exit(code) };
    }

    let mut status = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid);
    assert!(
        libc::WIFEXITED(status),
        "child should exit normally after execvp path resolution"
    );
    assert_eq!(
        libc::WEXITSTATUS(status),
        0,
        "execvp must keep searching PATH after EACCES and execute later candidate"
    );

    let _ = std::fs::remove_file(&ok_cmd);
    let _ = std::fs::remove_file(&deny_cmd);
    let _ = std::fs::remove_dir(&ok_dir);
    let _ = std::fs::remove_dir(&deny_dir);
    let _ = std::fs::remove_dir(&base);
}

// ===========================================================================
// fork + waitpid
// ===========================================================================

#[test]
fn fork_and_waitpid_child_exits_zero() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork should succeed");

    if pid == 0 {
        // Child: exit immediately with code 0
        unsafe { libc::_exit(0) };
    }

    // Parent: wait for child
    let mut status: c_int = 0;
    let waited = unsafe { waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid, "waitpid should return the child pid");
    assert!(libc::WIFEXITED(status), "child should have exited normally");
    assert_eq!(libc::WEXITSTATUS(status), 0, "child exit code should be 0");
}

/// A child that forks again (tar -z, shells, make) must not hang. fork holds
/// ENVIRON_LOCK across the clone; its owner is recorded by TID, and the child's
/// TID differs, so before bd-rc0923-epic-eeuy4f.5 the child's guard drop was a
/// no-op and its own fork spun forever on the stale owner.
#[test]
fn fork_inside_forked_child_does_not_hang() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork should succeed");
    if pid == 0 {
        // Bound the child: a regression turns into SIGALRM, not a hung suite.
        unsafe { libc::alarm(10) };
        let grandchild = unsafe { fork() };
        if grandchild == 0 {
            unsafe { libc::_exit(7) };
        }
        if grandchild < 0 {
            unsafe { libc::_exit(3) };
        }
        let mut st: c_int = 0;
        let w = unsafe { waitpid(grandchild, &mut st, 0) };
        let ok = w == grandchild && libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 7;
        unsafe { libc::_exit(if ok { 0 } else { 4 }) };
    }
    let mut status: c_int = 0;
    let waited = unsafe { waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid);
    assert!(
        libc::WIFEXITED(status),
        "child did not exit normally (signal {} — alarm means the nested fork hung)",
        libc::WTERMSIG(status)
    );
    assert_eq!(
        libc::WEXITSTATUS(status),
        0,
        "nested fork/wait failed in child"
    );
}

#[test]
fn fork_and_waitpid_child_exits_nonzero() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork should succeed");

    if pid == 0 {
        unsafe { libc::_exit(42) };
    }

    let mut status: c_int = 0;
    let waited = unsafe { waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 42);
}

#[test]
fn fork_child_gets_zero_pid() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork should succeed");

    if pid == 0 {
        // In child: fork() returns 0
        // Verify we're really the child by checking getpid != parent
        unsafe { libc::_exit(0) };
    }

    // Parent: pid > 0
    assert!(pid > 0, "parent should get positive child pid");
    let mut status: c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
}

// ===========================================================================
// wait (simple form)
// ===========================================================================

#[test]
fn wait_returns_child_status() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0);

    if pid == 0 {
        unsafe { libc::_exit(7) };
    }

    let mut status: c_int = 0;
    let waited = unsafe { wait(&mut status) };
    assert_eq!(waited, pid, "wait should return the child pid");
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 7);
}

// ===========================================================================
// wait4
// ===========================================================================

#[test]
fn wait4_captures_rusage() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0);

    if pid == 0 {
        unsafe { libc::_exit(3) };
    }

    let mut status: c_int = 0;
    let mut rusage: libc::rusage = unsafe { std::mem::zeroed() };
    let waited = unsafe { wait4(pid, &mut status, 0, &mut rusage) };
    assert_eq!(waited, pid);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 3);
    // rusage should have been populated (at least user time >= 0)
    assert!(rusage.ru_utime.tv_sec >= 0);
    assert!(rusage.ru_stime.tv_sec >= 0);
}

// ===========================================================================
// wait3
// ===========================================================================

#[test]
fn wait3_captures_rusage() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0);

    if pid == 0 {
        unsafe { libc::_exit(5) };
    }

    let mut status: c_int = 0;
    let mut rusage: libc::rusage = unsafe { std::mem::zeroed() };
    let waited = unsafe { wait3(&mut status, 0, &mut rusage) };
    assert_eq!(waited, pid);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 5);
}

// ===========================================================================
// waitid
// ===========================================================================

#[test]
fn waitid_with_p_pid() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0);

    if pid == 0 {
        unsafe { libc::_exit(11) };
    }

    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        waitid(
            libc::P_PID as c_int,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED,
        )
    };
    assert_eq!(rc, 0, "waitid should succeed");
}

// ===========================================================================
// waitpid with WNOHANG
// ===========================================================================

#[test]
fn waitpid_wnohang_no_child_ready() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0);

    if pid == 0 {
        // Child sleeps briefly then exits
        unsafe { libc::usleep(100_000) }; // 100ms
        unsafe { libc::_exit(0) };
    }

    // Immediately try WNOHANG - child likely hasn't exited yet
    let mut status: c_int = 0;
    let waited = unsafe { waitpid(pid, &mut status, libc::WNOHANG) };
    // Either 0 (not ready) or pid (already exited) are valid
    assert!(waited == 0 || waited == pid);

    // Clean up: wait for child to finish
    if waited == 0 {
        unsafe { libc::waitpid(pid, &mut status, 0) };
    }
}

// ===========================================================================
// execve (fork + exec)
// ===========================================================================

#[test]
fn execve_runs_true() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0);

    if pid == 0 {
        let path = CString::new("/bin/true").unwrap();
        let argv: [*const c_char; 2] = [path.as_ptr(), std::ptr::null()];
        let envp: [*const c_char; 1] = [std::ptr::null()];
        unsafe { execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
        // If execve returns, it failed
        unsafe { libc::_exit(127) };
    }

    let mut status: c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0, "/bin/true should exit 0");
}

#[test]
fn execle_named_null_preserves_explicit_environment() {
    use std::io::Read;
    use std::os::fd::FromRawFd;

    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let explicit = [
        c"FRANKENLIBC_EXECLE_NAMED_NULL=kept".as_ptr(),
        std::ptr::null(),
    ];
    let empty = [std::ptr::null::<c_char>()];
    let poison = [
        c"FRANKENLIBC_EXECLE_NAMED_NULL=wrong".as_ptr(),
        std::ptr::null(),
    ];

    // Empty argv is a Linux extension, not a glibc differential contract.
    // In this form the named argument itself terminates argv, so envp is the
    // first variadic argument. Padding catches the old over-read deterministically.
    for (envp, expected) in [
        (explicit.as_ptr(), "FRANKENLIBC_EXECLE_NAMED_NULL=kept\n"),
        (empty.as_ptr(), ""),
        (std::ptr::null::<*const c_char>(), ""),
    ] {
        let mut pipefd = [-1; 2];
        assert_eq!(
            unsafe { libc::pipe2(pipefd.as_mut_ptr(), libc::O_CLOEXEC) },
            0
        );
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork for execle named-NULL regression");
        if pid == 0 {
            // SAFETY: the child owns these descriptors; successful dup2 keeps
            // stdout open across exec while the original pipe is CLOEXEC.
            unsafe {
                libc::alarm(10);
                libc::close(pipefd[0]);
                if libc::dup2(pipefd[1], libc::STDOUT_FILENO) < 0 {
                    libc::_exit(126);
                }
                libc::close(pipefd[1]);
                frankenlibc_abi::unistd_abi::execle(
                    c"/usr/bin/env".as_ptr(),
                    std::ptr::null::<c_char>(),
                    envp,
                    std::ptr::null::<c_char>(),
                    poison.as_ptr(),
                );
                libc::_exit(127);
            }
        }
        unsafe { libc::close(pipefd[1]) };
        // SAFETY: the parent transfers its sole ownership of the read end.
        let mut output = unsafe { std::fs::File::from_raw_fd(pipefd[0]) };
        let mut text = String::new();
        output.read_to_string(&mut text).unwrap();
        let mut status = 0;
        loop {
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited == pid {
                break;
            }
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINTR)
            );
        }
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        assert_eq!(
            text, expected,
            "execle must preserve the exact explicit envp"
        );
    }
}

#[test]
fn execve_null_pathname_returns_efault() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let rc = unsafe { execve(std::ptr::null(), std::ptr::null(), std::ptr::null()) };
    assert_eq!(rc, -1);
    let err = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };
    assert_eq!(err, libc::EFAULT);
}

#[test]
fn execve_nonexistent_returns_enoent() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0);

    if pid == 0 {
        let path = CString::new("/nonexistent_frankenlibc_test_binary_3f8a9c").unwrap();
        let argv: [*const c_char; 2] = [path.as_ptr(), std::ptr::null()];
        let envp: [*const c_char; 1] = [std::ptr::null()];
        let rc = unsafe { execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
        // execve failed - exit with errno as code
        let err = if rc == -1 {
            unsafe { *frankenlibc_abi::errno_abi::__errno_location() }
        } else {
            0
        };
        unsafe { libc::_exit(err) };
    }

    let mut status: c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), libc::ENOENT);
}

#[test]
fn execvp_direct_path_preserves_errno_on_failure() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = CString::new("/nonexistent_frankenlibc_execvp_errno_probe").unwrap();
    let argv: [*const c_char; 2] = [path.as_ptr(), std::ptr::null()];

    let rc = unsafe { execvp(path.as_ptr(), argv.as_ptr()) };
    assert_eq!(rc, -1);
    let err = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };
    assert_eq!(err, libc::ENOENT);
}

// ===========================================================================
// execvpe (fork + exec with PATH search + custom env)
// ===========================================================================

#[test]
fn execvpe_finds_true_on_path() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0);

    if pid == 0 {
        let cmd = CString::new("true").unwrap();
        let argv: [*const c_char; 2] = [cmd.as_ptr(), std::ptr::null()];
        let path_env = CString::new("PATH=/bin:/usr/bin").unwrap();
        let envp: [*const c_char; 2] = [path_env.as_ptr(), std::ptr::null()];
        unsafe { execvpe(cmd.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
        unsafe { libc::_exit(127) };
    }

    let mut status: c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
}

#[test]
fn execvpe_direct_path_preserves_errno_on_failure() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = CString::new("/nonexistent_frankenlibc_execvpe_errno_probe").unwrap();
    let argv: [*const c_char; 2] = [path.as_ptr(), std::ptr::null()];
    let envp: [*const c_char; 1] = [std::ptr::null()];

    let rc = unsafe { execvpe(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    assert_eq!(rc, -1);
    let err = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };
    assert_eq!(err, libc::ENOENT);
}

// ===========================================================================
// posix_spawn (direct, not spawnp)
// ===========================================================================

#[test]
fn posix_spawn_runs_true() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cmd = CString::new("/bin/true").unwrap();
    let argv: [*const c_char; 2] = [cmd.as_ptr(), std::ptr::null()];
    let mut pid: libc::pid_t = 0;

    let rc = unsafe {
        posix_spawn(
            &mut pid,
            cmd.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            argv.as_ptr().cast(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0, "posix_spawn should succeed");
    assert!(pid > 0);

    let mut status: c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
}

#[test]
fn pidfd_spawn_runs_true_with_atomic_pidfd() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cmd = CString::new("/bin/true").unwrap();
    let argv: [*const c_char; 2] = [cmd.as_ptr(), std::ptr::null()];
    let mut pidfd: c_int = -1;

    let rc = unsafe {
        pidfd_spawn(
            &mut pidfd,
            cmd.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            argv.as_ptr().cast(),
            std::ptr::null(),
        )
    };
    if matches!(rc, libc::ENOSYS | libc::EPERM) {
        assert_eq!(pidfd, -1, "unsupported clone3 must not publish a pidfd");
        return;
    }

    assert_eq!(rc, 0, "pidfd_spawn should succeed");
    assert!(pidfd >= 0, "pidfd_spawn must return a live pidfd");
    wait_for_pidfd_child(pidfd);
    unsafe { libc::close(pidfd) };
}

#[test]
fn pidfd_spawnp_searches_path_with_atomic_pidfd() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cmd = CString::new("true").unwrap();
    let argv: [*const c_char; 2] = [cmd.as_ptr(), std::ptr::null()];
    let mut pidfd: c_int = -1;

    let rc = unsafe {
        pidfd_spawnp(
            &mut pidfd,
            cmd.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            argv.as_ptr().cast(),
            std::ptr::null(),
        )
    };
    if matches!(rc, libc::ENOSYS | libc::EPERM) {
        assert_eq!(pidfd, -1, "unsupported clone3 must not publish a pidfd");
        return;
    }

    assert_eq!(rc, 0, "pidfd_spawnp should succeed");
    assert!(pidfd >= 0, "pidfd_spawnp must return a live pidfd");
    wait_for_pidfd_child(pidfd);
    unsafe { libc::close(pidfd) };
}

#[test]
fn posix_spawn_null_path_returns_einval() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut pid: libc::pid_t = -1;
    let rc = unsafe {
        posix_spawn(
            &mut pid,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    // Should fail with EINVAL or EFAULT
    assert_ne!(rc, 0);
}

// ===========================================================================
// posix_spawn with file actions
// ===========================================================================

#[test]
fn posix_spawn_with_file_actions() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    // Add /dev/null as stdin
    let devnull = CString::new("/dev/null").unwrap();
    assert_eq!(
        unsafe {
            posix_spawn_file_actions_addopen(
                fa.as_mut_ptr().cast(),
                0,
                devnull.as_ptr(),
                libc::O_RDONLY,
                0,
            )
        },
        0
    );

    let cmd = CString::new("/bin/true").unwrap();
    let argv: [*const c_char; 2] = [cmd.as_ptr(), std::ptr::null()];
    let mut pid: libc::pid_t = 0;

    let rc = unsafe {
        posix_spawn(
            &mut pid,
            cmd.as_ptr(),
            fa.as_ptr().cast(),
            std::ptr::null(),
            argv.as_ptr().cast(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0);
    assert!(pid > 0);

    let mut status: c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

// ===========================================================================
// posix_spawn with spawnattr
// ===========================================================================

#[test]
fn posix_spawn_with_attr() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };

    // Set POSIX_SPAWN_SETSIGMASK flag and a sigmask
    unsafe { posix_spawnattr_setflags(attr.as_mut_ptr().cast(), 0) };

    let cmd = CString::new("/bin/true").unwrap();
    let argv: [*const c_char; 2] = [cmd.as_ptr(), std::ptr::null()];
    let mut pid: libc::pid_t = 0;

    let rc = unsafe {
        posix_spawnp(
            &mut pid,
            cmd.as_ptr(),
            std::ptr::null(),
            attr.as_ptr().cast(),
            argv.as_ptr().cast(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0);
    assert!(pid > 0);

    let mut status: c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status));

    unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
}

// ===========================================================================
// posix_spawnp with false command (empty argv)
// ===========================================================================

#[test]
fn posix_spawnp_with_echo() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cmd = CString::new("/bin/echo").unwrap();
    let arg1 = CString::new("hello").unwrap();
    let argv: [*const c_char; 3] = [cmd.as_ptr(), arg1.as_ptr(), std::ptr::null()];
    let mut pid: libc::pid_t = 0;

    let rc = unsafe {
        posix_spawnp(
            &mut pid,
            cmd.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            argv.as_ptr().cast(),
            std::ptr::null(),
        )
    };
    assert_eq!(rc, 0);
    assert!(pid > 0);

    let mut status: c_int = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
}

/// glibc's posix_spawnp searches the CALLER's PATH, not a PATH in the envp
/// handed to the new program (live differential, 2026-09-25: envp-only PATH
/// -> EACCES under both glibc and fl; caller PATH -> 0). This test had
/// asserted the opposite since before 81d8fa739 aligned the search with glibc.
#[test]
fn posix_spawnp_ignores_path_in_supplied_envp() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let uniq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!("frankenlibc_spawnp_envp_path_{uniq}"));
    std::fs::create_dir_all(&base).unwrap();

    let cmd_name = "frankenlibc_spawnp_envp_probe";
    let cmd_path = base.join(cmd_name);
    symlink("/bin/true", &cmd_path).unwrap();

    let file = CString::new(cmd_name).unwrap();
    let argv: [*const c_char; 2] = [file.as_ptr(), std::ptr::null()];
    let path_env = CString::new(format!("PATH={}", base.display())).unwrap();
    let envp: [*const c_char; 2] = [path_env.as_ptr(), std::ptr::null()];
    let mut pid: libc::pid_t = -1;

    let rc = unsafe {
        posix_spawnp(
            &mut pid,
            file.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            argv.as_ptr().cast(),
            envp.as_ptr().cast(),
        )
    };

    assert_ne!(
        rc, 0,
        "posix_spawnp must not search a PATH that only the supplied envp names"
    );

    let _ = std::fs::remove_file(&cmd_path);
    let _ = std::fs::remove_dir(&base);
}

// ===========================================================================
// file_actions edge cases
// ===========================================================================

#[test]
fn file_actions_addclose_negative_fd() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    let rc = unsafe { posix_spawn_file_actions_addclose(fa.as_mut_ptr().cast(), -1) };
    assert!(
        rc == libc::EBADF || rc == libc::EINVAL,
        "negative fd should return EBADF or EINVAL, got {rc}"
    );

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

#[test]
fn file_actions_adddup2_negative_fd() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    let rc = unsafe { posix_spawn_file_actions_adddup2(fa.as_mut_ptr().cast(), -1, 0) };
    assert!(
        rc == libc::EBADF || rc == libc::EINVAL,
        "negative oldfd should return EBADF or EINVAL, got {rc}"
    );

    let rc = unsafe { posix_spawn_file_actions_adddup2(fa.as_mut_ptr().cast(), 0, -1) };
    assert!(
        rc == libc::EBADF || rc == libc::EINVAL,
        "negative newfd should return EBADF or EINVAL, got {rc}"
    );

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

#[test]
fn file_actions_addopen_null_path() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    let rc = unsafe {
        posix_spawn_file_actions_addopen(
            fa.as_mut_ptr().cast(),
            3,
            std::ptr::null(),
            libc::O_RDONLY,
            0,
        )
    };
    assert_eq!(rc, libc::EINVAL, "null path should return EINVAL");

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

#[test]
fn file_actions_addchdir_np_null_path() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };

    let rc =
        unsafe { posix_spawn_file_actions_addchdir_np(fa.as_mut_ptr().cast(), std::ptr::null()) };
    assert_eq!(rc, libc::EINVAL);

    unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
}

// ===========================================================================
// spawnattr: double init / double destroy
// ===========================================================================

#[test]
fn spawnattr_double_destroy() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut attr = AlignedBuf::new();
    unsafe { posix_spawnattr_init(attr.as_mut_ptr().cast()) };
    let rc1 = unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
    assert_eq!(rc1, 0);

    // Second destroy on already-destroyed attr should return EINVAL
    let rc2 = unsafe { posix_spawnattr_destroy(attr.as_mut_ptr().cast()) };
    assert_eq!(rc2, libc::EINVAL);
}

#[test]
fn file_actions_double_destroy() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut fa = AlignedBuf::new();
    unsafe { posix_spawn_file_actions_init(fa.as_mut_ptr().cast()) };
    let rc1 = unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
    assert_eq!(rc1, 0);

    let rc2 = unsafe { posix_spawn_file_actions_destroy(fa.as_mut_ptr().cast()) };
    assert_eq!(rc2, libc::EINVAL);
}

// ---------------------------------------------------------------------------
// __wait3 / __wait4 / __waitid (glibc reserved-namespace aliases)
// ---------------------------------------------------------------------------

#[test]
fn under_wait4_collects_child() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe { libc::_exit(0) };
    }
    let mut status: std::ffi::c_int = -1;
    let waited = unsafe { __wait4(pid, &mut status, 0, std::ptr::null_mut()) };
    assert_eq!(waited, pid);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
}

#[test]
fn under_wait3_collects_any_child() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe { libc::_exit(7) };
    }
    let mut status: std::ffi::c_int = -1;
    let waited = unsafe { __wait3(&mut status, 0, std::ptr::null_mut()) };
    assert_eq!(waited, pid);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 7);
}

#[test]
fn under_waitid_observes_child_termination() {
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        unsafe { libc::_exit(3) };
    }
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        __waitid(
            libc::P_PID as i32,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED,
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(info.si_signo, libc::SIGCHLD);
    assert_eq!(info.si_code, libc::CLD_EXITED);
}

// ---------------------------------------------------------------------------
// Test for C99 _Exit (bd-sy6p6)
// ---------------------------------------------------------------------------

#[test]
fn capital_exit_terminates_child_with_status_in_fork() {
    use frankenlibc_abi::process_abi::_Exit;
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork should succeed");

    if pid == 0 {
        // Child: terminate via _Exit with a recognizable status.
        unsafe { _Exit(73) };
    }

    let mut status: c_int = 0;
    let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
    assert_eq!(waited, pid);
    assert!(
        libc::WIFEXITED(status),
        "child should exit normally via _Exit"
    );
    assert_eq!(libc::WEXITSTATUS(status), 73);
}

/// POSIX requires ENOMEM from spawn object construction and action addition.
/// Force actual allocator refusal, then run the previously prepared action
/// sequence to distinguish a transactional failure from a damaged object or
/// a silently committed action. No process-wide memory limit or mocks of the
/// implementation's helpers are involved.
#[cfg(debug_assertions)]
#[test]
fn spawn_allocation_failures_preserve_objects_and_actions() {
    const CHILD_ENV: &str = "FRANKENLIBC_SPAWN_ALLOCATION_CHILD";
    const TEST: &str = "spawn_allocation_failures_preserve_objects_and_actions";
    if std::env::var_os(CHILD_ENV).is_none() {
        let executable = std::env::current_exe().unwrap();
        for mode in ["strict", "hardened"] {
            let output = std::process::Command::new(&executable)
                .args(["--exact", TEST, "--nocapture", "--test-threads=1"])
                .env(CHILD_ENV, "1")
                .env("FRANKENLIBC_MODE", mode)
                .output()
                .expect("launch allocation-failure regression");
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                output.status.success(),
                "{mode}: {}\n{stdout}\n{stderr}",
                output.status
            );
            assert!(
                stdout.contains("test result: ok. 1 passed; 0 failed;"),
                "{mode}: child did not execute the requested test\n{stdout}\n{stderr}"
            );
        }
        return;
    }
    let _lock = FORK_WAIT_ANY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // The exact child runs no other tests. Bound a broken spawn/wait or pipe
    // protocol without weakening any of the required observations below.
    unsafe { libc::alarm(45) };
    frankenlibc_abi::malloc_abi::signal_runtime_ready_for_tests();
    // Warm ordinary validation outside the fault window. No helper is
    // replaced: the subsequent allocation request must still return null.
    assert!(unsafe { frankenlibc_abi::unistd_abi::sysconf(libc::_SC_OPEN_MAX) } > 3);
    let mut warm = AlignedBuf::new();
    unsafe {
        assert_eq!(posix_spawn_file_actions_init(warm.as_mut_ptr().cast()), 0);
        assert_eq!(
            posix_spawn_file_actions_addchdir_np(warm.as_mut_ptr().cast(), c"/".as_ptr()),
            0
        );
        assert_eq!(posix_spawn_file_actions_destroy(warm.as_mut_ptr().cast()), 0);
    }

    for attributes in [false, true] {
        let mut object = AlignedBuf([0xa7; 512]);
        let outcome = fail_allocation_after(0, || unsafe {
            if attributes {
                posix_spawnattr_init(object.as_mut_ptr().cast())
            } else {
                posix_spawn_file_actions_init(object.as_mut_ptr().cast())
            }
        });
        assert_eq!(outcome, (libc::ENOMEM, 1, 0), "attributes={attributes}");
        assert_eq!(object.0, [0xa7; 512], "failed init modified caller storage");
        // The same caller storage can be initialized and used after failure.
        unsafe {
            if attributes {
                assert_eq!(posix_spawnattr_init(object.as_mut_ptr().cast()), 0);
                assert_eq!(
                    posix_spawnattr_setpgroup(object.as_mut_ptr().cast(), 73),
                    0
                );
                let mut group = 0;
                assert_eq!(
                    posix_spawnattr_getpgroup(object.as_ptr().cast(), &mut group),
                    0
                );
                assert_eq!(group, 73);
                assert_eq!(posix_spawnattr_destroy(object.as_mut_ptr().cast()), 0);
            } else {
                assert_eq!(posix_spawn_file_actions_init(object.as_mut_ptr().cast()), 0);
                assert_eq!(
                    posix_spawn_file_actions_addclose(object.as_mut_ptr().cast(), 3),
                    0
                );
                assert_eq!(
                    posix_spawn_file_actions_destroy(object.as_mut_ptr().cast()),
                    0
                );
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Action {
        Close,
        Dup2,
        Open,
        Chdir,
        Fchdir,
        CloseFrom,
        TcSetPgrp,
    }
    let mut checked = 0;
    for action in [
        Action::Close,
        Action::Dup2,
        Action::Open,
        Action::Chdir,
        Action::Fchdir,
        Action::CloseFrom,
        Action::TcSetPgrp,
    ] {
        // Path-owning actions can fail before copying any bytes or after a
        // successful copy when growing the action array. Both must roll back.
        let stages = if matches!(action, Action::Open | Action::Chdir) {
            2
        } else {
            1
        };
        for allowed in 0..stages {
            let mut pipe = [-1; 2];
            assert_eq!(
                unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
                0
            );
            let missing_fd = unsafe { libc::fcntl(pipe[0], libc::F_DUPFD_CLOEXEC, 64) };
            assert!(missing_fd >= 64);
            assert_eq!(unsafe { libc::close(missing_fd) }, 0);
            let mut actions = AlignedBuf::new();
            let fa = actions.as_mut_ptr().cast();
            unsafe {
                assert_eq!(posix_spawn_file_actions_init(fa), 0);
                assert_eq!(posix_spawn_file_actions_adddup2(fa, pipe[1], 1), 0);
                assert_eq!(posix_spawn_file_actions_addclose(fa, pipe[0]), 0);
                assert_eq!(posix_spawn_file_actions_addclose(fa, pipe[1]), 0);
            }
            // Reach a genuine growth boundary without assuming Vec's
            // capacity policy or the size of an internal action. Repeated
            // close actions on this in-range closed fd are harmless.
            let mut full = false;
            for _ in 0..128 {
                let outcome = fail_allocation_after(0, || unsafe {
                    posix_spawn_file_actions_addclose(fa, missing_fd)
                });
                if outcome.0 == libc::ENOMEM {
                    assert_eq!(outcome, (libc::ENOMEM, 1, 0));
                    full = true;
                    break;
                }
                assert_eq!(outcome, (0, 0, 0));
            }
            assert!(full, "failed to reach an action storage boundary");

            let outcome = fail_allocation_after(allowed, || unsafe {
                match action {
                    Action::Close => posix_spawn_file_actions_addclose(fa, 1),
                    Action::Dup2 => posix_spawn_file_actions_adddup2(fa, missing_fd, 1),
                    Action::Open => posix_spawn_file_actions_addopen(
                        fa,
                        1,
                        c"/proc/self/frankenlibc-spawn-absent".as_ptr(),
                        libc::O_RDONLY,
                        0,
                    ),
                    Action::Chdir => posix_spawn_file_actions_addchdir_np(
                        fa,
                        c"/proc/self/frankenlibc-spawn-absent".as_ptr(),
                    ),
                    Action::Fchdir => posix_spawn_file_actions_addfchdir_np(fa, missing_fd),
                    Action::CloseFrom => posix_spawn_file_actions_addclosefrom_np(fa, 0),
                    Action::TcSetPgrp => posix_spawn_file_actions_addtcsetpgrp_np(fa, 1),
                }
            });
            assert_eq!(
                outcome,
                (libc::ENOMEM, 1, 0),
                "{action:?} stage={allowed}"
            );
            // A failed call must leave enough state to append again and to
            // execute the original redirection. Any accidentally committed
            // action above either breaks the pipe or fails child setup.
            assert_eq!(
                unsafe { posix_spawn_file_actions_addclose(fa, missing_fd) },
                0
            );
            let argv = [
                c"sh".as_ptr().cast_mut(),
                c"-c".as_ptr().cast_mut(),
                c"printf retained".as_ptr().cast_mut(),
                std::ptr::null_mut(),
            ];
            let envp = [std::ptr::null_mut()];
            let mut pid = -1;
            let spawned = unsafe {
                posix_spawn(
                    &mut pid,
                    c"/bin/sh".as_ptr(),
                    fa,
                    std::ptr::null(),
                    argv.as_ptr(),
                    envp.as_ptr(),
                )
            };
            assert_eq!(spawned, 0, "{action:?} stage={allowed}");
            unsafe {
                assert_eq!(posix_spawn_file_actions_destroy(fa), 0);
                assert_eq!(libc::close(pipe[1]), 0);
            }
            let mut status = -1;
            assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
            assert_eq!(status, 0, "{action:?} stage={allowed}");
            let mut output = [0_u8; 32];
            let count =
                unsafe { libc::read(pipe[0], output.as_mut_ptr().cast(), output.len()) };
            assert_eq!(unsafe { libc::close(pipe[0]) }, 0);
            assert_eq!(count, 8, "{action:?} stage={allowed}");
            assert_eq!(&output[..8], b"retained");
            checked += 1;
        }
    }
    assert_eq!(checked, 9);
    unsafe { libc::alarm(0) };
}
