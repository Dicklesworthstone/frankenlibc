#![cfg(target_os = "linux")]

//! Integration tests for `<signal.h>` ABI entrypoints.
//!
//! Covers: sigemptyset, sigfillset, sigaddset, sigdelset, sigismember,
//! sigandset, sigorset, sigisemptyset, sigabbrev_np, sigdescr_np,
//! __libc_current_sigrtmin/max, sigprocmask, sigpending, signal, sigaction,
//! kill, sighold, sigrelse, sigignore.

use std::ffi::c_int;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;

use frankenlibc_abi::errno_abi::__errno_location;
use frankenlibc_abi::signal_abi::{
    __libc_current_sigrtmax, __libc_current_sigrtmin, SIGNAL_SAFETY_MAP, SignalCriticalSectionKind,
    SignalSafetyClassification, current_signal_classification_for_test,
    enter_signal_critical_section, invoke_signal_handler_for_test, kill, raise,
    raise_default_signal, reset_signal_delivery_metrics_for_test, sigabbrev_np, sigaction,
    sigaddset, sigandset, sigdelset, sigdescr_np, sigemptyset, sigfillset, sighold, sigignore,
    siginterrupt, sigisemptyset, sigismember, signal, signal_delivery_metrics_for_test, sigorset,
    sigpending, sigprocmask, sigrelse,
};
use frankenlibc_core::errno;

/// Acquire poison-tolerantly, so a failing assertion reports as one failure instead of
/// poisoning this guard and taking every later test with it (bd-9ri7g1).
static TEST_GUARD: Mutex<()> = Mutex::new(());
static DEFERRED_HANDLER_COUNT: AtomicUsize = AtomicUsize::new(0);
static LIVE_HANDLER_COUNT: AtomicUsize = AtomicUsize::new(0);
static SIGINFO_HANDLER_COUNT: AtomicUsize = AtomicUsize::new(0);
static LAST_SIGINFO_NONNULL: AtomicUsize = AtomicUsize::new(0);
static LAST_UCONTEXT_NONNULL: AtomicUsize = AtomicUsize::new(0);
static LAST_SIGINFO_CODE: AtomicUsize = AtomicUsize::new(0);
static LAST_SIGINFO_SIGNO: AtomicUsize = AtomicUsize::new(0);
static LAST_SIGINFO_VALUE_BITS: AtomicUsize = AtomicUsize::new(0);
static REPLAY_BATCH_TRACE_LEN: AtomicUsize = AtomicUsize::new(0);
static REPLAY_BATCH_TRACE: [AtomicUsize; 8] = [const { AtomicUsize::new(0) }; 8];
static REPLAY_BATCH_MASK: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static REPLAY_BATCH_ERRORS: AtomicUsize = AtomicUsize::new(0);

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SA_RESTORER_FLAG: c_int = 0x04000000;

unsafe extern "C" fn noop_handler(_: c_int) {}
unsafe extern "C" fn counting_handler(_: c_int) {
    DEFERRED_HANDLER_COUNT.fetch_add(1, Ordering::Relaxed);
}
unsafe extern "C" fn live_counting_handler(_: c_int) {
    LIVE_HANDLER_COUNT.fetch_add(1, Ordering::Relaxed);
}
unsafe extern "C" fn siginfo_counting_handler(
    signum: c_int,
    info: *mut libc::siginfo_t,
    context: *mut std::ffi::c_void,
) {
    SIGINFO_HANDLER_COUNT.fetch_add(1, Ordering::Relaxed);
    LAST_SIGINFO_SIGNO.store(signum as usize, Ordering::Relaxed);
    LAST_SIGINFO_NONNULL.store((!info.is_null()) as usize, Ordering::Relaxed);
    LAST_UCONTEXT_NONNULL.store((!context.is_null()) as usize, Ordering::Relaxed);
    if !info.is_null() {
        // SAFETY: the kernel or deferred replay hands the handler a valid
        // `siginfo_t` snapshot for the current delivery.
        let info_ref = unsafe { &*info };
        let value = unsafe { info_ref.si_value() };
        LAST_SIGINFO_CODE.store(info_ref.si_code as usize, Ordering::Relaxed);
        LAST_SIGINFO_SIGNO.store(info_ref.si_signo as usize, Ordering::Relaxed);
        LAST_SIGINFO_VALUE_BITS.store(value.sival_ptr as usize, Ordering::Relaxed);
    }
}

unsafe extern "C" fn replay_batch_handler(
    signum: c_int,
    info: *mut libc::siginfo_t,
    _: *mut std::ffi::c_void,
) {
    let index = REPLAY_BATCH_TRACE_LEN.fetch_add(1, Ordering::Relaxed);
    let base_mask = REPLAY_BATCH_MASK.load(Ordering::Relaxed);
    let usr1_bit = 1u64 << ((libc::SIGUSR1 - 1) as u32);
    let usr2_bit = 1u64 << ((libc::SIGUSR2 - 1) as u32);
    // POSIX sigaction (without SA_NODEFER) blocks the delivered signal during
    // handler execution and restores the caller's mask on handler return:
    //   index 0 (outer SIGUSR1): base | SIGUSR1
    //   index 1 (nested SIGUSR2 inside SIGUSR1): base | SIGUSR1 | SIGUSR2
    //   index 2..3 (outer SIGUSR2 after SIGUSR1 returns): base | SIGUSR2
    let expected_mask = match index {
        0 => base_mask | usr1_bit,
        1 => base_mask | usr1_bit | usr2_bit,
        _ => base_mask | usr2_bit,
    };
    let mut mask = 0u64;
    // SAFETY: query one kernel sigset word into live stack storage.
    if unsafe {
        frankenlibc_core::syscall::sys_rt_sigprocmask(
            libc::SIG_BLOCK,
            std::ptr::null(),
            (&raw mut mask).cast(),
            std::mem::size_of::<u64>(),
        )
    }
    .is_err()
        || mask != expected_mask
    {
        REPLAY_BATCH_ERRORS.fetch_add(1, Ordering::Relaxed);
    }
    let value = if info.is_null() {
        // The nested test-hook delivery deliberately has no siginfo snapshot.
        3
    } else {
        // SAFETY: real queued delivery or its replay owns this live snapshot.
        unsafe { (*info).si_value().sival_ptr as usize }
    };
    if let Some(slot) = REPLAY_BATCH_TRACE.get(index) {
        slot.store(value, Ordering::Relaxed);
    }
    if signum == libc::SIGUSR1 {
        let nested =
            enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
        // SAFETY: exercise reentry through the same trampoline as delivery.
        // This must not consume or overwrite the older SIGUSR2 batch records.
        unsafe { invoke_signal_handler_for_test(libc::SIGUSR2) };
        drop(nested);
    }
}

#[test]
fn signal_deferred_batch_preserves_snapshots_on_reentry_and_restores_mask() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    REPLAY_BATCH_TRACE_LEN.store(0, Ordering::Relaxed);
    REPLAY_BATCH_ERRORS.store(0, Ordering::Relaxed);
    let mut previous_mask = 0u64;
    // SAFETY: query the calling thread's kernel signal mask.
    assert!(
        unsafe {
            frankenlibc_core::syscall::sys_rt_sigprocmask(
                libc::SIG_BLOCK,
                std::ptr::null(),
                (&raw mut previous_mask).cast(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_ok()
    );
    struct RestoreMask(u64);
    impl Drop for RestoreMask {
        fn drop(&mut self) {
            // SAFETY: restore the exact saved kernel sigset word.
            let _ = unsafe {
                frankenlibc_core::syscall::sys_rt_sigprocmask(
                    libc::SIG_SETMASK,
                    (&raw const self.0).cast(),
                    std::ptr::null_mut(),
                    std::mem::size_of::<u64>(),
                )
            };
        }
    }
    let _restore_mask = RestoreMask(previous_mask);
    let mask = (previous_mask | (1u64 << (libc::SIGWINCH - 1)))
        & !((1u64 << (libc::SIGUSR1 - 1)) | (1u64 << (libc::SIGUSR2 - 1)));
    REPLAY_BATCH_MASK.store(mask, Ordering::Relaxed);
    // SAFETY: install the test mask without changing another thread's mask.
    assert!(
        unsafe {
            frankenlibc_core::syscall::sys_rt_sigprocmask(
                libc::SIG_SETMASK,
                (&raw const mask).cast(),
                std::ptr::null_mut(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_ok()
    );

    struct RestoreActions {
        previous: [libc::sigaction; 2],
        installed: usize,
    }
    impl Drop for RestoreActions {
        fn drop(&mut self) {
            for (index, signum) in [libc::SIGUSR1, libc::SIGUSR2]
                .into_iter()
                .take(self.installed)
                .enumerate()
            {
                // SAFETY: each saved action was installed by this test.
                let _ = unsafe { sigaction(signum, &self.previous[index], std::ptr::null_mut()) };
            }
        }
    }
    let mut restore = RestoreActions {
        // SAFETY: sigaction accepts an all-zero action storage buffer.
        previous: unsafe { std::mem::zeroed() },
        installed: 0,
    };
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = replay_batch_handler as *const () as usize;
    action.sa_flags = libc::SA_SIGINFO;
    for (index, signum) in [libc::SIGUSR1, libc::SIGUSR2].into_iter().enumerate() {
        assert_eq!(
            unsafe { sigaction(signum, &action, &mut restore.previous[index]) },
            0
        );
        restore.installed += 1;
    }
    let critical = enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
    let caller = unsafe { libc::pthread_self() };
    for (signum, value) in [
        (libc::SIGUSR2, 2usize),
        (libc::SIGUSR2, 2),
        (libc::SIGUSR1, 1),
    ] {
        let payload = libc::sigval {
            sival_ptr: value as *mut std::ffi::c_void,
        };
        assert_eq!(
            unsafe { libc::pthread_sigqueue(caller, signum, payload) },
            0
        );
    }
    assert_eq!(REPLAY_BATCH_TRACE_LEN.load(Ordering::Relaxed), 0);
    drop(critical);
    assert_eq!(REPLAY_BATCH_TRACE_LEN.load(Ordering::Relaxed), 4);
    for (slot, expected) in REPLAY_BATCH_TRACE.iter().zip([1, 3, 2, 2]) {
        assert_eq!(slot.load(Ordering::Relaxed), expected);
    }
    assert_eq!(REPLAY_BATCH_ERRORS.load(Ordering::Relaxed), 0);
    let mut restored_mask = 0u64;
    // SAFETY: verify the caller's exact pre-replay mask is restored after the batch completes.
    assert!(
        unsafe {
            frankenlibc_core::syscall::sys_rt_sigprocmask(
                libc::SIG_BLOCK,
                std::ptr::null(),
                (&raw mut restored_mask).cast(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_ok()
    );
    assert_eq!(restored_mask, mask);
}

// ---------------------------------------------------------------------------
// sigemptyset / sigfillset
// ---------------------------------------------------------------------------

#[test]
fn sigemptyset_zeros_set() {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    // Fill first to ensure sigemptyset actually clears
    let _ = unsafe { sigfillset(&mut set) };
    let rc = unsafe { sigemptyset(&mut set) };
    assert_eq!(rc, 0);
    // Verify SIGUSR1 is not a member
    assert_eq!(unsafe { sigismember(&set, libc::SIGUSR1) }, 0);
}

#[test]
fn sigemptyset_null_returns_neg1() {
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { sigemptyset(std::ptr::null_mut()) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, errno::EINVAL);
}

#[test]
fn sigfillset_sets_all_bits() {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigfillset(&mut set) };
    assert_eq!(rc, 0);
    // Several signals should be members
    assert_eq!(unsafe { sigismember(&set, libc::SIGUSR1) }, 1);
    assert_eq!(unsafe { sigismember(&set, libc::SIGUSR2) }, 1);
    assert_eq!(unsafe { sigismember(&set, libc::SIGTERM) }, 1);
    assert_eq!(unsafe { sigismember(&set, libc::SIGHUP) }, 1);
}

#[test]
fn sigfillset_null_returns_neg1() {
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { sigfillset(std::ptr::null_mut()) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, errno::EINVAL);
}

// ---------------------------------------------------------------------------
// sigaddset / sigdelset / sigismember
// ---------------------------------------------------------------------------

#[test]
fn sigaddset_and_sigismember() {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { sigemptyset(&mut set) };

    assert_eq!(unsafe { sigismember(&set, libc::SIGUSR1) }, 0);
    let rc = unsafe { sigaddset(&mut set, libc::SIGUSR1) };
    assert_eq!(rc, 0);
    assert_eq!(unsafe { sigismember(&set, libc::SIGUSR1) }, 1);
    // Other signals should still be absent
    assert_eq!(unsafe { sigismember(&set, libc::SIGUSR2) }, 0);
}

#[test]
fn sigdelset_removes_signal() {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { sigfillset(&mut set) };

    assert_eq!(unsafe { sigismember(&set, libc::SIGUSR1) }, 1);
    let rc = unsafe { sigdelset(&mut set, libc::SIGUSR1) };
    assert_eq!(rc, 0);
    assert_eq!(unsafe { sigismember(&set, libc::SIGUSR1) }, 0);
    // SIGUSR2 should still be set
    assert_eq!(unsafe { sigismember(&set, libc::SIGUSR2) }, 1);
}

#[test]
fn sigaddset_invalid_signal_returns_neg1() {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { sigemptyset(&mut set) };
    let rc = unsafe { sigaddset(&mut set, 0) };
    assert_eq!(rc, -1);
}

#[test]
fn sigdelset_invalid_signal_returns_neg1() {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { sigfillset(&mut set) };
    let rc = unsafe { sigdelset(&mut set, 0) };
    assert_eq!(rc, -1);
}

#[test]
fn sigismember_invalid_signal_returns_neg1() {
    let set: libc::sigset_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigismember(&set, 0) };
    assert_eq!(rc, -1);
}

#[test]
fn sigaddset_multiple_signals() {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { sigemptyset(&mut set) };

    let signals = [libc::SIGUSR1, libc::SIGUSR2, libc::SIGTERM, libc::SIGHUP];
    for &sig in &signals {
        assert_eq!(unsafe { sigaddset(&mut set, sig) }, 0);
    }
    for &sig in &signals {
        assert_eq!(unsafe { sigismember(&set, sig) }, 1);
    }
    // SIGINT should not be set
    assert_eq!(unsafe { sigismember(&set, libc::SIGINT) }, 0);
}

// ---------------------------------------------------------------------------
// sigandset / sigorset / sigisemptyset
// ---------------------------------------------------------------------------

#[test]
fn sigandset_intersection() {
    let mut a: libc::sigset_t = unsafe { std::mem::zeroed() };
    let mut b: libc::sigset_t = unsafe { std::mem::zeroed() };
    let mut result: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        sigemptyset(&mut a);
        sigemptyset(&mut b);
        sigaddset(&mut a, libc::SIGUSR1);
        sigaddset(&mut a, libc::SIGUSR2);
        sigaddset(&mut b, libc::SIGUSR2);
        sigaddset(&mut b, libc::SIGTERM);
    }
    let rc = unsafe { sigandset(&mut result, &a, &b) };
    assert_eq!(rc, 0);
    // Intersection: only SIGUSR2
    assert_eq!(unsafe { sigismember(&result, libc::SIGUSR1) }, 0);
    assert_eq!(unsafe { sigismember(&result, libc::SIGUSR2) }, 1);
    assert_eq!(unsafe { sigismember(&result, libc::SIGTERM) }, 0);
}

#[test]
fn sigorset_union() {
    let mut a: libc::sigset_t = unsafe { std::mem::zeroed() };
    let mut b: libc::sigset_t = unsafe { std::mem::zeroed() };
    let mut result: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        sigemptyset(&mut a);
        sigemptyset(&mut b);
        sigaddset(&mut a, libc::SIGUSR1);
        sigaddset(&mut b, libc::SIGUSR2);
    }
    let rc = unsafe { sigorset(&mut result, &a, &b) };
    assert_eq!(rc, 0);
    assert_eq!(unsafe { sigismember(&result, libc::SIGUSR1) }, 1);
    assert_eq!(unsafe { sigismember(&result, libc::SIGUSR2) }, 1);
    assert_eq!(unsafe { sigismember(&result, libc::SIGTERM) }, 0);
}

#[test]
fn sigisemptyset_empty() {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { sigemptyset(&mut set) };
    assert_eq!(unsafe { sigisemptyset(&set) }, 1);
}

#[test]
fn sigisemptyset_nonempty() {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        sigemptyset(&mut set);
        sigaddset(&mut set, libc::SIGUSR1);
    }
    assert_eq!(unsafe { sigisemptyset(&set) }, 0);
}

#[test]
fn sigisemptyset_null_returns_neg1() {
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { sigisemptyset(std::ptr::null()) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, errno::EINVAL);
}

#[test]
fn sigandset_null_returns_neg1() {
    let set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { sigandset(std::ptr::null_mut(), &set, &set) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, errno::EINVAL);
}

// ---------------------------------------------------------------------------
// sigabbrev_np / sigdescr_np
// ---------------------------------------------------------------------------

#[test]
fn sigabbrev_np_known_signals() {
    let check = |sig: c_int, expected: &[u8]| {
        let ptr = unsafe { sigabbrev_np(sig) };
        assert!(!ptr.is_null(), "sigabbrev_np({sig}) should not be null");
        let s = unsafe { std::ffi::CStr::from_ptr(ptr) };
        assert_eq!(s.to_bytes(), expected, "sigabbrev_np({sig})");
    };
    check(libc::SIGHUP, b"HUP");
    check(libc::SIGINT, b"INT");
    check(libc::SIGQUIT, b"QUIT");
    check(libc::SIGKILL, b"KILL");
    check(libc::SIGSEGV, b"SEGV");
    check(libc::SIGTERM, b"TERM");
    check(libc::SIGPIPE, b"PIPE");
    check(libc::SIGUSR1, b"USR1");
    check(libc::SIGUSR2, b"USR2");
    check(libc::SIGVTALRM, b"VTALRM");
    check(libc::SIGPROF, b"PROF");
    check(libc::SIGWINCH, b"WINCH");
    check(libc::SIGIO, b"POLL");
    check(libc::SIGSYS, b"SYS");
}

#[test]
fn sigabbrev_np_invalid_returns_null() {
    assert!(unsafe { sigabbrev_np(-1) }.is_null());
    assert!(unsafe { sigabbrev_np(0) }.is_null());
    assert!(unsafe { sigabbrev_np(100) }.is_null());
}

#[test]
fn sigdescr_np_known_signals() {
    let check = |sig: c_int, needle: &[u8]| {
        let ptr = unsafe { sigdescr_np(sig) };
        assert!(!ptr.is_null(), "sigdescr_np({sig}) should not be null");
        let s = unsafe { std::ffi::CStr::from_ptr(ptr) };
        assert!(
            !s.to_bytes().is_empty(),
            "sigdescr_np({sig}) should not be empty"
        );
        // Just check it contains the expected substring
        let text = s.to_bytes();
        let found = text
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle));
        assert!(
            found,
            "sigdescr_np({sig}) = {:?} should contain {:?}",
            std::str::from_utf8(text),
            std::str::from_utf8(needle),
        );
    };
    check(libc::SIGHUP, b"Hangup");
    check(libc::SIGINT, b"Interrupt");
    check(libc::SIGKILL, b"Kill");
    check(libc::SIGSEGV, b"Segmentation");
    check(libc::SIGTERM, b"Terminat");
}

#[test]
fn sigdescr_np_invalid_returns_null() {
    assert!(unsafe { sigdescr_np(-1) }.is_null());
    assert!(unsafe { sigdescr_np(0) }.is_null());
    assert!(unsafe { sigdescr_np(100) }.is_null());
}

// ---------------------------------------------------------------------------
// __libc_current_sigrtmin / __libc_current_sigrtmax
// ---------------------------------------------------------------------------

#[test]
fn sigrtmin_returns_valid_value() {
    let rtmin = unsafe { __libc_current_sigrtmin() };
    assert_eq!(rtmin, 34, "SIGRTMIN on x86_64 glibc/Linux should be 34");
}

#[test]
fn sigrtmax_returns_64() {
    let rtmax = unsafe { __libc_current_sigrtmax() };
    assert_eq!(rtmax, 64, "SIGRTMAX on x86_64 Linux should be 64");
}

#[test]
fn sigrtmin_less_than_sigrtmax() {
    let rtmin = unsafe { __libc_current_sigrtmin() };
    let rtmax = unsafe { __libc_current_sigrtmax() };
    assert!(rtmin < rtmax);
}

// ---------------------------------------------------------------------------
// sigaction tests
// ---------------------------------------------------------------------------

#[test]
fn sigaction_query_sigpipe_succeeds() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let mut old = unsafe { std::mem::zeroed::<libc::sigaction>() };

    let rc = unsafe {
        sigaction(
            libc::SIGPIPE,
            std::ptr::null(),
            &mut old as *mut libc::sigaction,
        )
    };
    assert_eq!(rc, 0, "sigaction(SIGPIPE, NULL, old) must succeed");
}

#[test]
fn sigaction_install_and_restore() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());

    // Save the original handler
    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut old) };
    assert_eq!(rc, 0);

    // Install our handler
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = noop_handler as *const () as usize;
    let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigaction(libc::SIGUSR1, &act, &mut prev) };
    assert_eq!(rc, 0);

    // Restore original
    let rc = unsafe { sigaction(libc::SIGUSR1, &old, std::ptr::null_mut()) };
    assert_eq!(rc, 0);
}

#[test]
fn sigaction_pending_signal_invokes_newly_installed_handler() {
    // REVIEW round 2: pin the handler-install ordering. Before the fix,
    // sys_rt_sigaction installed the trampoline before our slot was
    // updated; a signal already pending at install time could be
    // dispatched against a stale handler (or dropped entirely if the
    // slot was zero). After the fix, the slot is written first, so any
    // signal delivered through the trampoline observes the new handler.
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());

    static FIRST_HITS: AtomicI32 = AtomicI32::new(0);
    static SECOND_HITS: AtomicI32 = AtomicI32::new(0);
    FIRST_HITS.store(0, Ordering::SeqCst);
    SECOND_HITS.store(0, Ordering::SeqCst);

    unsafe extern "C" fn first_handler(_sig: c_int) {
        FIRST_HITS.fetch_add(1, Ordering::SeqCst);
    }
    unsafe extern "C" fn second_handler(_sig: c_int) {
        SECOND_HITS.fetch_add(1, Ordering::SeqCst);
    }

    let mut saved: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigaction(libc::SIGUSR2, std::ptr::null(), &mut saved) };
    assert_eq!(rc, 0);

    // Install first handler.
    let mut act_a: libc::sigaction = unsafe { std::mem::zeroed() };
    act_a.sa_sigaction = first_handler as *const () as usize;
    assert_eq!(
        unsafe { sigaction(libc::SIGUSR2, &act_a, std::ptr::null_mut()) },
        0,
    );

    // Block SIGUSR2 so we can queue a pending signal.
    let mut block: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        sigemptyset(&mut block);
        sigaddset(&mut block, libc::SIGUSR2);
    }
    let mut prior_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { sigprocmask(libc::SIG_BLOCK, &block, &mut prior_mask) },
        0,
    );

    // Queue SIGUSR2 -- it stays pending while blocked.
    assert_eq!(unsafe { libc::raise(libc::SIGUSR2) }, 0);

    // Replace the handler while the signal is pending. After the fix,
    // the slot is updated before sys_rt_sigaction completes, so when
    // we unblock the signal it must dispatch through second_handler.
    let mut act_b: libc::sigaction = unsafe { std::mem::zeroed() };
    act_b.sa_sigaction = second_handler as *const () as usize;
    assert_eq!(
        unsafe { sigaction(libc::SIGUSR2, &act_b, std::ptr::null_mut()) },
        0,
    );

    // Unblock to allow delivery.
    assert_eq!(
        unsafe { sigprocmask(libc::SIG_SETMASK, &prior_mask, std::ptr::null_mut()) },
        0,
    );

    // Give the kernel a brief window to deliver, then assert.
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert_eq!(
        SECOND_HITS.load(Ordering::SeqCst),
        1,
        "pending SIGUSR2 must dispatch through the newly installed handler",
    );
    assert_eq!(
        FIRST_HITS.load(Ordering::SeqCst),
        0,
        "previously installed handler must not run after replacement",
    );

    // Restore original disposition.
    assert_eq!(
        unsafe { sigaction(libc::SIGUSR2, &saved, std::ptr::null_mut()) },
        0,
    );
}

// ---------------------------------------------------------------------------
// signal tests
// ---------------------------------------------------------------------------

#[test]
fn signal_sigpipe_install_and_restore_succeeds() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let sig_err = libc::SIG_ERR;

    let previous = unsafe {
        signal(
            libc::SIGPIPE,
            noop_handler as *const () as libc::sighandler_t,
        )
    };
    assert_ne!(
        previous, sig_err,
        "signal(SIGPIPE, handler) should not return SIG_ERR"
    );

    let restore = unsafe { signal(libc::SIGPIPE, previous) };
    assert_ne!(
        restore, sig_err,
        "restoring previous SIGPIPE handler should not return SIG_ERR"
    );
}

#[test]
fn signal_sigpipe_ign_roundtrip_succeeds() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());

    let previous = unsafe { signal(libc::SIGPIPE, libc::SIG_IGN) };
    assert_ne!(
        previous,
        libc::SIG_ERR,
        "signal(SIGPIPE, SIG_IGN) should not return SIG_ERR"
    );

    let restore = unsafe { signal(libc::SIGPIPE, previous) };
    assert_ne!(
        restore,
        libc::SIG_ERR,
        "restoring previous SIGPIPE disposition should not return SIG_ERR"
    );
}

#[test]
fn signal_safety_map_covers_allocator_and_membrane_ranges() {
    assert!(
        SIGNAL_SAFETY_MAP.len() >= 10,
        "expected at least 10 critical sections"
    );
    assert!(SIGNAL_SAFETY_MAP.iter().any(|range| {
        range.range_label == "malloc.arena_lock_acquire"
            && range.classification == SignalSafetyClassification::MaskRequired
    }));
    assert!(SIGNAL_SAFETY_MAP.iter().any(|range| {
        range.range_label == "membrane.arena_lookup"
            && range.classification == SignalSafetyClassification::DeferSignal
    }));
}

#[test]
fn signal_delivery_is_deferred_inside_critical_section() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    DEFERRED_HANDLER_COUNT.store(0, Ordering::Relaxed);

    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut old) };
    assert_eq!(rc, 0, "must capture original SIGUSR1 disposition");

    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = counting_handler as *const () as usize;
    let rc = unsafe { sigaction(libc::SIGUSR1, &act, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must install counting handler");

    {
        let _critical =
            enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
        assert_eq!(
            current_signal_classification_for_test(),
            SignalSafetyClassification::MaskRequired
        );
        unsafe { invoke_signal_handler_for_test(libc::SIGUSR1) };
        assert_eq!(
            DEFERRED_HANDLER_COUNT.load(Ordering::Relaxed),
            0,
            "SIGUSR1 should stay deferred until the critical section exits"
        );
    }

    assert_eq!(
        DEFERRED_HANDLER_COUNT.load(Ordering::Relaxed),
        1,
        "deferred signal must flush on critical section exit"
    );

    let rc = unsafe { sigaction(libc::SIGUSR1, &old, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must restore original SIGUSR1 disposition");
}

#[test]
fn signal_delivery_remains_immediate_for_safe_classification() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    DEFERRED_HANDLER_COUNT.store(0, Ordering::Relaxed);

    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut old) };
    assert_eq!(rc, 0, "must capture original SIGUSR1 disposition");

    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = counting_handler as *const () as usize;
    let rc = unsafe { sigaction(libc::SIGUSR1, &act, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must install counting handler");

    {
        let _critical =
            enter_signal_critical_section(SignalCriticalSectionKind::PtrValidatorTlsCache);
        assert_eq!(
            current_signal_classification_for_test(),
            SignalSafetyClassification::Safe
        );
        unsafe { invoke_signal_handler_for_test(libc::SIGUSR1) };
        assert_eq!(
            DEFERRED_HANDLER_COUNT.load(Ordering::Relaxed),
            1,
            "safe classifications should dispatch immediately"
        );
    }

    let rc = unsafe { sigaction(libc::SIGUSR1, &old, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must restore original SIGUSR1 disposition");
}

#[test]
fn nested_signal_sections_preserve_the_outer_classification() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    DEFERRED_HANDLER_COUNT.store(0, Ordering::Relaxed);
    let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = counting_handler as *const () as usize;
    assert_eq!(
        unsafe { sigaction(libc::SIGUSR1, &action, &mut previous) },
        0
    );

    struct RestoreSignal(libc::sigaction);
    impl Drop for RestoreSignal {
        fn drop(&mut self) {
            // SAFETY: the saved disposition belongs to this serialized test.
            unsafe { sigaction(libc::SIGUSR1, &self.0, std::ptr::null_mut()) };
        }
    }
    let _restore = RestoreSignal(previous);

    {
        let _outer =
            enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
        {
            let _inner =
                enter_signal_critical_section(SignalCriticalSectionKind::RuntimePolicyDecision);
            assert_eq!(
                current_signal_classification_for_test(),
                SignalSafetyClassification::MaskRequired,
                "a safe nested operation cannot weaken the outer allocator section"
            );
            unsafe { invoke_signal_handler_for_test(libc::SIGUSR1) };
            assert_eq!(DEFERRED_HANDLER_COUNT.load(Ordering::Relaxed), 0);
        }
        assert_eq!(
            current_signal_classification_for_test(),
            SignalSafetyClassification::MaskRequired
        );
        unsafe { invoke_signal_handler_for_test(libc::SIGUSR1) };
        assert_eq!(DEFERRED_HANDLER_COUNT.load(Ordering::Relaxed), 0);
    }
    assert_eq!(DEFERRED_HANDLER_COUNT.load(Ordering::Relaxed), 2);
    assert_eq!(
        current_signal_classification_for_test(),
        SignalSafetyClassification::Safe
    );

    {
        let _outer =
            enter_signal_critical_section(SignalCriticalSectionKind::RuntimePolicyDecision);
        {
            let _inner =
                enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
            assert_eq!(
                current_signal_classification_for_test(),
                SignalSafetyClassification::MaskRequired
            );
        }
        assert_eq!(
            current_signal_classification_for_test(),
            SignalSafetyClassification::Safe,
            "leaving the unsafe inner section must restore the safe outer section"
        );
        unsafe { invoke_signal_handler_for_test(libc::SIGUSR1) };
        assert_eq!(DEFERRED_HANDLER_COUNT.load(Ordering::Relaxed), 3);
    }
}

#[test]
fn malloc_storm_prewarm_prevents_lazy_host_allocator_resolution_during_live_signal_delivery() {
    let _guard = TEST_GUARD
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    DEFERRED_HANDLER_COUNT.store(0, Ordering::Relaxed);
    reset_signal_delivery_metrics_for_test();
    frankenlibc_abi::malloc_abi::prewarm_host_allocator_symbols_for_test();
    assert!(
        frankenlibc_abi::malloc_abi::host_allocator_symbols_prewarmed_for_test(),
        "host allocator delegates must prewarm before live signal delivery begins"
    );
    frankenlibc_abi::malloc_abi::reset_host_allocator_resolution_metrics_for_test();

    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut old) };
    assert_eq!(rc, 0, "must capture original SIGUSR1 disposition");

    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = counting_handler as *const () as usize;
    let rc = unsafe { sigaction(libc::SIGUSR1, &act, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must install SIGUSR1 handler");

    let (pthread_tx, pthread_rx) = mpsc::channel::<usize>();
    let (done_tx, done_rx) = mpsc::channel::<usize>();

    let worker = thread::spawn(move || {
        let tid = unsafe { libc::pthread_self() as usize };
        pthread_tx.send(tid).expect("must publish pthread_t");
        for iter in 0..20_000usize {
            let size = 32 + (iter % 257);
            let ptr = unsafe { frankenlibc_abi::malloc_abi::malloc(size) };
            assert!(
                !ptr.is_null(),
                "malloc storm allocation {iter} must succeed"
            );
            // SAFETY: abi_malloc(size) returned a live allocation of at least size bytes.
            unsafe {
                std::ptr::write_bytes(ptr.cast::<u8>(), (iter & 0xFF) as u8, size);
                frankenlibc_abi::malloc_abi::free(ptr);
            }
        }
        done_tx
            .send(20_000)
            .expect("must publish worker completion");
    });

    let worker_tid = pthread_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker must publish pthread_t promptly");

    let signaler = thread::spawn(move || {
        for _ in 0..8_000 {
            let rc = unsafe { libc::pthread_kill(worker_tid as libc::pthread_t, libc::SIGUSR1) };
            if rc == libc::ESRCH {
                break;
            }
            assert_eq!(rc, 0, "pthread_kill to storm target must succeed");
        }
    });

    let completed = done_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("malloc storm should complete without deadlock");
    worker.join().expect("worker must not panic");
    signaler.join().expect("signaler must not panic");

    let metrics = signal_delivery_metrics_for_test();
    let resolution = frankenlibc_abi::malloc_abi::host_allocator_resolution_metrics_for_test();
    assert_eq!(completed, 20_000);
    assert!(
        DEFERRED_HANDLER_COUNT.load(Ordering::Relaxed) > 0,
        "signal storm should deliver at least one handler invocation"
    );
    assert!(
        resolution.raw_host_fallback_hits == 0,
        "allocator path must not re-enter raw host fallback after prewarm: {resolution:?}"
    );
    assert!(
        resolution.direct_dlvsym_fallback_hits == 0,
        "allocator path must not re-enter direct dlvsym fallback after prewarm: {resolution:?}"
    );
    assert_eq!(
        metrics.deferred, metrics.flushed,
        "all deferred deliveries should flush once the storm quiesces: {metrics:?}"
    );
    assert_eq!(
        DEFERRED_HANDLER_COUNT.load(Ordering::Relaxed) as u64,
        metrics.immediate + metrics.flushed,
        "handler invocation accounting should match immediate+flushed deliveries: {metrics:?}"
    );

    let rc = unsafe { sigaction(libc::SIGUSR1, &old, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must restore original SIGUSR1 disposition");
}

#[test]
fn pthread_kill_delivers_sigusr1_without_allocator_pressure() {
    let _guard = TEST_GUARD
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    LIVE_HANDLER_COUNT.store(0, Ordering::Relaxed);

    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut old) };
    assert_eq!(rc, 0, "must capture original SIGUSR1 disposition");

    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = live_counting_handler as *const () as usize;
    let rc = unsafe { sigaction(libc::SIGUSR1, &act, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must install SIGUSR1 handler");

    let (pthread_tx, pthread_rx) = mpsc::channel::<usize>();
    let (done_tx, done_rx) = mpsc::channel::<()>();

    let worker = thread::spawn(move || {
        let tid = unsafe { libc::pthread_self() as usize };
        pthread_tx.send(tid).expect("must publish pthread_t");
        for _ in 0..200 {
            if LIVE_HANDLER_COUNT.load(Ordering::Relaxed) != 0 {
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
        done_tx.send(()).expect("must report worker exit");
    });

    let worker_tid = pthread_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker must publish pthread_t promptly");
    let rc = unsafe { libc::pthread_kill(worker_tid as libc::pthread_t, libc::SIGUSR1) };
    assert_eq!(rc, 0, "pthread_kill must succeed");

    done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker must exit without hanging");
    worker.join().expect("worker must not panic");
    assert_eq!(
        LIVE_HANDLER_COUNT.load(Ordering::Relaxed),
        1,
        "real pthread_kill delivery should invoke the installed SIGUSR1 handler exactly once"
    );

    let rc = unsafe { sigaction(libc::SIGUSR1, &old, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must restore original SIGUSR1 disposition");
}

#[test]
fn sigaction_query_preserves_user_handler_and_restorer_metadata() {
    let _guard = TEST_GUARD
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());

    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut old) };
    assert_eq!(rc, 0, "must capture original SIGUSR1 disposition");

    // Exercise a C caller that initializes only the active fields. Leave
    // the reserved mask tail and unused restorer uninitialized.
    let mut storage = std::mem::MaybeUninit::<libc::sigaction>::uninit();
    let act = storage.as_mut_ptr();
    // SAFETY: storage is aligned and live through the call. The handler
    // and mask are valid and no flags require an explicit restorer.
    let rc = unsafe {
        (&raw mut (*act).sa_sigaction).write(counting_handler as *const () as usize);
        (&raw mut (*act).sa_flags).write(0);
        let mask = &raw mut (*act).sa_mask;
        assert_eq!(sigemptyset(mask), 0);
        assert_eq!(sigaddset(mask, libc::SIGUSR2), 0);
        sigaction(libc::SIGUSR1, act, std::ptr::null_mut())
    };
    assert_eq!(rc, 0, "must install SIGUSR1 handler");

    let mut queried: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut queried) };
    assert_eq!(rc, 0, "must query installed SIGUSR1 disposition");
    // SAFETY: the successful query initialized the first mask word.
    assert_eq!(unsafe { sigismember(&queried.sa_mask, libc::SIGUSR2) }, 1);
    assert_eq!(
        queried.sa_sigaction, counting_handler as *const () as usize,
        "query path must rewrite the trampoline back to the user handler"
    );
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        assert_ne!(
            queried.sa_flags & SA_RESTORER_FLAG,
            0,
            "query path should preserve kernel restorer metadata"
        );
        assert!(
            queried.sa_restorer.is_some(),
            "query path should surface the restorer trampoline address"
        );
    }

    let rc = unsafe { sigaction(libc::SIGUSR1, &old, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must restore original SIGUSR1 disposition");
}

#[test]
fn pthread_kill_is_deferred_inside_live_critical_section_until_exit() {
    let _guard = TEST_GUARD
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    DEFERRED_HANDLER_COUNT.store(0, Ordering::Relaxed);
    reset_signal_delivery_metrics_for_test();

    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut old) };
    assert_eq!(rc, 0, "must capture original SIGUSR1 disposition");

    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = counting_handler as *const () as usize;
    let rc = unsafe { sigaction(libc::SIGUSR1, &act, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must install SIGUSR1 handler");

    let (pthread_tx, pthread_rx) = mpsc::channel::<usize>();
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<()>();

    let worker = thread::spawn(move || {
        let tid = unsafe { libc::pthread_self() as usize };
        pthread_tx.send(tid).expect("must publish pthread_t");
        {
            let _critical =
                enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
            entered_tx
                .send(())
                .expect("must publish critical-section entry");
            release_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("test must release worker from critical section");
        }
        done_tx.send(()).expect("worker must report exit");
    });

    let worker_tid = pthread_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker must publish pthread_t promptly");
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker must enter the critical section promptly");

    let rc = unsafe { libc::pthread_kill(worker_tid as libc::pthread_t, libc::SIGUSR1) };
    assert_eq!(rc, 0, "pthread_kill must succeed while worker is critical");

    let deferred_seen = (0..200).any(|_| {
        let metrics = signal_delivery_metrics_for_test();
        if metrics.deferred != 0 {
            return true;
        }
        thread::sleep(Duration::from_millis(1));
        false
    });
    assert!(
        deferred_seen,
        "real pthread_kill delivery should enter the deferred path while the worker is critical"
    );

    let metrics = signal_delivery_metrics_for_test();
    assert_eq!(
        DEFERRED_HANDLER_COUNT.load(Ordering::Relaxed),
        0,
        "handler must remain deferred until the critical section exits"
    );
    assert_eq!(
        metrics.immediate, 0,
        "masked critical-section delivery should not dispatch immediately: {metrics:?}"
    );
    assert_eq!(
        metrics.deferred, 1,
        "one real SIGUSR1 delivery should be queued while the worker is critical: {metrics:?}"
    );

    release_tx
        .send(())
        .expect("main thread must release the critical-section worker");
    done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker must exit the critical section without hanging");
    worker.join().expect("worker must not panic");

    let metrics = signal_delivery_metrics_for_test();
    assert_eq!(
        DEFERRED_HANDLER_COUNT.load(Ordering::Relaxed),
        1,
        "deferred real-kernel delivery should replay exactly once on exit"
    );
    assert_eq!(
        metrics.deferred, 1,
        "deferred delivery count should remain stable after replay: {metrics:?}"
    );
    assert_eq!(
        metrics.flushed, 1,
        "deferred delivery should flush once the worker exits the critical section: {metrics:?}"
    );
    assert_eq!(
        metrics.immediate, 0,
        "the critical-section signal should never be recorded as immediate: {metrics:?}"
    );

    let rc = unsafe { sigaction(libc::SIGUSR1, &old, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must restore original SIGUSR1 disposition");
}

#[test]
fn pthread_sigqueue_preserves_siginfo_and_ucontext_after_deferred_replay() {
    let _guard = TEST_GUARD
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    SIGINFO_HANDLER_COUNT.store(0, Ordering::Relaxed);
    LAST_SIGINFO_NONNULL.store(0, Ordering::Relaxed);
    LAST_UCONTEXT_NONNULL.store(0, Ordering::Relaxed);
    LAST_SIGINFO_CODE.store(0, Ordering::Relaxed);
    LAST_SIGINFO_SIGNO.store(0, Ordering::Relaxed);
    LAST_SIGINFO_VALUE_BITS.store(0, Ordering::Relaxed);
    reset_signal_delivery_metrics_for_test();

    let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut old) };
    assert_eq!(rc, 0, "must capture original SIGUSR1 disposition");

    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = siginfo_counting_handler as *const () as usize;
    act.sa_flags = libc::SA_SIGINFO;
    let rc = unsafe { sigaction(libc::SIGUSR1, &act, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must install SIGUSR1 SA_SIGINFO handler");

    let (pthread_tx, pthread_rx) = mpsc::channel::<usize>();
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<()>();

    let worker = thread::spawn(move || {
        let tid = unsafe { libc::pthread_self() as usize };
        pthread_tx.send(tid).expect("must publish pthread_t");
        {
            let _critical =
                enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
            entered_tx
                .send(())
                .expect("must publish critical-section entry");
            release_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("test must release worker from critical section");
        }
        done_tx.send(()).expect("worker must report exit");
    });

    let worker_tid = pthread_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker must publish pthread_t promptly");
    entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker must enter the critical section promptly");

    let payload = 0x1234usize;
    let sigval = libc::sigval {
        sival_ptr: payload as *mut std::ffi::c_void,
    };
    let rc =
        unsafe { libc::pthread_sigqueue(worker_tid as libc::pthread_t, libc::SIGUSR1, sigval) };
    if rc != 0 {
        panic!(
            "pthread_sigqueue failed with rc={}. worker_tid={:?}",
            rc, worker_tid
        );
    }
    assert_eq!(
        rc, 0,
        "pthread_sigqueue must succeed while the worker is critical"
    );

    let deferred_seen = (0..200).any(|_| {
        let metrics = signal_delivery_metrics_for_test();
        if metrics.deferred != 0 {
            return true;
        }
        thread::sleep(Duration::from_millis(1));
        false
    });
    assert!(
        deferred_seen,
        "queued live-kernel SIGUSR1 delivery should enter the deferred path"
    );
    assert_eq!(
        SIGINFO_HANDLER_COUNT.load(Ordering::Relaxed),
        0,
        "SA_SIGINFO handler must remain deferred until the critical section exits"
    );

    release_tx
        .send(())
        .expect("main thread must release the critical-section worker");
    done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("worker must exit the critical section without hanging");
    worker.join().expect("worker must not panic");

    let metrics = signal_delivery_metrics_for_test();
    assert_eq!(
        SIGINFO_HANDLER_COUNT.load(Ordering::Relaxed),
        1,
        "deferred queued delivery should replay exactly once on exit"
    );
    assert_eq!(
        LAST_SIGINFO_NONNULL.load(Ordering::Relaxed),
        1,
        "deferred SA_SIGINFO replay must preserve non-null siginfo metadata"
    );
    assert_eq!(
        LAST_UCONTEXT_NONNULL.load(Ordering::Relaxed),
        1,
        "deferred SA_SIGINFO replay must preserve non-null delivery context"
    );
    assert_eq!(
        LAST_SIGINFO_CODE.load(Ordering::Relaxed) as c_int,
        libc::SI_QUEUE,
        "queued delivery should preserve SI_QUEUE metadata"
    );
    assert_eq!(
        LAST_SIGINFO_SIGNO.load(Ordering::Relaxed) as c_int,
        libc::SIGUSR1,
        "queued delivery should preserve the original signal number metadata"
    );
    assert_eq!(
        LAST_SIGINFO_VALUE_BITS.load(Ordering::Relaxed),
        payload,
        "queued delivery should preserve the original sigqueue payload value"
    );
    assert_eq!(
        metrics.deferred, 1,
        "deferred delivery count should remain stable after replay: {metrics:?}"
    );
    assert_eq!(
        metrics.flushed, 1,
        "deferred queued delivery should flush once the worker exits the critical section: {metrics:?}"
    );

    let rc = unsafe { sigaction(libc::SIGUSR1, &old, std::ptr::null_mut()) };
    assert_eq!(rc, 0, "must restore original SIGUSR1 disposition");
}

// ---------------------------------------------------------------------------
// kill
// ---------------------------------------------------------------------------

#[test]
fn kill_zero_checks_process_exists() {
    // kill(pid, 0) is a process existence check — should succeed for self
    let pid = unsafe { libc::getpid() };
    let rc = unsafe { kill(pid, 0) };
    assert_eq!(rc, 0, "kill(self, 0) should succeed");
}

#[test]
fn kill_nonexistent_pid_fails() {
    // PID -1 with signal 0 should fail (we can't send to all processes)
    let rc = unsafe { kill(i32::MAX, 0) };
    assert_eq!(rc, -1, "kill(MAX_PID, 0) should fail");
}

// ---------------------------------------------------------------------------
// sigprocmask
// ---------------------------------------------------------------------------

#[test]
fn sigprocmask_query_current_mask() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let mut oldset: libc::sigset_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigprocmask(libc::SIG_SETMASK, std::ptr::null(), &mut oldset) };
    assert_eq!(rc, 0, "sigprocmask query should succeed");
}

#[test]
fn sigprocmask_block_and_unblock_sigusr1() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());

    // Save current mask
    let mut oldmask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { sigprocmask(libc::SIG_SETMASK, std::ptr::null(), &mut oldmask) };

    // Block SIGUSR1
    let mut blockset: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        sigemptyset(&mut blockset);
        sigaddset(&mut blockset, libc::SIGUSR1);
    }
    let rc = unsafe { sigprocmask(libc::SIG_BLOCK, &blockset, std::ptr::null_mut()) };
    assert_eq!(rc, 0);

    // Restore original mask
    let rc = unsafe { sigprocmask(libc::SIG_SETMASK, &oldmask, std::ptr::null_mut()) };
    assert_eq!(rc, 0);
}

// ---------------------------------------------------------------------------
// sigpending
// ---------------------------------------------------------------------------

#[test]
fn sigpending_returns_set() {
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { sigpending(&mut set) };
    assert_eq!(rc, 0, "sigpending should succeed");
}

// ---------------------------------------------------------------------------
// sighold / sigrelse / sigignore / siginterrupt
// ---------------------------------------------------------------------------

#[test]
fn sighold_and_sigrelse_sigusr1() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let rc = unsafe { sighold(libc::SIGUSR1) };
    assert_eq!(rc, 0, "sighold(SIGUSR1) should succeed");
    let rc = unsafe { sigrelse(libc::SIGUSR1) };
    assert_eq!(rc, 0, "sigrelse(SIGUSR1) should succeed");
}

#[test]
fn sigignore_sigusr1() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    // Save current disposition
    let prev = unsafe { signal(libc::SIGUSR1, libc::SIG_DFL) };

    let rc = unsafe { sigignore(libc::SIGUSR1) };
    assert_eq!(rc, 0, "sigignore(SIGUSR1) should succeed");

    // Restore
    unsafe { signal(libc::SIGUSR1, prev) };
}

#[test]
fn obsolete_signal_wrappers_reject_invalid_signal_with_errno() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let cases: &[(&str, unsafe extern "C" fn(c_int) -> c_int)] = &[
        ("sighold", sighold),
        ("sigrelse", sigrelse),
        ("sigignore", sigignore),
    ];

    for (name, func) in cases {
        unsafe { *__errno_location() = 0 };

        let rc = unsafe { func(0) };

        assert_eq!(rc, -1, "{name}(0) should fail");
        assert_eq!(
            unsafe { *__errno_location() },
            errno::EINVAL,
            "{name}(0) should set EINVAL"
        );
    }
}

#[test]
fn siginterrupt_sigusr1() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    // siginterrupt modifies SA_RESTART flag; just verify it doesn't fail
    let rc = unsafe { siginterrupt(libc::SIGUSR1, 1) };
    assert_eq!(rc, 0, "siginterrupt(SIGUSR1, 1) should succeed");
    let rc = unsafe { siginterrupt(libc::SIGUSR1, 0) };
    assert_eq!(rc, 0, "siginterrupt(SIGUSR1, 0) should succeed");
}

#[test]
fn signal_restart_policy_matches_live_glibc() {
    const CHILD: &str = "FRANKENLIBC_SIGNAL_RESTART_CHILD";
    const CASE: &str = "FRANKENLIBC_SIGNAL_RESTART_CASE";
    if let Ok(provider) = std::env::var(CHILD) {
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        use std::time::Instant;

        type Signal = unsafe extern "C" fn(c_int, libc::sighandler_t) -> libc::sighandler_t;
        type Interrupt = unsafe extern "C" fn(c_int, c_int) -> c_int;
        type Action =
            unsafe extern "C" fn(c_int, *const libc::sigaction, *mut libc::sigaction) -> c_int;
        let case = std::env::var(CASE).unwrap();
        let candidate_signal: Signal = if case == "bsd-default" {
            frankenlibc_abi::unistd_abi::bsd_signal
        } else {
            signal
        };
        let (install, interrupt, action): (Signal, Interrupt, Action) = match provider.as_str() {
            "candidate" => (candidate_signal, siginterrupt, sigaction),
            "host" => unsafe {
                (
                    dlsym_oracle::host_fn(
                        if case == "bsd-default" {
                            c"bsd_signal"
                        } else {
                            c"signal"
                        },
                        candidate_signal as *const (),
                    ),
                    dlsym_oracle::host_fn(c"siginterrupt", siginterrupt as *const ()),
                    dlsym_oracle::host_fn(c"sigaction", sigaction as *const ()),
                )
            },
            _ => panic!("unknown signal provider"),
        };

        struct RestoreAction(Action, libc::sigaction);
        impl Drop for RestoreAction {
            fn drop(&mut self) {
                // SAFETY: the action was read before this child changed it.
                let _ = unsafe { (self.0)(libc::SIGUSR1, &self.1, std::ptr::null_mut()) };
            }
        }
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { action(libc::SIGUSR1, std::ptr::null(), &mut previous) },
            0
        );
        let _restore = RestoreAction(action, previous);
        let handler = live_counting_handler as *const () as libc::sighandler_t;
        let disabling = matches!(case.as_str(), "disable" | "reinstall-disabled");
        let mut initial: libc::sigaction = unsafe { std::mem::zeroed() };
        initial.sa_sigaction = handler;
        initial.sa_flags = libc::SA_NODEFER | if disabling { libc::SA_RESTART } else { 0 };
        assert_eq!(unsafe { sigaddset(&mut initial.sa_mask, libc::SIGUSR2) }, 0);
        assert_eq!(
            unsafe { action(libc::SIGUSR1, &initial, std::ptr::null_mut()) },
            0
        );
        let reinstall = matches!(
            case.as_str(),
            "default" | "bsd-default" | "reinstall-disabled" | "reinstall-enabled"
        );
        if !matches!(case.as_str(), "default" | "bsd-default") {
            assert_eq!(
                unsafe { interrupt(libc::SIGUSR1, c_int::from(disabling)) },
                0
            );
        }
        if reinstall {
            assert_eq!(unsafe { install(libc::SIGUSR1, handler) }, handler);
        }

        // Observe the public action, not the wrapper's return code alone.
        // siginterrupt must preserve the handler and unrelated flags/mask;
        // signal must remember the interruption choice across reinstalls.
        let mut observed: libc::sigaction = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { action(libc::SIGUSR1, std::ptr::null(), &mut observed) },
            0
        );
        assert_eq!(observed.sa_sigaction, handler);
        assert_eq!(
            observed.sa_flags & libc::SA_RESTART != 0,
            !disabling,
            "{case}"
        );
        assert_eq!(observed.sa_flags & libc::SA_NODEFER != 0, !reinstall);
        assert_eq!(
            unsafe { sigismember(&observed.sa_mask, libc::SIGUSR2) },
            c_int::from(!reinstall)
        );
        assert_eq!(
            unsafe { sigismember(&observed.sa_mask, libc::SIGUSR1) },
            c_int::from(reinstall)
        );

        // Blocked-read behavior is an independent kernel observation of the
        // installed flags. A helper first observes this exact read in /proc,
        // then targets this kernel TID, and writes only after handler delivery.
        // No scheduler-sensitive sleep decides whether read was interrupted.
        let mut unblocked: libc::sigset_t = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { sigaddset(&mut unblocked, libc::SIGUSR1) }, 0);
        let mut old_mask: libc::sigset_t = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { sigprocmask(libc::SIG_UNBLOCK, &unblocked, &mut old_mask) },
            0
        );
        struct RestoreMask(libc::sigset_t);
        impl Drop for RestoreMask {
            fn drop(&mut self) {
                // SAFETY: this child owns the current thread's saved mask.
                let _ = unsafe { sigprocmask(libc::SIG_SETMASK, &self.0, std::ptr::null_mut()) };
            }
        }
        let _restore_mask = RestoreMask(old_mask);
        let mut pipe = [-1; 2];
        assert_eq!(
            unsafe { frankenlibc_core::syscall::sys_pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
            Ok(())
        );
        // SAFETY: the successful pipe2 returned two uniquely owned descriptors.
        let input = unsafe { OwnedFd::from_raw_fd(pipe[0]) };
        let output = unsafe { OwnedFd::from_raw_fd(pipe[1]) };
        let reader_fd = input.as_raw_fd();
        let pid = frankenlibc_core::syscall::sys_getpid();
        let tid = frankenlibc_core::syscall::sys_gettid();
        LIVE_HANDLER_COUNT.store(0, Ordering::Release);
        let sender = thread::spawn(move || {
            let result = (|| -> Result<(), String> {
                let path = format!("/proc/self/task/{tid}/syscall");
                let deadline = Instant::now() + Duration::from_secs(3);
                loop {
                    let snapshot = std::fs::read_to_string(&path).map_err(|e| e.to_string())?;
                    let mut fields = snapshot.split_whitespace();
                    let number = fields.next().and_then(|field| field.parse::<i64>().ok());
                    let descriptor = fields.next().and_then(|field| {
                        usize::from_str_radix(field.strip_prefix("0x").unwrap_or(field), 16).ok()
                    });
                    if number == Some(libc::SYS_read) && descriptor == Some(reader_fd as usize) {
                        break;
                    }
                    if Instant::now() >= deadline {
                        return Err(format!("never observed target read: {snapshot}"));
                    }
                    thread::yield_now();
                }
                frankenlibc_core::syscall::sys_tgkill(pid, tid, libc::SIGUSR1)
                    .map_err(|e| format!("tgkill: {e}"))?;
                while LIVE_HANDLER_COUNT.load(Ordering::Acquire) == 0 {
                    if Instant::now() >= deadline {
                        return Err("signal handler did not execute".into());
                    }
                    thread::yield_now();
                }
                Ok(())
            })();
            // Always release the reader, even if observation or delivery failed.
            let written = unsafe {
                frankenlibc_core::syscall::sys_write(output.as_raw_fd(), b"R".as_ptr(), 1)
            };
            result.and_then(|()| {
                if written == Ok(1) {
                    Ok(())
                } else {
                    Err(format!("pipe write: {written:?}"))
                }
            })
        });
        let mut byte = 0xa5;
        let received = unsafe { frankenlibc_core::syscall::sys_read(reader_fd, &mut byte, 1) };
        sender.join().unwrap().unwrap();
        assert_eq!(LIVE_HANDLER_COUNT.load(Ordering::Acquire), 1);
        if disabling {
            assert_eq!(received, Err(libc::EINTR));
            assert_eq!(byte, 0xa5, "interrupted read must not publish a byte");
        } else {
            assert_eq!(received, Ok(1));
            assert_eq!(byte, b'R');
        }
        return;
    }

    // Fresh processes isolate process-global dispositions, siginterrupt state
    // and strict/hardened policy. Every case executes against a pinned GNU
    // oracle as well as the candidate; a timeout is a failure, never a skip.
    for case in [
        "default",
        "bsd-default",
        "disable",
        "enable",
        "reinstall-disabled",
        "reinstall-enabled",
    ] {
        for (provider, mode) in [
            ("host", "strict"),
            ("candidate", "strict"),
            ("candidate", "hardened"),
        ] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "signal_restart_policy_matches_live_glibc",
                    "--nocapture",
                ])
                .env(CHILD, provider)
                .env(CASE, case)
                .env("FRANKENLIBC_MODE", mode)
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success(), "{provider}/{mode}/{case}: {status}");
                    break;
                }
                if std::time::Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("{provider}/{mode}/{case}: timeout");
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

#[test]
fn siginterrupt_invalid_signal_sets_errno() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    unsafe { *__errno_location() = 0 };

    let rc = unsafe { siginterrupt(0, 1) };

    assert_eq!(rc, -1, "siginterrupt(0, 1) should fail");
    assert_eq!(
        unsafe { *__errno_location() },
        errno::EINVAL,
        "invalid siginterrupt signal should preserve EINVAL"
    );
}

#[test]
fn siginterrupt_invalid_signal_matches_live_glibc_errno() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    type Siginterrupt = unsafe extern "C" fn(c_int, c_int) -> c_int;
    type ErrnoLocation = unsafe extern "C" fn() -> *mut c_int;

    let host_siginterrupt: Siginterrupt =
        unsafe { dlsym_oracle::host_fn(c"siginterrupt", siginterrupt as *const ()) };
    let host_errno_location: ErrnoLocation =
        unsafe { dlsym_oracle::host_fn(c"__errno_location", __errno_location as *const ()) };

    for signal in [0, -1, 32, 33, libc::SIGKILL, libc::SIGSTOP, 65, c_int::MAX] {
        for flag in [0, 1, -5] {
            unsafe { *host_errno_location() = errno::E2BIG };
            let expected = unsafe { (host_siginterrupt(signal, flag), *host_errno_location()) };

            unsafe { *__errno_location() = errno::E2BIG };
            let actual = unsafe { (siginterrupt(signal, flag), *__errno_location()) };

            assert_eq!(
                actual, expected,
                "siginterrupt({signal}, {flag}) must match live glibc's return/errno pair"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// raise — null signal semantics (bd-gii3)
// ---------------------------------------------------------------------------

#[test]
fn raise_null_signal_succeeds() {
    // POSIX: raise(0) must not send a signal; it performs only the permission
    // and thread-existence checks (tgkill with sig=0). Host glibc returns 0.
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { frankenlibc_abi::signal_abi::raise(0) };
    let err = unsafe { *__errno_location() };
    assert_eq!(rc, 0, "raise(0) null-signal should return 0");
    assert_eq!(err, 0, "raise(0) must not set errno");
}

#[test]
fn raise_negative_signal_rejected() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { frankenlibc_abi::signal_abi::raise(-1) };
    let err = unsafe { *__errno_location() };
    assert_eq!(rc, -1, "raise(-1) must fail");
    assert_eq!(err, errno::EINVAL, "raise(-1) must set EINVAL");
}

#[test]
fn raise_above_max_signal_rejected() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { frankenlibc_abi::signal_abi::raise(65) };
    let err = unsafe { *__errno_location() };
    assert_eq!(rc, -1, "raise(65) must fail");
    assert_eq!(err, errno::EINVAL, "raise(65) must set EINVAL");
}

// ---------------------------------------------------------------------------
// raise_default_signal (NetBSD libutil graceful-shutdown helper)
// ---------------------------------------------------------------------------

static RDS_HANDLER_INVOCATIONS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn rds_handler(_sig: c_int) {
    RDS_HANDLER_INVOCATIONS.fetch_add(1, Ordering::SeqCst);
}

#[test]
fn raise_default_signal_with_ignore_default_returns_zero_and_restores_handler() {
    // SIGURG and SIGCHLD have SIG_DFL == "ignore" — perfect for
    // testing that raise_default_signal returns control after the
    // queued signal is delivered under the default action.
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    RDS_HANDLER_INVOCATIONS.store(0, Ordering::SeqCst);

    // Install our counting handler so we can verify it's restored
    // after raise_default_signal returns.
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
    unsafe { libc::sigemptyset(&mut act.sa_mask) };
    act.sa_flags = 0;
    act.sa_sigaction = rds_handler as *const () as libc::sighandler_t;
    let install_rc = unsafe { sigaction(libc::SIGURG, &act, &mut prev) };
    assert_eq!(install_rc, 0, "install handler must succeed");

    // Call raise_default_signal: SIG_DFL of SIGURG is ignore, so
    // we expect to get back control with rc==0.
    let rc = unsafe { raise_default_signal(libc::SIGURG) };
    assert_eq!(rc, 0, "raise_default_signal must succeed for SIGURG");

    // Our handler must NOT have been invoked (delivery happened
    // under SIG_DFL).
    assert_eq!(
        RDS_HANDLER_INVOCATIONS.load(Ordering::SeqCst),
        0,
        "custom handler must not fire — SIG_DFL took over"
    );

    // Verify our handler is back in place by raising SIGURG via
    // libc::raise (using our normal sigaction path).
    let raise_rc = unsafe { libc::raise(libc::SIGURG) };
    assert_eq!(raise_rc, 0);
    // Give the kernel a moment to deliver synchronously (raise is
    // synchronous, so this is just a defensive yield).
    std::thread::sleep(Duration::from_millis(5));
    assert!(
        RDS_HANDLER_INVOCATIONS.load(Ordering::SeqCst) >= 1,
        "handler should be restored and fire on next raise"
    );

    // Restore the original sigaction.
    unsafe { sigaction(libc::SIGURG, &prev, std::ptr::null_mut()) };
}

#[test]
fn raise_default_signal_invalid_signum_returns_minus_one_einval() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { raise_default_signal(99999) };
    assert_eq!(rc, -1, "out-of-range signal must fail");
    assert_eq!(
        unsafe { *__errno_location() },
        errno::EINVAL,
        "must set EINVAL"
    );
}

#[test]
fn raise_default_signal_zero_signal_is_invalid() {
    // POSIX raise(0) is the null signal (only permission/existence
    // check); raise_default_signal has no meaningful "default
    // action" for the null signal, so it must reject it.
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { raise_default_signal(0) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, errno::EINVAL);
}

// ---------------------------------------------------------------------------
// glibc reserved-namespace aliases:
// __sigprocmask / __sigwait / __pause / __raise / __kill / __killpg /
// __sigignore / __sighold / __sigrelse
// ---------------------------------------------------------------------------

use frankenlibc_abi::signal_abi::{
    __kill, __killpg, __raise, __sighold, __sigignore, __sigprocmask, __sigrelse,
};

#[test]
fn under_sigprocmask_swap_round_trip() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let mut empty: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { sigemptyset(&mut empty) };
    let mut blocked: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe { sigemptyset(&mut blocked) };
    unsafe { sigaddset(&mut blocked, libc::SIGUSR1) };

    let mut prev: libc::sigset_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { __sigprocmask(libc::SIG_BLOCK, &blocked, &mut prev) };
    assert_eq!(rc, 0);

    // Restore.
    let rc = unsafe { __sigprocmask(libc::SIG_SETMASK, &prev, std::ptr::null_mut()) };
    assert_eq!(rc, 0);
}

#[test]
fn under_kill_with_signal_zero_returns_zero_for_self() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let me = unsafe { libc::getpid() };
    let rc = unsafe { __kill(me, 0) };
    assert_eq!(rc, 0);
}

#[test]
fn under_killpg_signal_zero_returns_zero_for_self() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let pgrp = unsafe { libc::getpgrp() };
    let rc = unsafe { __killpg(pgrp, 0) };
    assert_eq!(rc, 0);
}

#[test]
fn under_raise_invalid_signal_returns_minus_one() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { __raise(99999) };
    assert_eq!(rc, -1);
}

#[test]
fn under_sigignore_sighold_sigrelse_round_trip() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    // SIGUSR2 is a safe signal to ignore briefly. Save the current
    // disposition first (via a temporary sigaction read), then
    // exercise __sigignore/__sighold/__sigrelse and restore.
    let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
    let nullact: *const libc::sigaction = std::ptr::null();
    let _ = unsafe { sigaction(libc::SIGUSR2, nullact, &mut prev) };

    // __sighold + __sigrelse: block then unblock.
    assert_eq!(unsafe { __sighold(libc::SIGUSR2) }, 0);
    assert_eq!(unsafe { __sigrelse(libc::SIGUSR2) }, 0);

    // __sigignore: install SIG_IGN. (Verifying via getting+restoring
    // is enough to exercise the alias path.)
    assert_eq!(unsafe { __sigignore(libc::SIGUSR2) }, 0);

    // Restore the original disposition so subsequent tests aren't
    // affected.
    let _ = unsafe { sigaction(libc::SIGUSR2, &prev, std::ptr::null_mut()) };
}

#[test]
fn under_sigaltstack_query_only_succeeds() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    use frankenlibc_abi::signal_abi::__sigaltstack;
    // Query-only call (NULL ss) — must succeed without disturbing
    // any installed altstack.
    let mut old: libc::stack_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { __sigaltstack(std::ptr::null(), &mut old) };
    assert_eq!(rc, 0);
}

#[test]
fn signal_sections_restore_live_guards_after_non_lifo_drops() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    for (first, second, remaining) in [
        (
            SignalCriticalSectionKind::RuntimePolicyDecision,
            SignalCriticalSectionKind::MallocArenaLockAcquire,
            SignalSafetyClassification::MaskRequired,
        ),
        (
            SignalCriticalSectionKind::MallocArenaLockAcquire,
            SignalCriticalSectionKind::RuntimePolicyDecision,
            SignalSafetyClassification::Safe,
        ),
        (
            SignalCriticalSectionKind::MallocArenaLockAcquire,
            SignalCriticalSectionKind::MallocArenaLockAcquire,
            SignalSafetyClassification::MaskRequired,
        ),
    ] {
        let outer = enter_signal_critical_section(first);
        let inner = enter_signal_critical_section(second);
        drop(outer);
        assert_eq!(current_signal_classification_for_test(), remaining);
        drop(inner);
        assert_eq!(
            current_signal_classification_for_test(),
            SignalSafetyClassification::Safe
        );
    }
}

static NATIVE_SIGNAL_CREATOR_TID: AtomicI32 = AtomicI32::new(0);
static NATIVE_SIGNAL_WORKER_TID: AtomicI32 = AtomicI32::new(0);
static NATIVE_SIGNAL_CREATOR_COUNT: AtomicUsize = AtomicUsize::new(0);
static NATIVE_SIGNAL_WORKER_COUNT: AtomicUsize = AtomicUsize::new(0);
static NATIVE_SIGNAL_BAD_INFO: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn native_signal_owner_handler(signum: c_int) {
    let tid = frankenlibc_core::syscall::sys_gettid();
    if signum != libc::SIGUSR1 {
        NATIVE_SIGNAL_BAD_INFO.fetch_add(1, Ordering::Relaxed);
    } else if tid == NATIVE_SIGNAL_CREATOR_TID.load(Ordering::Relaxed) {
        NATIVE_SIGNAL_CREATOR_COUNT.fetch_add(1, Ordering::Relaxed);
    } else if tid == NATIVE_SIGNAL_WORKER_TID.load(Ordering::Relaxed) {
        NATIVE_SIGNAL_WORKER_COUNT.fetch_add(1, Ordering::Relaxed);
    } else {
        NATIVE_SIGNAL_BAD_INFO.fetch_add(1, Ordering::Relaxed);
    }
}

unsafe extern "C" fn native_signal_owner_siginfo_handler(
    signum: c_int,
    info: *mut libc::siginfo_t,
    context: *mut std::ffi::c_void,
) {
    // SAFETY: the kernel or deferred replay supplies this callback's metadata.
    if info.is_null()
        || context.is_null()
        || unsafe { (*info).si_signo } != signum
        || unsafe { (*info).si_code } != libc::SI_TKILL
        || unsafe { (*info).si_pid() } != frankenlibc_core::syscall::sys_getpid()
    {
        NATIVE_SIGNAL_BAD_INFO.fetch_add(1, Ordering::Relaxed);
    }
    // SAFETY: the common handler accepts the same signal number.
    unsafe { native_signal_owner_handler(signum) };
}

unsafe extern "C" fn native_signal_isolation_worker(
    _: *mut std::ffi::c_void,
) -> *mut std::ffi::c_void {
    use frankenlibc_core::syscall::{sys_getpid, sys_gettid, sys_tgkill};

    let mut failures = 0usize;
    let tid = sys_gettid();
    NATIVE_SIGNAL_WORKER_TID.store(tid, Ordering::Relaxed);
    if frankenlibc_core::pthread::thread::current_thread_handle().is_none() {
        failures |= 1;
    }
    if current_signal_classification_for_test() != SignalSafetyClassification::Safe {
        failures |= 2;
    }
    if sys_tgkill(sys_getpid(), tid, libc::SIGUSR1).is_err() {
        failures |= 4;
    }
    if NATIVE_SIGNAL_WORKER_COUNT.load(Ordering::Relaxed) != 1 {
        failures |= 8;
    }
    let outer = enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
    if sys_tgkill(sys_getpid(), tid, libc::SIGUSR1).is_err() {
        failures |= 16;
    }
    let inner = enter_signal_critical_section(SignalCriticalSectionKind::RuntimePolicyDecision);
    if current_signal_classification_for_test() != SignalSafetyClassification::MaskRequired {
        failures |= 32;
    }
    if sys_tgkill(sys_getpid(), tid, libc::SIGUSR1).is_err() {
        failures |= 64;
    }
    drop(inner);
    if NATIVE_SIGNAL_WORKER_COUNT.load(Ordering::Relaxed) != 1
        || current_signal_classification_for_test() != SignalSafetyClassification::MaskRequired
    {
        failures |= 128;
    }
    drop(outer);
    if NATIVE_SIGNAL_WORKER_COUNT.load(Ordering::Relaxed) != 3
        || current_signal_classification_for_test() != SignalSafetyClassification::Safe
    {
        failures |= 256;
    }
    if NATIVE_SIGNAL_CREATOR_COUNT.load(Ordering::Relaxed) != 0 {
        failures |= 512;
    }
    failures as *mut std::ffi::c_void
}

#[test]
fn signal_native_tls_keeps_kernel_delivery_and_pending_siginfo_with_the_owner() {
    const NAME: &str = "signal_native_tls_keeps_kernel_delivery_and_pending_siginfo_with_the_owner";
    const CHILD: &str = "FRANKENLIBC_SIGNAL_NATIVE_TLS_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
            .env(CHILD, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut timed_out = false;
        while child.try_wait().unwrap().is_none() {
            if std::time::Instant::now() >= deadline {
                timed_out = true;
                let _ = child.kill();
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !timed_out && output.status.success() && stdout.contains("1 passed;"),
            "native signal child timed_out={timed_out}, status={}:\n{stdout}\n{stderr}",
            output.status
        );
        return;
    }

    use frankenlibc_abi::pthread_abi;
    use frankenlibc_core::syscall::{sys_getpid, sys_gettid, sys_tgkill};

    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    struct RestoreBackend(bool);
    impl Drop for RestoreBackend {
        fn drop(&mut self) {
            pthread_abi::pthread_threading_restore_for_tests(self.0);
        }
    }
    let _backend = RestoreBackend(pthread_abi::pthread_threading_swap_force_native_for_tests());
    NATIVE_SIGNAL_CREATOR_TID.store(sys_gettid(), Ordering::Relaxed);

    for with_siginfo in [false, true] {
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        let mut previous: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = if with_siginfo {
            action.sa_flags = libc::SA_SIGINFO;
            native_signal_owner_siginfo_handler as *const () as usize
        } else {
            native_signal_owner_handler as *const () as usize
        };
        assert_eq!(unsafe { sigemptyset(&mut action.sa_mask) }, 0);
        assert_eq!(
            unsafe { sigaction(libc::SIGUSR1, &action, &mut previous) },
            0
        );
        struct RestoreAction(libc::sigaction);
        impl Drop for RestoreAction {
            fn drop(&mut self) {
                let _ = unsafe { sigaction(libc::SIGUSR1, &self.0, std::ptr::null_mut()) };
            }
        }
        let _restore = RestoreAction(previous);
        // A second native lifetime also checks that pending slots and nesting
        // counters do not leak from the retired thread into its replacement.
        for _ in 0..2 {
            NATIVE_SIGNAL_CREATOR_COUNT.store(0, Ordering::Relaxed);
            NATIVE_SIGNAL_WORKER_COUNT.store(0, Ordering::Relaxed);
            NATIVE_SIGNAL_BAD_INFO.store(0, Ordering::Relaxed);
            let creator =
                enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
            assert!(sys_tgkill(sys_getpid(), sys_gettid(), libc::SIGUSR1).is_ok());
            assert_eq!(NATIVE_SIGNAL_CREATOR_COUNT.load(Ordering::Relaxed), 0);
            let mut worker = 0;
            assert_eq!(
                unsafe {
                    pthread_abi::pthread_create(
                        &mut worker,
                        std::ptr::null(),
                        Some(native_signal_isolation_worker),
                        std::ptr::null_mut(),
                    )
                },
                0
            );
            let mut result = std::ptr::null_mut();
            assert_eq!(unsafe { pthread_abi::pthread_join(worker, &mut result) }, 0);
            assert_eq!(
                result as usize, 0,
                "native worker failure bits; siginfo={with_siginfo}"
            );
            assert_eq!(NATIVE_SIGNAL_WORKER_COUNT.load(Ordering::Relaxed), 3);
            assert_eq!(NATIVE_SIGNAL_CREATOR_COUNT.load(Ordering::Relaxed), 0);
            drop(creator);
            assert_eq!(NATIVE_SIGNAL_CREATOR_COUNT.load(Ordering::Relaxed), 1);
            assert_eq!(NATIVE_SIGNAL_BAD_INFO.load(Ordering::Relaxed), 0);
        }
    }
}

/// The HJI critical-section verdicts ship as a constant table; it must equal
/// what the live HjiReachabilityController computes from each kind's inputs.
#[test]
fn hji_classification_table_matches_the_controller() {
    let mismatches = frankenlibc_abi::signal_abi::hji_classification_table_mismatches_for_tests();
    assert!(
        mismatches.is_empty(),
        "stale HJI_CLASSIFICATION_TABLE: {mismatches:#?}"
    );
}

#[test]
fn siginterrupt_flips_sa_restart_in_kernel_and_slot() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = noop_handler as *const () as usize;
    act.sa_flags = libc::SA_RESTART;
    assert_eq!(unsafe { sigaction(libc::SIGUSR1, &act, &mut prev) }, 0);
    struct Restore(libc::sigaction);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = unsafe { sigaction(libc::SIGUSR1, &self.0, std::ptr::null_mut()) };
        }
    }
    let _restore = Restore(prev);

    assert_eq!(unsafe { siginterrupt(libc::SIGUSR1, 1) }, 0);
    let mut queried: libc::sigaction = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut queried) },
        0
    );
    assert_eq!(queried.sa_flags & libc::SA_RESTART, 0);
    assert_eq!(queried.sa_sigaction, noop_handler as *const () as usize);

    assert_eq!(unsafe { siginterrupt(libc::SIGUSR1, 0) }, 0);
    assert_eq!(
        unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut queried) },
        0
    );
    assert_ne!(queried.sa_flags & libc::SA_RESTART, 0);
    assert_eq!(queried.sa_sigaction, noop_handler as *const () as usize);
}

static DEFERRED_MASK_OBSERVED: AtomicU64 = AtomicU64::new(0);
static DEFERRED_UCONTEXT_CALLS: AtomicUsize = AtomicUsize::new(0);
static RESETHAND_CALLS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn sa_mask_and_ucontext_handler(
    _signum: c_int,
    _info: *mut libc::siginfo_t,
    context: *mut std::ffi::c_void,
) {
    let mut cur = 0u64;
    let _ = unsafe {
        frankenlibc_core::syscall::sys_rt_sigprocmask(
            libc::SIG_BLOCK,
            std::ptr::null(),
            (&raw mut cur).cast(),
            std::mem::size_of::<u64>(),
        )
    };
    DEFERRED_MASK_OBSERVED.store(cur, Ordering::Relaxed);
    DEFERRED_UCONTEXT_CALLS.fetch_add(1, Ordering::Relaxed);
    // Modify `ucontext.uc_sigmask` to add SIGWINCH; deferred replay must apply it on return.
    if !context.is_null() {
        let uc = unsafe { &mut *(context as *mut libc::ucontext_t) };
        let _ = unsafe { sigaddset(&mut uc.uc_sigmask, libc::SIGWINCH) };
    }
}

#[test]
fn deferred_replay_enforces_sa_mask_and_applies_ucontext_sigmask() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    DEFERRED_MASK_OBSERVED.store(0, Ordering::Relaxed);
    DEFERRED_UCONTEXT_CALLS.store(0, Ordering::Relaxed);

    let mut orig_mask = 0u64;
    assert!(
        unsafe {
            frankenlibc_core::syscall::sys_rt_sigprocmask(
                libc::SIG_BLOCK,
                std::ptr::null(),
                (&raw mut orig_mask).cast(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_ok()
    );
    struct RestoreMask(u64);
    impl Drop for RestoreMask {
        fn drop(&mut self) {
            let _ = unsafe {
                frankenlibc_core::syscall::sys_rt_sigprocmask(
                    libc::SIG_SETMASK,
                    (&raw const self.0).cast(),
                    std::ptr::null_mut(),
                    std::mem::size_of::<u64>(),
                )
            };
        }
    }
    let _restore_mask = RestoreMask(orig_mask);
    let clean_mask = orig_mask
        & !((1u64 << ((libc::SIGUSR1 - 1) as u32))
            | (1u64 << ((libc::SIGUSR2 - 1) as u32))
            | (1u64 << ((libc::SIGWINCH - 1) as u32)));
    assert!(
        unsafe {
            frankenlibc_core::syscall::sys_rt_sigprocmask(
                libc::SIG_SETMASK,
                (&raw const clean_mask).cast(),
                std::ptr::null_mut(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_ok()
    );

    let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = sa_mask_and_ucontext_handler as *const () as usize;
    act.sa_flags = libc::SA_SIGINFO | libc::SA_NODEFER;
    unsafe {
        sigemptyset(&mut act.sa_mask);
        sigaddset(&mut act.sa_mask, libc::SIGUSR2);
    }
    assert_eq!(unsafe { sigaction(libc::SIGUSR1, &act, &mut prev) }, 0);
    struct RestoreAct(libc::sigaction);
    impl Drop for RestoreAct {
        fn drop(&mut self) {
            let _ = unsafe { sigaction(libc::SIGUSR1, &self.0, std::ptr::null_mut()) };
        }
    }
    let _restore_act = RestoreAct(prev);

    let critical = enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
    assert_eq!(unsafe { raise(libc::SIGUSR1) }, 0);
    assert_eq!(DEFERRED_UCONTEXT_CALLS.load(Ordering::Relaxed), 0);
    drop(critical);

    assert_eq!(DEFERRED_UCONTEXT_CALLS.load(Ordering::Relaxed), 1);
    let observed = DEFERRED_MASK_OBSERVED.load(Ordering::Relaxed);
    let usr1_bit = 1u64 << ((libc::SIGUSR1 - 1) as u32);
    let usr2_bit = 1u64 << ((libc::SIGUSR2 - 1) as u32);
    let winch_bit = 1u64 << ((libc::SIGWINCH - 1) as u32);
    // SA_NODEFER leaves SIGUSR1 unblocked while sa_mask blocks SIGUSR2.
    assert_eq!(
        observed & usr1_bit,
        0,
        "SA_NODEFER must not self-block SIGUSR1"
    );
    assert_ne!(
        observed & usr2_bit,
        0,
        "sa_mask must block SIGUSR2 during replay"
    );

    let mut after_mask = 0u64;
    assert!(
        unsafe {
            frankenlibc_core::syscall::sys_rt_sigprocmask(
                libc::SIG_BLOCK,
                std::ptr::null(),
                (&raw mut after_mask).cast(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_ok()
    );
    assert_eq!(after_mask, clean_mask | winch_bit);
}

unsafe extern "C" fn resethand_handler(_signum: c_int) {
    RESETHAND_CALLS.fetch_add(1, Ordering::Relaxed);
}

#[test]
fn sa_resethand_runs_once_even_when_deferred_multiple_times() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    RESETHAND_CALLS.store(0, Ordering::Relaxed);
    let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = resethand_handler as *const () as usize;
    act.sa_flags = libc::SA_RESETHAND;
    assert_eq!(unsafe { sigaction(libc::SIGUSR1, &act, &mut prev) }, 0);
    struct Restore(libc::sigaction);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = unsafe { sigaction(libc::SIGUSR1, &self.0, std::ptr::null_mut()) };
        }
    }
    let _restore = Restore(prev);

    let critical = enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
    unsafe {
        invoke_signal_handler_for_test(libc::SIGUSR1);
        invoke_signal_handler_for_test(libc::SIGUSR1);
    }
    assert_eq!(RESETHAND_CALLS.load(Ordering::Relaxed), 0);
    drop(critical);

    assert_eq!(
        RESETHAND_CALLS.load(Ordering::Relaxed),
        1,
        "SA_RESETHAND must fire at most once across deferred copies"
    );
    let mut queried: libc::sigaction = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { sigaction(libc::SIGUSR1, std::ptr::null(), &mut queried) },
        0
    );
    assert_eq!(queried.sa_sigaction, libc::SIG_DFL);
}

#[test]
fn sigignore_prevents_stale_deferred_handler_replay() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    RESETHAND_CALLS.store(0, Ordering::Relaxed);
    let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = resethand_handler as *const () as usize;
    assert_eq!(unsafe { sigaction(libc::SIGUSR1, &act, &mut prev) }, 0);
    struct Restore(libc::sigaction);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = unsafe { sigaction(libc::SIGUSR1, &self.0, std::ptr::null_mut()) };
        }
    }
    let _restore = Restore(prev);

    let critical = enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
    unsafe { invoke_signal_handler_for_test(libc::SIGUSR1) };
    assert_eq!(unsafe { sigignore(libc::SIGUSR1) }, 0);
    drop(critical);

    assert_eq!(
        RESETHAND_CALLS.load(Ordering::Relaxed),
        0,
        "sigignore must clear slot so deferred signal does not invoke old handler"
    );
}

static RESETHAND_REENTRY_CALLS: AtomicUsize = AtomicUsize::new(0);
static BLOCKED_NEXT_SIGUSR2_CALLS: AtomicUsize = AtomicUsize::new(0);

unsafe extern "C" fn resethand_reentry_handler(signum: c_int) {
    RESETHAND_REENTRY_CALLS.fetch_add(1, Ordering::Relaxed);
    // Simulate a racing/nested trampoline delivery after one-shot reset has fired.
    unsafe { invoke_signal_handler_for_test(signum) };
}

#[test]
fn sa_resethand_oneshot_never_fires_twice_under_reentry() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    // 1. In-process verification with SIGWINCH (whose SIG_DFL action is ignore):
    //    nested trampoline delivery must not re-invoke the one-shot handler and
    //    the kernel disposition must stay reset to SIG_DFL.
    RESETHAND_REENTRY_CALLS.store(0, Ordering::Relaxed);
    let mut prev: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
    act.sa_sigaction = resethand_reentry_handler as *const () as usize;
    act.sa_flags = libc::SA_RESETHAND | libc::SA_NODEFER;
    assert_eq!(unsafe { sigaction(libc::SIGWINCH, &act, &mut prev) }, 0);
    struct Restore(libc::sigaction);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = unsafe { sigaction(libc::SIGWINCH, &self.0, std::ptr::null_mut()) };
        }
    }
    let _restore = Restore(prev);

    assert_eq!(unsafe { raise(libc::SIGWINCH) }, 0);
    assert_eq!(
        RESETHAND_REENTRY_CALLS.load(Ordering::Relaxed),
        1,
        "SA_RESETHAND must execute at most once even under nested/racing delivery"
    );
    let mut queried: libc::sigaction = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe { sigaction(libc::SIGWINCH, std::ptr::null(), &mut queried) },
        0
    );
    assert_eq!(queried.sa_sigaction, libc::SIG_DFL);

    // 2. Fork-isolated verification with SIGUSR1 (whose SIG_DFL terminates):
    //    a racing second delivery after SA_RESETHAND must run SIG_DFL (kill by
    //    SIGUSR1) rather than silently dropping the signal or re-running the handler.
    let shared = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(shared, libc::MAP_FAILED);
    let shared_calls = shared.cast::<AtomicUsize>();
    unsafe { (*shared_calls).store(0, Ordering::SeqCst) };

    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let mut child_act: libc::sigaction = unsafe { std::mem::zeroed() };
        child_act.sa_sigaction = resethand_reentry_handler as *const () as usize;
        child_act.sa_flags = libc::SA_RESETHAND | libc::SA_NODEFER;
        RESETHAND_REENTRY_CALLS.store(0, Ordering::SeqCst);
        let _ = unsafe { sigaction(libc::SIGUSR1, &child_act, std::ptr::null_mut()) };
        let _ = unsafe { raise(libc::SIGUSR1) };
        unsafe {
            (*shared_calls).store(
                RESETHAND_REENTRY_CALLS.load(Ordering::SeqCst),
                Ordering::SeqCst,
            );
            libc::_exit(0);
        }
    }
    let mut status: c_int = 0;
    assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
    let _ = unsafe { libc::munmap(shared, 4096) };
    assert!(
        libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGUSR1,
        "racing SA_RESETHAND SIGUSR1 delivery must execute SIG_DFL, got status={status}"
    );
}

unsafe extern "C" fn block_sigusr2_in_ucontext_handler(
    _signum: c_int,
    _info: *mut libc::siginfo_t,
    context: *mut std::ffi::c_void,
) {
    if !context.is_null() {
        let uc = unsafe { &mut *(context as *mut libc::ucontext_t) };
        let _ = unsafe { sigaddset(&mut uc.uc_sigmask, libc::SIGUSR2) };
    }
}

unsafe extern "C" fn blocked_sigusr2_counter(_signum: c_int) {
    BLOCKED_NEXT_SIGUSR2_CALLS.fetch_add(1, Ordering::Relaxed);
}

#[test]
fn deferred_batch_respects_ucontext_sigmask_blocking_next_signal() {
    let _guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    BLOCKED_NEXT_SIGUSR2_CALLS.store(0, Ordering::Relaxed);

    let mut orig_mask = 0u64;
    assert!(
        unsafe {
            frankenlibc_core::syscall::sys_rt_sigprocmask(
                libc::SIG_BLOCK,
                std::ptr::null(),
                (&raw mut orig_mask).cast(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_ok()
    );
    struct RestoreMask(u64);
    impl Drop for RestoreMask {
        fn drop(&mut self) {
            let _ = unsafe {
                frankenlibc_core::syscall::sys_rt_sigprocmask(
                    libc::SIG_SETMASK,
                    (&raw const self.0).cast(),
                    std::ptr::null_mut(),
                    std::mem::size_of::<u64>(),
                )
            };
        }
    }
    let _restore_mask = RestoreMask(orig_mask);
    let usr1_bit = 1u64 << ((libc::SIGUSR1 - 1) as u32);
    let usr2_bit = 1u64 << ((libc::SIGUSR2 - 1) as u32);
    let clean_mask = orig_mask & !(usr1_bit | usr2_bit);
    assert!(
        unsafe {
            frankenlibc_core::syscall::sys_rt_sigprocmask(
                libc::SIG_SETMASK,
                (&raw const clean_mask).cast(),
                std::ptr::null_mut(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_ok()
    );

    let mut prev1: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut act1: libc::sigaction = unsafe { std::mem::zeroed() };
    act1.sa_sigaction = block_sigusr2_in_ucontext_handler as *const () as usize;
    act1.sa_flags = libc::SA_SIGINFO;
    assert_eq!(unsafe { sigaction(libc::SIGUSR1, &act1, &mut prev1) }, 0);

    let mut prev2: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut act2: libc::sigaction = unsafe { std::mem::zeroed() };
    act2.sa_sigaction = blocked_sigusr2_counter as *const () as usize;
    assert_eq!(unsafe { sigaction(libc::SIGUSR2, &act2, &mut prev2) }, 0);

    struct RestoreBoth(libc::sigaction, libc::sigaction);
    impl Drop for RestoreBoth {
        fn drop(&mut self) {
            let _ = unsafe { sigaction(libc::SIGUSR1, &self.0, std::ptr::null_mut()) };
            let _ = unsafe { sigaction(libc::SIGUSR2, &self.1, std::ptr::null_mut()) };
        }
    }
    let _restore_acts = RestoreBoth(prev1, prev2);

    let critical = enter_signal_critical_section(SignalCriticalSectionKind::MallocArenaLockAcquire);
    assert_eq!(unsafe { raise(libc::SIGUSR1) }, 0);
    assert_eq!(unsafe { raise(libc::SIGUSR2) }, 0);
    drop(critical);

    assert_eq!(
        BLOCKED_NEXT_SIGUSR2_CALLS.load(Ordering::Relaxed),
        0,
        "SIGUSR2 blocked via SIGUSR1 uc_sigmask must not run while blocked"
    );
    let mut pend: libc::sigset_t = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { sigpending(&mut pend) }, 0);
    assert_eq!(
        unsafe { sigismember(&pend, libc::SIGUSR2) },
        1,
        "blocked deferred SIGUSR2 must remain pending in kernel"
    );
    assert!(
        unsafe {
            frankenlibc_core::syscall::sys_rt_sigprocmask(
                libc::SIG_UNBLOCK,
                (&raw const usr2_bit).cast(),
                std::ptr::null_mut(),
                std::mem::size_of::<u64>(),
            )
        }
        .is_ok()
    );
    assert_eq!(
        BLOCKED_NEXT_SIGUSR2_CALLS.load(Ordering::Relaxed),
        1,
        "pending SIGUSR2 must deliver once unblocked"
    );
}
