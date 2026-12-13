#![cfg(target_os = "linux")]

use std::ffi::{CStr, CString, c_void};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Duration;

use frankenlibc_abi::pthread_abi::{
    __test_threading_force_native_override_state, pthread_create, pthread_detach, pthread_equal,
    pthread_getname_np, pthread_join, pthread_self, pthread_setname_np,
    pthread_threading_restore_for_tests, pthread_threading_swap_force_native_for_tests,
};

#[cfg(not(feature = "standalone"))]
#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;

#[cfg(all(
    any(debug_assertions, feature = "conformance-testing"),
    not(feature = "standalone"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn initial_thread_exit_drains_cpp_tls_before_keys_and_join_publication() {
    use frankenlibc_abi::{process_abi, startup_abi};
    use frankenlibc_core::{pthread::tls, syscall};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static EVENTS: AtomicUsize = AtomicUsize::new(0);
    static ERRORS: AtomicUsize = AtomicUsize::new(0);
    static HOST_REGISTER: AtomicUsize = AtomicUsize::new(0);
    type Register = unsafe extern "C" fn(
        unsafe extern "C" fn(*mut c_void),
        *mut c_void,
        *mut c_void,
    ) -> libc::c_int;

    unsafe extern "C" fn record(argument: *mut c_void) {
        let previous = EVENTS.load(Ordering::Relaxed);
        EVENTS.store(previous * 10 + argument as usize, Ordering::Release);
    }

    unsafe extern "C" fn append_destructor(_: *mut c_void) {
        unsafe { record(2usize as *mut c_void) };
        // The queue must release its borrow before entering this callback.
        if unsafe { startup_abi::register_tls_dtor_for_tests(record, 3usize as *mut c_void) } != 0 {
            ERRORS.store(1, Ordering::Release);
        }
    }

    unsafe extern "C" fn late_host_destructor(_: *mut c_void) {
        unsafe { record(8usize as *mut c_void) };
        if unsafe { startup_abi::register_tls_dtor_for_tests(record, 9usize as *mut c_void) } != 0 {
            ERRORS.store(2, Ordering::Release);
        }
    }

    unsafe extern "C" fn late_fallback_destructor(_: *mut c_void) {
        unsafe { record(7usize as *mut c_void) };
        let register: Register =
            unsafe { std::mem::transmute(HOST_REGISTER.load(Ordering::Acquire)) };
        if unsafe {
            register(
                late_host_destructor,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } != 0
        {
            ERRORS.store(3, Ordering::Release);
        }
    }

    unsafe extern "C" fn key_destructor(_: *mut c_void) {
        unsafe { record(4usize as *mut c_void) };
        // Host TLS has already been destroyed. This registration must use the
        // migrated private queue and remain available through the final pass.
        if unsafe {
            startup_abi::register_tls_dtor_for_tests(late_fallback_destructor, std::ptr::null_mut())
        } != 0
        {
            ERRORS.store(4, Ordering::Release);
        }
    }

    unsafe extern "C" fn observe_initial_exit(argument: *mut c_void) -> *mut c_void {
        let mut result = std::ptr::null_mut();
        let joined = unsafe { pthread_join(argument as libc::pthread_t, &mut result) };
        let valid = joined == 0
            && result as usize == 0x1234
            && EVENTS.load(Ordering::Acquire) == 231647895
            && ERRORS.load(Ordering::Acquire) == 0;
        // Observe before any process-exit handler can hide a missing thread
        // callback. This owned worker uses no host allocation or Rust TLS.
        syscall::sys_exit_group(if valid { 0 } else { 91 });
    }

    let _guard = lock_only();
    pthread_threading_restore_for_tests(false);
    let mut inherited_key = 0;
    assert_eq!(
        unsafe { frankenlibc_abi::pthread_abi::pthread_key_create(&mut inherited_key, None) },
        0
    );
    // Seed the real hosted teardown bridge on this libtest worker. The fork
    // child inherits that queued callback; it must defer to the owned tail
    // instead of destroying the migrated queue during the host TLS pass.
    assert_eq!(
        unsafe {
            frankenlibc_abi::pthread_abi::pthread_setspecific(inherited_key, std::ptr::dangling())
        },
        0
    );
    // A forked libtest worker is a real process leader with no clone handle.
    // The owned fork boundary repairs inherited libc state before first use.
    let child = unsafe { process_abi::fork() };
    assert!(
        child >= 0,
        "could not create isolated initial-thread fixture"
    );
    if child == 0 {
        syscall::sys_alarm(10);
        let _previous = pthread_threading_swap_force_native_for_tests();
        let main_thread = unsafe { pthread_self() };

        let host_register: Register = unsafe {
            dlsym_oracle::host_fn(
                c"__cxa_thread_atexit_impl",
                startup_abi::__cxa_thread_atexit_impl as *const (),
            )
        };
        HOST_REGISTER.store(host_register as usize, Ordering::Release);
        let mut public = 0;
        let mut private = tls::InternalTlsKey::default();
        let initialized = unsafe {
            startup_abi::register_tls_dtor_for_tests(record, std::ptr::dangling_mut()) == 0
                && startup_abi::register_tls_dtor_for_tests(append_destructor, std::ptr::null_mut())
                    == 0
                && host_register(record, 6usize as *mut c_void, std::ptr::null_mut()) == 0
                && frankenlibc_abi::pthread_abi::pthread_key_create(
                    &mut public,
                    Some(key_destructor),
                ) == 0
                && frankenlibc_abi::pthread_abi::pthread_setspecific(
                    public,
                    4usize as *const c_void,
                ) == 0
                && tls::internal_tls_key_create(&mut private, Some(record)) == 0
                && tls::internal_tls_setspecific(private, 5) == 0
        };
        if !initialized {
            syscall::sys_exit_group(92);
        }
        let mut worker = 0;
        if unsafe {
            pthread_create(
                &mut worker,
                std::ptr::null(),
                Some(observe_initial_exit),
                main_thread as usize as *mut c_void,
            )
        } != 0
        {
            syscall::sys_exit_group(93);
        }
        // This exercises the production termination tail, independently of
        // forced-unwind frame discovery, which has its own integration gates.
        unsafe {
            frankenlibc_abi::pthread_abi::__test_finish_initial_thread_exit(
                0x1234usize as *mut c_void,
            )
        };
    }
    let mut status = -1;
    // SAFETY: status is writable; the child is owned by this test.
    let waited = unsafe { syscall::sys_wait4(child, &mut status, 0, std::ptr::null_mut()) };
    assert_eq!(
        unsafe { frankenlibc_abi::pthread_abi::pthread_key_delete(inherited_key) },
        0
    );
    assert_eq!(waited, Ok(child));
    assert_eq!(status, 0, "initial-thread destructor/join regression");
}

/// Acquire poison-tolerantly, so a failing assertion reports as one failure instead of
/// poisoning this guard and taking every later test with it (bd-9ri7g1).
static TEST_GUARD: Mutex<()> = Mutex::new(());

fn lock_only() -> std::sync::MutexGuard<'static, ()> {
    TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner())
}

struct NativeThreadingTestGuard {
    _guard: std::sync::MutexGuard<'static, ()>,
    previous: bool,
}

impl Drop for NativeThreadingTestGuard {
    fn drop(&mut self) {
        pthread_threading_restore_for_tests(self.previous);
    }
}

fn lock_and_force_native() -> NativeThreadingTestGuard {
    let guard = TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let previous = pthread_threading_swap_force_native_for_tests();
    NativeThreadingTestGuard {
        _guard: guard,
        previous,
    }
}

#[test]
fn nested_threading_force_native_overrides_restore_only_after_the_last_lease() {
    let _guard = lock_only();
    assert_eq!(
        __test_threading_force_native_override_state().1,
        0,
        "the lifecycle test lock must start with no native-threading lease"
    );

    let first_previous = pthread_threading_swap_force_native_for_tests();
    assert_eq!(
        __test_threading_force_native_override_state(),
        (true, 1),
        "first lease must enable native threading"
    );

    let second_previous = pthread_threading_swap_force_native_for_tests();
    assert_eq!(
        __test_threading_force_native_override_state(),
        (true, 2),
        "nested lease must retain native threading"
    );

    pthread_threading_restore_for_tests(first_previous);
    assert_eq!(
        __test_threading_force_native_override_state(),
        (true, 1),
        "releasing one lease must not restore host delegation early"
    );

    pthread_threading_restore_for_tests(second_previous);
    assert_eq!(
        __test_threading_force_native_override_state(),
        (first_previous, 0),
        "the final lease must restore the original worker mode"
    );
}

#[test]
fn scoped_native_override_does_not_change_another_test_worker() {
    let entered_native_scope = Arc::new(Barrier::new(2));
    let release_native_scope = Arc::new(Barrier::new(2));
    let entered_native_scope_for_worker = Arc::clone(&entered_native_scope);
    let release_native_scope_for_worker = Arc::clone(&release_native_scope);

    let worker = std::thread::spawn(move || {
        let previous = pthread_threading_swap_force_native_for_tests();
        assert_eq!(
            __test_threading_force_native_override_state(),
            (true, 1),
            "the scoped override must be visible to its owning worker"
        );
        entered_native_scope_for_worker.wait();
        release_native_scope_for_worker.wait();
        pthread_threading_restore_for_tests(previous);
    });

    entered_native_scope.wait();
    assert_eq!(
        __test_threading_force_native_override_state(),
        (false, 0),
        "a native override on another test worker must not alter host dispatch here"
    );
    release_native_scope.wait();
    worker
        .join()
        .expect("native override worker must not panic");
}

#[cfg(all(
    not(feature = "standalone"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
#[test]
fn native_thread_admission_preserves_creator_pthread_state() {
    use frankenlibc_abi::pthread_abi::{pthread_setcancelstate, pthread_setcanceltype};
    use frankenlibc_core::pthread::thread::current_thread_handle;
    use std::process::Command;
    use std::time::Instant;

    const CHILD: &str = "FRANKENLIBC_PTHREAD_STATE_ADMISSION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // This must exercise the process's first native admission: another
        // lifecycle test must not preinitialize the owned storage for us.
        let mut child = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "native_thread_admission_preserves_creator_pthread_state",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .spawn()
            .expect("spawn isolated pthread state probe");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().expect("poll pthread state probe") {
                assert!(status.success(), "pthread state probe failed: {status}");
                return;
            }
            if Instant::now() >= deadline {
                child.kill().expect("terminate stuck pthread state probe");
                let status = child.wait().expect("reap pthread state probe");
                panic!("pthread state probe timed out: {status}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    // Record only scalar observations in the native worker. It must not use
    // Rust allocation, assert, or unwind through inherited compiler TLS.
    unsafe extern "C" fn inspect_native_state(_: *mut c_void) -> *mut c_void {
        let mut failures = 0usize;
        match current_thread_handle() {
            Some(handle) => {
                // SAFETY: pthread_self has no pointer arguments.
                if unsafe { pthread_self() } as usize != handle as usize {
                    failures |= 1 << 1;
                }
            }
            None => failures |= 1,
        }
        let mut previous = -1;
        // New native threads start ENABLED and DEFERRED, independently of
        // the creator's DISABLED and ASYNCHRONOUS settings below.
        if unsafe { pthread_setcancelstate(1, &mut previous) } != 0 || previous != 0 {
            failures |= 1 << 2;
        }
        if unsafe { pthread_setcanceltype(0, &mut previous) } != 0 || previous != 0 {
            failures |= 1 << 3;
        }
        if __test_threading_force_native_override_state() != (false, 0) {
            failures |= 1 << 4;
        }
        failures as *mut c_void
    }

    let _guard = lock_and_force_native();
    let mut original_state = -1;
    let mut original_type = -1;
    // SAFETY: all output pointers name live local integers; no cancellation
    // request is issued anywhere in this isolated process.
    assert_eq!(unsafe { pthread_setcancelstate(1, &mut original_state) }, 0);
    assert_eq!(unsafe { pthread_setcanceltype(1, &mut original_type) }, 0);
    let creator = unsafe { pthread_self() };

    for attempt in 0..3 {
        let mut worker: libc::pthread_t = 0;
        // SAFETY: output storage is live through create, the callback has the
        // required ABI, and the null argument is unused by the worker.
        assert_eq!(
            unsafe {
                pthread_create(
                    &mut worker,
                    std::ptr::null(),
                    Some(inspect_native_state),
                    std::ptr::null_mut(),
                )
            },
            0,
            "native create {attempt}"
        );
        let mut result = std::ptr::null_mut();
        // SAFETY: worker is the live joinable handle returned by create.
        assert_eq!(unsafe { pthread_join(worker, &mut result) }, 0);
        assert_eq!(
            result as usize, 0,
            "native worker {attempt} lost its identity or inherited creator state"
        );
    }

    assert_eq!(__test_threading_force_native_override_state(), (true, 1));
    assert_eq!(unsafe { pthread_self() }, creator);
    let mut previous = -1;
    assert_eq!(unsafe { pthread_setcancelstate(1, &mut previous) }, 0);
    assert_eq!(previous, 1, "native admission reset creator cancel state");
    assert_eq!(unsafe { pthread_setcanceltype(1, &mut previous) }, 0);
    assert_eq!(previous, 1, "native admission reset creator cancel type");
    assert_eq!(
        unsafe { pthread_setcanceltype(original_type, std::ptr::null_mut()) },
        0
    );
    assert_eq!(
        unsafe { pthread_setcancelstate(original_state, std::ptr::null_mut()) },
        0
    );
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod policy_context_tests {
    use super::lock_only;
    use frankenlibc_abi::pthread_abi::{
        __test_threading_policy_context_active as context_active,
        __test_with_threading_policy_context as with_context,
    };
    use frankenlibc_core::{pthread::thread, syscall};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    struct Probe {
        ready: AtomicBool,
        release: AtomicBool,
    }

    impl Probe {
        fn new() -> Self {
            Self {
                ready: AtomicBool::new(false),
                release: AtomicBool::new(false),
            }
        }

        fn wait_ready(&self) {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !self.ready.load(Ordering::Acquire) {
                assert!(
                    Instant::now() < deadline,
                    "native policy probe did not start"
                );
                syscall::sys_sched_yield();
            }
        }

        fn wait_release(&self) {
            while !self.release.load(Ordering::Acquire) {
                syscall::sys_sched_yield();
            }
        }
    }

    // No allocation, assertion, panic, or host call is allowed in this child:
    // the real core clone intentionally inherits its creator's compiler TLS.
    unsafe extern "C" fn policy_child(argument: usize) -> usize {
        // SAFETY: NativeChild keeps the borrowed probe alive until join.
        let probe = unsafe { &*(argument as *const Probe) };
        let mut observed = usize::from(!context_active());
        let entered = with_context(|| {
            observed |= 1 << 1;
            if context_active() {
                observed |= 1 << 2;
            }
            if with_context(|| ()).is_none() {
                observed |= 1 << 3;
            }
            probe.ready.store(true, Ordering::Release);
            probe.wait_release();
            if context_active() {
                observed |= 1 << 4;
            }
        });
        if entered.is_none() {
            // The old shared-depth implementation takes this path. Publish
            // readiness anyway, so it fails the observations rather than hangs.
            probe.ready.store(true, Ordering::Release);
            probe.wait_release();
        }
        if !context_active() {
            observed |= 1 << 5;
        }
        observed
    }

    struct NativeChild<'a> {
        handle: *mut thread::ThreadHandle,
        probe: &'a Probe,
    }

    impl<'a> NativeChild<'a> {
        fn create(probe: &'a Probe) -> Self {
            // SAFETY: the entry has the expected C pointer-sized signature;
            // this guard joins before the borrowed probe can be destroyed.
            let handle = unsafe {
                thread::create_thread(
                    policy_child as *const () as usize,
                    probe as *const Probe as usize,
                    64 * 1024,
                )
            }
            .expect("creating an actual native policy probe must succeed");
            Self { handle, probe }
        }

        fn join(mut self) -> usize {
            self.probe.release.store(true, Ordering::Release);
            // SAFETY: this guard exclusively owns its live joinable handle.
            let result = unsafe { thread::join_thread(self.handle) }
                .expect("joining the native policy probe must succeed");
            self.handle = std::ptr::null_mut();
            result
        }
    }

    impl Drop for NativeChild<'_> {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                self.probe.release.store(true, Ordering::Release);
                // SAFETY: release and join even when a parent assertion
                // unwinds, before any child can outlive its borrowed probe.
                let _ = unsafe { thread::join_thread(self.handle) };
            }
        }
    }

    #[test]
    fn threading_policy_context_isolated_between_creator_and_native_siblings() {
        let _guard = lock_only();
        assert!(!context_active());
        let first_probe = Probe::new();
        let second_probe = Probe::new();
        let observations = with_context(|| {
            assert!(context_active());
            assert!(with_context(|| ()).is_none());
            let first = NativeChild::create(&first_probe);
            first_probe.wait_ready();
            let second = NativeChild::create(&second_probe);
            second_probe.wait_ready();

            let parent_with_both = context_active();
            let first_observed = first.join();
            let parent_after_first = context_active();
            // The second child still owns its guard after its sibling exits.
            let second_observed = second.join();
            (
                parent_with_both,
                parent_after_first,
                context_active(),
                first_observed,
                second_observed,
            )
        });
        assert_eq!(
            observations,
            Some((true, true, true, 0b11_1111, 0b11_1111)),
            "each native child must enter and leave its own context while its creator and sibling remain active"
        );
        assert!(
            !context_active(),
            "creator guard must be restored after exit"
        );
    }

    #[test]
    fn threading_policy_context_hosted_unwind_restores_depth() {
        let _guard = lock_only();
        assert!(!context_active());
        let unwind = std::panic::catch_unwind(|| {
            let _ = with_context(|| {
                assert!(context_active());
                assert!(with_context(|| ()).is_none());
                // Only the ordinary hosted test worker unwinds. Native child
                // code above records observations without panicking.
                panic!("exercise threading-policy guard unwinding");
            });
        });
        assert!(unwind.is_err());
        assert!(!context_active(), "unwinding must release the hosted guard");
        assert_eq!(with_context(context_active), Some(true));
        assert!(!context_active(), "the replacement guard must also release");
    }
}

unsafe extern "C" fn start_return_arg(arg: *mut c_void) -> *mut c_void {
    arg
}

unsafe extern "C" fn start_return_pthread_self(_arg: *mut c_void) -> *mut c_void {
    // SAFETY: calling our ABI-layer pthread_self; return value treated as an integer payload.
    unsafe { pthread_self() as usize as *mut c_void }
}

unsafe extern "C" fn start_self_join_errno(_arg: *mut c_void) -> *mut c_void {
    // SAFETY: calling our ABI-layer pthread_self/pthread_join in the child.
    let self_tid = unsafe { pthread_self() };
    // SAFETY: self_tid is a valid pthread_t for this thread; null retval is allowed.
    let rc = unsafe { pthread_join(self_tid, std::ptr::null_mut()) };
    rc as usize as *mut c_void
}

unsafe extern "C" fn start_name_test_window(_arg: *mut c_void) -> *mut c_void {
    std::thread::sleep(Duration::from_millis(250));
    std::ptr::null_mut()
}

fn env_usize(var: &str, default: usize, max: usize) -> usize {
    std::env::var(var)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .map(|value| value.clamp(1, max))
        .unwrap_or(default)
}

fn run_create_join_roundtrip_iters(iters: usize) {
    for i in 1usize..=iters {
        let arg = i as *mut c_void;
        let mut tid: libc::pthread_t = 0;
        let create_rc = unsafe {
            pthread_create(
                &mut tid as *mut libc::pthread_t,
                std::ptr::null(),
                Some(start_return_arg),
                arg,
            )
        };
        assert_eq!(create_rc, 0, "pthread_create failed on iteration {i}");

        let mut retval: *mut c_void = std::ptr::null_mut();
        let join_rc = unsafe { pthread_join(tid, &mut retval as *mut *mut c_void) };
        assert_eq!(join_rc, 0, "pthread_join failed on iteration {i}");
        assert_eq!(retval, arg, "returned arg mismatch on iteration {i}");
    }
}

fn run_create_join_parallel_batch(batch: usize) {
    let mut tids = vec![0 as libc::pthread_t; batch];
    let mut args = vec![std::ptr::null_mut::<c_void>(); batch];

    for idx in 0..batch {
        args[idx] = (idx + 1) as *mut c_void;
        let create_rc = unsafe {
            pthread_create(
                &mut tids[idx] as *mut libc::pthread_t,
                std::ptr::null(),
                Some(start_return_arg),
                args[idx],
            )
        };
        assert_eq!(create_rc, 0, "pthread_create failed for slot {idx}");
    }

    for idx in 0..batch {
        let mut retval: *mut c_void = std::ptr::null_mut();
        let join_rc = unsafe { pthread_join(tids[idx], &mut retval as *mut *mut c_void) };
        assert_eq!(join_rc, 0, "pthread_join failed for slot {idx}");
        assert_eq!(retval, args[idx], "returned arg mismatch for slot {idx}");
    }
}

fn run_detach_join_esrch_iters(iters: usize) {
    for i in 0..iters {
        let mut tid: libc::pthread_t = 0;
        let create_rc = unsafe {
            pthread_create(
                &mut tid as *mut libc::pthread_t,
                std::ptr::null(),
                Some(start_return_arg),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(create_rc, 0, "pthread_create failed on iteration {i}");

        let detach_rc = unsafe { pthread_detach(tid) };
        assert_eq!(detach_rc, 0, "pthread_detach failed on iteration {i}");

        let join_rc = unsafe { pthread_join(tid, std::ptr::null_mut()) };
        assert_eq!(join_rc, libc::ESRCH, "join-after-detach mismatch on {i}");
    }
}

#[test]
fn pthread_self_is_nonzero_and_stable_within_thread() {
    let _guard = lock_and_force_native();
    let a = unsafe { pthread_self() };
    let b = unsafe { pthread_self() };
    assert_ne!(a, 0, "pthread_self must be nonzero");
    assert_eq!(a, b, "pthread_self must be stable within a thread");
}

#[test]
fn pthread_equal_reflexive_and_distinct_threads_not_equal() {
    let _guard = lock_and_force_native();

    let main_id = unsafe { pthread_self() };
    assert_eq!(unsafe { pthread_equal(main_id, main_id) }, 1);

    // Create a thread that returns its own pthread_self.
    let mut tid: libc::pthread_t = 0;
    let rc = unsafe {
        pthread_create(
            &mut tid as *mut libc::pthread_t,
            std::ptr::null(),
            Some(start_return_pthread_self),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "pthread_create failed rc={rc}");

    let mut retval: *mut c_void = std::ptr::null_mut();
    let join_rc = unsafe { pthread_join(tid, &mut retval as *mut *mut c_void) };
    assert_eq!(join_rc, 0, "pthread_join failed rc={join_rc}");

    let child_id = retval as usize as libc::pthread_t;
    assert_ne!(child_id, 0, "child pthread_self must be nonzero");
    assert_eq!(unsafe { pthread_equal(main_id, child_id) }, 0);
}

#[test]
fn pthread_create_argument_validation() {
    let _guard = lock_and_force_native();

    // Null thread_out -> EINVAL
    let rc = unsafe {
        pthread_create(
            std::ptr::null_mut(),
            std::ptr::null(),
            Some(start_return_arg),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, libc::EINVAL);

    // Missing start routine -> EINVAL
    let mut tid: libc::pthread_t = 0;
    let rc = unsafe {
        pthread_create(
            &mut tid as *mut libc::pthread_t,
            std::ptr::null(),
            None,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, libc::EINVAL);
}

#[test]
fn pthread_create_join_roundtrip_uses_default_host_routing() {
    let _guard = lock_only();

    let arg = 0x4444usize as *mut c_void;
    let mut tid: libc::pthread_t = 0;
    let create_rc = unsafe {
        pthread_create(
            &mut tid as *mut libc::pthread_t,
            std::ptr::null(),
            Some(start_return_arg),
            arg,
        )
    };
    assert_eq!(create_rc, 0, "pthread_create failed rc={create_rc}");

    let mut retval: *mut c_void = std::ptr::null_mut();
    let join_rc = unsafe { pthread_join(tid, &mut retval as *mut *mut c_void) };
    assert_eq!(join_rc, 0, "pthread_join failed rc={join_rc}");
    assert_eq!(retval, arg, "default host routing lost thread return value");
}

#[test]
fn pthread_create_join_parallel_batch_uses_default_host_routing() {
    let _guard = lock_only();
    run_create_join_parallel_batch(8);
}

#[test]
fn pthread_join_and_detach_reject_null_before_dispatch() {
    use frankenlibc_abi::pthread_abi::{__pthread_detach, __pthread_join};

    fn check_rejection() {
        let sentinel = std::ptr::dangling_mut::<u8>().cast::<c_void>();
        let mut retval = sentinel;
        // SAFETY: zero is rejected before thread lookup. The output slot is
        // writable and the sentinel is compared only, never dereferenced.
        unsafe {
            assert_eq!(pthread_join(0, &mut retval), libc::EINVAL);
            assert_eq!(retval, sentinel);
            assert_eq!(__pthread_join(0, &mut retval), libc::EINVAL);
            assert_eq!(retval, sentinel);
            assert_eq!(pthread_detach(0), libc::EINVAL);
            assert_eq!(__pthread_detach(0), libc::EINVAL);
        }
    }

    {
        let _guard = lock_only();
        check_rejection();
    }
    let _guard = lock_and_force_native();
    check_rejection();
}

#[test]
fn pthread_join_and_detach_unknown_thread_are_esrch() {
    let _guard = lock_and_force_native();

    let mut retval: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { pthread_join(0xFFFF_FFFF_FFFF_u64 as libc::pthread_t, &mut retval) };
    assert_eq!(rc, libc::ESRCH);

    let rc = unsafe { pthread_detach(0xFFFF_FFFF_FFFF_u64 as libc::pthread_t) };
    assert_eq!(rc, libc::ESRCH);
}

#[test]
#[ignore = "stress profile; run explicitly when exercising lifecycle endurance"]
fn pthread_create_join_roundtrip_stress() {
    let _guard = lock_and_force_native();
    let iters = env_usize("FRANKENLIBC_THREAD_ROUNDTRIP_STRESS_ITERS", 16, 128);
    run_create_join_roundtrip_iters(iters);
}

#[test]
#[ignore = "long-running stress profile; run with --ignored when explicitly validating lifecycle endurance"]
fn pthread_create_join_roundtrip_long_stress_profile() {
    let _guard = lock_and_force_native();
    run_create_join_roundtrip_iters(128);
}

#[test]
#[ignore = "stress profile; run explicitly when exercising lifecycle endurance"]
fn pthread_create_join_parallel_batch_stress() {
    let _guard = lock_and_force_native();
    let batch = env_usize("FRANKENLIBC_THREAD_PARALLEL_BATCH", 8, 32);
    run_create_join_parallel_batch(batch);
}

#[test]
fn pthread_detach_makes_subsequent_join_fail_with_esrch() {
    let _guard = lock_and_force_native();

    let mut tid: libc::pthread_t = 0;
    let rc = unsafe {
        pthread_create(
            &mut tid as *mut libc::pthread_t,
            std::ptr::null(),
            Some(start_return_arg),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "pthread_create failed rc={rc}");

    let detach_rc = unsafe { pthread_detach(tid) };
    assert_eq!(detach_rc, 0, "pthread_detach failed rc={detach_rc}");

    // Join after detach should fail; thread handle was removed from join table.
    let join_rc = unsafe { pthread_join(tid, std::ptr::null_mut()) };
    assert_eq!(join_rc, libc::ESRCH);
}

#[test]
fn pthread_join_then_reuse_handle_is_esrch() {
    let _guard = lock_and_force_native();

    let mut tid: libc::pthread_t = 0;
    let create_rc = unsafe {
        pthread_create(
            &mut tid as *mut libc::pthread_t,
            std::ptr::null(),
            Some(start_return_arg),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(create_rc, 0, "pthread_create failed rc={create_rc}");

    let first_join_rc = unsafe { pthread_join(tid, std::ptr::null_mut()) };
    assert_eq!(
        first_join_rc, 0,
        "first pthread_join failed rc={first_join_rc}"
    );

    let second_join_rc = unsafe { pthread_join(tid, std::ptr::null_mut()) };
    assert_eq!(
        second_join_rc,
        libc::ESRCH,
        "second join on consumed handle should be ESRCH"
    );

    let detach_after_join_rc = unsafe { pthread_detach(tid) };
    assert_eq!(
        detach_after_join_rc,
        libc::ESRCH,
        "detach after join-consumption should be ESRCH"
    );
}

#[test]
fn pthread_self_join_is_rejected_with_edeadlk() {
    let _guard = lock_and_force_native();

    let mut tid: libc::pthread_t = 0;
    let create_rc = unsafe {
        pthread_create(
            &mut tid as *mut libc::pthread_t,
            std::ptr::null(),
            Some(start_self_join_errno),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(create_rc, 0, "pthread_create failed rc={create_rc}");

    let mut retval: *mut c_void = std::ptr::null_mut();
    let join_rc = unsafe { pthread_join(tid, &mut retval as *mut *mut c_void) };
    assert_eq!(join_rc, 0, "pthread_join(child) failed rc={join_rc}");

    let child_errno = retval as usize as i32;
    assert_eq!(
        child_errno,
        libc::EDEADLK,
        "child pthread_join(self) should return EDEADLK"
    );
}

#[test]
#[ignore = "stress profile; run explicitly when exercising lifecycle endurance"]
fn pthread_detach_join_esrch_stress() {
    let _guard = lock_and_force_native();
    let iters = env_usize("FRANKENLIBC_THREAD_DETACH_STRESS_ITERS", 16, 128);
    run_detach_join_esrch_iters(iters);
}

#[test]
#[ignore = "long-running stress profile; run with --ignored when explicitly validating lifecycle endurance"]
fn pthread_detach_join_esrch_long_stress_profile() {
    let _guard = lock_and_force_native();
    run_detach_join_esrch_iters(128);
}

#[test]
fn pthread_setname_getname_self_roundtrip() {
    let _guard = lock_and_force_native();

    let self_id = unsafe { pthread_self() };
    let mut original = [0 as libc::c_char; 16];
    let original_rc = unsafe { pthread_getname_np(self_id, original.as_mut_ptr(), original.len()) };
    assert_eq!(
        original_rc, 0,
        "initial pthread_getname_np failed rc={original_rc}"
    );

    let desired = CString::new("flc-self").expect("valid name");
    let set_rc = unsafe { pthread_setname_np(self_id, desired.as_ptr()) };
    assert_eq!(set_rc, 0, "pthread_setname_np(self) failed rc={set_rc}");

    let mut got = [0 as libc::c_char; 16];
    let get_rc = unsafe { pthread_getname_np(self_id, got.as_mut_ptr(), got.len()) };
    assert_eq!(get_rc, 0, "pthread_getname_np(self) failed rc={get_rc}");
    let got_name = unsafe { CStr::from_ptr(got.as_ptr()) }
        .to_str()
        .expect("thread name should be UTF-8");
    assert_eq!(got_name, "flc-self");

    let restore_rc = unsafe { pthread_setname_np(self_id, original.as_ptr()) };
    assert_eq!(
        restore_rc, 0,
        "restoring original thread name failed rc={restore_rc}"
    );
}

#[test]
fn pthread_setname_getname_other_thread_roundtrip() {
    let _guard = lock_and_force_native();

    let mut tid: libc::pthread_t = 0;
    let create_rc = unsafe {
        pthread_create(
            &mut tid as *mut libc::pthread_t,
            std::ptr::null(),
            Some(start_name_test_window),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(
        create_rc, 0,
        "pthread_create for setname/getname test failed rc={create_rc}"
    );

    // Give the child a brief window to enter its sleep period.
    std::thread::sleep(Duration::from_millis(10));

    let desired = CString::new("flc-child").expect("valid child name");
    let set_rc = unsafe { pthread_setname_np(tid, desired.as_ptr()) };
    assert_eq!(set_rc, 0, "pthread_setname_np(other) failed rc={set_rc}");

    let mut got = [0 as libc::c_char; 16];
    let get_rc = unsafe { pthread_getname_np(tid, got.as_mut_ptr(), got.len()) };
    assert_eq!(get_rc, 0, "pthread_getname_np(other) failed rc={get_rc}");
    let got_name = unsafe { CStr::from_ptr(got.as_ptr()) }
        .to_str()
        .expect("thread name should be UTF-8");
    assert_eq!(got_name, "flc-child");

    let join_rc = unsafe { pthread_join(tid, std::ptr::null_mut()) };
    assert_eq!(
        join_rc, 0,
        "pthread_join(name-test thread) failed rc={join_rc}"
    );
}

#[test]
fn pthread_setname_getname_unknown_thread_return_esrch() {
    let _guard = lock_and_force_native();
    let unknown = 0x7fff_ffff as libc::pthread_t;

    let desired = CString::new("flc-ghost").expect("valid name");
    let set_rc = unsafe { pthread_setname_np(unknown, desired.as_ptr()) };
    assert_eq!(
        set_rc,
        libc::ESRCH,
        "unknown-thread pthread_setname_np should be ESRCH"
    );

    let mut got = [0 as libc::c_char; 16];
    let get_rc = unsafe { pthread_getname_np(unknown, got.as_mut_ptr(), got.len()) };
    assert_eq!(
        get_rc,
        libc::ESRCH,
        "unknown-thread pthread_getname_np should be ESRCH"
    );
}

#[test]
fn pthread_detach_twice_is_esrch() {
    let _guard = lock_and_force_native();

    let mut tid: libc::pthread_t = 0;
    let rc = unsafe {
        pthread_create(
            &mut tid as *mut libc::pthread_t,
            std::ptr::null(),
            Some(start_return_arg),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0);

    let first = unsafe { pthread_detach(tid) };
    assert_eq!(first, 0, "first detach should succeed");

    let second = unsafe { pthread_detach(tid) };
    assert_eq!(
        second,
        libc::ESRCH,
        "second detach on same tid should be ESRCH"
    );
}

#[test]
fn pthread_setname_too_long_is_erange() {
    let _guard = lock_and_force_native();

    let self_id = unsafe { pthread_self() };
    // POSIX thread name limit is 15 chars + NUL = 16 bytes.
    let long_name = CString::new("a]234567890123456").expect("valid cstring");
    let rc = unsafe { pthread_setname_np(self_id, long_name.as_ptr()) };
    assert_eq!(
        rc,
        libc::ERANGE,
        "name exceeding 15 chars should return ERANGE"
    );
}

#[test]
fn pthread_create_join_multiple_sequential() {
    let _guard = lock_and_force_native();

    for i in 1usize..=5 {
        let arg = (i * 100) as *mut c_void;
        let mut tid: libc::pthread_t = 0;
        let rc = unsafe {
            pthread_create(
                &mut tid as *mut libc::pthread_t,
                std::ptr::null(),
                Some(start_return_arg),
                arg,
            )
        };
        assert_eq!(rc, 0, "pthread_create failed for thread {i}");

        let mut retval: *mut c_void = std::ptr::null_mut();
        let join_rc = unsafe { pthread_join(tid, &mut retval as *mut *mut c_void) };
        assert_eq!(join_rc, 0, "pthread_join failed for thread {i}");
        assert_eq!(retval, arg, "return value mismatch for thread {i}");
    }
}

#[test]
fn pthread_equal_same_thread_returns_nonzero() {
    let _guard = lock_and_force_native();

    let mut tid: libc::pthread_t = 0;
    let rc = unsafe {
        pthread_create(
            &mut tid as *mut libc::pthread_t,
            std::ptr::null(),
            Some(start_return_arg),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0);

    // Equal on same tid should return nonzero.
    assert_ne!(unsafe { pthread_equal(tid, tid) }, 0);

    let join_rc = unsafe { pthread_join(tid, std::ptr::null_mut()) };
    assert_eq!(join_rc, 0);
}

#[test]
fn pthread_getname_zero_buflen_is_einval() {
    let _guard = lock_and_force_native();

    let self_id = unsafe { pthread_self() };
    let mut buf = [0 as libc::c_char; 1];
    // Zero-length buffer should fail with EINVAL.
    let rc = unsafe { pthread_getname_np(self_id, buf.as_mut_ptr(), 0) };
    assert_eq!(rc, libc::EINVAL, "zero-length buffer should return EINVAL");
}

#[cfg(all(
    not(feature = "standalone"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod native_settls_tests {
    use super::lock_and_force_native;
    use frankenlibc_abi::errno_abi::__errno_location;
    use frankenlibc_abi::malloc_abi::{free, known_remaining_for_tests, malloc};
    use frankenlibc_abi::pthread_abi::{pthread_create, pthread_detach, pthread_join};
    use frankenlibc_abi::string_abi::{memcmp, signal_runtime_ready_for_tests};
    use frankenlibc_core::pthread::thread::{current_thread_handle, reap_retired_detached_handles};
    use frankenlibc_membrane::tls_cache::{native_threads_may_share_compiler_tls, with_tls_cache};
    use std::cell::Cell;
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    thread_local! {
        static WORKER_TLS_CELL: Cell<usize> = const { Cell::new(0x55aa) };
    }

    #[cfg(target_arch = "x86_64")]
    fn current_tp() -> usize {
        let tp: usize;
        unsafe {
            core::arch::asm!(
                "mov {}, qword ptr fs:[0]",
                lateout(reg) tp,
                options(nostack, preserves_flags, readonly)
            );
        }
        tp
    }

    #[cfg(target_arch = "aarch64")]
    fn current_tp() -> usize {
        let tp: usize;
        unsafe {
            core::arch::asm!(
                "mrs {}, tpidr_el0",
                lateout(reg) tp,
                options(nostack, preserves_flags, readonly)
            );
        }
        tp
    }

    struct WorkerSlot {
        idx: usize,
        ready_count: *const AtomicUsize,
        cache_checked_count: *const AtomicUsize,
        release: *const AtomicBool,
        tp: AtomicUsize,
        tls_addr: AtomicUsize,
        abi_errno_addr: AtomicUsize,
        host_errno_addr: AtomicUsize,
        tls_value_ok: AtomicBool,
        cache_value_ok: AtomicBool,
        cache_addr: AtomicUsize,
        has_owned_tls: AtomicBool,
        tid: AtomicUsize,
    }

    unsafe impl Sync for WorkerSlot {}

    unsafe extern "C" fn settls_worker(arg: *mut c_void) -> *mut c_void {
        let slot = unsafe { &*(arg as *const WorkerSlot) };
        let tp = current_tp();
        slot.tp.store(tp, Ordering::Release);
        slot.tid.store(
            frankenlibc_core::syscall::sys_gettid() as usize,
            Ordering::Release,
        );
        let owned = current_thread_handle().is_some_and(|h| unsafe { (*h).has_owned_tls });
        slot.has_owned_tls.store(owned, Ordering::Release);

        // Verify independent compiler-TLS storage and distinct address.
        let expected_tag = 0x1000 + slot.idx;
        let (addr, initial, after) = WORKER_TLS_CELL.with(|cell| {
            let addr = cell.as_ptr() as usize;
            let initial = cell.get();
            cell.set(expected_tag);
            (addr, initial, cell.get())
        });
        slot.tls_addr.store(addr, Ordering::Release);

        // Initialize the actual hardened cache and two arena allocations
        // before the barrier. All worker caches stay alive concurrently.
        let left = unsafe { malloc(16) };
        let right = unsafe { malloc(16) };
        if !left.is_null() && !right.is_null() {
            unsafe {
                std::ptr::write_bytes(left.cast::<u8>(), b'A', 16);
                std::ptr::write_bytes(right.cast::<u8>(), b'A', 16);
            }
            with_tls_cache(|cache| {
                slot.cache_addr
                    .store(std::ptr::from_mut(cache) as usize, Ordering::Release);
            });
        }

        // Verify ABI errno and host glibc errno resolve to the EXACT same slot.
        let abi_errno = unsafe { __errno_location() };
        let host_errno = unsafe { libc::__errno_location() };
        slot.abi_errno_addr
            .store(abi_errno as usize, Ordering::Release);
        slot.host_errno_addr
            .store(host_errno as usize, Ordering::Release);
        let errno_sentinel = 100 + slot.idx as i32;
        unsafe { std::ptr::write_volatile(abi_errno, errno_sentinel) };

        // Synchronize all 16 concurrent workers so TCBs/TLS overlap in time.
        unsafe { (*slot.ready_count).fetch_add(1, Ordering::AcqRel) };
        while !unsafe { (*slot.release).load(Ordering::Acquire) } {
            std::hint::spin_loop();
        }

        let still_mine = WORKER_TLS_CELL.with(Cell::get) == expected_tag
            && initial == 0x55aa
            && after == expected_tag
            && unsafe { std::ptr::read_volatile(host_errno) } == errno_sentinel;
        slot.tls_value_ok.store(still_mine, Ordering::Release);

        let cache_ok = if !left.is_null() && !right.is_null() {
            let first = unsafe { memcmp(left, right, 16) } == 0;
            let before = with_tls_cache(|cache| cache.hits());
            let mut equal = true;
            for _ in 0..32 {
                equal &= unsafe { memcmp(left, right, 16) } == 0;
            }
            let after = with_tls_cache(|cache| cache.hits());
            let live = with_tls_cache(|cache| {
                cache
                    .lookup(left as usize)
                    .is_some_and(|entry| entry.user_base == left as usize && entry.user_size == 16)
            });
            first && equal && live && after > before
        } else {
            false
        };
        #[cfg(any(debug_assertions, feature = "conformance-testing"))]
        let cache_ok = {
            use frankenlibc_abi::string_abi::with_string_membrane_guard_for_tests;
            cache_ok
                && with_string_membrane_guard_for_tests(|| {
                    with_string_membrane_guard_for_tests(|| ()).is_none()
                        && unsafe { memcmp(left, right, 16) } == 0
                }) == Some(true)
                && with_string_membrane_guard_for_tests(|| ()).is_some()
        };
        slot.cache_value_ok.store(cache_ok, Ordering::Release);
        unsafe { (*slot.cache_checked_count).fetch_add(1, Ordering::AcqRel) };
        // No worker frees its buffers while a sibling still measures warm
        // hits; a legitimate shard invalidation would obscure persistence.
        while unsafe { (*slot.cache_checked_count).load(Ordering::Acquire) } < 16 {
            std::hint::spin_loop();
        }
        unsafe {
            free(left);
            free(right);
        }
        std::ptr::null_mut()
    }

    #[cfg(any(debug_assertions, feature = "conformance-testing"))]
    #[test]
    fn native_settls_allocation_failure_never_shares_creator_tls() {
        use frankenlibc_abi::pthread_abi::{
            TlsAllocationFaultForTests, with_tls_allocation_fault_for_tests,
        };
        use frankenlibc_core::pthread::tls::native_threads_may_exist;
        use std::process::Stdio;

        const CHILD: &str = "FRANKENLIBC_SETTLS_ALLOCATION_FAILURE_CHILD";
        const NAME: &str =
            "native_settls_tests::native_settls_allocation_failure_never_shares_creator_tls";
        let case = match std::env::var(CHILD) {
            Ok(case) => case,
            Err(_) => {
                for mode in ["strict", "hardened"] {
                    for case in ["allocate-hook", "deallocate-hook", "allocation"] {
                        let mut child =
                            Command::new(std::env::current_exe().expect("test executable"))
                                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                                .env(CHILD, case)
                                .env("FRANKENLIBC_MODE", mode)
                                .stdout(Stdio::piped())
                                .stderr(Stdio::piped())
                                .spawn()
                                .expect("start isolated native TLS failure probe");
                        let deadline = Instant::now() + Duration::from_secs(30);
                        loop {
                            if child
                                .try_wait()
                                .expect("poll native TLS failure probe")
                                .is_some()
                            {
                                let output = child
                                    .wait_with_output()
                                    .expect("reap native TLS failure probe");
                                let stdout = String::from_utf8_lossy(&output.stdout);
                                let stderr = String::from_utf8_lossy(&output.stderr);
                                assert!(
                                    output.status.success(),
                                    "native TLS {case}/{mode} failed: {}\n{stdout}\n{stderr}",
                                    output.status
                                );
                                assert!(
                                    stdout.contains("test result: ok. 1 passed; 0 failed;"),
                                    "native TLS {case}/{mode} executed no regression: {stdout}"
                                );
                                break;
                            }
                            if Instant::now() >= deadline {
                                child
                                    .kill()
                                    .expect("terminate stuck native TLS failure probe");
                                let status = child.wait().expect("reap native TLS failure probe");
                                panic!("native TLS {case}/{mode} timed out: {status}");
                            }
                            std::thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
                return;
            }
        };
        let (fault, expected) = match case.as_str() {
            "allocate-hook" => (
                TlsAllocationFaultForTests::MissingAllocateHook,
                libc::ENOSYS,
            ),
            "deallocate-hook" => (
                TlsAllocationFaultForTests::MissingDeallocateHook,
                libc::ENOSYS,
            ),
            "allocation" => (TlsAllocationFaultForTests::NullAllocation, libc::EAGAIN),
            _ => panic!("unknown native TLS fault case: {case}"),
        };

        struct Probe {
            started: AtomicUsize,
            owned: AtomicBool,
            tp: AtomicUsize,
            errno: AtomicUsize,
        }
        unsafe extern "C" fn worker(argument: *mut c_void) -> *mut c_void {
            // No allocation, assertions or compiler-TLS mutation: an old
            // implementation may incorrectly run this with its creator's TCB.
            // SAFETY: the parent retains the probe until a successful join.
            let probe = unsafe { &*argument.cast::<Probe>() };
            probe.owned.store(
                current_thread_handle().is_some_and(|handle| {
                    // SAFETY: this is the currently running worker's live handle.
                    unsafe { (*handle).has_owned_tls }
                }),
                Ordering::Release,
            );
            probe.tp.store(current_tp(), Ordering::Release);
            // SAFETY: the ABI returns the current thread's live errno slot.
            probe
                .errno
                .store(unsafe { __errno_location() } as usize, Ordering::Release);
            probe.started.fetch_add(1, Ordering::AcqRel);
            argument
        }

        let _guard = lock_and_force_native();
        let creator_tp = current_tp();
        let creator_tls = WORKER_TLS_CELL.with(|cell| {
            cell.set(0x1357_2468);
            cell as *const Cell<usize> as usize
        });
        // SAFETY: this caller owns the returned errno storage for the test.
        let creator_errno = unsafe { __errno_location() };
        let probe = Probe {
            started: AtomicUsize::new(0),
            owned: AtomicBool::new(false),
            tp: AtomicUsize::new(0),
            errno: AtomicUsize::new(0),
        };
        let argument = (&probe as *const Probe).cast_mut().cast::<c_void>();
        let sentinel = 0x5a5a_a5a5usize as libc::pthread_t;
        for attempt in 0..2 {
            let mut thread = sentinel;
            let native_before = native_threads_may_exist();
            let shared_before = native_threads_may_share_compiler_tls();
            // SAFETY: errno belongs to this caller, and no probe worker is live.
            unsafe { *creator_errno = libc::EDOM };
            let (result, fault_hits) = with_tls_allocation_fault_for_tests(fault, || {
                // SAFETY: output/probe storage outlives any child, and worker
                // has the required ABI; NULL attributes request normal defaults.
                unsafe { pthread_create(&mut thread, std::ptr::null(), Some(worker), argument) }
            });
            // Capture before cleanup so the old implementation can be reaped
            // safely without masking the actual create result or errno.
            let observed_errno = unsafe { *creator_errno };
            if result == 0 {
                let mut returned = std::ptr::null_mut();
                // SAFETY: old code incorrectly created a joinable child; reap
                // it before reporting the failed rejection contract.
                assert_eq!(unsafe { pthread_join(thread, &mut returned) }, 0);
            }
            assert_eq!(fault_hits, 1, "fault {case} was not exercised exactly once");
            assert_eq!(result, expected, "fault {case}, attempt {attempt}");
            assert_eq!(thread, sentinel, "failed creation published a handle");
            assert_eq!(observed_errno, libc::EDOM, "pthread failure changed errno");
            assert_eq!(
                probe.started.load(Ordering::Acquire),
                0,
                "failed creation ran the callback"
            );
            assert_eq!(current_tp(), creator_tp);
            assert_eq!(
                WORKER_TLS_CELL.with(|cell| cell as *const Cell<usize> as usize),
                creator_tls
            );
            assert_eq!(WORKER_TLS_CELL.with(Cell::get), 0x1357_2468);
            assert_eq!(
                native_threads_may_exist(),
                native_before,
                "failed creation published native ownership"
            );
            assert_eq!(
                native_threads_may_share_compiler_tls(),
                shared_before,
                "failed creation enabled shared-TLS fallback"
            );
        }

        // The scoped fault must not poison loader discovery or leave a
        // process-wide fallback latch behind. Exercise a real private TCB.
        let shared_before = native_threads_may_share_compiler_tls();
        let mut thread = sentinel;
        // SAFETY: the parent retains writable outputs and the probe through join.
        assert_eq!(
            unsafe { pthread_create(&mut thread, std::ptr::null(), Some(worker), argument) },
            0,
            "native creation did not recover after removing the fault"
        );
        let mut returned = std::ptr::null_mut();
        // SAFETY: thread is the live joinable handle just returned by create.
        assert_eq!(unsafe { pthread_join(thread, &mut returned) }, 0);
        assert_eq!(returned, argument);
        assert_eq!(probe.started.load(Ordering::Acquire), 1);
        assert!(
            probe.owned.load(Ordering::Acquire),
            "recovery worker lacked CLONE_SETTLS"
        );
        assert_ne!(probe.tp.load(Ordering::Acquire), creator_tp);
        assert_ne!(probe.errno.load(Ordering::Acquire), creator_errno as usize);
        assert_eq!(current_tp(), creator_tp);
        assert_eq!(WORKER_TLS_CELL.with(Cell::get), 0x1357_2468);
        assert_eq!(native_threads_may_share_compiler_tls(), shared_before);
    }

    #[test]
    fn native_settls_sixteen_concurrent_threads_and_persistent_tls_cache() {
        const CHILD: &str = "FRANKENLIBC_SETTLS_CONCURRENT_CHILD";
        const NAME: &str = "native_settls_tests::native_settls_sixteen_concurrent_threads_and_persistent_tls_cache";
        if std::env::var_os(CHILD).is_none() {
            let mut child = Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .env("FRANKENLIBC_MODE", "hardened")
                .spawn()
                .expect("spawn isolated CLONE_SETTLS child");
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Some(status) = child.try_wait().expect("poll child") {
                    assert!(status.success(), "CLONE_SETTLS child failed: {status}");
                    return;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let status = child.wait().expect("reap timed-out child");
                    panic!("CLONE_SETTLS child timed out: {status}");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        let _guard = lock_and_force_native();
        signal_runtime_ready_for_tests();
        // A hardened ABI allocation installs the owned provider before any
        // direct cache assertions, exactly as application startup does.
        let probe = unsafe { malloc(16) };
        assert!(!probe.is_null());
        unsafe { free(probe) };
        let creator_tp = current_tp();
        let creator_tls_addr = WORKER_TLS_CELL.with(|cell| {
            cell.set(0xdead_beef);
            cell.as_ptr() as usize
        });
        let creator_errno = unsafe { __errno_location() };
        unsafe { std::ptr::write_volatile(creator_errno, libc::EDOM) };

        const WORKERS: usize = 16;
        let ready_count = AtomicUsize::new(0);
        let cache_checked_count = AtomicUsize::new(0);
        let release = AtomicBool::new(false);
        let slots: Vec<WorkerSlot> = (0..WORKERS)
            .map(|idx| WorkerSlot {
                idx,
                ready_count: &ready_count,
                cache_checked_count: &cache_checked_count,
                release: &release,
                tp: AtomicUsize::new(0),
                tls_addr: AtomicUsize::new(0),
                abi_errno_addr: AtomicUsize::new(0),
                host_errno_addr: AtomicUsize::new(0),
                tls_value_ok: AtomicBool::new(false),
                cache_value_ok: AtomicBool::new(false),
                cache_addr: AtomicUsize::new(0),
                has_owned_tls: AtomicBool::new(false),
                tid: AtomicUsize::new(0),
            })
            .collect();

        let mut handles = [0 as libc::pthread_t; WORKERS];
        for (i, slot) in slots.iter().enumerate() {
            let rc = unsafe {
                pthread_create(
                    &mut handles[i],
                    std::ptr::null(),
                    Some(settls_worker),
                    std::ptr::from_ref(slot).cast_mut().cast(),
                )
            };
            assert_eq!(rc, 0, "native pthread_create failed for worker {i}");
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        while ready_count.load(Ordering::Acquire) < WORKERS {
            assert!(Instant::now() < deadline, "workers did not reach barrier");
            std::thread::yield_now();
        }
        release.store(true, Ordering::Release);

        for (i, &handle) in handles.iter().enumerate() {
            assert_eq!(
                unsafe { pthread_join(handle, std::ptr::null_mut()) },
                0,
                "native pthread_join failed for worker {i}"
            );
        }

        // Creator's TLS and errno must remain completely untouched.
        assert_eq!(WORKER_TLS_CELL.with(Cell::get), 0xdead_beef);
        assert_eq!(
            unsafe { std::ptr::read_volatile(creator_errno) },
            libc::EDOM
        );

        // Verify all 17 TPs, TLS variable addresses, and errno slots are distinct.
        let mut seen_tps = HashSet::from([creator_tp]);
        let mut seen_tls = HashSet::from([creator_tls_addr]);
        let mut seen_errno = HashSet::from([creator_errno as usize]);
        let mut seen_caches = HashSet::new();
        for (i, slot) in slots.iter().enumerate() {
            assert!(
                slot.has_owned_tls.load(Ordering::Acquire),
                "worker {i} lacked CLONE_SETTLS"
            );
            assert!(
                slot.tls_value_ok.load(Ordering::Acquire),
                "worker {i} TLS/errno corrupted"
            );
            assert!(
                slot.cache_value_ok.load(Ordering::Acquire),
                "worker {i} did not retain its warmed arena validation cache"
            );
            let cache_addr = slot.cache_addr.load(Ordering::Acquire);
            assert_ne!(cache_addr, 0, "worker {i} has no cache");
            assert!(
                seen_caches.insert(cache_addr),
                "worker {i} aliased a sibling's live validation cache"
            );
            let tp = slot.tp.load(Ordering::Acquire);
            let tls_addr = slot.tls_addr.load(Ordering::Acquire);
            let abi_e = slot.abi_errno_addr.load(Ordering::Acquire);
            let host_e = slot.host_errno_addr.load(Ordering::Acquire);
            assert_ne!(tp, 0);
            assert_ne!(tp, creator_tp, "worker {i} aliased creator TP");
            assert!(seen_tps.insert(tp), "worker {i} duplicated TP {tp:#x}");
            assert!(
                seen_tls.insert(tls_addr),
                "worker {i} duplicated TLS addr {tls_addr:#x}"
            );
            assert_eq!(abi_e, host_e, "worker {i} split ABI vs host errno");
            assert!(
                seen_errno.insert(abi_e),
                "worker {i} duplicated errno {abi_e:#x}"
            );
        }

        // Both cache backends must persist after native CLONE_SETTLS threads
        // have been created and joined. Shared-TCB fallback remains disabled.
        assert!(
            !native_threads_may_share_compiler_tls(),
            "CLONE_SETTLS must not disable persistent compiler TLS_CACHE"
        );
        let buffers: [*mut c_void; 64] = std::array::from_fn(|_| unsafe { malloc(64) });
        for &buffer in &buffers {
            assert!(!buffer.is_null());
            assert_eq!(known_remaining_for_tests(buffer as usize), Some(64));
        }
        let mut hits = 0usize;
        let total = buffers.len() * 4;
        for _ in 0..4 {
            for &buffer in &buffers {
                if with_tls_cache(|cache| cache.lookup(buffer as usize).is_some()) {
                    hits += 1;
                }
            }
        }
        for buffer in buffers {
            unsafe { free(buffer) };
        }
        assert!(
            hits * 100 >= total * 90,
            "persistent TLS_CACHE hit rate dropped below 90%: {hits}/{total}"
        );
    }

    #[cfg(all(debug_assertions, feature = "owned-tls-cache"))]
    #[test]
    fn owned_optional_cache_survives_host_key_exhaustion_and_retry() {
        const CHILD: &str = "FRANKENLIBC_OPTIONAL_CACHE_HOST_KEYS_CHILD";
        const NAME: &str =
            "native_settls_tests::owned_optional_cache_survives_host_key_exhaustion_and_retry";
        if std::env::var_os(CHILD).is_none() {
            let mut child = Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .spawn()
                .expect("spawn isolated optional-cache key exhaustion child");
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Some(status) = child.try_wait().expect("poll child") {
                    assert!(
                        status.success(),
                        "optional-cache key child failed: {status}"
                    );
                    return;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let status = child.wait().expect("reap timed-out child");
                    panic!("optional-cache key child timed out: {status}");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        // Run before initializing any FrankenLibC thread cache: the helper
        // exhausts the real host key budget and must fail softly, then recover
        // once it releases only the host keys that it allocated itself.
        let (exhausted, fell_back, retried) =
            frankenlibc_abi::pthread_abi::pthread_optional_host_key_exhaustion_retry_for_tests();
        assert!(exhausted, "fixture must reach the host's real key limit");
        assert!(
            fell_back,
            "optional cache must survive and roll back failed registration"
        );
        assert!(
            retried,
            "optional cache must register successfully after capacity returns"
        );
    }

    #[cfg(all(
        feature = "owned-tls-cache",
        any(debug_assertions, feature = "conformance-testing")
    ))]
    #[test]
    fn owned_cache_hosted_lifetimes_reentry_signal_and_fork() {
        use frankenlibc_abi::malloc_abi::{
            malloc_restore_reentry_depth_for_tests, malloc_swap_reentry_depth_for_tests,
        };
        use frankenlibc_abi::string_abi::with_string_membrane_guard_for_tests;
        use frankenlibc_core::syscall;

        const CHILD: &str = "FRANKENLIBC_OWNED_CACHE_LIFECYCLE_CHILD";
        const NAME: &str =
            "native_settls_tests::owned_cache_hosted_lifetimes_reentry_signal_and_fork";
        if std::env::var_os(CHILD).is_none() {
            let mut child = Command::new(std::env::current_exe().expect("test executable"))
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .env("FRANKENLIBC_MODE", "hardened")
                .spawn()
                .expect("spawn isolated owned-cache lifecycle child");
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if let Some(status) = child.try_wait().expect("poll child") {
                    assert!(status.success(), "owned-cache child failed: {status}");
                    return;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let status = child.wait().expect("reap timed-out child");
                    panic!("owned-cache child timed out: {status}");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        let _guard = super::lock_only();
        signal_runtime_ready_for_tests();

        fn allocate_pair() -> (*mut c_void, *mut c_void) {
            let left = unsafe { malloc(16) };
            let right = unsafe { malloc(16) };
            assert!(!left.is_null() && !right.is_null());
            unsafe {
                std::ptr::write_bytes(left.cast::<u8>(), b'A', 16);
                std::ptr::write_bytes(right.cast::<u8>(), b'A', 16);
            }
            assert_eq!(unsafe { memcmp(left, right, 16) }, 0);
            assert!(with_tls_cache(|cache| cache
                .lookup(left as usize)
                .is_some()));
            assert_eq!(unsafe { memcmp(left, right, 64) }, 0);
            (left, right)
        }

        fn check_scoped_reentry(left: *mut c_void, right: *mut c_void) {
            assert_eq!(
                with_string_membrane_guard_for_tests(|| {
                    with_string_membrane_guard_for_tests(|| ()).is_none()
                        && unsafe { memcmp(left, right, 16) } == 0
                }),
                Some(true),
                "nested string calls must use the reentry path"
            );
            assert!(with_string_membrane_guard_for_tests(|| ()).is_some());
            with_tls_cache(|outer| {
                assert!(outer.lookup(left as usize).is_some());
                assert!(with_tls_cache(|inner| inner
                    .lookup(left as usize)
                    .is_none()));
                assert!(outer.lookup(left as usize).is_some());
            });

            let previous = malloc_swap_reentry_depth_for_tests(1);
            let refused_guard = with_string_membrane_guard_for_tests(|| ()).is_none();
            let refused_cache = with_tls_cache(|cache| cache.lookup(left as usize).is_none());
            malloc_restore_reentry_depth_for_tests(previous);
            assert!(refused_guard && refused_cache);
            assert!(with_string_membrane_guard_for_tests(|| ()).is_some());
            assert!(with_tls_cache(|cache| cache
                .lookup(left as usize)
                .is_some()));
        }

        // Repeated host pthread teardown commonly reuses the same TCB. Every
        // new worker must get a valid cache and recover after nested borrows.
        for _ in 0..16 {
            std::thread::spawn(|| {
                assert!(
                    current_thread_handle().is_none(),
                    "expected a hosted worker"
                );
                let (left, right) = allocate_pair();
                check_scoped_reentry(left, right);
                unsafe {
                    free(left);
                    free(right);
                }
            })
            .join()
            .expect("hosted cache worker");
        }

        let (left, right) = allocate_pair();
        check_scoped_reentry(left, right);

        static SIGNAL_LEFT: AtomicUsize = AtomicUsize::new(0);
        static SIGNAL_RIGHT: AtomicUsize = AtomicUsize::new(0);
        static SIGNAL_OK: AtomicBool = AtomicBool::new(false);
        unsafe extern "C" fn cache_signal_handler(_: libc::c_int) {
            let left = SIGNAL_LEFT.load(Ordering::Acquire) as *const c_void;
            let right = SIGNAL_RIGHT.load(Ordering::Acquire) as *const c_void;
            let guard_refused = with_string_membrane_guard_for_tests(|| ()).is_none();
            let cache_refused = with_tls_cache(|cache| cache.lookup(left as usize).is_none());
            let clamped = unsafe { memcmp(left, right, 64) } == 0;
            SIGNAL_OK.store(guard_refused && cache_refused && clamped, Ordering::Release);
        }

        SIGNAL_LEFT.store(left as usize, Ordering::Release);
        SIGNAL_RIGHT.store(right as usize, Ordering::Release);
        let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        let mut previous_action = unsafe { std::mem::zeroed::<libc::sigaction>() };
        action.sa_sigaction = cache_signal_handler as *const () as usize;
        assert_eq!(
            unsafe {
                frankenlibc_abi::signal_abi::sigaction(libc::SIGUSR1, &action, &mut previous_action)
            },
            0
        );
        assert_eq!(unsafe { memcmp(left, right, 16) }, 0);
        with_tls_cache(|outer| {
            assert!(outer.lookup(left as usize).is_some());
            assert_eq!(
                with_string_membrane_guard_for_tests(|| {
                    syscall::sys_tgkill(syscall::sys_getpid(), syscall::sys_gettid(), libc::SIGUSR1)
                }),
                Some(Ok(()))
            );
            assert!(outer.lookup(left as usize).is_some());
        });
        assert!(SIGNAL_OK.load(Ordering::Acquire));
        assert_eq!(
            unsafe {
                frankenlibc_abi::signal_abi::sigaction(
                    libc::SIGUSR1,
                    &previous_action,
                    std::ptr::null_mut(),
                )
            },
            0
        );
        assert!(with_string_membrane_guard_for_tests(|| ()).is_some());

        // A fork keeps the survivor's owned allocation, invalidates its bounds,
        // and lets the child refill the same cache under the repaired identity.
        assert_eq!(unsafe { memcmp(left, right, 16) }, 0);
        assert!(with_tls_cache(|cache| cache
            .lookup(left as usize)
            .is_some()));
        let child = unsafe { frankenlibc_abi::process_abi::fork() };
        assert!(child >= 0);
        if child == 0 {
            syscall::sys_alarm(10);
            let invalidated = with_tls_cache(|cache| cache.lookup(left as usize).is_none());
            let clamped = unsafe { memcmp(left, right, 64) } == 0;
            let repopulated = with_tls_cache(|cache| cache.lookup(left as usize).is_some());
            syscall::sys_exit_group(if invalidated && clamped && repopulated {
                0
            } else {
                92
            });
        }
        let mut status = 0;
        assert_eq!(
            unsafe { syscall::sys_wait4(child, &mut status, 0, std::ptr::null_mut()) },
            Ok(child)
        );
        assert_eq!(status, 0, "forked cache failed to invalidate and refill");
        assert!(with_tls_cache(|cache| cache
            .lookup(left as usize)
            .is_some()));
        unsafe {
            free(left);
            free(right);
        }
    }

    unsafe extern "C" fn detached_counter_worker(arg: *mut c_void) -> *mut c_void {
        let counter = unsafe { &*(arg as *const AtomicUsize) };
        let _ = WORKER_TLS_CELL.with(|cell| {
            cell.set(current_tp());
            cell.get()
        });
        counter.fetch_add(1, Ordering::AcqRel);
        std::ptr::null_mut()
    }

    #[test]
    fn native_settls_detached_churn_reaps_cleanly() {
        let _guard = lock_and_force_native();
        const TOTAL: usize = 64;
        let completed = AtomicUsize::new(0);
        for i in 0..TOTAL {
            let mut tid: libc::pthread_t = 0;
            assert_eq!(
                unsafe {
                    pthread_create(
                        &mut tid,
                        std::ptr::null(),
                        Some(detached_counter_worker),
                        std::ptr::from_ref(&completed).cast_mut().cast(),
                    )
                },
                0,
                "create detached worker {i}"
            );
            assert_eq!(unsafe { pthread_detach(tid) }, 0, "detach worker {i}");
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while completed.load(Ordering::Acquire) < TOTAL {
            assert!(Instant::now() < deadline, "detached workers did not finish");
            let _ = reap_retired_detached_handles();
            std::thread::yield_now();
        }
        // Give exiting detached workers a brief window to complete SYS_exit, then reap.
        std::thread::sleep(Duration::from_millis(50));
        let _ = reap_retired_detached_handles();
    }
}
