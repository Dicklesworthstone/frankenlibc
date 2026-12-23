#![cfg(target_os = "linux")]

//! Integration tests for `<pthread.h>` ABI entrypoints.
//!
//! Covers: mutex (normal/recursive/errorcheck), condvar, rwlock, thread lifecycle,
//! thread-specific data, once, spinlock, barrier, attributes, cancel, naming.

use std::ffi::{CStr, CString, c_int, c_void};
use std::ptr;
use std::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

use frankenlibc_abi::glibc_internal_abi::{
    pthread_mutex_getprioceiling, pthread_mutex_setprioceiling, pthread_mutexattr_getprioceiling,
    pthread_mutexattr_setprioceiling,
};
use frankenlibc_abi::pthread_abi::*;
use frankenlibc_abi::signal_abi::pthread_sigmask;

// POSIX cancel constants (not always exported by the libc crate)
const PTHREAD_CANCEL_ENABLE: c_int = 0;
const PTHREAD_CANCEL_DISABLE: c_int = 1;
const PTHREAD_CANCEL_DEFERRED: c_int = 0;
const PTHREAD_CANCEL_ASYNCHRONOUS: c_int = 1;
const PTHREAD_SCOPE_SYSTEM: c_int = 0;
#[allow(dead_code)] // used via libc:: in inheritsched test; kept for reference
const PTHREAD_INHERIT_SCHED: c_int = 0;
const PTHREAD_EXPLICIT_SCHED: c_int = 1;

unsafe extern "C" {
    #[link_name = "pthread_mutex_getprioceiling"]
    fn host_pthread_mutex_getprioceiling(
        mutex: *const libc::pthread_mutex_t,
        prioceiling: *mut c_int,
    ) -> c_int;
    #[link_name = "pthread_mutex_setprioceiling"]
    fn host_pthread_mutex_setprioceiling(
        mutex: *mut libc::pthread_mutex_t,
        prioceiling: c_int,
        old_prioceiling: *mut c_int,
    ) -> c_int;
    #[link_name = "pthread_mutexattr_getprioceiling"]
    fn host_pthread_mutexattr_getprioceiling(
        attr: *const libc::pthread_mutexattr_t,
        prioceiling: *mut c_int,
    ) -> c_int;
    #[link_name = "pthread_mutexattr_setprioceiling"]
    fn host_pthread_mutexattr_setprioceiling(
        attr: *mut libc::pthread_mutexattr_t,
        prioceiling: c_int,
    ) -> c_int;
    #[link_name = "pthread_mutex_consistent"]
    fn host_pthread_mutex_consistent(mutex: *mut libc::pthread_mutex_t) -> c_int;
}

// ===========================================================================
// Thread lifecycle: create, join, detach, self, equal
// ===========================================================================

unsafe extern "C" fn add_ten(arg: *mut c_void) -> *mut c_void {
    let val = arg as usize;
    (val + 10) as *mut c_void
}

unsafe extern "C" fn tryjoin_self_result(_arg: *mut c_void) -> *mut c_void {
    let self_id = unsafe { pthread_self() };
    unsafe { pthread_tryjoin_np(self_id, ptr::null_mut()) as usize as *mut c_void }
}

unsafe extern "C" fn timedjoin_self_result(_arg: *mut c_void) -> *mut c_void {
    let self_id = unsafe { pthread_self() };
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    ts.tv_sec += 1;
    unsafe { pthread_timedjoin_np(self_id, ptr::null_mut(), &ts) as usize as *mut c_void }
}

unsafe extern "C" fn sleepy_thread(_arg: *mut c_void) -> *mut c_void {
    std::thread::sleep(std::time::Duration::from_millis(200));
    ptr::null_mut()
}

unsafe extern "C" fn explicit_pthread_exit(arg: *mut c_void) -> *mut c_void {
    unsafe { pthread_exit(arg) }
}

struct ExitDestructorCtx {
    key: libc::pthread_key_t,
    ran: AtomicI32,
}

unsafe extern "C" fn exit_destructor(arg: *mut c_void) {
    let ctx = unsafe { &*(arg as *const ExitDestructorCtx) };
    ctx.ran.fetch_add(1, Ordering::SeqCst);
}

unsafe extern "C" fn managed_exit_with_tls_destructor(arg: *mut c_void) -> *mut c_void {
    let ctx = unsafe { &*(arg as *const ExitDestructorCtx) };
    assert_eq!(unsafe { pthread_setspecific(ctx.key, arg) }, 0);
    unsafe { pthread_exit(0x55usize as *mut c_void) }
}

unsafe extern "C" fn managed_return_with_tls_destructor(arg: *mut c_void) -> *mut c_void {
    let ctx = unsafe { &*(arg as *const ExitDestructorCtx) };
    assert_eq!(unsafe { pthread_setspecific(ctx.key, arg) }, 0);
    0x66usize as *mut c_void
}

unsafe extern "C" fn getattr_self_stacksize(_arg: *mut c_void) -> *mut c_void {
    let self_id = unsafe { pthread_self() };
    let mut attr: libc::pthread_attr_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { pthread_getattr_np(self_id, &mut attr) };
    if rc != 0 {
        return rc as usize as *mut c_void;
    }
    let mut stack_size = 0usize;
    let get_rc = unsafe { pthread_attr_getstacksize(&attr, &mut stack_size) };
    let _ = unsafe { pthread_attr_destroy(&mut attr) };
    if get_rc != 0 {
        return get_rc as usize as *mut c_void;
    }
    stack_size as *mut c_void
}

struct ThreadingForceNativeGuard {
    previous: bool,
}

impl Drop for ThreadingForceNativeGuard {
    fn drop(&mut self) {
        pthread_threading_restore_for_tests(self.previous);
    }
}

fn first_allowed_cpu() -> usize {
    unsafe {
        let mut cpuset: libc::cpu_set_t = std::mem::zeroed();
        let rc = libc::sched_getaffinity(
            0,
            std::mem::size_of::<libc::cpu_set_t>(),
            (&mut cpuset as *mut libc::cpu_set_t).cast(),
        );
        assert_eq!(
            rc, 0,
            "sched_getaffinity should succeed for the test process"
        );
        for cpu in 0..libc::CPU_SETSIZE as usize {
            if libc::CPU_ISSET(cpu, &cpuset) {
                return cpu;
            }
        }
    }
    unreachable!("test process affinity mask should contain at least one CPU");
}

#[test]
fn thread_create_join() {
    unsafe {
        let mut thr: libc::pthread_t = 0;
        let rc = pthread_create(&mut thr, ptr::null(), Some(add_ten), 42usize as *mut c_void);
        assert_eq!(rc, 0, "pthread_create should succeed");

        let mut retval: *mut c_void = ptr::null_mut();
        let rc = pthread_join(thr, &mut retval);
        assert_eq!(rc, 0, "pthread_join should succeed");
        assert_eq!(retval as usize, 52, "thread should return 42+10");
    }
}

unsafe extern "C" fn noop_thread(_arg: *mut c_void) -> *mut c_void {
    ptr::null_mut()
}

#[test]
fn thread_detach() {
    unsafe {
        let mut thr: libc::pthread_t = 0;
        let rc = pthread_create(&mut thr, ptr::null(), Some(noop_thread), ptr::null_mut());
        assert_eq!(rc, 0);
        let rc = pthread_detach(thr);
        assert_eq!(rc, 0, "pthread_detach should succeed");
        // Don't join a detached thread — just let it finish.
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[test]
fn thread_join_managed_thread_after_restoring_host_mode() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(add_ten),
                    9usize as *mut c_void
                ),
                0
            );
            thr = created;
        }

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_join(thr, &mut retval), 0);
        assert_eq!(retval as usize, 19);
    }
}

#[test]
fn thread_detach_managed_thread_after_restoring_host_mode() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(sleepy_thread),
                    ptr::null_mut()
                ),
                0
            );
            thr = created;
        }

        assert_eq!(pthread_detach(thr), 0);
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[test]
fn detach_on_detached_managed_thread_after_restoring_host_mode_returns_esrch() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(sleepy_thread),
                    ptr::null_mut()
                ),
                0
            );
            thr = created;
        }

        // After a successful pthread_detach, the managed handle has been
        // consumed: it is removed from THREAD_HANDLE_REGISTRY and a tombstone
        // recorded. A second detach therefore refers to no live thread, so
        // ESRCH is the consistent answer used project-wide for consumed
        // handles (matching pthread_thread_lifecycle_test::pthread_detach_twice_is_esrch).
        // POSIX leaves double-detach undefined, so this is permissible.
        assert_eq!(pthread_detach(thr), 0);
        assert_eq!(pthread_detach(thr), libc::ESRCH);
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[test]
fn join_on_detached_managed_thread_after_restoring_host_mode_returns_esrch() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(sleepy_thread),
                    ptr::null_mut()
                ),
                0
            );
            thr = created;
        }

        // pthread_join on a consumed (detached) handle returns ESRCH for the
        // same reason as the double-detach case above. See
        // pthread_thread_lifecycle_test::pthread_detach_makes_subsequent_join_fail_with_esrch.
        assert_eq!(pthread_detach(thr), 0);
        assert_eq!(pthread_join(thr, ptr::null_mut()), libc::ESRCH);
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[test]
fn thread_host_backed_pthread_exit_preserves_join_value() {
    unsafe {
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(explicit_pthread_exit),
                0x31usize as *mut c_void
            ),
            0
        );

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_join(thr, &mut retval), 0);
        assert_eq!(retval as usize, 0x31);
    }
}

#[test]
fn thread_managed_pthread_exit_runs_tls_destructors() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut ctx = Box::new(ExitDestructorCtx {
            key: 0,
            ran: AtomicI32::new(0),
        });
        assert_eq!(pthread_key_create(&mut ctx.key, Some(exit_destructor)), 0);

        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(managed_exit_with_tls_destructor),
                (&mut *ctx as *mut ExitDestructorCtx).cast::<c_void>(),
            ),
            0
        );

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_join(thr, &mut retval), 0);
        assert_eq!(retval as usize, 0x55);
        assert_eq!(ctx.ran.load(Ordering::SeqCst), 1);
        assert_eq!(pthread_key_delete(ctx.key), 0);
    }
}

#[test]
fn thread_return_runs_tls_destructors() {
    let ctx = std::thread::spawn(|| unsafe {
        let mut ctx = Box::new(ExitDestructorCtx {
            key: 0,
            ran: AtomicI32::new(0),
        });
        assert_eq!(pthread_key_create(&mut ctx.key, Some(exit_destructor)), 0);

        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut thr: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut thr,
                    ptr::null(),
                    Some(managed_return_with_tls_destructor),
                    (&mut *ctx as *mut ExitDestructorCtx).cast::<c_void>(),
                ),
                0
            );

            let mut retval: *mut c_void = ptr::null_mut();
            assert_eq!(pthread_join(thr, &mut retval), 0);
            assert_eq!(retval as usize, 0x66);
            assert_eq!(ctx.ran.load(Ordering::SeqCst), 1);
        }
        // The native child must not mark its hosted creator's compiler-TLS
        // key-teardown flag. After restoring host mode, this new value needs
        // its own host exit callback even though the child already used it.
        assert_eq!(
            pthread_setspecific(ctx.key, (&mut *ctx as *mut ExitDestructorCtx).cast()),
            0
        );
        ctx
    })
    .join()
    .unwrap();
    assert_eq!(ctx.ran.load(Ordering::SeqCst), 2);
    assert_eq!(unsafe { pthread_key_delete(ctx.key) }, 0);
}

#[test]
fn detached_managed_pthread_exit_runs_tls_destructors() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut ctx = Box::new(ExitDestructorCtx {
            key: 0,
            ran: AtomicI32::new(0),
        });
        assert_eq!(pthread_key_create(&mut ctx.key, Some(exit_destructor)), 0);

        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(managed_exit_with_tls_destructor),
                (&mut *ctx as *mut ExitDestructorCtx).cast::<c_void>(),
            ),
            0
        );
        assert_eq!(pthread_detach(thr), 0);

        for _ in 0..200 {
            if ctx.ran.load(Ordering::SeqCst) == 1 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }

        assert_eq!(ctx.ran.load(Ordering::SeqCst), 1);
        let mut exited = false;
        for _ in 0..200 {
            if pthread_kill(thr, 0) == libc::ESRCH {
                exited = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            exited,
            "detached thread should become ESRCH after explicit exit"
        );
        assert_eq!(pthread_key_delete(ctx.key), 0);
    }
}

#[test]
fn thread_self_nonzero() {
    let self_id = unsafe { pthread_self() };
    assert_ne!(self_id, 0, "pthread_self should return non-zero");
}

#[test]
fn thread_equal_same() {
    let self_id = unsafe { pthread_self() };
    let rc = unsafe { pthread_equal(self_id, self_id) };
    assert_ne!(rc, 0, "pthread_equal(self, self) should be nonzero");
}

#[test]
fn thread_equal_different() {
    unsafe {
        let main_id = pthread_self();
        let mut thr: libc::pthread_t = 0;
        let rc = pthread_create(&mut thr, ptr::null(), Some(noop_thread), ptr::null_mut());
        assert_eq!(rc, 0);
        let eq = pthread_equal(main_id, thr);
        assert_eq!(eq, 0, "main thread and child should not be equal");
        pthread_join(thr, ptr::null_mut());
    }
}

// ===========================================================================
// Mutex: init, lock, trylock, unlock, destroy (NORMAL)
// ===========================================================================

#[test]
fn mutex_init_destroy() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let rc = pthread_mutex_init(&mut mutex, ptr::null());
        assert_eq!(rc, 0);
        let rc = pthread_mutex_destroy(&mut mutex);
        assert_eq!(rc, 0);
    }
}

#[test]
fn mutex_null_returns_einval() {
    unsafe {
        let null_mutex = ptr::null_mut::<libc::pthread_mutex_t>();
        assert_eq!(pthread_mutex_init(null_mutex, ptr::null()), libc::EINVAL);
        assert_eq!(pthread_mutex_lock(null_mutex), libc::EINVAL);
        assert_eq!(pthread_mutex_trylock(null_mutex), libc::EINVAL);
        assert_eq!(pthread_mutex_unlock(null_mutex), libc::EINVAL);
        assert_eq!(pthread_mutex_destroy(null_mutex), libc::EINVAL);
    }
}

#[test]
fn mutex_lock_unlock() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        pthread_mutex_init(&mut mutex, ptr::null());
        let rc = pthread_mutex_lock(&mut mutex);
        assert_eq!(rc, 0);
        let rc = pthread_mutex_unlock(&mut mutex);
        assert_eq!(rc, 0);
        pthread_mutex_destroy(&mut mutex);
    }
}

#[test]
fn mutex_zeroed_static_initializer_promotes_on_first_use() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();

        assert_eq!(pthread_mutex_lock(&mut mutex), 0);
        assert_eq!(pthread_mutex_trylock(&mut mutex), libc::EBUSY);
        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_mutex_unlock(&mut mutex), libc::EPERM);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
    }
}

#[test]
fn mutex_trylock_succeeds_when_unlocked() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        pthread_mutex_init(&mut mutex, ptr::null());
        let rc = pthread_mutex_trylock(&mut mutex);
        assert_eq!(rc, 0, "trylock on unlocked mutex should succeed");
        pthread_mutex_unlock(&mut mutex);
        pthread_mutex_destroy(&mut mutex);
    }
}

#[test]
fn mutex_trylock_fails_when_locked() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        pthread_mutex_init(&mut mutex, ptr::null());
        pthread_mutex_lock(&mut mutex);
        let rc = pthread_mutex_trylock(&mut mutex);
        assert_eq!(
            rc,
            libc::EBUSY,
            "trylock on locked mutex should return EBUSY"
        );
        pthread_mutex_unlock(&mut mutex);
        pthread_mutex_destroy(&mut mutex);
    }
}

// ===========================================================================
// Mutex: recursive type
// ===========================================================================

#[test]
fn mutex_recursive_multiple_locks() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);
        pthread_mutexattr_settype(&mut attr, libc::PTHREAD_MUTEX_RECURSIVE);

        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        pthread_mutex_init(&mut mutex, &attr);
        pthread_mutexattr_destroy(&mut attr);

        // Lock three times
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);

        // Unlock three times
        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);

        pthread_mutex_destroy(&mut mutex);
    }
}

// ===========================================================================
// Mutex: errorcheck type
// ===========================================================================

#[test]
fn mutex_errorcheck_double_lock_returns_edeadlk() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);
        pthread_mutexattr_settype(&mut attr, libc::PTHREAD_MUTEX_ERRORCHECK);

        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        pthread_mutex_init(&mut mutex, &attr);
        pthread_mutexattr_destroy(&mut attr);

        assert_eq!(pthread_mutex_lock(&mut mutex), 0);
        let rc = pthread_mutex_lock(&mut mutex);
        assert_eq!(
            rc,
            libc::EDEADLK,
            "errorcheck double lock should return EDEADLK"
        );
        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);

        pthread_mutex_destroy(&mut mutex);
    }
}

#[test]
fn mutex_errorcheck_unlock_without_lock_returns_eperm() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);
        pthread_mutexattr_settype(&mut attr, libc::PTHREAD_MUTEX_ERRORCHECK);

        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        pthread_mutex_init(&mut mutex, &attr);
        pthread_mutexattr_destroy(&mut attr);

        let rc = pthread_mutex_unlock(&mut mutex);
        assert_eq!(
            rc,
            libc::EPERM,
            "errorcheck unlock without lock should return EPERM"
        );

        pthread_mutex_destroy(&mut mutex);
    }
}

// ===========================================================================
// Mutex attributes
// ===========================================================================

#[test]
fn mutexattr_init_destroy() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        assert_eq!(pthread_mutexattr_init(&mut attr), 0);
        assert_eq!(pthread_mutexattr_destroy(&mut attr), 0);
    }
}

#[test]
fn mutexattr_settype_gettype() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);

        assert_eq!(
            pthread_mutexattr_settype(&mut attr, libc::PTHREAD_MUTEX_RECURSIVE),
            0
        );
        let mut kind: c_int = 0;
        assert_eq!(pthread_mutexattr_gettype(&attr, &mut kind), 0);
        assert_eq!(kind, libc::PTHREAD_MUTEX_RECURSIVE);

        pthread_mutexattr_destroy(&mut attr);
    }
}

#[test]
fn mutexattr_getpshared() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);

        let mut pshared: c_int = -1;
        assert_eq!(pthread_mutexattr_getpshared(&attr, &mut pshared), 0);
        assert_eq!(pshared, libc::PTHREAD_PROCESS_PRIVATE);

        pthread_mutexattr_destroy(&mut attr);
    }
}

#[test]
fn mutexattr_getrobust() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);

        let mut robust: c_int = -1;
        assert_eq!(pthread_mutexattr_getrobust(&attr, &mut robust), 0);
        assert_eq!(robust, libc::PTHREAD_MUTEX_STALLED);

        pthread_mutexattr_destroy(&mut attr);
    }
}

// ===========================================================================
// Condvar: init, signal, broadcast, destroy
// ===========================================================================

#[test]
fn condvar_init_destroy() {
    unsafe {
        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        assert_eq!(pthread_cond_init(&mut cond, ptr::null()), 0);
        assert_eq!(pthread_cond_destroy(&mut cond), 0);
    }
}

#[test]
fn condvar_null_returns_einval() {
    unsafe {
        let null_cond = ptr::null_mut::<libc::pthread_cond_t>();
        let null_mutex = ptr::null_mut::<libc::pthread_mutex_t>();
        assert_eq!(pthread_cond_init(null_cond, ptr::null()), libc::EINVAL);
        assert_eq!(pthread_cond_destroy(null_cond), libc::EINVAL);
        assert_eq!(pthread_cond_signal(null_cond), libc::EINVAL);
        assert_eq!(pthread_cond_broadcast(null_cond), libc::EINVAL);
        assert_eq!(pthread_cond_wait(null_cond, null_mutex), libc::EINVAL);
    }
}

#[test]
fn condvar_signal_no_waiters() {
    unsafe {
        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        pthread_cond_init(&mut cond, ptr::null());
        assert_eq!(pthread_cond_signal(&mut cond), 0);
        pthread_cond_destroy(&mut cond);
    }
}

#[test]
fn condvar_broadcast_no_waiters() {
    unsafe {
        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        pthread_cond_init(&mut cond, ptr::null());
        assert_eq!(pthread_cond_broadcast(&mut cond), 0);
        pthread_cond_destroy(&mut cond);
    }
}

// Regression for bd-dc9mc: an expired absolute deadline must not overflow
// into an effectively infinite wait. Negative seconds are past timestamps,
// not invalid input (also checked against live glibc in the native C suite).
#[test]
fn cond_timedwait_negative_seconds_expire_without_overflow() {
    // SAFETY: initialized caller-owned condition/mutex storage; the mutex is
    // held at entry and each timeout must return with it reacquired.
    unsafe {
        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(pthread_cond_init(&mut cond, ptr::null()), 0);
        assert_eq!(pthread_mutex_init(&mut mutex, ptr::null()), 0);
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);
        for seconds in [-1, i64::MIN] {
            let deadline = libc::timespec {
                tv_sec: seconds,
                tv_nsec: 0,
            };
            assert_eq!(
                pthread_cond_timedwait(&mut cond, &mut mutex, &deadline),
                libc::ETIMEDOUT
            );
            assert_eq!(pthread_mutex_trylock(&mut mutex), libc::EBUSY);
        }
        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
        assert_eq!(pthread_cond_destroy(&mut cond), 0);
    }
}

#[test]
fn cond_timedwait_rejects_out_of_range_tv_nsec() {
    unsafe {
        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(pthread_cond_init(&mut cond, ptr::null()), 0);
        assert_eq!(pthread_mutex_init(&mut mutex, ptr::null()), 0);
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);

        for tv_nsec in [-1_i64, 1_000_000_000_i64, i64::MAX] {
            let ts = libc::timespec { tv_sec: 0, tv_nsec };
            let rc = pthread_cond_timedwait(&mut cond, &mut mutex, &ts);
            assert_eq!(
                rc,
                libc::EINVAL,
                "tv_nsec={tv_nsec} out of [0, 10^9) must return EINVAL"
            );
        }

        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
        assert_eq!(pthread_cond_destroy(&mut cond), 0);
    }
}

// ===========================================================================
// Condvar attributes
// ===========================================================================

#[test]
fn condattr_init_destroy() {
    unsafe {
        let mut attr: libc::pthread_condattr_t = std::mem::zeroed();
        assert_eq!(pthread_condattr_init(&mut attr), 0);
        assert_eq!(pthread_condattr_destroy(&mut attr), 0);
    }
}

#[test]
fn condattr_setclock_getclock() {
    unsafe {
        let mut attr: libc::pthread_condattr_t = std::mem::zeroed();
        pthread_condattr_init(&mut attr);

        assert_eq!(
            pthread_condattr_setclock(&mut attr, libc::CLOCK_MONOTONIC),
            0
        );
        let mut clock_id: libc::clockid_t = 0;
        assert_eq!(pthread_condattr_getclock(&attr, &mut clock_id), 0);
        assert_eq!(clock_id, libc::CLOCK_MONOTONIC);

        pthread_condattr_destroy(&mut attr);
    }
}

#[test]
fn condattr_setclock_rejects_invalid_clock_without_mutation() {
    unsafe {
        let mut attr: libc::pthread_condattr_t = std::mem::zeroed();
        pthread_condattr_init(&mut attr);

        let mut original_clock: libc::clockid_t = -1;
        assert_eq!(pthread_condattr_getclock(&attr, &mut original_clock), 0);
        assert_eq!(original_clock, libc::CLOCK_REALTIME);

        assert_eq!(pthread_condattr_setclock(&mut attr, -1), libc::EINVAL);

        let mut current_clock: libc::clockid_t = -1;
        assert_eq!(pthread_condattr_getclock(&attr, &mut current_clock), 0);
        assert_eq!(
            current_clock,
            libc::CLOCK_REALTIME,
            "failed setclock should not corrupt the stored condattr clock"
        );

        pthread_condattr_destroy(&mut attr);
    }
}

#[test]
fn condattr_setclock_invalid_clock_matches_host_libc() {
    unsafe {
        let mut native_attr: libc::pthread_condattr_t = std::mem::zeroed();
        let mut host_attr: libc::pthread_condattr_t = std::mem::zeroed();
        assert_eq!(pthread_condattr_init(&mut native_attr), 0);
        assert_eq!(libc::pthread_condattr_init(&mut host_attr), 0);

        let native_rc = pthread_condattr_setclock(&mut native_attr, -1);
        let host_rc = libc::pthread_condattr_setclock(&mut host_attr, -1);
        assert_eq!(native_rc, host_rc);

        let mut native_clock: libc::clockid_t = -1;
        let mut host_clock: libc::clockid_t = -1;
        assert_eq!(
            pthread_condattr_getclock(&native_attr, &mut native_clock),
            0
        );
        assert_eq!(
            libc::pthread_condattr_getclock(&host_attr, &mut host_clock),
            0
        );
        assert_eq!(native_clock, host_clock);

        pthread_condattr_destroy(&mut native_attr);
        libc::pthread_condattr_destroy(&mut host_attr);
    }
}

#[test]
fn condattr_getpshared() {
    unsafe {
        let mut attr: libc::pthread_condattr_t = std::mem::zeroed();
        pthread_condattr_init(&mut attr);

        let mut pshared: c_int = -1;
        let rc = pthread_condattr_getpshared(&attr, &mut pshared);
        assert_eq!(rc, 0);
        assert_eq!(pshared, libc::PTHREAD_PROCESS_PRIVATE);

        pthread_condattr_destroy(&mut attr);
    }
}

// ===========================================================================
// Condvar: wait + signal (multi-threaded)
// ===========================================================================

struct SharedCondState {
    mutex: libc::pthread_mutex_t,
    cond: libc::pthread_cond_t,
    ready: AtomicI32,
}

#[repr(C)]
struct TimedMutexCtx {
    mutex: *mut libc::pthread_mutex_t,
    ready: AtomicI32,
    /// Set to 1 only AFTER the holder releases the mutex. Lets the waiter
    /// assert it timed out *before* the unlock as a causal fact rather than a
    /// wall-clock guess. bd-d3tvn3.
    unlocked: AtomicI32,
}

unsafe extern "C" fn condvar_waiter(arg: *mut c_void) -> *mut c_void {
    unsafe {
        let state = &*(arg as *const SharedCondState);
        pthread_mutex_lock(&state.mutex as *const _ as *mut _);
        while state.ready.load(Ordering::Acquire) == 0 {
            pthread_cond_wait(
                &state.cond as *const _ as *mut _,
                &state.mutex as *const _ as *mut _,
            );
        }
        pthread_mutex_unlock(&state.mutex as *const _ as *mut _);
        ptr::null_mut()
    }
}

unsafe extern "C" fn delayed_condvar_signal(arg: *mut c_void) -> *mut c_void {
    let state = unsafe { &*(arg as *const SharedCondState) };
    std::thread::sleep(std::time::Duration::from_millis(150));
    unsafe {
        pthread_mutex_lock(&state.mutex as *const _ as *mut _);
        pthread_cond_signal(&state.cond as *const _ as *mut _);
        pthread_mutex_unlock(&state.mutex as *const _ as *mut _);
    }
    ptr::null_mut()
}

fn absolute_deadline_after(clock_id: libc::clockid_t, millis: i64) -> libc::timespec {
    unsafe {
        let mut ts: libc::timespec = std::mem::zeroed();
        assert_eq!(
            libc::clock_gettime(clock_id, &mut ts),
            0,
            "clock_gettime({clock_id}) should succeed"
        );
        ts.tv_sec += millis / 1000;
        ts.tv_nsec += (millis % 1000) * 1_000_000;
        if ts.tv_nsec >= 1_000_000_000 {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1_000_000_000;
        } else if ts.tv_nsec < 0 {
            ts.tv_sec -= 1;
            ts.tv_nsec += 1_000_000_000;
        }
        ts
    }
}

unsafe extern "C" fn hold_mutex_briefly(arg: *mut c_void) -> *mut c_void {
    let ctx = unsafe { &*(arg as *const TimedMutexCtx) };
    unsafe {
        pthread_mutex_lock(ctx.mutex);
    }
    ctx.ready.store(1, Ordering::Release);
    // Held far longer than the waiter's 50ms deadline so the "timed out before
    // the unlock" window is wide even on a badly loaded machine. It was 200ms,
    // which left the waiter only 150ms of slack — the source of the flake.
    std::thread::sleep(std::time::Duration::from_millis(2_000));
    unsafe {
        pthread_mutex_unlock(ctx.mutex);
    }
    ctx.unlocked.store(1, Ordering::Release);
    ptr::null_mut()
}

#[test]
fn condvar_wait_signal_wakeup() {
    unsafe {
        let state = Box::new(SharedCondState {
            mutex: std::mem::zeroed(),
            cond: std::mem::zeroed(),
            ready: AtomicI32::new(0),
        });
        pthread_mutex_init(&state.mutex as *const _ as *mut _, ptr::null());
        pthread_cond_init(&state.cond as *const _ as *mut _, ptr::null());

        let state_ptr = &*state as *const SharedCondState as *mut c_void;
        let mut thr: libc::pthread_t = 0;
        pthread_create(&mut thr, ptr::null(), Some(condvar_waiter), state_ptr);

        std::thread::sleep(std::time::Duration::from_millis(30));

        pthread_mutex_lock(&state.mutex as *const _ as *mut _);
        state.ready.store(1, Ordering::Release);
        pthread_cond_signal(&state.cond as *const _ as *mut _);
        pthread_mutex_unlock(&state.mutex as *const _ as *mut _);

        pthread_join(thr, ptr::null_mut());

        pthread_cond_destroy(&state.cond as *const _ as *mut _);
        pthread_mutex_destroy(&state.mutex as *const _ as *mut _);
    }
}

#[test]
fn condvar_wait_errorcheck_without_lock_returns_eperm() {
    // bd-cie59: pthread_cond_wait/timedwait must verify the calling thread
    // owns the mutex before clearing the recursive/errorcheck bookkeeping.
    // Without this check, a non-owning caller would clobber the real owner.
    unsafe {
        let mut mutex_attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        assert_eq!(pthread_mutexattr_init(&mut mutex_attr), 0);
        assert_eq!(
            pthread_mutexattr_settype(&mut mutex_attr, libc::PTHREAD_MUTEX_ERRORCHECK),
            0,
        );

        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(pthread_mutex_init(&mut mutex, &mutex_attr), 0);
        pthread_mutexattr_destroy(&mut mutex_attr);

        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        assert_eq!(pthread_cond_init(&mut cond, ptr::null()), 0);

        // First thread acquires the mutex; we simulate the wrong-owner call
        // by locking on this thread, spawning another thread that calls
        // cond_wait without locking, and asserting EPERM.
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);

        struct WrongOwnerCtx {
            cond: *mut libc::pthread_cond_t,
            mutex: *mut libc::pthread_mutex_t,
            rc: AtomicI32,
        }
        unsafe impl Send for WrongOwnerCtx {}
        unsafe impl Sync for WrongOwnerCtx {}

        let ctx = Box::new(WrongOwnerCtx {
            cond: &mut cond,
            mutex: &mut mutex,
            rc: AtomicI32::new(0),
        });
        unsafe extern "C" fn wrong_owner_wait(arg: *mut c_void) -> *mut c_void {
            let ctx = unsafe { &*(arg as *const WrongOwnerCtx) };
            let rc = unsafe { pthread_cond_wait(ctx.cond, ctx.mutex) };
            ctx.rc.store(rc, Ordering::Release);
            ptr::null_mut()
        }

        let mut thr: libc::pthread_t = 0;
        let ctx_ptr = &*ctx as *const WrongOwnerCtx as *mut c_void;
        assert_eq!(
            pthread_create(&mut thr, ptr::null(), Some(wrong_owner_wait), ctx_ptr),
            0,
        );
        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
        assert_eq!(
            ctx.rc.load(Ordering::Acquire),
            libc::EPERM,
            "cond_wait on errorcheck mutex without ownership must return EPERM",
        );

        // Mutex must still be ours and unlockable.
        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        pthread_cond_destroy(&mut cond);
        pthread_mutex_destroy(&mut mutex);
    }
}

#[test]
fn condvar_native_attr_stays_on_native_path_for_lifecycle_and_waits() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut mutex_attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        assert_eq!(pthread_mutexattr_init(&mut mutex_attr), 0);
        let mut attr: libc::pthread_condattr_t = std::mem::zeroed();
        assert_eq!(pthread_condattr_init(&mut attr), 0);
        assert_eq!(
            pthread_condattr_setclock(&mut attr, libc::CLOCK_MONOTONIC),
            0
        );

        let state = Box::new(SharedCondState {
            mutex: std::mem::zeroed(),
            cond: std::mem::zeroed(),
            ready: AtomicI32::new(0),
        });
        assert_eq!(
            pthread_mutex_init(&state.mutex as *const _ as *mut _, &mutex_attr),
            0
        );
        assert_eq!(
            pthread_cond_init(&state.cond as *const _ as *mut _, &attr),
            0
        );
        assert_eq!(pthread_mutexattr_destroy(&mut mutex_attr), 0);
        assert_eq!(pthread_condattr_destroy(&mut attr), 0);

        let state_ptr = &*state as *const SharedCondState as *mut c_void;
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(&mut thr, ptr::null(), Some(condvar_waiter), state_ptr),
            0
        );

        std::thread::sleep(std::time::Duration::from_millis(30));

        assert_eq!(pthread_mutex_lock(&state.mutex as *const _ as *mut _), 0);
        state.ready.store(1, Ordering::Release);
        assert_eq!(pthread_cond_signal(&state.cond as *const _ as *mut _), 0);
        assert_eq!(pthread_mutex_unlock(&state.mutex as *const _ as *mut _), 0);

        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
        assert_eq!(pthread_cond_broadcast(&state.cond as *const _ as *mut _), 0);
        assert_eq!(pthread_cond_destroy(&state.cond as *const _ as *mut _), 0);
        assert_eq!(pthread_mutex_destroy(&state.mutex as *const _ as *mut _), 0);
    }
}

#[test]
fn native_condvar_wait_rejects_host_mutex_mismatch() {
    unsafe {
        let mut attr: libc::pthread_condattr_t = std::mem::zeroed();
        assert_eq!(pthread_condattr_init(&mut attr), 0);
        assert_eq!(
            pthread_condattr_setclock(&mut attr, libc::CLOCK_MONOTONIC),
            0
        );

        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(pthread_cond_init(&mut cond, &attr), 0);
        assert_eq!(pthread_condattr_destroy(&mut attr), 0);
        assert_eq!(libc::pthread_mutex_init(&mut mutex, ptr::null()), 0);
        assert_eq!(libc::pthread_mutex_lock(&mut mutex), 0);

        assert_eq!(pthread_cond_wait(&mut cond, &mut mutex), libc::EINVAL);

        assert_eq!(libc::pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(libc::pthread_mutex_destroy(&mut mutex), 0);
        assert_eq!(pthread_cond_destroy(&mut cond), 0);
    }
}

#[test]
fn cond_clockwait_realtime_deadline_on_monotonic_condvar_times_out_before_signal() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut mutex_attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        assert_eq!(pthread_mutexattr_init(&mut mutex_attr), 0);
        let mut cond_attr: libc::pthread_condattr_t = std::mem::zeroed();
        assert_eq!(pthread_condattr_init(&mut cond_attr), 0);
        assert_eq!(
            pthread_condattr_setclock(&mut cond_attr, libc::CLOCK_MONOTONIC),
            0
        );

        let state = Box::new(SharedCondState {
            mutex: std::mem::zeroed(),
            cond: std::mem::zeroed(),
            ready: AtomicI32::new(0),
        });
        assert_eq!(
            pthread_mutex_init(&state.mutex as *const _ as *mut _, &mutex_attr),
            0
        );
        assert_eq!(
            pthread_cond_init(&state.cond as *const _ as *mut _, &cond_attr),
            0
        );
        assert_eq!(pthread_mutexattr_destroy(&mut mutex_attr), 0);
        assert_eq!(pthread_condattr_destroy(&mut cond_attr), 0);

        let state_ptr = &*state as *const SharedCondState as *mut c_void;
        let mut signaler: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut signaler,
                ptr::null(),
                Some(delayed_condvar_signal),
                state_ptr
            ),
            0
        );

        assert_eq!(pthread_mutex_lock(&state.mutex as *const _ as *mut _), 0);
        let mut deadline: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut deadline);
        deadline.tv_nsec += 50_000_000;
        if deadline.tv_nsec >= 1_000_000_000 {
            deadline.tv_sec += 1;
            deadline.tv_nsec -= 1_000_000_000;
        }
        let rc = pthread_cond_clockwait(
            &state.cond as *const _ as *mut _,
            &state.mutex as *const _ as *mut _,
            libc::CLOCK_REALTIME,
            &deadline,
        );
        assert_eq!(
            rc,
            libc::ETIMEDOUT,
            "clockwait should honor the requested realtime deadline even on a monotonic condvar"
        );
        assert_eq!(pthread_mutex_unlock(&state.mutex as *const _ as *mut _), 0);

        assert_eq!(pthread_join(signaler, ptr::null_mut()), 0);
        assert_eq!(pthread_cond_destroy(&state.cond as *const _ as *mut _), 0);
        assert_eq!(pthread_mutex_destroy(&state.mutex as *const _ as *mut _), 0);
    }
}

#[test]
fn cond_clockwait_realtime_immediate_timeout_on_managed_condvar() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        assert_eq!(pthread_mutex_init(&mut mutex, ptr::null()), 0);
        assert_eq!(pthread_cond_init(&mut cond, ptr::null()), 0);
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);

        let deadline = absolute_deadline_after(libc::CLOCK_REALTIME, -1);
        assert_eq!(
            pthread_cond_clockwait(&mut cond, &mut mutex, libc::CLOCK_REALTIME, &deadline),
            libc::ETIMEDOUT
        );

        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_cond_destroy(&mut cond), 0);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
    }
}

#[test]
fn cond_clockwait_realtime_future_signal_returns_zero_on_managed_condvar() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let state = Box::new(SharedCondState {
            mutex: std::mem::zeroed(),
            cond: std::mem::zeroed(),
            ready: AtomicI32::new(0),
        });
        assert_eq!(
            pthread_mutex_init(&state.mutex as *const _ as *mut _, ptr::null()),
            0
        );
        assert_eq!(
            pthread_cond_init(&state.cond as *const _ as *mut _, ptr::null()),
            0
        );

        let state_ptr = &*state as *const SharedCondState as *mut c_void;
        let mut signaler: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut signaler,
                ptr::null(),
                Some(delayed_condvar_signal),
                state_ptr
            ),
            0
        );

        assert_eq!(pthread_mutex_lock(&state.mutex as *const _ as *mut _), 0);
        let deadline = absolute_deadline_after(libc::CLOCK_REALTIME, 500);
        assert_eq!(
            pthread_cond_clockwait(
                &state.cond as *const _ as *mut _,
                &state.mutex as *const _ as *mut _,
                libc::CLOCK_REALTIME,
                &deadline,
            ),
            0
        );
        assert_eq!(pthread_mutex_unlock(&state.mutex as *const _ as *mut _), 0);

        assert_eq!(pthread_join(signaler, ptr::null_mut()), 0);
        assert_eq!(pthread_cond_destroy(&state.cond as *const _ as *mut _), 0);
        assert_eq!(pthread_mutex_destroy(&state.mutex as *const _ as *mut _), 0);
    }
}

#[test]
fn cond_clockwait_monotonic_immediate_timeout_on_managed_condvar() {
    unsafe {
        let mut attr: libc::pthread_condattr_t = std::mem::zeroed();
        assert_eq!(pthread_condattr_init(&mut attr), 0);
        assert_eq!(
            pthread_condattr_setclock(&mut attr, libc::CLOCK_MONOTONIC),
            0
        );

        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        assert_eq!(pthread_mutex_init(&mut mutex, ptr::null()), 0);
        assert_eq!(pthread_cond_init(&mut cond, &attr), 0);
        assert_eq!(pthread_condattr_destroy(&mut attr), 0);
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);

        let deadline = absolute_deadline_after(libc::CLOCK_MONOTONIC, -1);
        assert_eq!(
            pthread_cond_clockwait(&mut cond, &mut mutex, libc::CLOCK_MONOTONIC, &deadline),
            libc::ETIMEDOUT
        );

        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_cond_destroy(&mut cond), 0);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
    }
}

#[test]
fn cond_clockwait_monotonic_future_signal_returns_zero_on_managed_condvar() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut cond_attr: libc::pthread_condattr_t = std::mem::zeroed();
        assert_eq!(pthread_condattr_init(&mut cond_attr), 0);
        assert_eq!(
            pthread_condattr_setclock(&mut cond_attr, libc::CLOCK_MONOTONIC),
            0
        );

        let state = Box::new(SharedCondState {
            mutex: std::mem::zeroed(),
            cond: std::mem::zeroed(),
            ready: AtomicI32::new(0),
        });
        assert_eq!(
            pthread_mutex_init(&state.mutex as *const _ as *mut _, ptr::null()),
            0
        );
        assert_eq!(
            pthread_cond_init(&state.cond as *const _ as *mut _, &cond_attr),
            0
        );
        assert_eq!(pthread_condattr_destroy(&mut cond_attr), 0);

        let state_ptr = &*state as *const SharedCondState as *mut c_void;
        let mut signaler: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut signaler,
                ptr::null(),
                Some(delayed_condvar_signal),
                state_ptr
            ),
            0
        );

        assert_eq!(pthread_mutex_lock(&state.mutex as *const _ as *mut _), 0);
        let deadline = absolute_deadline_after(libc::CLOCK_MONOTONIC, 500);
        assert_eq!(
            pthread_cond_clockwait(
                &state.cond as *const _ as *mut _,
                &state.mutex as *const _ as *mut _,
                libc::CLOCK_MONOTONIC,
                &deadline,
            ),
            0
        );
        assert_eq!(pthread_mutex_unlock(&state.mutex as *const _ as *mut _), 0);

        assert_eq!(pthread_join(signaler, ptr::null_mut()), 0);
        assert_eq!(pthread_cond_destroy(&state.cond as *const _ as *mut _), 0);
        assert_eq!(pthread_mutex_destroy(&state.mutex as *const _ as *mut _), 0);
    }
}

// ===========================================================================
// RWLock: init, rdlock, wrlock, unlock, tryrdlock, trywrlock, destroy
// ===========================================================================

#[test]
fn rwlock_init_destroy() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        assert_eq!(pthread_rwlock_init(&mut rwl, ptr::null()), 0);
        assert_eq!(pthread_rwlock_destroy(&mut rwl), 0);
    }
}

#[test]
fn rwlock_rdlock_unlock() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        pthread_rwlock_init(&mut rwl, ptr::null());
        assert_eq!(pthread_rwlock_rdlock(&mut rwl), 0);
        assert_eq!(pthread_rwlock_unlock(&mut rwl), 0);
        pthread_rwlock_destroy(&mut rwl);
    }
}

#[test]
fn rwlock_wrlock_unlock() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        pthread_rwlock_init(&mut rwl, ptr::null());
        assert_eq!(pthread_rwlock_wrlock(&mut rwl), 0);
        assert_eq!(pthread_rwlock_unlock(&mut rwl), 0);
        pthread_rwlock_destroy(&mut rwl);
    }
}

#[test]
fn rwlock_multiple_readers() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        pthread_rwlock_init(&mut rwl, ptr::null());
        assert_eq!(pthread_rwlock_rdlock(&mut rwl), 0);
        assert_eq!(pthread_rwlock_rdlock(&mut rwl), 0);
        assert_eq!(pthread_rwlock_unlock(&mut rwl), 0);
        assert_eq!(pthread_rwlock_unlock(&mut rwl), 0);
        pthread_rwlock_destroy(&mut rwl);
    }
}

#[test]
fn rwlock_tryrdlock_succeeds() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        pthread_rwlock_init(&mut rwl, ptr::null());
        assert_eq!(pthread_rwlock_tryrdlock(&mut rwl), 0);
        assert_eq!(pthread_rwlock_unlock(&mut rwl), 0);
        pthread_rwlock_destroy(&mut rwl);
    }
}

#[test]
fn rwlock_trywrlock_succeeds() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        pthread_rwlock_init(&mut rwl, ptr::null());
        assert_eq!(pthread_rwlock_trywrlock(&mut rwl), 0);
        assert_eq!(pthread_rwlock_unlock(&mut rwl), 0);
        pthread_rwlock_destroy(&mut rwl);
    }
}

#[test]
fn rwlock_trywrlock_fails_when_rdlocked() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        pthread_rwlock_init(&mut rwl, ptr::null());
        pthread_rwlock_rdlock(&mut rwl);
        let rc = pthread_rwlock_trywrlock(&mut rwl);
        assert_eq!(rc, libc::EBUSY, "trywrlock should fail when read-locked");
        pthread_rwlock_unlock(&mut rwl);
        pthread_rwlock_destroy(&mut rwl);
    }
}

// ===========================================================================
// RWLock attributes
// ===========================================================================

#[test]
fn rwlockattr_init_destroy() {
    unsafe {
        let mut attr: libc::pthread_rwlockattr_t = std::mem::zeroed();
        assert_eq!(pthread_rwlockattr_init(&mut attr), 0);
        assert_eq!(pthread_rwlockattr_destroy(&mut attr), 0);
    }
}

#[test]
fn rwlockattr_getpshared() {
    unsafe {
        let mut attr: libc::pthread_rwlockattr_t = std::mem::zeroed();
        pthread_rwlockattr_init(&mut attr);
        let mut pshared: c_int = -1;
        assert_eq!(pthread_rwlockattr_getpshared(&attr, &mut pshared), 0);
        assert_eq!(pshared, libc::PTHREAD_PROCESS_PRIVATE);
        pthread_rwlockattr_destroy(&mut attr);
    }
}

// ===========================================================================
// Thread attributes
// ===========================================================================

#[test]
fn attr_init_destroy() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(pthread_attr_init(&mut attr), 0);
        assert_eq!(pthread_attr_destroy(&mut attr), 0);
    }
}

#[test]
fn attr_setdetachstate_getdetachstate() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        assert_eq!(
            pthread_attr_setdetachstate(&mut attr, libc::PTHREAD_CREATE_DETACHED),
            0
        );
        let mut state: c_int = 0;
        assert_eq!(pthread_attr_getdetachstate(&attr, &mut state), 0);
        assert_eq!(state, libc::PTHREAD_CREATE_DETACHED);

        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn attr_setstacksize_getstacksize() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        let target_size: usize = 2 * 1024 * 1024; // 2 MiB
        assert_eq!(pthread_attr_setstacksize(&mut attr, target_size), 0);
        let mut actual: usize = 0;
        assert_eq!(pthread_attr_getstacksize(&attr, &mut actual), 0);
        assert_eq!(actual, target_size);

        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn attr_getstacksize_after_destroy_is_rejected() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(pthread_attr_init(&mut attr), 0);
        assert_eq!(pthread_attr_destroy(&mut attr), 0);

        let mut actual: usize = 0;
        assert_eq!(pthread_attr_getstacksize(&attr, &mut actual), libc::EINVAL);
    }
}

#[test]
fn attr_getguardsize() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        let mut guard_size: usize = 0;
        assert_eq!(pthread_attr_getguardsize(&attr, &mut guard_size), 0);
        assert!(guard_size > 0, "default guard size should be > 0");

        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn attr_setguardsize() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        let target: usize = 8192;
        assert_eq!(pthread_attr_setguardsize(&mut attr, target), 0);
        let mut actual: usize = 0;
        assert_eq!(pthread_attr_getguardsize(&attr, &mut actual), 0);
        assert_eq!(actual, target);

        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn attr_getschedpolicy() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        let mut policy: c_int = -1;
        assert_eq!(pthread_attr_getschedpolicy(&attr, &mut policy), 0);
        assert_eq!(policy, libc::SCHED_OTHER);

        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn attr_getscope() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        let mut scope: c_int = -1;
        assert_eq!(pthread_attr_getscope(&attr, &mut scope), 0);
        assert_eq!(scope, PTHREAD_SCOPE_SYSTEM);

        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn attr_getinheritsched() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        let mut inherit: c_int = -1;
        assert_eq!(pthread_attr_getinheritsched(&attr, &mut inherit), 0);
        assert!(
            inherit == libc::PTHREAD_INHERIT_SCHED || inherit == libc::PTHREAD_EXPLICIT_SCHED,
            "inheritsched must be valid enum"
        );

        pthread_attr_destroy(&mut attr);
    }
}

// ===========================================================================
// Thread-specific data (TSD / pthread_key_*)
// ===========================================================================

#[test]
fn key_create_delete() {
    unsafe {
        let mut key: libc::pthread_key_t = 0;
        assert_eq!(pthread_key_create(&mut key, None), 0);
        assert_eq!(pthread_key_delete(key), 0);
    }
}

#[test]
fn key_setspecific_getspecific() {
    unsafe {
        let mut key: libc::pthread_key_t = 0;
        pthread_key_create(&mut key, None);

        let val = 0xDEADu64 as *mut c_void;
        assert_eq!(pthread_setspecific(key, val), 0);
        let got = pthread_getspecific(key);
        assert_eq!(got as u64, 0xDEAD);

        pthread_key_delete(key);
    }
}

#[test]
fn key_default_is_null() {
    unsafe {
        let mut key: libc::pthread_key_t = 0;
        pthread_key_create(&mut key, None);
        let got = pthread_getspecific(key);
        assert!(got.is_null(), "newly created key should have null value");
        pthread_key_delete(key);
    }
}

// ===========================================================================
// pthread_once
// ===========================================================================

static ONCE_COUNTER: AtomicI32 = AtomicI32::new(0);

unsafe extern "C-unwind" fn once_init_fn() {
    ONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
}

#[test]
fn once_runs_exactly_once() {
    ONCE_COUNTER.store(0, Ordering::Relaxed);
    let mut once: libc::pthread_once_t = libc::PTHREAD_ONCE_INIT;
    unsafe {
        pthread_once(&mut once, Some(once_init_fn));
        pthread_once(&mut once, Some(once_init_fn));
        pthread_once(&mut once, Some(once_init_fn));
    }
    assert_eq!(
        ONCE_COUNTER.load(Ordering::Relaxed),
        1,
        "init_fn should run exactly once"
    );
}

// ===========================================================================
// Spinlock
// ===========================================================================

#[test]
fn spinlock_init_destroy() {
    unsafe {
        let mut lock: c_int = 0;
        assert_eq!(
            pthread_spin_init(&mut lock as *mut c_int as *mut c_void, 0),
            0
        );
        assert_eq!(
            pthread_spin_destroy(&mut lock as *mut c_int as *mut c_void),
            0
        );
    }
}

#[test]
fn spinlock_lock_unlock() {
    unsafe {
        let mut lock: c_int = 0;
        pthread_spin_init(&mut lock as *mut c_int as *mut c_void, 0);
        assert_eq!(pthread_spin_lock(&mut lock as *mut c_int as *mut c_void), 0);
        assert_eq!(
            pthread_spin_unlock(&mut lock as *mut c_int as *mut c_void),
            0
        );
        pthread_spin_destroy(&mut lock as *mut c_int as *mut c_void);
    }
}

#[test]
fn spinlock_trylock_succeeds_unlocked() {
    unsafe {
        let mut lock: c_int = 0;
        pthread_spin_init(&mut lock as *mut c_int as *mut c_void, 0);
        let rc = pthread_spin_trylock(&mut lock as *mut c_int as *mut c_void);
        assert_eq!(rc, 0);
        pthread_spin_unlock(&mut lock as *mut c_int as *mut c_void);
        pthread_spin_destroy(&mut lock as *mut c_int as *mut c_void);
    }
}

#[test]
fn spinlock_trylock_fails_locked() {
    unsafe {
        let mut lock: c_int = 0;
        pthread_spin_init(&mut lock as *mut c_int as *mut c_void, 0);
        pthread_spin_lock(&mut lock as *mut c_int as *mut c_void);
        let rc = pthread_spin_trylock(&mut lock as *mut c_int as *mut c_void);
        assert_eq!(rc, libc::EBUSY);
        pthread_spin_unlock(&mut lock as *mut c_int as *mut c_void);
        pthread_spin_destroy(&mut lock as *mut c_int as *mut c_void);
    }
}

// ===========================================================================
// Barrier
// ===========================================================================

#[test]
fn barrier_init_destroy() {
    unsafe {
        let mut barrier: libc::pthread_barrier_t = std::mem::zeroed();
        let rc = pthread_barrier_init(&mut barrier as *mut _ as *mut c_void, ptr::null_mut(), 1);
        assert_eq!(rc, 0);
        let rc = pthread_barrier_destroy(&mut barrier as *mut _ as *mut c_void);
        assert_eq!(rc, 0);
    }
}

#[test]
fn barrier_single_thread_wait() {
    unsafe {
        let mut barrier: libc::pthread_barrier_t = std::mem::zeroed();
        assert_eq!(
            pthread_barrier_init(&mut barrier as *mut _ as *mut c_void, ptr::null_mut(), 1),
            0
        );

        let rc = pthread_barrier_wait(&mut barrier as *mut _ as *mut c_void);
        assert_eq!(
            rc,
            libc::PTHREAD_BARRIER_SERIAL_THREAD,
            "single-thread barrier wait should return SERIAL_THREAD"
        );

        assert_eq!(
            pthread_barrier_destroy(&mut barrier as *mut _ as *mut c_void),
            0
        );
    }
}

mod barrier_generations {
    use super::*;
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    // A synchronization regression must fail within a bounded time even when
    // the broken implementation strands a waiter. Each child runs one test.
    fn isolated_child(name: &str) -> bool {
        if std::env::var("FL_BARRIER_CHILD").as_deref() == Ok(name) {
            return true;
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture", "--test-threads=1"])
            .env("FL_BARRIER_CHILD", name)
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "barrier child failed: {status}");
                return false;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                let _ = child.wait();
                panic!("barrier waits did not complete");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn new_barrier(shared: bool, count: u32) -> Box<libc::pthread_barrier_t> {
        // SAFETY: both opaque objects are valid writable storage; only the
        // barrier is shared, after initialization and until all users join.
        unsafe {
            let mut attr: libc::pthread_barrierattr_t = std::mem::zeroed();
            let mut barrier: Box<libc::pthread_barrier_t> = Box::new(std::mem::zeroed());
            assert_eq!(pthread_barrierattr_init(&mut attr), 0);
            assert_eq!(
                pthread_barrierattr_setpshared(
                    &mut attr,
                    if shared {
                        libc::PTHREAD_PROCESS_SHARED
                    } else {
                        libc::PTHREAD_PROCESS_PRIVATE
                    },
                ),
                0
            );
            assert_eq!(
                pthread_barrier_init(
                    (&mut *barrier as *mut libc::pthread_barrier_t).cast(),
                    (&attr as *const libc::pthread_barrierattr_t).cast(),
                    count,
                ),
                0
            );
            assert_eq!(pthread_barrierattr_destroy(&mut attr), 0);
            barrier
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    enum Progress {
        Paused(PthreadBarrierTestEvent),
        Returned(c_int),
    }

    fn paused_wait(
        address: usize,
        completing: bool,
    ) -> (JoinHandle<c_int>, Receiver<Progress>, Sender<()>) {
        let (progress_tx, progress_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let mut paused = false;
            // SAFETY: the test retains the barrier until this thread joins.
            // The observer controls scheduling only; it never changes state.
            let result = unsafe {
                pthread_barrier_wait_observed_for_tests(address as *mut c_void, |event| {
                    let pause_here = if completing {
                        matches!(event, PthreadBarrierTestEvent::Arrived { last: true, .. })
                    } else {
                        matches!(event, PthreadBarrierTestEvent::BeforeWait { .. })
                    };
                    if pause_here && !paused {
                        paused = true;
                        progress_tx.send(Progress::Paused(event)).unwrap();
                        resume_rx.recv().unwrap();
                    }
                })
            };
            progress_tx.send(Progress::Returned(result)).unwrap();
            result
        });
        (thread, progress_rx, resume_tx)
    }

    fn next_progress(receiver: &Receiver<Progress>) -> Progress {
        receiver
            .recv_timeout(Duration::from_secs(5))
            .expect("waiter did not reach its next scheduling observation")
    }

    #[test]
    fn destroy_waits_for_released_participants() {
        if !isolated_child("barrier_generations::destroy_waits_for_released_participants") {
            return;
        }
        for shared in [false, true] {
            for delay_serial in [false, true] {
                let mut barrier = new_barrier(shared, 2);
                let address = (&mut *barrier as *mut libc::pthread_barrier_t) as usize;
                let ordinary = paused_wait(address, false);
                assert!(matches!(
                    next_progress(&ordinary.1),
                    Progress::Paused(PthreadBarrierTestEvent::BeforeWait { .. })
                ));
                let serial = paused_wait(address, true);
                assert!(matches!(
                    next_progress(&serial.1),
                    Progress::Paused(PthreadBarrierTestEvent::Arrived { last: true, .. })
                ));
                let (released, delayed) = if delay_serial {
                    (ordinary, serial)
                } else {
                    (serial, ordinary)
                };
                released.2.send(()).unwrap();
                let first = released.0.join().unwrap();

                // One peer returned and the other was logically released, so
                // destroy is legal. Keep the allocation live even if a broken
                // implementation returns early, so the test can report it.
                let (started_tx, started_rx) = mpsc::channel();
                let (done_tx, done_rx) = mpsc::channel();
                let destroyer = std::thread::spawn(move || {
                    started_tx.send(()).unwrap();
                    let rc = unsafe { pthread_barrier_destroy(address as *mut c_void) };
                    done_tx.send(rc).unwrap();
                });
                started_rx.recv().unwrap();
                let early = done_rx.recv_timeout(Duration::from_millis(100));
                delayed.2.send(()).unwrap();
                let second = delayed.0.join().unwrap();
                destroyer.join().unwrap();
                assert!(matches!(early, Err(mpsc::RecvTimeoutError::Timeout)));
                assert_eq!(done_rx.recv().unwrap(), 0);
                let mut results = [first, second];
                results.sort();
                assert_eq!(results, [libc::PTHREAD_BARRIER_SERIAL_THREAD, 0]);

                // Reinitialize exactly the old storage after destroy returns.
                unsafe {
                    assert_eq!(
                        pthread_barrier_init(address as *mut c_void, ptr::null(), 1),
                        0
                    );
                    assert_eq!(
                        pthread_barrier_wait(address as *mut c_void),
                        libc::PTHREAD_BARRIER_SERIAL_THREAD
                    );
                    assert_eq!(pthread_barrier_destroy(address as *mut c_void), 0);
                }
            }
        }
    }

    #[test]
    fn delayed_notifier_cannot_release_later_cohorts() {
        if !isolated_child("barrier_generations::delayed_notifier_cannot_release_later_cohorts") {
            return;
        }
        for shared in [false, true] {
            for initial_phase in [0, u32::MAX] {
                let mut barrier = new_barrier(shared, 2);
                let address = (&mut *barrier as *mut libc::pthread_barrier_t) as usize;
                // SAFETY: no thread has received the initialized barrier yet.
                unsafe {
                    pthread_barrier_set_phase_for_tests(address as *mut c_void, initial_phase)
                };

                let (first, first_progress, first_resume) = paused_wait(address, false);
                assert_eq!(
                    next_progress(&first_progress),
                    Progress::Paused(PthreadBarrierTestEvent::BeforeWait {
                        phase: initial_phase,
                    })
                );
                let (delayed, delayed_progress, delayed_resume) = paused_wait(address, true);
                assert_eq!(
                    next_progress(&delayed_progress),
                    Progress::Paused(PthreadBarrierTestEvent::Arrived {
                        phase: initial_phase,
                        last: true,
                    })
                );

                // The first round is complete, but its final caller has not
                // published any separate wake state. A third caller belongs
                // to the next round and must take the waiting branch.
                let (second, second_progress, second_resume) = paused_wait(address, false);
                let before_delayed_wake = next_progress(&second_progress);
                // SAFETY: the second round has one arrival; this supplies its
                // final arrival while the first round's notifier stays paused.
                let second_serial = unsafe { pthread_barrier_wait(address as *mut c_void) };

                delayed_resume.send(()).unwrap();
                let first_serial = delayed.join().unwrap();
                // A delayed first-round notifier must not regress completion
                // and release a third-round caller before its partner arrives.
                let (third, third_progress, third_resume) = paused_wait(address, false);
                let after_delayed_wake = next_progress(&third_progress);
                // SAFETY: all users retain the initialized barrier.
                let third_serial = unsafe { pthread_barrier_wait(address as *mut c_void) };

                // Resume and join before making assertions, including on the
                // old algorithm where the later callers have already returned.
                first_resume.send(()).unwrap();
                let _ = second_resume.send(());
                let _ = third_resume.send(());
                let results = [
                    first.join().unwrap(),
                    second.join().unwrap(),
                    third.join().unwrap(),
                ];
                // SAFETY: every wait has returned and no other user exists.
                assert_eq!(
                    unsafe { pthread_barrier_destroy(address as *mut c_void) },
                    0
                );

                assert_eq!(results, [0; 3]);
                assert_eq!(
                    [first_serial, second_serial, third_serial],
                    [libc::PTHREAD_BARRIER_SERIAL_THREAD; 3]
                );
                assert_eq!(
                    before_delayed_wake,
                    Progress::Paused(PthreadBarrierTestEvent::BeforeWait {
                        phase: initial_phase.wrapping_add(1),
                    }),
                    "a later cohort escaped before its partner: shared={shared}, initial_phase={initial_phase}"
                );
                assert_eq!(
                    after_delayed_wake,
                    Progress::Paused(PthreadBarrierTestEvent::BeforeWait {
                        phase: initial_phase.wrapping_add(2),
                    }),
                    "an old notifier regressed completion: shared={shared}, initial_phase={initial_phase}"
                );
            }
        }
    }

    #[test]
    fn reuse_publishes_memory_with_one_serial_return_per_round() {
        if !isolated_child(
            "barrier_generations::reuse_publishes_memory_with_one_serial_return_per_round",
        ) {
            return;
        }
        const THREADS: usize = 4;
        const ROUNDS: usize = 256;
        for shared in [false, true] {
            let mut barrier = new_barrier(shared, THREADS as u32);
            let address = (&mut *barrier as *mut libc::pthread_barrier_t) as usize;
            let values = std::array::from_fn::<_, THREADS, _>(|_| AtomicUsize::new(0));
            let serials = std::array::from_fn::<_, { ROUNDS * 2 }, _>(|_| AtomicUsize::new(0));
            let failures = AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for index in 0..THREADS {
                    let (values, serials, failures) = (&values, &serials, &failures);
                    scope.spawn(move || {
                        for round in 1..=ROUNDS {
                            values[index].store(round, Ordering::Relaxed);
                            for half in 0..2 {
                                // SAFETY: the initialized barrier outlives the
                                // scope and all concurrent wait invocations.
                                let result =
                                    unsafe { pthread_barrier_wait(address as *mut c_void) };
                                if result == libc::PTHREAD_BARRIER_SERIAL_THREAD {
                                    serials[(round - 1) * 2 + half].fetch_add(1, Ordering::Relaxed);
                                } else if result != 0 {
                                    failures.fetch_add(1, Ordering::Relaxed);
                                }
                                if half == 0 {
                                    for value in values {
                                        if value.load(Ordering::Relaxed) != round {
                                            failures.fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                }
                            }
                        }
                    });
                }
            });
            // SAFETY: the scope joined every user before destruction.
            assert_eq!(
                unsafe { pthread_barrier_destroy(address as *mut c_void) },
                0
            );
            assert_eq!(failures.load(Ordering::Relaxed), 0);
            assert!(
                serials
                    .iter()
                    .all(|value| value.load(Ordering::Relaxed) == 1)
            );
        }
    }
}

// ===========================================================================
// Barrier attributes
// ===========================================================================

#[test]
fn barrierattr_init_destroy() {
    unsafe {
        let mut attr: libc::pthread_barrierattr_t = std::mem::zeroed();
        assert_eq!(pthread_barrierattr_init(&mut attr), 0);
        assert_eq!(pthread_barrierattr_destroy(&mut attr), 0);
    }
}

#[test]
fn barrierattr_getpshared() {
    unsafe {
        let mut attr: libc::pthread_barrierattr_t = std::mem::zeroed();
        pthread_barrierattr_init(&mut attr);
        let mut pshared: c_int = -1;
        assert_eq!(pthread_barrierattr_getpshared(&attr, &mut pshared), 0);
        assert_eq!(pshared, libc::PTHREAD_PROCESS_PRIVATE);
        pthread_barrierattr_destroy(&mut attr);
    }
}

// ===========================================================================
// Cancel state
// ===========================================================================

#[test]
fn setcancelstate_returns_old() {
    unsafe {
        let mut old: c_int = -1;
        let rc = pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &mut old);
        assert_eq!(rc, 0);
        assert!(
            old == PTHREAD_CANCEL_ENABLE || old == PTHREAD_CANCEL_DISABLE,
            "old cancel state must be valid"
        );
        pthread_setcancelstate(old, ptr::null_mut());
    }
}

#[test]
fn setcanceltype_returns_old() {
    unsafe {
        let mut old: c_int = -1;
        let rc = pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, &mut old);
        assert_eq!(rc, 0);
        assert!(
            old == PTHREAD_CANCEL_DEFERRED || old == PTHREAD_CANCEL_ASYNCHRONOUS,
            "old cancel type must be valid"
        );
        pthread_setcanceltype(old, ptr::null_mut());
    }
}

#[test]
fn testcancel_does_not_panic() {
    unsafe { pthread_testcancel() };
}

// ===========================================================================
// Thread naming (GNU extensions)
// ===========================================================================

#[test]
fn setname_getname_np() {
    unsafe {
        let self_id = pthread_self();
        let name = CString::new("test-thrd").unwrap();
        let rc = pthread_setname_np(self_id, name.as_ptr());
        assert_eq!(rc, 0, "pthread_setname_np should succeed");

        let mut buf = [0u8; 16];
        let rc = pthread_getname_np(self_id, buf.as_mut_ptr() as *mut _, buf.len());
        assert_eq!(rc, 0, "pthread_getname_np should succeed");
        let got = CStr::from_ptr(buf.as_ptr() as *const _);
        assert_eq!(got.to_bytes(), b"test-thrd");
    }
}

#[test]
fn setname_getname_np_live_thread() {
    unsafe {
        let ready = AtomicI32::new(0);
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(cancellable_thread),
                (&ready as *const AtomicI32).cast_mut().cast(),
            ),
            0
        );
        wait_until_running(&ready);

        let name = CString::new("peer").unwrap();
        assert_eq!(
            pthread_setname_np(thr, name.as_ptr()),
            0,
            "pthread_setname_np should succeed for a live thread"
        );

        let mut buf = [0u8; 16];
        assert_eq!(
            pthread_getname_np(thr, buf.as_mut_ptr() as *mut _, buf.len()),
            0,
            "pthread_getname_np should succeed for a live thread"
        );
        let got = CStr::from_ptr(buf.as_ptr() as *const _);
        assert_eq!(got.to_bytes(), b"peer");

        assert_eq!(pthread_cancel(thr), 0);
        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
    }
}

#[test]
fn setname_too_long_returns_erange() {
    unsafe {
        let self_id = pthread_self();
        let long_name = CString::new("this_name_is_way_too_long_for_pthread").unwrap();
        let rc = pthread_setname_np(self_id, long_name.as_ptr());
        assert_eq!(rc, libc::ERANGE, "name > 15 chars should return ERANGE");
    }
}

// ===========================================================================
// Concurrency (GNU legacy)
// ===========================================================================

#[test]
fn concurrency_set_succeeds() {
    unsafe {
        assert_eq!(
            pthread_setconcurrency(-1),
            libc::EINVAL,
            "negative concurrency level should be rejected"
        );
        let rc = pthread_setconcurrency(4);
        assert_eq!(rc, 0, "pthread_setconcurrency should return 0");
        let level = pthread_getconcurrency();
        assert_eq!(level, 4, "getconcurrency should return the last set value");
    }
}

// ===========================================================================
// pthread_yield (GNU)
// ===========================================================================

#[test]
fn yield_succeeds() {
    let rc = unsafe { pthread_yield() };
    assert_eq!(rc, 0, "pthread_yield should succeed");
}

// ===========================================================================
// pthread_kill
// ===========================================================================

#[test]
fn kill_sig_zero_to_self() {
    let self_id = unsafe { pthread_self() };
    let rc = unsafe { pthread_kill(self_id, 0) };
    assert_eq!(rc, 0, "pthread_kill(self, 0) should succeed");
}

#[test]
fn kill_sig_zero_to_live_thread() {
    unsafe {
        let ready = AtomicI32::new(0);
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(cancellable_thread),
                (&ready as *const AtomicI32).cast_mut().cast(),
            ),
            0
        );
        wait_until_running(&ready);

        assert_eq!(
            pthread_kill(thr, 0),
            0,
            "pthread_kill(thread, 0) should succeed for a live thread"
        );

        assert_eq!(pthread_cancel(thr), 0);
        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
    }
}

#[test]
fn kill_sig_zero_to_joined_thread_returns_esrch() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(noop_thread),
                    ptr::null_mut()
                ),
                0
            );
            assert_eq!(pthread_join(created, ptr::null_mut()), 0);
            thr = created;
        }
        assert_eq!(
            pthread_kill(thr, 0),
            libc::ESRCH,
            "joined thread handle should no longer be treated as a live TID"
        );
    }
}

struct SigqueueWaitCtx {
    ready: AtomicI32,
    wait_rc: AtomicI32,
    signal_code: AtomicI32,
    sender_pid: AtomicI32,
    sender_uid: AtomicU32,
    value_bits: AtomicUsize,
}

unsafe extern "C" fn sigqueue_waiting_thread(arg: *mut c_void) -> *mut c_void {
    let ctx = unsafe { &*(arg as *const SigqueueWaitCtx) };
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGUSR1);
    }
    let mask_rc = unsafe { pthread_sigmask(libc::SIG_BLOCK, &set, ptr::null_mut()) };
    if mask_rc != 0 {
        ctx.wait_rc.store(-mask_rc, Ordering::Release);
        return ptr::null_mut();
    }

    ctx.ready.store(1, Ordering::Release);

    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    let timeout = libc::timespec {
        tv_sec: 5,
        tv_nsec: 0,
    };
    let wait_rc = unsafe { libc::sigtimedwait(&set, &mut info, &timeout) };
    ctx.wait_rc.store(wait_rc, Ordering::Release);
    if wait_rc == libc::SIGUSR1 {
        ctx.signal_code.store(info.si_code, Ordering::Release);
        ctx.sender_pid
            .store(unsafe { info.si_pid() }, Ordering::Release);
        ctx.sender_uid
            .store(unsafe { info.si_uid() }, Ordering::Release);
        let value = unsafe { info.si_value() };
        ctx.value_bits
            .store(value.sival_ptr as usize, Ordering::Release);
    }
    ptr::null_mut()
}

#[test]
fn sigqueue_live_thread_preserves_queued_value() {
    unsafe {
        let ctx = SigqueueWaitCtx {
            ready: AtomicI32::new(0),
            wait_rc: AtomicI32::new(i32::MIN),
            signal_code: AtomicI32::new(0),
            sender_pid: AtomicI32::new(-1),
            sender_uid: AtomicU32::new(u32::MAX),
            value_bits: AtomicUsize::new(0),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(sigqueue_waiting_thread),
                (&ctx as *const SigqueueWaitCtx).cast_mut().cast()
            ),
            0
        );

        // 100ms of 1ms polls was not enough on a loaded box; the budget only
        // bounds runtime, the assertion below is unchanged. bd-d3tvn3.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while ctx.ready.load(Ordering::Acquire) != 1 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert_eq!(
            ctx.ready.load(Ordering::Acquire),
            1,
            "target thread should block SIGUSR1 before queueing"
        );

        let payload = 0x1234_5678_90ab_cdef_u64 as usize;
        let value = libc::sigval {
            sival_ptr: payload as *mut c_void,
        };
        let errno_ptr = frankenlibc_abi::errno_abi::__errno_location();
        let saved_errno = *errno_ptr;
        *errno_ptr = libc::E2BIG;
        let send_rc = pthread_sigqueue(thr, libc::SIGUSR1, value);
        let send_errno = *errno_ptr;
        *errno_ptr = saved_errno;
        assert_eq!(
            send_rc, 0,
            "pthread_sigqueue should succeed for a live thread"
        );
        assert_eq!(
            send_errno,
            libc::E2BIG,
            "pthread_sigqueue must preserve errno"
        );
        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
        assert_eq!(
            ctx.wait_rc.load(Ordering::Acquire),
            libc::SIGUSR1,
            "sigwaitinfo should return the queued signal"
        );
        assert_eq!(
            ctx.signal_code.load(Ordering::Acquire),
            libc::SI_QUEUE,
            "queued signal should preserve SI_QUEUE metadata"
        );
        assert_eq!(
            ctx.sender_pid.load(Ordering::Acquire),
            libc::getpid(),
            "queued signal must identify the sending process"
        );
        assert_eq!(
            ctx.sender_uid.load(Ordering::Acquire),
            libc::getuid(),
            "queued signal must identify the sender's real UID"
        );
        assert_eq!(
            ctx.value_bits.load(Ordering::Acquire),
            payload,
            "queued signal payload should round-trip through siginfo_t"
        );
    }
}

// ===========================================================================
// pthread_getaffinity_np / pthread_setaffinity_np
// ===========================================================================

#[test]
fn getaffinity_np() {
    unsafe {
        let self_id = pthread_self();
        let mut cpuset: libc::cpu_set_t = std::mem::zeroed();
        let rc =
            pthread_getaffinity_np(self_id, std::mem::size_of::<libc::cpu_set_t>(), &mut cpuset);
        assert_eq!(rc, 0, "pthread_getaffinity_np should succeed for self");
    }
}

/// Once `pthread_create` RETURNS, every tid-based entry point must be able to
/// resolve the new thread. fl's `pthread_create` deliberately waits for the
/// child to publish its kernel TID before returning, so this is its own stated
/// contract, not an extra demand.
///
/// Deliberately takes NO readiness handshake: the point is that the caller
/// should not need one. Before bd-4atx9e that wait was a 256-yield spin that
/// silently gave up, so on a loaded machine `pthread_create` returned with no
/// registry entry and these calls answered ESRCH for a running thread —
/// `left: 3, right: 0`. The loop is what makes it a probe rather than a
/// coincidence: a single creation almost always wins the race.
#[test]
fn created_thread_is_immediately_resolvable_by_tid_entry_points() {
    for i in 0..64 {
        unsafe {
            let ready = AtomicI32::new(0);
            let mut thr: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut thr,
                    ptr::null(),
                    Some(cancellable_thread),
                    (&ready as *const AtomicI32).cast_mut().cast(),
                ),
                0
            );

            let tid = pthread_gettid_np(thr);
            assert!(
                tid > 0,
                "iteration {i}: gettid_np returned {tid} for a thread pthread_create just \
                 reported as created"
            );

            let mut cpuset: libc::cpu_set_t = std::mem::zeroed();
            assert_eq!(
                pthread_getaffinity_np(thr, std::mem::size_of::<libc::cpu_set_t>(), &mut cpuset),
                0,
                "iteration {i}: getaffinity_np could not resolve a just-created thread"
            );

            let mut clock_id: libc::clockid_t = 0;
            assert_eq!(
                pthread_getcpuclockid(thr, &mut clock_id),
                0,
                "iteration {i}: getcpuclockid could not resolve a just-created thread"
            );

            assert_eq!(pthread_cancel(thr), 0);
            assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
        }
    }
}

#[test]
fn host_thread_registry_stale_prune_preserves_reused_handle_registration() {
    let reused_handle = usize::MAX as libc::pthread_t;
    assert_eq!(
        __test_host_thread_registry_replacement_survives_stale_prune(reused_handle, 101, 202,),
        Some(202)
    );
}

#[test]
fn getaffinity_np_live_thread() {
    unsafe {
        let ready = AtomicI32::new(0);
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(cancellable_thread),
                (&ready as *const AtomicI32).cast_mut().cast(),
            ),
            0
        );
        wait_until_running(&ready);

        let mut cpuset: libc::cpu_set_t = std::mem::zeroed();
        assert_eq!(
            pthread_getaffinity_np(thr, std::mem::size_of::<libc::cpu_set_t>(), &mut cpuset),
            0,
            "pthread_getaffinity_np should succeed for a live thread"
        );

        assert_eq!(pthread_cancel(thr), 0);
        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
    }
}

// ===========================================================================
// pthread_atfork
// ===========================================================================

unsafe extern "C" fn prepare_fn() {}
unsafe extern "C" fn parent_fn() {}
unsafe extern "C" fn child_fn() {}

/// Serialises the two arms that touch the process-global atfork registry.
///
/// `atfork_prepare_does_not_self_deadlock_on_reentrant_registration` clears
/// that registry and asserts its exact length twice; `atfork_register_succeeds`
/// appends to it. libtest runs them on different threads, so the counting arm
/// intermittently saw 2 or 3 where it required 1 — a test-isolation defect, not
/// an fl one. Same shape as the ut_id collision in conformance_diff_pututxline
/// (bd-hdb4c3): exact assertions over process-global state need a lock, not
/// luck. bd-d3tvn3.
static ATFORK_REGISTRY_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn atfork_registry_guard() -> std::sync::MutexGuard<'static, ()> {
    ATFORK_REGISTRY_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[test]
fn atfork_register_succeeds() {
    let _guard = atfork_registry_guard();
    let rc = unsafe { pthread_atfork(Some(prepare_fn), Some(parent_fn), Some(child_fn)) };
    assert_eq!(rc, 0, "pthread_atfork should succeed");
}

// Regression: bd-sq7ae. Before the snapshot-and-release fix, the atfork runner
// held ATFORK_HANDLERS across user-callback execution, so a callback that
// transitively called pthread_atfork re-locked a non-recursive Mutex on the
// same thread and deadlocked. With the fix, the runner clones the handler list
// under the lock, releases, then iterates — the re-entrant registration lands
// and is observable as a new entry in the registry.
extern "C" fn atfork_reentrant_prepare_nop() {}
extern "C" fn atfork_reentrant_prepare_registers_another() {
    unsafe {
        let _ = pthread_atfork(Some(atfork_reentrant_prepare_nop), None, None);
    }
}

#[test]
fn atfork_prepare_does_not_self_deadlock_on_reentrant_registration() {
    use frankenlibc_abi::pthread_abi::{
        __test_atfork_handlers_clear, __test_atfork_handlers_len, __test_run_atfork_prepare,
    };

    let _guard = atfork_registry_guard();
    __test_atfork_handlers_clear();
    let rc =
        unsafe { pthread_atfork(Some(atfork_reentrant_prepare_registers_another), None, None) };
    assert_eq!(rc, 0);
    assert_eq!(__test_atfork_handlers_len(), 1);

    // Would hang before bd-sq7ae.
    __test_run_atfork_prepare();

    assert_eq!(
        __test_atfork_handlers_len(),
        2,
        "re-entrant pthread_atfork from a prepare handler should append"
    );
    __test_atfork_handlers_clear();
}

mod atfork_dso_lifetime {
    use super::*;
    use frankenlibc_abi::glibc_internal_abi::__register_atfork;
    use frankenlibc_abi::unistd_abi::__cxa_finalize;

    static TRACE: std::sync::Mutex<Vec<u8>> = std::sync::Mutex::new(Vec::new());
    static OWNER_A: AtomicUsize = AtomicUsize::new(0);
    static OWNER_B: AtomicUsize = AtomicUsize::new(0);
    static REPLACED: AtomicI32 = AtomicI32::new(0);
    static REPLACEMENT_RESULT: AtomicI32 = AtomicI32::new(-1);
    static START_REGISTRAR: AtomicI32 = AtomicI32::new(0);
    static REGISTRAR_LOCKED: AtomicI32 = AtomicI32::new(0);
    static CHILD_REGISTRATION: AtomicI32 = AtomicI32::new(-1);
    static RETIRED_CHILD_CALLS: AtomicI32 = AtomicI32::new(0);
    static HOST_REGISTRAR_START: AtomicI32 = AtomicI32::new(0);
    static HOST_REGISTRAR_DONE: AtomicI32 = AtomicI32::new(0);

    fn owner_a() -> *mut c_void {
        (&raw const OWNER_A).cast_mut().cast()
    }
    fn owner_b() -> *mut c_void {
        (&raw const OWNER_B).cast_mut().cast()
    }
    fn record(value: u8) {
        TRACE.lock().unwrap().push(value);
    }
    unsafe extern "C" fn a_prepare() {
        record(1);
    }
    unsafe extern "C" fn a_parent() {
        record(2);
    }
    unsafe extern "C" fn a_child() {
        record(3);
    }
    unsafe extern "C" fn process_prepare() {
        record(4);
    }
    unsafe extern "C" fn process_parent() {
        record(5);
    }
    unsafe extern "C" fn process_child() {
        record(6);
    }
    unsafe extern "C" fn b_prepare() {
        record(7);
    }
    unsafe extern "C" fn b_parent() {
        record(8);
    }
    unsafe extern "C" fn b_child() {
        record(9);
    }

    unsafe fn register_a() -> c_int {
        unsafe {
            __register_atfork(
                a_prepare as *mut c_void,
                a_parent as *mut c_void,
                a_child as *mut c_void,
                owner_a(),
            )
        }
    }
    unsafe fn register_b() -> c_int {
        unsafe {
            __register_atfork(
                b_prepare as *mut c_void,
                b_parent as *mut c_void,
                b_child as *mut c_void,
                owner_b(),
            )
        }
    }
    unsafe extern "C" fn finalize_and_replace() {
        record(4);
        unsafe { __cxa_finalize(owner_a()) };
        if REPLACED.swap(1, Ordering::Relaxed) == 0 {
            REPLACEMENT_RESULT.store(unsafe { register_b() }, Ordering::Relaxed);
        }
    }
    unsafe extern "C" fn finalize_in_parent() {
        record(5);
        unsafe { __cxa_finalize(owner_a()) };
    }

    unsafe extern "C" fn wait_for_registrar() {
        START_REGISTRAR.store(1, Ordering::Release);
        while REGISTRAR_LOCKED.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
    }

    unsafe extern "C" fn finalize_in_child() {
        // Bound an inherited-lock failure without relying on the parent's
        // mutex release, which cannot unlock the child's private copy.
        unsafe { libc::alarm(3) };
        unsafe { __cxa_finalize(owner_a()) };
        CHILD_REGISTRATION.store(
            unsafe { pthread_atfork(None, None, None) },
            Ordering::Relaxed,
        );
    }

    unsafe extern "C" fn retired_child() {
        RETIRED_CHILD_CALLS.fetch_add(1, Ordering::Relaxed);
    }

    unsafe extern "C" fn host_fork_with_registry_reentry() -> libc::pid_t {
        // A host prepare callback can synchronize with an existing worker.
        // Freezing the registry around host fork would deadlock this entirely
        // allocation-free inline registration on another thread.
        HOST_REGISTRAR_START.store(1, Ordering::Release);
        while HOST_REGISTRAR_DONE.load(Ordering::Acquire) == 0 {
            std::thread::yield_now();
        }
        if HOST_REGISTRAR_DONE.load(Ordering::Relaxed) != 1 {
            return -1;
        }
        if unsafe { pthread_atfork(None, None, None) } != 0 {
            return -1;
        }
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            unsafe { libc::alarm(3) };
            // Host child callbacks execute before clone_for_fork returns.
            // The first access can come from a newly created child thread.
            let worker = std::thread::spawn(|| unsafe { pthread_atfork(None, None, None) });
            if !matches!(worker.join(), Ok(0)) {
                unsafe { libc::_exit(12) };
            }
        }
        pid
    }

    fn run(child: bool) -> Vec<u8> {
        TRACE.lock().unwrap().clear();
        __test_run_atfork_phases(child);
        TRACE.lock().unwrap().clone()
    }

    #[test]
    fn atfork_dso_finalize_preserves_live_process_order_and_slot_reuse() {
        let _guard = atfork_registry_guard();
        __test_atfork_handlers_clear();
        assert_eq!(unsafe { register_a() }, 0);
        assert_eq!(
            unsafe {
                pthread_atfork(
                    Some(process_prepare),
                    Some(process_parent),
                    Some(process_child),
                )
            },
            0
        );
        assert_eq!(unsafe { register_b() }, 0);
        assert_eq!(run(false), [7, 4, 1, 2, 5, 8]);
        assert_eq!(run(true), [7, 4, 1, 3, 6, 9]);

        unsafe { __cxa_finalize(owner_a()) };
        assert_eq!(run(false), [7, 4, 5, 8]);
        assert_eq!(run(true), [7, 4, 6, 9]);
        unsafe { __cxa_finalize(owner_a()) };
        assert_eq!(__test_atfork_handlers_len(), 2);

        // The reused first inline slot is the newest registration, not the
        // oldest. Registering the same DSO token again starts a new lifetime.
        assert_eq!(unsafe { register_a() }, 0);
        assert_eq!(run(false), [1, 7, 4, 5, 8, 2]);
        assert_eq!(run(true), [1, 7, 4, 6, 9, 3]);
        unsafe { __cxa_finalize(owner_b()) };
        assert_eq!(run(false), [1, 4, 5, 2]);
        __test_atfork_handlers_clear();
    }

    #[test]
    fn atfork_dso_finalize_invalidates_captured_inline_and_spill_callbacks() {
        let _guard = atfork_registry_guard();
        for child in [false, true] {
            __test_atfork_handlers_clear();
            REPLACED.store(0, Ordering::Relaxed);
            REPLACEMENT_RESULT.store(-1, Ordering::Relaxed);
            for _ in 0..40 {
                assert_eq!(unsafe { register_a() }, 0);
            }
            assert_eq!(
                unsafe {
                    pthread_atfork(
                        Some(finalize_and_replace),
                        Some(process_parent),
                        Some(process_child),
                    )
                },
                0
            );
            // The last prepare callback finalizes A after the runner has
            // captured all 40 callbacks, then reuses one of A's inline slots.
            // Neither the withdrawn callbacks nor the new one belongs here.
            assert_eq!(run(child), if child { vec![4, 6] } else { vec![4, 5] });
            assert_eq!(REPLACEMENT_RESULT.load(Ordering::Relaxed), 0);
            assert_eq!(__test_atfork_handlers_len(), 2);
            assert_eq!(
                run(child),
                if child {
                    vec![7, 4, 6, 9]
                } else {
                    vec![7, 4, 5, 8]
                }
            );
        }
        __test_atfork_handlers_clear();
    }

    #[test]
    fn atfork_dso_finalize_from_parent_suppresses_later_parent_callbacks() {
        let _guard = atfork_registry_guard();
        __test_atfork_handlers_clear();
        assert_eq!(
            unsafe {
                pthread_atfork(
                    Some(process_prepare),
                    Some(finalize_in_parent),
                    Some(process_child),
                )
            },
            0
        );
        assert_eq!(unsafe { register_a() }, 0);
        assert_eq!(run(false), [1, 4, 5]);
        assert_eq!(run(true), [4, 6]);
        __test_atfork_handlers_clear();
    }

    #[test]
    fn atfork_child_finalization_does_not_inherit_registrar_mutex() {
        const NAME: &str =
            "atfork_dso_lifetime::atfork_child_finalization_does_not_inherit_registrar_mutex";
        if std::env::var("FL_ATFORK_CHILD").as_deref() != Ok(NAME) {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .env("FL_ATFORK_CHILD", NAME)
                .spawn()
                .unwrap();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success(), "atfork child failed: {status}");
                    return;
                }
                if std::time::Instant::now() >= deadline {
                    child.kill().unwrap();
                    let _ = child.wait();
                    panic!("atfork registry inheritance deadlocked");
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }

        let _guard = atfork_registry_guard();
        __test_atfork_handlers_clear();
        assert_eq!(
            unsafe { pthread_atfork(Some(wait_for_registrar), None, Some(finalize_in_child)) },
            0
        );
        for _ in 0..40 {
            assert_eq!(
                unsafe {
                    __register_atfork(
                        ptr::null_mut(),
                        ptr::null_mut(),
                        retired_child as *mut c_void,
                        owner_a(),
                    )
                },
                0
            );
        }
        let registrar = std::thread::spawn(|| {
            while START_REGISTRAR.load(Ordering::Acquire) == 0 {
                std::thread::yield_now();
            }
            __test_with_atfork_unpublished_slot(|| {
                REGISTRAR_LOCKED.store(1, Ordering::Release);
                // Hold the mutation lock with an incomplete unpublished slot
                // after the prepare snapshot. The child must recover the
                // orphaned lock, ignore the partial write, and finalize A.
                std::thread::sleep(std::time::Duration::from_millis(750));
            });
        });
        let pid = unsafe { frankenlibc_abi::process_abi::fork() };
        if pid == 0 {
            let mut valid = CHILD_REGISTRATION.load(Ordering::Relaxed) == 0
                && RETIRED_CHILD_CALLS.load(Ordering::Relaxed) == 0
                && __test_atfork_handlers_len() == 2;
            // Fill the remaining inline slots and ten spill slots, including
            // the exact incomplete spill payload copied from the registrar.
            // Reuse must overwrite it without reading or dropping its bytes.
            for _ in 0..40 {
                valid &= unsafe { pthread_atfork(None, None, None) } == 0;
            }
            valid &= __test_atfork_handlers_len() == 42;
            unsafe { libc::_exit(if valid { 0 } else { 11 }) };
        }
        assert!(pid > 0, "fork failed");
        registrar.join().unwrap();
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(libc::WIFEXITED(status), "child hung or crashed: {status}");
        assert_eq!(libc::WEXITSTATUS(status), 0);
        assert_eq!(__test_atfork_handlers_len(), 41);
        __test_atfork_handlers_clear();

        let host_worker = std::thread::spawn(|| {
            while HOST_REGISTRAR_START.load(Ordering::Acquire) == 0 {
                std::thread::yield_now();
            }
            HOST_REGISTRAR_DONE.store(
                unsafe { pthread_atfork(None, None, None) } + 1,
                Ordering::Release,
            );
        });
        let pid = __test_clone_for_fork(host_fork_with_registry_reentry).unwrap();
        if pid == 0 {
            let result = unsafe { pthread_atfork(None, None, None) };
            unsafe { libc::_exit(if result == 0 { 0 } else { 13 }) };
        }
        host_worker.join().unwrap();
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(
            libc::WIFEXITED(status),
            "host callback child hung: {status}"
        );
        assert_eq!(libc::WEXITSTATUS(status), 0);
        __test_atfork_handlers_clear();
    }
}

// ===========================================================================
// __pthread_* internal aliases
// ===========================================================================

#[test]
fn internal_mutex_aliases() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(__pthread_mutex_init(&mut mutex, ptr::null()), 0);
        assert_eq!(__pthread_mutex_lock(&mut mutex), 0);
        assert_eq!(__pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(__pthread_mutex_destroy(&mut mutex), 0);
    }
}

#[test]
fn internal_mutex_trylock() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        __pthread_mutex_init(&mut mutex, ptr::null());
        assert_eq!(__pthread_mutex_trylock(&mut mutex), 0);
        __pthread_mutex_unlock(&mut mutex);
        __pthread_mutex_destroy(&mut mutex);
    }
}

#[test]
fn internal_rwlock_aliases() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        assert_eq!(__pthread_rwlock_init(&mut rwl, ptr::null()), 0);
        assert_eq!(__pthread_rwlock_rdlock(&mut rwl), 0);
        assert_eq!(__pthread_rwlock_unlock(&mut rwl), 0);
        assert_eq!(__pthread_rwlock_wrlock(&mut rwl), 0);
        assert_eq!(__pthread_rwlock_unlock(&mut rwl), 0);
        assert_eq!(__pthread_rwlock_destroy(&mut rwl), 0);
    }
}

#[test]
fn internal_rwlock_try() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        __pthread_rwlock_init(&mut rwl, ptr::null());
        assert_eq!(__pthread_rwlock_tryrdlock(&mut rwl), 0);
        __pthread_rwlock_unlock(&mut rwl);
        assert_eq!(__pthread_rwlock_trywrlock(&mut rwl), 0);
        __pthread_rwlock_unlock(&mut rwl);
        __pthread_rwlock_destroy(&mut rwl);
    }
}

static INTERNAL_ONCE_CTR: AtomicI32 = AtomicI32::new(0);

unsafe extern "C-unwind" fn internal_once_fn() {
    INTERNAL_ONCE_CTR.fetch_add(1, Ordering::Relaxed);
}

#[test]
fn internal_once_alias() {
    INTERNAL_ONCE_CTR.store(0, Ordering::Relaxed);
    let mut once: libc::pthread_once_t = libc::PTHREAD_ONCE_INIT;
    unsafe {
        __pthread_once(&mut once, Some(internal_once_fn));
        __pthread_once(&mut once, Some(internal_once_fn));
    }
    assert_eq!(INTERNAL_ONCE_CTR.load(Ordering::Relaxed), 1);
}

#[test]
fn internal_key_aliases() {
    unsafe {
        let mut key: libc::pthread_key_t = 0;
        assert_eq!(__pthread_key_create(&mut key, None), 0);
        let val = 0xCAFEu64 as *mut c_void;
        assert_eq!(__pthread_setspecific(key, val), 0);
        let got = __pthread_getspecific(key);
        assert_eq!(got as u64, 0xCAFE);
        pthread_key_delete(key);
    }
}

#[test]
fn internal_mutexattr_aliases() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        assert_eq!(__pthread_mutexattr_init(&mut attr), 0);
        assert_eq!(
            __pthread_mutexattr_settype(&mut attr, libc::PTHREAD_MUTEX_RECURSIVE),
            0
        );
        assert_eq!(__pthread_mutexattr_destroy(&mut attr), 0);
    }
}

// ===========================================================================
// pthread_cleanup_push/pop machinery
// ===========================================================================

/// Room for glibc's `__pthread_unwind_buf_t` (a jmp_buf plus four pointers).
#[repr(C, align(16))]
struct UnwindBuf([u8; 256]);

#[test]
fn cancel_register_unregister_balance() {
    // Register/unregister pairs (the C `pthread_cleanup_push`/`pop` expansion)
    // must leave the thread's cleanup chain as they found it.
    unsafe {
        let mut outer = UnwindBuf([0; 256]);
        let mut inner = UnwindBuf([0; 256]);
        __pthread_register_cancel(outer.0.as_mut_ptr() as *mut c_void);
        __pthread_register_cancel(inner.0.as_mut_ptr() as *mut c_void);
        __pthread_unregister_cancel(inner.0.as_mut_ptr() as *mut c_void);
        __pthread_unregister_cancel(outer.0.as_mut_ptr() as *mut c_void);
        let mut deferred = UnwindBuf([0; 256]);
        __pthread_register_cancel_defer(deferred.0.as_mut_ptr() as *mut c_void);
        __pthread_unregister_cancel_restore(deferred.0.as_mut_ptr() as *mut c_void);
    }
}

static CLEANUP_ROUTINE_RUNS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

unsafe extern "C-unwind" fn count_cleanup(arg: *mut c_void) {
    assert_eq!(arg as usize, 0x5eed);
    CLEANUP_ROUTINE_RUNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CleanupFrame {
    routine: Option<unsafe extern "C-unwind" fn(*mut c_void)>,
    arg: *mut c_void,
    do_it: c_int,
    cancel_type: c_int,
}

#[test]
fn cleanup_routine_runs_handler_only_when_do_it() {
    // glibc's `__pthread_cleanup_routine` (the -fexceptions cleanup frame):
    // `if (frame->__do_it) frame->__cancel_routine(frame->__cancel_arg)`.
    let before = CLEANUP_ROUTINE_RUNS.load(std::sync::atomic::Ordering::SeqCst);
    let mut skip = CleanupFrame {
        routine: Some(count_cleanup),
        arg: 0x5eed as *mut c_void,
        do_it: 0,
        cancel_type: 0,
    };
    let mut run = CleanupFrame { do_it: 1, ..skip };
    unsafe {
        __pthread_cleanup_routine((&mut skip as *mut CleanupFrame).cast());
        __pthread_cleanup_routine((&mut run as *mut CleanupFrame).cast());
        __pthread_cleanup_routine(std::ptr::null_mut());
    }
    assert_eq!(
        CLEANUP_ROUTINE_RUNS.load(std::sync::atomic::Ordering::SeqCst) - before,
        1
    );
}

// ===========================================================================
// __pthread_get_minstack
// ===========================================================================

#[test]
fn get_minstack_returns_nonzero() {
    unsafe {
        let attr: libc::pthread_attr_t = std::mem::zeroed();
        let min = __pthread_get_minstack(&attr);
        assert!(
            min > 0,
            "__pthread_get_minstack should return > 0, got {min}"
        );
    }
}

// ===========================================================================
// Mutex multi-threaded contention
// ===========================================================================

unsafe extern "C" fn increment_with_mutex(arg: *mut c_void) -> *mut c_void {
    unsafe {
        let (mutex_ptr, counter_ptr) =
            &*(arg as *const (*mut libc::pthread_mutex_t, *mut AtomicU32));
        for _ in 0..1000 {
            pthread_mutex_lock(*mutex_ptr);
            (**counter_ptr).fetch_add(1, Ordering::Relaxed);
            pthread_mutex_unlock(*mutex_ptr);
        }
        ptr::null_mut()
    }
}

#[test]
fn mutex_contended_increment() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        pthread_mutex_init(&mut mutex, ptr::null());

        let counter = AtomicU32::new(0);
        let ctx: (*mut libc::pthread_mutex_t, *mut AtomicU32) =
            (&mut mutex, &counter as *const AtomicU32 as *mut AtomicU32);
        let ctx_ptr = &ctx as *const _ as *mut c_void;

        let mut threads = [0 as libc::pthread_t; 4];
        for thr in threads.iter_mut() {
            pthread_create(thr, ptr::null(), Some(increment_with_mutex), ctx_ptr);
        }
        for thr in threads.iter() {
            pthread_join(*thr, ptr::null_mut());
        }

        assert_eq!(
            counter.load(Ordering::Relaxed),
            4000,
            "4 threads x 1000 increments = 4000"
        );
        pthread_mutex_destroy(&mut mutex);
    }
}

// ===========================================================================
// Thread attribute setters (schedparam, schedpolicy, inheritsched, scope)
// ===========================================================================

#[test]
fn attr_setschedparam_getschedparam() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        let mut param: libc::sched_param = std::mem::zeroed();
        param.sched_priority = 0; // SCHED_OTHER only supports priority 0
        assert_eq!(pthread_attr_setschedparam(&mut attr, &param), 0);

        let mut got: libc::sched_param = std::mem::zeroed();
        assert_eq!(pthread_attr_getschedparam(&attr, &mut got), 0);
        assert_eq!(got.sched_priority, 0);

        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn attr_setschedpolicy_roundtrip() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        assert_eq!(pthread_attr_setschedpolicy(&mut attr, libc::SCHED_OTHER), 0);
        let mut policy: c_int = -1;
        assert_eq!(pthread_attr_getschedpolicy(&attr, &mut policy), 0);
        assert_eq!(policy, libc::SCHED_OTHER);

        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn attr_setinheritsched_roundtrip() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        assert_eq!(
            pthread_attr_setinheritsched(&mut attr, PTHREAD_EXPLICIT_SCHED),
            0
        );
        let mut inherit: c_int = -1;
        assert_eq!(pthread_attr_getinheritsched(&attr, &mut inherit), 0);
        assert_eq!(inherit, PTHREAD_EXPLICIT_SCHED);

        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn attr_setscope_roundtrip() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        assert_eq!(pthread_attr_setscope(&mut attr, PTHREAD_SCOPE_SYSTEM), 0);
        let mut scope: c_int = -1;
        assert_eq!(pthread_attr_getscope(&attr, &mut scope), 0);
        assert_eq!(scope, PTHREAD_SCOPE_SYSTEM);

        pthread_attr_destroy(&mut attr);
    }
}

// ===========================================================================
// Stack attributes
// ===========================================================================

#[test]
fn attr_setstack_getstack() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        let stack_size: usize = 1024 * 1024; // 1 MiB
        let stack = libc::mmap(
            std::ptr::null_mut(),
            stack_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(stack, libc::MAP_FAILED);

        let rc = pthread_attr_setstack(&mut attr, stack, stack_size);
        assert_eq!(rc, 0);

        let mut got_addr: *mut c_void = ptr::null_mut();
        let mut got_size: usize = 0;
        assert_eq!(
            pthread_attr_getstack(&attr, &mut got_addr, &mut got_size),
            0
        );
        assert_eq!(got_addr, stack);
        assert_eq!(got_size, stack_size);

        pthread_attr_destroy(&mut attr);
        libc::munmap(stack, stack_size);
    }
}

#[test]
fn attr_setstackaddr_getstackaddr() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        let fake_addr = 0x1000usize as *mut c_void;
        #[allow(deprecated)]
        let rc = pthread_attr_setstackaddr(&mut attr, fake_addr);
        assert_eq!(rc, 0);

        let mut got: *mut c_void = ptr::null_mut();
        #[allow(deprecated)]
        let rc = pthread_attr_getstackaddr(&attr, &mut got);
        assert_eq!(rc, 0);
        assert_eq!(got, fake_addr);

        pthread_attr_destroy(&mut attr);
    }
}

// ===========================================================================
// Affinity attributes
// ===========================================================================

#[test]
fn attr_setaffinity_np_getaffinity_np() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        let cpu = first_allowed_cpu();
        let mut cpuset: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut cpuset);

        let rc =
            pthread_attr_setaffinity_np(&mut attr, std::mem::size_of::<libc::cpu_set_t>(), &cpuset);
        assert_eq!(rc, 0);

        let mut got: libc::cpu_set_t = std::mem::zeroed();
        let rc =
            pthread_attr_getaffinity_np(&attr, std::mem::size_of::<libc::cpu_set_t>(), &mut got);
        assert_eq!(rc, 0);
        assert!(libc::CPU_ISSET(cpu, &got), "selected CPU should be set");

        pthread_attr_destroy(&mut attr);
    }
}

// ===========================================================================
// Signal mask attributes
// ===========================================================================

#[test]
fn attr_sigmask_copies_reserved_storage_without_interpreting_it() {
    let mut input = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    let mut output = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    let reserved = frankenlibc_core::signal::GLIBC_RESERVED_SIGNAL_MASK;
    let public = 1u64 << (libc::SIGUSR1 - 1);
    // SAFETY: each set has space and alignment for all 16 Linux LP64 words.
    // Only inspect the tail after explicitly initializing it on the input.
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(pthread_attr_init(&mut attr), 0);
        for with_tail in [false, true] {
            output.as_mut_ptr().write_bytes(0x55, 1);
            assert_eq!(pthread_attr_getsigmask_np(&attr, output.as_mut_ptr()), -1);
            let empty = output.as_ptr().cast::<[u64; 16]>().read();
            assert_eq!(empty[0], 0);
            assert_eq!(empty[1..], [0x5555_5555_5555_5555; 15]);
            if with_tail {
                input.as_mut_ptr().write_bytes(0xa5, 1);
                output.as_mut_ptr().write_bytes(0, 1);
            }
            input.as_mut_ptr().cast::<u64>().write(public | reserved);
            assert_eq!(pthread_attr_setsigmask_np(&mut attr, input.as_ptr()), 0);
            assert_eq!(input.as_ptr().cast::<u64>().read(), public | reserved);
            input.as_mut_ptr().write_bytes(0, 1);
            assert_eq!(pthread_attr_getsigmask_np(&attr, output.as_mut_ptr()), 0);
            assert_eq!(output.as_ptr().cast::<u64>().read(), public);
            if with_tail {
                let words = output.as_ptr().cast::<[u64; 16]>().read();
                assert_eq!(words[1..], [0xa5a5_a5a5_a5a5_a5a5; 15]);
            }
            assert_eq!(pthread_attr_setsigmask_np(&mut attr, ptr::null()), 0);
        }
        assert_eq!(pthread_attr_destroy(&mut attr), 0);
    }
}

#[test]
fn attr_setsigmask_np_getsigmask_np() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);

        let mut sigmask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut sigmask);
        libc::sigaddset(&mut sigmask, libc::SIGUSR1);

        let rc = pthread_attr_setsigmask_np(&mut attr, &sigmask);
        assert_eq!(rc, 0);

        let mut got: libc::sigset_t = std::mem::zeroed();
        let rc = pthread_attr_getsigmask_np(&attr, &mut got);
        assert_eq!(rc, 0);
        assert_eq!(libc::sigismember(&got, libc::SIGUSR1), 1);

        pthread_attr_destroy(&mut attr);
    }
}

// ===========================================================================
// Mutex attribute setters: pshared, protocol, robust
// ===========================================================================

#[test]
fn mutexattr_setpshared_roundtrip() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);

        assert_eq!(
            pthread_mutexattr_setpshared(&mut attr, libc::PTHREAD_PROCESS_PRIVATE),
            0
        );
        let mut val: c_int = -1;
        assert_eq!(pthread_mutexattr_getpshared(&attr, &mut val), 0);
        assert_eq!(val, libc::PTHREAD_PROCESS_PRIVATE);

        pthread_mutexattr_destroy(&mut attr);
    }
}

#[test]
fn mutexattr_setprotocol_getprotocol() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);

        assert_eq!(
            pthread_mutexattr_setprotocol(&mut attr, libc::PTHREAD_PRIO_NONE),
            0
        );
        let mut val: c_int = -1;
        assert_eq!(pthread_mutexattr_getprotocol(&attr, &mut val), 0);
        assert_eq!(val, libc::PTHREAD_PRIO_NONE);

        pthread_mutexattr_destroy(&mut attr);
    }
}

#[test]
fn mutexattr_prioceiling_roundtrip_matches_host_libc() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        let mut host_attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        assert_eq!(pthread_mutexattr_init(&mut attr), 0);
        assert_eq!(libc::pthread_mutexattr_init(&mut host_attr), 0);

        let mut native: c_int = -1;
        let mut host: c_int = -1;
        assert_eq!(
            pthread_mutexattr_getprioceiling(
                (&attr as *const libc::pthread_mutexattr_t).cast(),
                &mut native
            ),
            host_pthread_mutexattr_getprioceiling(&host_attr, &mut host)
        );
        assert_eq!(native, host);

        assert_eq!(
            pthread_mutexattr_setprioceiling(
                (&mut attr as *mut libc::pthread_mutexattr_t).cast(),
                7
            ),
            host_pthread_mutexattr_setprioceiling(&mut host_attr, 7)
        );
        assert_eq!(
            pthread_mutexattr_getprioceiling(
                (&attr as *const libc::pthread_mutexattr_t).cast(),
                &mut native
            ),
            host_pthread_mutexattr_getprioceiling(&host_attr, &mut host)
        );
        assert_eq!(native, 7);
        assert_eq!(host, 7);

        assert_eq!(
            pthread_mutexattr_setprioceiling(
                (&mut attr as *mut libc::pthread_mutexattr_t).cast(),
                0
            ),
            libc::EINVAL
        );
        assert_eq!(
            pthread_mutexattr_setprioceiling(
                (&mut attr as *mut libc::pthread_mutexattr_t).cast(),
                100
            ),
            libc::EINVAL
        );
        native = -1;
        assert_eq!(
            pthread_mutexattr_getprioceiling(
                (&attr as *const libc::pthread_mutexattr_t).cast(),
                &mut native
            ),
            0
        );
        assert_eq!(native, 7);

        pthread_mutexattr_destroy(&mut attr);
        libc::pthread_mutexattr_destroy(&mut host_attr);
    }
}

#[test]
fn mutex_prioceiling_regular_mutex_matches_host_libc_error() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let mut host_mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(pthread_mutex_init(&mut mutex, std::ptr::null()), 0);
        assert_eq!(
            libc::pthread_mutex_init(&mut host_mutex, std::ptr::null()),
            0
        );

        let mut native: c_int = -1;
        let mut host: c_int = -1;
        assert_eq!(
            pthread_mutex_getprioceiling(
                (&mutex as *const libc::pthread_mutex_t).cast(),
                &mut native
            ),
            host_pthread_mutex_getprioceiling(&host_mutex, &mut host)
        );
        assert_eq!(native, host);

        let mut native_old: c_int = -1;
        let mut host_old: c_int = -1;
        assert_eq!(
            pthread_mutex_setprioceiling(
                (&mut mutex as *mut libc::pthread_mutex_t).cast(),
                7,
                &mut native_old,
            ),
            host_pthread_mutex_setprioceiling(&mut host_mutex, 7, &mut host_old)
        );
        assert_eq!(native_old, host_old);

        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
        assert_eq!(libc::pthread_mutex_destroy(&mut host_mutex), 0);
    }
}

#[test]
fn mutex_prioceiling_prio_protect_mutex_matches_host_libc() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        let mut host_attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        assert_eq!(pthread_mutexattr_init(&mut attr), 0);
        assert_eq!(libc::pthread_mutexattr_init(&mut host_attr), 0);
        assert_eq!(
            pthread_mutexattr_setprotocol(&mut attr, libc::PTHREAD_PRIO_PROTECT),
            0
        );
        assert_eq!(
            libc::pthread_mutexattr_setprotocol(&mut host_attr, libc::PTHREAD_PRIO_PROTECT),
            0
        );
        assert_eq!(
            pthread_mutexattr_setprioceiling(
                (&mut attr as *mut libc::pthread_mutexattr_t).cast(),
                10
            ),
            0
        );
        assert_eq!(host_pthread_mutexattr_setprioceiling(&mut host_attr, 10), 0);

        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let mut host_mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(pthread_mutex_init(&mut mutex, &attr), 0);
        assert_eq!(libc::pthread_mutex_init(&mut host_mutex, &host_attr), 0);

        let get = |m: &libc::pthread_mutex_t| {
            let mut ceiling: c_int = -1;
            let rc = pthread_mutex_getprioceiling(
                (m as *const libc::pthread_mutex_t).cast(),
                &mut ceiling,
            );
            (rc, ceiling)
        };
        let host_get = |m: &libc::pthread_mutex_t| {
            let mut ceiling: c_int = -1;
            let rc = host_pthread_mutex_getprioceiling(m, &mut ceiling);
            (rc, ceiling)
        };
        assert_eq!(get(&mutex), (0, 10));
        assert_eq!(get(&mutex), host_get(&host_mutex));

        // Replace the ceiling, then reject out-of-range ones (unchanged after).
        for ceiling in [20, 0, 100, -1] {
            let mut old: c_int = -1;
            let mut host_old: c_int = -1;
            let rc = pthread_mutex_setprioceiling(
                (&mut mutex as *mut libc::pthread_mutex_t).cast(),
                ceiling,
                &mut old,
            );
            let host_rc =
                host_pthread_mutex_setprioceiling(&mut host_mutex, ceiling, &mut host_old);
            assert_eq!((rc, old), (host_rc, host_old), "setprioceiling({ceiling})");
            assert_eq!(
                get(&mutex),
                host_get(&host_mutex),
                "after setprioceiling({ceiling})"
            );
        }
        assert_eq!(get(&mutex), (0, 20));

        // Locking a PTHREAD_PRIO_PROTECT mutex from a SCHED_OTHER thread cannot
        // raise the thread's priority to the ceiling and returns EINVAL in
        // glibc across lock, trylock, timedlock and clocklock.
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts), 0);
        ts.tv_sec += 1;
        let host_lock_rc = std::thread::spawn(move || {
            let mut h_attr: libc::pthread_mutexattr_t = std::mem::zeroed();
            assert_eq!(libc::pthread_mutexattr_init(&mut h_attr), 0);
            assert_eq!(
                libc::pthread_mutexattr_setprotocol(&mut h_attr, libc::PTHREAD_PRIO_PROTECT),
                0
            );
            let mut h_m: libc::pthread_mutex_t = std::mem::zeroed();
            assert_eq!(libc::pthread_mutex_init(&mut h_m, &h_attr), 0);
            let rc = libc::pthread_mutex_lock(&mut h_m);
            libc::pthread_mutex_destroy(&mut h_m);
            libc::pthread_mutexattr_destroy(&mut h_attr);
            rc
        })
        .join()
        .expect("host thread");
        assert_eq!(host_lock_rc, libc::EINVAL);
        assert_eq!(pthread_mutex_lock(&mut mutex), host_lock_rc);
        assert_eq!(pthread_mutex_trylock(&mut mutex), host_lock_rc);
        assert_eq!(pthread_mutex_timedlock(&mut mutex, &ts), host_lock_rc);
        assert_eq!(
            pthread_mutex_clocklock(&mut mutex, libc::CLOCK_REALTIME, &ts),
            host_lock_rc
        );

        // PTHREAD_PRIO_PROTECT + PTHREAD_MUTEX_ROBUST is rejected with ENOTSUP
        // by pthread_mutex_init in glibc.
        assert_eq!(
            pthread_mutexattr_setrobust(&mut attr, libc::PTHREAD_MUTEX_ROBUST),
            0
        );
        assert_eq!(
            libc::pthread_mutexattr_setrobust(&mut host_attr, libc::PTHREAD_MUTEX_ROBUST),
            0
        );
        let mut rob_pp: libc::pthread_mutex_t = std::mem::zeroed();
        let mut host_rob_pp: libc::pthread_mutex_t = std::mem::zeroed();
        let fl_init_rc = pthread_mutex_init(&mut rob_pp, &attr);
        let host_init_rc = libc::pthread_mutex_init(&mut host_rob_pp, &host_attr);
        assert_eq!(fl_init_rc, libc::ENOTSUP);
        assert_eq!(fl_init_rc, host_init_rc);

        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
        libc::pthread_mutex_destroy(&mut host_mutex);
        pthread_mutexattr_destroy(&mut attr);
        libc::pthread_mutexattr_destroy(&mut host_attr);
    }
}

#[test]
fn mutexattr_setrobust_roundtrip() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);

        assert_eq!(
            pthread_mutexattr_setrobust(&mut attr, libc::PTHREAD_MUTEX_STALLED),
            0
        );
        let mut val: c_int = -1;
        assert_eq!(pthread_mutexattr_getrobust(&attr, &mut val), 0);
        assert_eq!(val, libc::PTHREAD_MUTEX_STALLED);

        pthread_mutexattr_destroy(&mut attr);
    }
}

#[test]
fn mutexattr_protocol_pshared_and_robust_roundtrip_independent() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);

        assert_eq!(
            pthread_mutexattr_setprotocol(&mut attr, libc::PTHREAD_PRIO_INHERIT),
            0
        );
        assert_eq!(
            pthread_mutexattr_setpshared(&mut attr, libc::PTHREAD_PROCESS_SHARED),
            0
        );
        assert_eq!(
            pthread_mutexattr_setrobust(&mut attr, libc::PTHREAD_MUTEX_ROBUST),
            0
        );

        let mut kind: c_int = -1;
        let mut protocol: c_int = -1;
        let mut pshared: c_int = -1;
        let mut robust: c_int = -1;
        assert_eq!(pthread_mutexattr_gettype(&attr, &mut kind), 0);
        assert_eq!(pthread_mutexattr_getprotocol(&attr, &mut protocol), 0);
        assert_eq!(pthread_mutexattr_getpshared(&attr, &mut pshared), 0);
        assert_eq!(pthread_mutexattr_getrobust(&attr, &mut robust), 0);
        assert_eq!(kind, libc::PTHREAD_MUTEX_DEFAULT);
        assert_eq!(protocol, libc::PTHREAD_PRIO_INHERIT);
        assert_eq!(pshared, libc::PTHREAD_PROCESS_SHARED);
        assert_eq!(robust, libc::PTHREAD_MUTEX_ROBUST);

        pthread_mutexattr_destroy(&mut attr);
    }
}

#[test]
fn mutexattr_gettype_after_destroy_is_rejected() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);
        assert_eq!(pthread_mutexattr_destroy(&mut attr), 0);

        let mut kind: c_int = -1;
        assert_eq!(pthread_mutexattr_gettype(&attr, &mut kind), libc::EINVAL);
    }
}

#[test]
fn mutexattr_unknown_word_is_rejected() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        *(std::ptr::addr_of_mut!(attr).cast::<c_int>()) = 0x1234_5678;

        let mut kind: c_int = -1;
        let mut protocol: c_int = -1;
        let mut pshared: c_int = -1;
        let mut robust: c_int = -1;

        assert_eq!(pthread_mutexattr_destroy(&mut attr), libc::EINVAL);
        assert_eq!(
            pthread_mutexattr_settype(&mut attr, libc::PTHREAD_MUTEX_RECURSIVE),
            libc::EINVAL
        );
        assert_eq!(pthread_mutexattr_gettype(&attr, &mut kind), libc::EINVAL);
        assert_eq!(
            pthread_mutexattr_setprotocol(&mut attr, libc::PTHREAD_PRIO_NONE),
            libc::EINVAL
        );
        assert_eq!(
            pthread_mutexattr_getprotocol(&attr, &mut protocol),
            libc::EINVAL
        );
        assert_eq!(
            pthread_mutexattr_setpshared(&mut attr, libc::PTHREAD_PROCESS_PRIVATE),
            libc::EINVAL
        );
        assert_eq!(
            pthread_mutexattr_getpshared(&attr, &mut pshared),
            libc::EINVAL
        );
        assert_eq!(
            pthread_mutexattr_setrobust(&mut attr, libc::PTHREAD_MUTEX_STALLED),
            libc::EINVAL
        );
        assert_eq!(
            pthread_mutexattr_getrobust(&attr, &mut robust),
            libc::EINVAL
        );
    }
}

#[test]
fn mutex_init_rejects_destroyed_attr() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(pthread_mutexattr_init(&mut attr), 0);
        assert_eq!(pthread_mutexattr_destroy(&mut attr), 0);
        assert_eq!(pthread_mutex_init(&mut mutex, &attr), libc::EINVAL);
    }
}

// ===========================================================================
// Condattr setpshared
// ===========================================================================

#[test]
fn condattr_setpshared_roundtrip() {
    unsafe {
        let mut attr: libc::pthread_condattr_t = std::mem::zeroed();
        pthread_condattr_init(&mut attr);

        assert_eq!(
            pthread_condattr_setpshared(&mut attr, libc::PTHREAD_PROCESS_PRIVATE),
            0
        );
        let mut val: c_int = -1;
        assert_eq!(pthread_condattr_getpshared(&attr, &mut val), 0);
        assert_eq!(val, libc::PTHREAD_PROCESS_PRIVATE);

        pthread_condattr_destroy(&mut attr);
    }
}

#[test]
fn condattr_clock_and_pshared_roundtrip_independent() {
    unsafe {
        let mut attr: libc::pthread_condattr_t = std::mem::zeroed();
        pthread_condattr_init(&mut attr);

        assert_eq!(
            pthread_condattr_setclock(&mut attr, libc::CLOCK_MONOTONIC),
            0
        );
        assert_eq!(
            pthread_condattr_setpshared(&mut attr, libc::PTHREAD_PROCESS_SHARED),
            0
        );

        let mut clock_id: libc::clockid_t = 0;
        let mut pshared: c_int = -1;
        assert_eq!(pthread_condattr_getclock(&attr, &mut clock_id), 0);
        assert_eq!(pthread_condattr_getpshared(&attr, &mut pshared), 0);
        assert_eq!(clock_id, libc::CLOCK_MONOTONIC);
        assert_eq!(pshared, libc::PTHREAD_PROCESS_SHARED);

        pthread_condattr_destroy(&mut attr);
    }
}

#[test]
fn condattr_getclock_after_destroy_matches_host_libc() {
    unsafe {
        let mut native_attr: libc::pthread_condattr_t = std::mem::zeroed();
        let mut host_attr: libc::pthread_condattr_t = std::mem::zeroed();
        assert_eq!(pthread_condattr_init(&mut native_attr), 0);
        assert_eq!(libc::pthread_condattr_init(&mut host_attr), 0);
        assert_eq!(pthread_condattr_destroy(&mut native_attr), 0);
        assert_eq!(libc::pthread_condattr_destroy(&mut host_attr), 0);

        let mut native_clock: libc::clockid_t = -1;
        let mut host_clock: libc::clockid_t = -1;
        assert_eq!(
            pthread_condattr_getclock(&native_attr, &mut native_clock),
            libc::pthread_condattr_getclock(&host_attr, &mut host_clock)
        );
        assert_eq!(native_clock, host_clock);
    }
}

#[test]
fn condattr_setclock_after_destroy_matches_host_libc() {
    unsafe {
        let mut native_attr: libc::pthread_condattr_t = std::mem::zeroed();
        let mut host_attr: libc::pthread_condattr_t = std::mem::zeroed();
        assert_eq!(pthread_condattr_init(&mut native_attr), 0);
        assert_eq!(libc::pthread_condattr_init(&mut host_attr), 0);
        assert_eq!(pthread_condattr_destroy(&mut native_attr), 0);
        assert_eq!(libc::pthread_condattr_destroy(&mut host_attr), 0);

        assert_eq!(
            pthread_condattr_setclock(&mut native_attr, libc::CLOCK_MONOTONIC),
            libc::pthread_condattr_setclock(&mut host_attr, libc::CLOCK_MONOTONIC)
        );

        let mut native_clock: libc::clockid_t = -1;
        let mut host_clock: libc::clockid_t = -1;
        assert_eq!(
            pthread_condattr_getclock(&native_attr, &mut native_clock),
            0
        );
        assert_eq!(
            libc::pthread_condattr_getclock(&host_attr, &mut host_clock),
            0
        );
        assert_eq!(native_clock, host_clock);
    }
}

#[test]
fn condattr_unknown_word_is_rejected() {
    unsafe {
        let mut attr: libc::pthread_condattr_t = std::mem::zeroed();
        *(std::ptr::addr_of_mut!(attr).cast::<c_int>()) = 0x1357_9bdf;

        let mut clock_id: libc::clockid_t = 0;
        assert_eq!(
            pthread_condattr_getclock(&attr, &mut clock_id),
            libc::EINVAL
        );
    }
}

#[test]
fn cond_init_after_destroyed_attr_matches_host_libc() {
    unsafe {
        let mut native_attr: libc::pthread_condattr_t = std::mem::zeroed();
        let mut host_attr: libc::pthread_condattr_t = std::mem::zeroed();
        let mut native_cond: libc::pthread_cond_t = std::mem::zeroed();
        let mut host_cond: libc::pthread_cond_t = std::mem::zeroed();
        assert_eq!(pthread_condattr_init(&mut native_attr), 0);
        assert_eq!(libc::pthread_condattr_init(&mut host_attr), 0);
        assert_eq!(pthread_condattr_destroy(&mut native_attr), 0);
        assert_eq!(libc::pthread_condattr_destroy(&mut host_attr), 0);

        let native_rc = pthread_cond_init(&mut native_cond, &native_attr);
        let host_rc = libc::pthread_cond_init(&mut host_cond, &host_attr);
        assert_eq!(native_rc, host_rc);

        if native_rc == 0 {
            assert_eq!(pthread_cond_destroy(&mut native_cond), 0);
            assert_eq!(libc::pthread_cond_destroy(&mut host_cond), 0);
        }
    }
}

// ===========================================================================
// RWLockattr setpshared
// ===========================================================================

#[test]
fn rwlockattr_setpshared_roundtrip() {
    unsafe {
        let mut attr: libc::pthread_rwlockattr_t = std::mem::zeroed();
        pthread_rwlockattr_init(&mut attr);

        assert_eq!(
            pthread_rwlockattr_setpshared(&mut attr, libc::PTHREAD_PROCESS_PRIVATE),
            0
        );
        let mut val: c_int = -1;
        assert_eq!(pthread_rwlockattr_getpshared(&attr, &mut val), 0);
        assert_eq!(val, libc::PTHREAD_PROCESS_PRIVATE);

        pthread_rwlockattr_destroy(&mut attr);
    }
}

#[test]
fn rwlockattr_getpshared_after_destroy_is_rejected() {
    unsafe {
        let mut attr: libc::pthread_rwlockattr_t = std::mem::zeroed();
        assert_eq!(pthread_rwlockattr_init(&mut attr), 0);
        assert_eq!(pthread_rwlockattr_destroy(&mut attr), 0);

        let mut val: c_int = -1;
        assert_eq!(pthread_rwlockattr_getpshared(&attr, &mut val), libc::EINVAL);
    }
}

// ===========================================================================
// Barrierattr setpshared
// ===========================================================================

#[test]
fn barrierattr_setpshared_roundtrip() {
    unsafe {
        let mut attr: libc::pthread_barrierattr_t = std::mem::zeroed();
        pthread_barrierattr_init(&mut attr);

        assert_eq!(
            pthread_barrierattr_setpshared(&mut attr, libc::PTHREAD_PROCESS_PRIVATE),
            0
        );
        let mut val: c_int = -1;
        assert_eq!(pthread_barrierattr_getpshared(&attr, &mut val), 0);
        assert_eq!(val, libc::PTHREAD_PROCESS_PRIVATE);

        pthread_barrierattr_destroy(&mut attr);
    }
}

#[test]
fn barrierattr_getpshared_after_destroy_is_rejected() {
    unsafe {
        let mut attr: libc::pthread_barrierattr_t = std::mem::zeroed();
        assert_eq!(pthread_barrierattr_init(&mut attr), 0);
        assert_eq!(pthread_barrierattr_destroy(&mut attr), 0);

        let mut val: c_int = -1;
        assert_eq!(
            pthread_barrierattr_getpshared(&attr, &mut val),
            libc::EINVAL
        );
    }
}

#[test]
fn barrier_init_rejects_destroyed_attr() {
    unsafe {
        let mut attr: libc::pthread_barrierattr_t = std::mem::zeroed();
        let mut barrier: libc::pthread_barrier_t = std::mem::zeroed();
        assert_eq!(pthread_barrierattr_init(&mut attr), 0);
        assert_eq!(pthread_barrierattr_destroy(&mut attr), 0);
        assert_eq!(
            pthread_barrier_init(
                &mut barrier as *mut _ as *mut c_void,
                &attr as *const _ as *mut _,
                1
            ),
            libc::EINVAL
        );
    }
}

#[test]
fn barrier_init_accepts_process_shared_attr() {
    // glibc accepts PTHREAD_PROCESS_SHARED barriers (bd-rc0923-epic-eeuy4f.15).
    unsafe {
        let mut attr: libc::pthread_barrierattr_t = std::mem::zeroed();
        let mut barrier: libc::pthread_barrier_t = std::mem::zeroed();
        assert_eq!(pthread_barrierattr_init(&mut attr), 0);
        assert_eq!(
            pthread_barrierattr_setpshared(&mut attr, libc::PTHREAD_PROCESS_SHARED),
            0
        );
        assert_eq!(
            pthread_barrier_init(
                &mut barrier as *mut _ as *mut c_void,
                &attr as *const _ as *mut _,
                1
            ),
            0
        );
        assert_eq!(
            pthread_barrier_destroy(&mut barrier as *mut _ as *mut c_void),
            0
        );
        assert_eq!(pthread_barrierattr_destroy(&mut attr), 0);
    }
}

// ===========================================================================
// pthread_mutex_timedlock
// ===========================================================================

#[test]
fn mutex_timedlock_succeeds_when_unlocked() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        pthread_mutex_init(&mut mutex, ptr::null());

        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1; // 1 second from now

        let rc = pthread_mutex_timedlock(&mut mutex, &ts);
        assert_eq!(rc, 0, "timedlock on unlocked mutex should succeed");
        pthread_mutex_unlock(&mut mutex);
        pthread_mutex_destroy(&mut mutex);
    }
}

#[test]
fn mutex_timedlock_times_out() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);
        // Use ERRORCHECK to prevent recursive locking
        pthread_mutexattr_settype(&mut attr, libc::PTHREAD_MUTEX_ERRORCHECK);
        pthread_mutex_init(&mut mutex, &attr);
        pthread_mutexattr_destroy(&mut attr);

        pthread_mutex_lock(&mut mutex);

        // Try timedlock with a time already in the past
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let rc = pthread_mutex_timedlock(&mut mutex, &ts);
        assert_eq!(
            rc,
            libc::EDEADLK,
            "errorcheck timedlock by the owning thread should return EDEADLK"
        );

        pthread_mutex_unlock(&mut mutex);
        pthread_mutex_destroy(&mut mutex);
    }
}

#[test]
fn mutex_timedlock_rejects_invalid_abstime_nanoseconds() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(pthread_mutex_init(&mut mutex, ptr::null()), 0);

        let ts = libc::timespec {
            tv_sec: 1,
            tv_nsec: 1_000_000_000,
        };
        // An available mutex does not use the deadline. Only the second,
        // contended call rejects its malformed nanoseconds.
        assert_eq!(pthread_mutex_timedlock(&mut mutex, &ts), 0);
        assert_eq!(pthread_mutex_timedlock(&mut mutex, &ts), libc::EINVAL);

        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
    }
}

#[test]
fn mutex_timedlock_rejects_host_errorcheck_mutex() {
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        assert_eq!(libc::pthread_mutexattr_init(&mut attr), 0);
        assert_eq!(
            libc::pthread_mutexattr_settype(&mut attr, libc::PTHREAD_MUTEX_ERRORCHECK),
            0
        );

        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(libc::pthread_mutex_init(&mut mutex, &attr), 0);
        assert_eq!(libc::pthread_mutexattr_destroy(&mut attr), 0);
        assert_eq!(libc::pthread_mutex_lock(&mut mutex), 0);

        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(
            pthread_mutex_timedlock(&mut mutex, &ts),
            libc::EINVAL,
            "host-managed mutexes are rejected by the native-only ABI path"
        );

        assert_eq!(libc::pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(libc::pthread_mutex_destroy(&mut mutex), 0);
    }
}

#[test]
fn cond_timedwait_rejects_host_cond_and_host_mutex_pair() {
    unsafe {
        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(libc::pthread_cond_init(&mut cond, ptr::null()), 0);
        assert_eq!(libc::pthread_mutex_init(&mut mutex, ptr::null()), 0);
        assert_eq!(libc::pthread_mutex_lock(&mut mutex), 0);

        let deadline = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        assert_eq!(
            pthread_cond_timedwait(&mut cond, &mut mutex, &deadline),
            libc::EINVAL,
            "host-owned condvar/mutex pairs are rejected by the native-only ABI path"
        );

        assert_eq!(libc::pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(libc::pthread_mutex_destroy(&mut mutex), 0);
        assert_eq!(libc::pthread_cond_destroy(&mut cond), 0);
    }
}

#[test]
fn mutex_timedlock_future_deadline_times_out_before_unlock() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        assert_eq!(pthread_mutexattr_init(&mut attr), 0);
        assert_eq!(pthread_mutex_init(&mut mutex, &attr), 0);
        assert_eq!(pthread_mutexattr_destroy(&mut attr), 0);

        let mut ctx = TimedMutexCtx {
            mutex: &mut mutex,
            ready: AtomicI32::new(0),
            unlocked: AtomicI32::new(0),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(hold_mutex_briefly),
                (&mut ctx as *mut TimedMutexCtx).cast::<c_void>(),
            ),
            0
        );

        while ctx.ready.load(Ordering::Acquire) == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        let start = std::time::Instant::now();
        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_nsec += 50_000_000;
        if ts.tv_nsec >= 1_000_000_000 {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1_000_000_000;
        }

        assert_eq!(pthread_mutex_timedlock(&mut mutex, &ts), libc::ETIMEDOUT);
        // The contract is CAUSAL, not chronometric: the call must give up
        // while the mutex is still held. Asserting `elapsed < 150ms` instead
        // made a loaded scheduler look like a libc defect — it was the single
        // wall-clock upper bound left in this file. bd-d3tvn3.
        assert_eq!(
            ctx.unlocked.load(Ordering::Acquire),
            0,
            "timedlock returned ETIMEDOUT only after the holder released; it waited for the \
             unlock instead of the deadline"
        );
        // Lower bound stays exact and is load-safe (contention can only make
        // this longer): it must actually have waited for the deadline rather
        // than failing straight away.
        assert!(
            start.elapsed() >= std::time::Duration::from_millis(45),
            "timedlock returned after {:?}, before its own 50ms deadline",
            start.elapsed()
        );

        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
    }
}

#[test]
fn mutex_clocklock_rejects_invalid_clockid() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(pthread_mutex_init(&mut mutex, ptr::null()), 0);

        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1;

        assert_eq!(
            pthread_mutex_clocklock(&mut mutex, -1, &ts),
            libc::EINVAL,
            "invalid clock ids should be rejected instead of being converted into bogus deadlines"
        );

        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
    }
}

#[test]
fn mutex_timedlock_recursive_relocks_for_owner() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);
        pthread_mutexattr_settype(&mut attr, libc::PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(&mut mutex, &attr);
        pthread_mutexattr_destroy(&mut attr);

        assert_eq!(pthread_mutex_lock(&mut mutex), 0);

        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1;

        assert_eq!(
            pthread_mutex_timedlock(&mut mutex, &ts),
            0,
            "recursive timedlock by the owning thread should succeed"
        );

        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
    }
}

// ===========================================================================
// pthread_rwlock_timedrdlock / timedwrlock
// ===========================================================================

#[test]
fn rwlock_timedrdlock_succeeds() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        pthread_rwlock_init(&mut rwl, ptr::null());

        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1;

        let rc = pthread_rwlock_timedrdlock(&mut rwl, &ts);
        assert_eq!(rc, 0);
        pthread_rwlock_unlock(&mut rwl);
        pthread_rwlock_destroy(&mut rwl);
    }
}

#[test]
fn rwlock_timedwrlock_succeeds() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        pthread_rwlock_init(&mut rwl, ptr::null());

        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1;

        let rc = pthread_rwlock_timedwrlock(&mut rwl, &ts);
        assert_eq!(rc, 0);
        pthread_rwlock_unlock(&mut rwl);
        pthread_rwlock_destroy(&mut rwl);
    }
}

#[test]
fn rwlock_clockrdlock_rejects_invalid_clockid() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        assert_eq!(pthread_rwlock_init(&mut rwl, ptr::null()), 0);

        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1;

        assert_eq!(pthread_rwlock_clockrdlock(&mut rwl, -1, &ts), libc::EINVAL);
        assert_eq!(pthread_rwlock_destroy(&mut rwl), 0);
    }
}

#[test]
fn rwlock_clockwrlock_rejects_invalid_clockid() {
    unsafe {
        let mut rwl: libc::pthread_rwlock_t = std::mem::zeroed();
        assert_eq!(pthread_rwlock_init(&mut rwl, ptr::null()), 0);

        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1;

        assert_eq!(pthread_rwlock_clockwrlock(&mut rwl, -1, &ts), libc::EINVAL);
        assert_eq!(pthread_rwlock_destroy(&mut rwl), 0);
    }
}

// ===========================================================================
// pthread_cond_timedwait (immediate timeout)
// ===========================================================================

#[test]
fn cond_timedwait_times_out() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        pthread_mutex_init(&mut mutex, ptr::null());
        pthread_cond_init(&mut cond, ptr::null());

        pthread_mutex_lock(&mut mutex);

        // Use a time in the past to trigger immediate timeout
        let ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let rc = pthread_cond_timedwait(&mut cond, &mut mutex, &ts);
        assert_eq!(
            rc,
            libc::ETIMEDOUT,
            "timedwait with past time should return ETIMEDOUT"
        );

        pthread_mutex_unlock(&mut mutex);
        pthread_cond_destroy(&mut cond);
        pthread_mutex_destroy(&mut mutex);
    }
}

#[test]
fn cond_timedwait_rejects_invalid_abstime_nanoseconds() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        assert_eq!(pthread_mutex_init(&mut mutex, ptr::null()), 0);
        assert_eq!(pthread_cond_init(&mut cond, ptr::null()), 0);
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);

        let ts = libc::timespec {
            tv_sec: 1,
            tv_nsec: 1_000_000_000,
        };
        assert_eq!(
            pthread_cond_timedwait(&mut cond, &mut mutex, &ts),
            libc::EINVAL
        );

        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_cond_destroy(&mut cond), 0);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
    }
}

#[test]
fn cond_timedwait_rejects_null_cond_before_host_fallback() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(pthread_mutex_init(&mut mutex, ptr::null()), 0);
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);

        let ts = libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        assert_eq!(
            pthread_cond_timedwait(ptr::null_mut(), &mut mutex, &ts),
            libc::EINVAL
        );

        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
    }
}

#[test]
fn cond_clockwait_rejects_invalid_clockid() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let mut cond: libc::pthread_cond_t = std::mem::zeroed();
        assert_eq!(pthread_mutex_init(&mut mutex, ptr::null()), 0);
        assert_eq!(pthread_cond_init(&mut cond, ptr::null()), 0);
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);

        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1;

        assert_eq!(
            pthread_cond_clockwait(&mut cond, &mut mutex, -1, &ts),
            libc::EINVAL
        );

        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_cond_destroy(&mut cond), 0);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
    }
}

// ===========================================================================
// pthread_getattr_np
// ===========================================================================

#[test]
fn getattr_np_returns_valid_info() {
    unsafe {
        let self_id = pthread_self();
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        let rc = pthread_getattr_np(self_id, &mut attr);
        assert_eq!(rc, 0, "pthread_getattr_np(self) should succeed");
        let mut stack_size: usize = 0;
        pthread_attr_getstacksize(&attr, &mut stack_size);
        assert!(stack_size > 0, "stack size should be > 0");
        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn getattr_np_preserves_managed_thread_stacksize() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(pthread_attr_init(&mut attr), 0);
        assert_eq!(pthread_attr_setstacksize(&mut attr, 4 * 1024 * 1024), 0);

        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                &attr,
                Some(getattr_self_stacksize),
                ptr::null_mut()
            ),
            0
        );

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_join(thr, &mut retval), 0);
        assert_eq!(retval as usize, 4 * 1024 * 1024);
        assert_eq!(pthread_attr_destroy(&mut attr), 0);
    }
}

#[test]
fn getattr_np_rejects_joined_thread_handle() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(noop_thread),
                    ptr::null_mut()
                ),
                0
            );
            assert_eq!(pthread_join(created, ptr::null_mut()), 0);
            thr = created;
        }

        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(
            pthread_getattr_np(thr, &mut attr),
            libc::ESRCH,
            "joined thread handle should no longer resolve"
        );
    }
}

#[test]
fn getattr_np_returns_valid_info_for_live_detached_managed_thread_after_restoring_host_mode() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(sleepy_thread),
                    ptr::null_mut()
                ),
                0
            );
            thr = created;
        }

        assert_eq!(pthread_detach(thr), 0);

        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(pthread_getattr_np(thr, &mut attr), 0);

        let mut detach_state = 0;
        assert_eq!(pthread_attr_getdetachstate(&attr, &mut detach_state), 0);
        assert_eq!(detach_state, libc::PTHREAD_CREATE_DETACHED);

        let mut stack_size = 0usize;
        assert_eq!(pthread_attr_getstacksize(&attr, &mut stack_size), 0);
        assert!(stack_size >= 2 * 1024 * 1024);

        assert_eq!(pthread_attr_destroy(&mut attr), 0);
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

// ---------------------------------------------------------------------------
// pthread_getattr_np — /proc/self/maps fallback (bd-zh1y.1.1)
// ---------------------------------------------------------------------------

#[test]
fn getattr_np_main_thread_native_via_proc_maps() {
    // The main test thread is NOT created by pthread_create, so there is no
    // ThreadHandle in the registry. With FORCE_NATIVE_THREADING the host
    // delegation path is skipped. The implementation must fall back to
    // /proc/self/task/<tid>/maps parsing to discover the stack boundaries.
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let self_id = pthread_self();
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        let rc = pthread_getattr_np(self_id, &mut attr);
        assert_eq!(
            rc, 0,
            "pthread_getattr_np should succeed for main thread via /proc maps"
        );

        let mut stack_size: usize = 0;
        assert_eq!(pthread_attr_getstacksize(&attr, &mut stack_size), 0);
        // The main thread typically has an 8 MiB stack (Linux default).
        // At minimum it must be larger than PTHREAD_STACK_MIN (16384).
        assert!(
            stack_size >= 16384,
            "main thread stack_size ({stack_size}) should be >= PTHREAD_STACK_MIN"
        );

        let mut stack_addr: *mut c_void = ptr::null_mut();
        let mut stack_addr_size: usize = 0;
        assert_eq!(
            pthread_attr_getstack(&attr, &mut stack_addr, &mut stack_addr_size),
            0
        );
        assert!(
            !stack_addr.is_null(),
            "stack_addr should be non-null for main thread"
        );
        assert!(
            stack_addr_size >= 16384,
            "stack from getstack ({stack_addr_size}) should be >= PTHREAD_STACK_MIN"
        );

        let mut detach_state: c_int = -1;
        assert_eq!(pthread_attr_getdetachstate(&attr, &mut detach_state), 0);
        assert_eq!(
            detach_state,
            libc::PTHREAD_CREATE_JOINABLE,
            "main thread should report JOINABLE"
        );

        assert_eq!(pthread_attr_destroy(&mut attr), 0);
    }
}

#[test]
fn getattr_np_spawned_thread_native_via_proc_maps() {
    // A thread spawned via std::thread (not our pthread_create) should also
    // work via the /proc maps fallback when forced native.
    let result = std::thread::spawn(|| unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let self_id = pthread_self();
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        let rc = pthread_getattr_np(self_id, &mut attr);
        assert_eq!(
            rc, 0,
            "pthread_getattr_np should succeed for std::thread via /proc maps"
        );

        let mut stack_size: usize = 0;
        assert_eq!(pthread_attr_getstacksize(&attr, &mut stack_size), 0);
        assert!(
            stack_size >= 16384,
            "spawned thread stack_size ({stack_size}) should be >= PTHREAD_STACK_MIN"
        );
        assert_eq!(pthread_attr_destroy(&mut attr), 0);
        stack_size
    })
    .join()
    .expect("thread should not panic");
    assert!(result >= 16384);
}

// ===========================================================================
// pthread_gettid_np
// ===========================================================================

#[test]
fn gettid_np_returns_tid() {
    unsafe {
        let self_id = pthread_self();
        let tid = pthread_gettid_np(self_id);
        assert!(
            tid > 0,
            "gettid_np(self) should return a positive tid, got {tid}"
        );
    }
}

#[test]
fn gettid_np_returns_tid_for_live_thread() {
    unsafe {
        let ready = AtomicI32::new(0);
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(cancellable_thread),
                (&ready as *const AtomicI32).cast_mut().cast(),
            ),
            0
        );
        wait_until_running(&ready);

        let tid = pthread_gettid_np(thr);
        assert!(
            tid > 0,
            "gettid_np(thread) should return a positive tid for a live thread, got {tid}"
        );
        assert_eq!(pthread_cancel(thr), 0);
        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
    }
}

#[test]
fn gettid_np_joined_thread_returns_negative_one() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(noop_thread),
                    ptr::null_mut()
                ),
                0
            );
            assert_eq!(pthread_join(created, ptr::null_mut()), 0);
            thr = created;
        }
        assert_eq!(
            pthread_gettid_np(thr),
            -1,
            "joined thread handle should not decode to a stale positive TID"
        );
    }
}

#[test]
fn gettid_np_returns_tid_for_live_detached_managed_thread_after_restoring_host_mode() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(sleepy_thread),
                    ptr::null_mut()
                ),
                0
            );
            thr = created;
        }

        assert_eq!(pthread_detach(thr), 0);
        let tid = pthread_gettid_np(thr);
        assert!(
            tid > 0,
            "detached live managed thread should still expose a positive tid"
        );
        assert_eq!(pthread_kill(thr, 0), 0);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let mut rc = pthread_kill(thr, 0);
        while rc == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
            rc = pthread_kill(thr, 0);
        }
        assert_eq!(rc, libc::ESRCH);
    }
}

// ===========================================================================
// pthread_tryjoin_np
// ===========================================================================

#[test]
fn tryjoin_np_on_finished_thread() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut thr: libc::pthread_t = 0;
        let rc = pthread_create(&mut thr, ptr::null(), Some(noop_thread), ptr::null_mut());
        assert_eq!(rc, 0);

        let mut retval: *mut c_void = ptr::null_mut();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            match pthread_tryjoin_np(thr, &mut retval) {
                0 => break,
                rc if rc == libc::EBUSY && std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                rc => unreachable!(
                    // ubs:ignore — loop should exit via success or timeout
                    "pthread_tryjoin_np should eventually succeed, got {rc}"
                ),
            }
        }
    }
}

#[test]
fn tryjoin_np_finished_before_kernel_exit_is_busy() {
    use std::time::{Duration, Instant};

    const CHILD: &str = "FRANKENLIBC_TRYJOIN_EXIT_CHILD";
    const NAME: &str = "tryjoin_np_finished_before_kernel_exit_is_busy";
    if std::env::var(CHILD).as_deref() != Ok(NAME) {
        for mode in ["strict", "hardened"] {
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env(CHILD, NAME)
                .env("FRANKENLIBC_MODE", mode)
                .env_remove("LD_PRELOAD")
                .spawn()
                .unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success(), "{NAME}/{mode}: {status}");
                    break;
                }
                if Instant::now() >= deadline {
                    child.kill().unwrap();
                    child.wait().unwrap();
                    panic!("{NAME}/{mode}: tryjoin blocked before kernel exit");
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        return;
    }

    struct Probe {
        tid: AtomicI32,
        release: AtomicI32,
    }
    unsafe extern "C" fn finish_after_identity_check(raw: *mut c_void) -> *mut c_void {
        // SAFETY: the creator retains this context until successful reaping.
        let probe = unsafe { &*raw.cast::<Probe>() };
        probe
            .tid
            .store(frankenlibc_core::syscall::sys_gettid(), Ordering::Release);
        while probe.release.load(Ordering::Acquire) == 0 {
            std::hint::spin_loop();
        }
        0x57usize as *mut c_void
    }

    let _guard = ThreadingForceNativeGuard {
        previous: pthread_threading_swap_force_native_for_tests(),
    };
    // A failed assertion may leave the worker running until this isolated
    // child exits. Retain its heap context on every failure path; reclaim it
    // only after the successful join proves the worker has stopped using it.
    let probe = Box::into_raw(Box::new(Probe {
        tid: AtomicI32::new(0),
        release: AtomicI32::new(0),
    }));
    let mut thread = 0;
    assert_eq!(
        unsafe {
            pthread_create(
                &mut thread,
                ptr::null(),
                Some(finish_after_identity_check),
                probe.cast(),
            )
        },
        0,
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let tid = loop {
        let tid = unsafe { (*probe).tid.load(Ordering::Acquire) };
        if tid > 0 {
            break tid;
        }
        assert!(
            Instant::now() < deadline,
            "native worker did not publish its TID"
        );
        std::thread::yield_now();
    };
    // The live worker cannot exit yet. The core identity lookup checks native
    // registration and handle magic before admitting any raw field access.
    let handle = frankenlibc_core::pthread::handle_for_tid(tid)
        .expect("forced-native worker must own a registered ThreadHandle");
    assert_eq!(handle as usize, thread as usize);
    unsafe { (*probe).release.store(1, Ordering::Release) };
    while unsafe { (*handle).tid.load(Ordering::Acquire) } != 0 {
        assert!(Instant::now() < deadline, "native worker did not exit");
        std::thread::yield_now();
    }
    assert_eq!(
        unsafe { (*handle).state.load(Ordering::Acquire) },
        frankenlibc_core::pthread::THREAD_FINISHED,
    );

    // Replay FINISHED-before-clear-TID in the real unjoined control block.
    // The kernel has released the word; only this test owns the joinable
    // handle, so these stores cannot race an owner, joiner, or detach call.
    unsafe { (*handle).tid.store(tid, Ordering::Release) };
    let sentinel = 0xabcdusize as *mut c_void;
    let mut result = sentinel;
    let status = unsafe { pthread_tryjoin_np(thread, &mut result) };
    if status == 0 {
        // A successful join consumes the mapping. Never dereference it even
        // if an incorrect implementation unexpectedly reaped it here.
        panic!("tryjoin reaped a target before kernel clear-TID");
    }
    // Restore the real terminal state before assertions or final reaping.
    let pending_tid = unsafe { (*handle).tid.swap(0, Ordering::AcqRel) };
    let state = unsafe { (*handle).state.load(Ordering::Acquire) };
    assert_eq!(status, libc::EBUSY);
    assert_eq!(pending_tid, tid);
    assert_eq!(state, frankenlibc_core::pthread::THREAD_FINISHED);
    assert_eq!(result, sentinel, "busy tryjoin must not publish a result");
    assert_eq!(unsafe { pthread_tryjoin_np(thread, &mut result) }, 0);
    // SAFETY: successful reaping ended the worker's context borrow, and this
    // raw pointer uniquely retains the allocation created above.
    unsafe { drop(Box::from_raw(probe)) };
    // The successful call freed the handle; only the opaque name remains.
    assert_eq!(result, 0x57usize as *mut c_void);
    assert_eq!(
        unsafe { pthread_tryjoin_np(thread, ptr::null_mut()) },
        libc::ESRCH
    );
}

#[test]
fn tryjoin_np_rejects_self_join_for_managed_thread() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(tryjoin_self_result),
                ptr::null_mut()
            ),
            0
        );

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_join(thr, &mut retval), 0);
        assert_eq!(retval as usize as c_int, libc::EDEADLK);
    }
}

#[test]
fn tryjoin_np_joined_managed_thread_returns_esrch_after_restoring_host_mode() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(noop_thread),
                    ptr::null_mut()
                ),
                0
            );
            assert_eq!(pthread_join(created, ptr::null_mut()), 0);
            thr = created;
        }

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_tryjoin_np(thr, &mut retval), libc::ESRCH);
    }
}

#[test]
fn tryjoin_np_detached_managed_thread_returns_einval_after_restoring_host_mode() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(sleepy_thread),
                    ptr::null_mut()
                ),
                0
            );
            thr = created;
        }

        assert_eq!(pthread_detach(thr), 0);
        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_tryjoin_np(thr, &mut retval), libc::EINVAL);
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[test]
fn timedjoin_np_rejects_self_join_for_managed_thread() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(timedjoin_self_result),
                ptr::null_mut()
            ),
            0
        );

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_join(thr, &mut retval), 0);
        assert_eq!(retval as usize as c_int, libc::EDEADLK);
    }
}

#[test]
fn timedjoin_np_joined_managed_thread_returns_esrch_after_restoring_host_mode() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(noop_thread),
                    ptr::null_mut()
                ),
                0
            );
            assert_eq!(pthread_join(created, ptr::null_mut()), 0);
            thr = created;
        }

        let ts = libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        assert_eq!(pthread_timedjoin_np(thr, ptr::null_mut(), &ts), libc::ESRCH);
    }
}

#[test]
fn timedjoin_np_detached_managed_thread_returns_einval_after_restoring_host_mode() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(sleepy_thread),
                    ptr::null_mut()
                ),
                0
            );
            thr = created;
        }

        assert_eq!(pthread_detach(thr), 0);
        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1;
        assert_eq!(
            pthread_timedjoin_np(thr, ptr::null_mut(), &ts),
            libc::EINVAL
        );
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[test]
fn timedjoin_np_times_out_before_thread_exit() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(&mut thr, ptr::null(), Some(sleepy_thread), ptr::null_mut()),
            0
        );

        let start = std::time::Instant::now();
        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_nsec += 50_000_000;
        if ts.tv_nsec >= 1_000_000_000 {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1_000_000_000;
        }

        assert_eq!(
            pthread_timedjoin_np(thr, ptr::null_mut(), &ts),
            libc::ETIMEDOUT
        );
        assert!(
            start.elapsed() < std::time::Duration::from_millis(150),
            "timedjoin should time out near the requested deadline, not wait for thread exit"
        );

        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
    }
}

#[test]
fn timedjoin_np_succeeds_before_deadline() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(&mut thr, ptr::null(), Some(sleepy_thread), ptr::null_mut()),
            0
        );

        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1;

        assert_eq!(pthread_timedjoin_np(thr, ptr::null_mut(), &ts), 0);
    }
}

#[test]
fn timedjoin_np_rejects_invalid_abstime_nanoseconds() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(&mut thr, ptr::null(), Some(sleepy_thread), ptr::null_mut()),
            0
        );

        let ts = libc::timespec {
            tv_sec: 1,
            tv_nsec: 1_000_000_000,
        };
        assert_eq!(
            pthread_timedjoin_np(thr, ptr::null_mut(), &ts),
            libc::EINVAL
        );
        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
    }
}

#[test]
fn clockjoin_np_joined_managed_thread_returns_esrch_after_restoring_host_mode() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(noop_thread),
                    ptr::null_mut()
                ),
                0
            );
            assert_eq!(pthread_join(created, ptr::null_mut()), 0);
            thr = created;
        }

        let ts = libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        };
        assert_eq!(
            pthread_clockjoin_np(thr, ptr::null_mut(), libc::CLOCK_REALTIME, &ts),
            libc::ESRCH
        );
    }
}

#[test]
fn clockjoin_np_detached_managed_thread_returns_einval_after_restoring_host_mode() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(sleepy_thread),
                    ptr::null_mut()
                ),
                0
            );
            thr = created;
        }

        assert_eq!(pthread_detach(thr), 0);
        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1;
        assert_eq!(
            pthread_clockjoin_np(thr, ptr::null_mut(), libc::CLOCK_REALTIME, &ts),
            libc::EINVAL
        );
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

#[test]
fn clockjoin_np_rejects_invalid_clockid() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(&mut thr, ptr::null(), Some(sleepy_thread), ptr::null_mut()),
            0
        );

        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts);
        ts.tv_sec += 1;

        assert_eq!(
            pthread_clockjoin_np(thr, ptr::null_mut(), -1, &ts),
            libc::EINVAL
        );
        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
    }
}

#[test]
fn clockjoin_np_monotonic_succeeds_before_deadline() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(&mut thr, ptr::null(), Some(sleepy_thread), ptr::null_mut()),
            0
        );

        let mut ts: libc::timespec = std::mem::zeroed();
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
        ts.tv_sec += 1;

        assert_eq!(
            pthread_clockjoin_np(thr, ptr::null_mut(), libc::CLOCK_MONOTONIC, &ts),
            0
        );
    }
}

// ===========================================================================
// pthread_getcpuclockid
// ===========================================================================

#[test]
fn getcpuclockid_returns_valid_clock() {
    unsafe {
        let self_id = pthread_self();
        let mut clock_id: libc::clockid_t = 0;
        let rc = pthread_getcpuclockid(self_id, &mut clock_id);
        assert_eq!(rc, 0, "pthread_getcpuclockid(self) should succeed");
        // Verify we can use the clock
        let mut ts: libc::timespec = std::mem::zeroed();
        let rc2 = libc::clock_gettime(clock_id, &mut ts);
        assert_eq!(rc2, 0, "should be able to read thread CPU clock");
    }
}

#[test]
fn getcpuclockid_matches_kernel_formula_for_self() {
    unsafe {
        let self_id = pthread_self();
        let self_tid = libc::syscall(libc::SYS_gettid) as libc::pid_t;
        let expected = ((!self_tid as libc::clockid_t) << 3) | 6;
        let mut clock_id: libc::clockid_t = 0;

        assert_eq!(pthread_getcpuclockid(self_id, &mut clock_id), 0);
        assert_eq!(
            clock_id, expected,
            "pthread_getcpuclockid(self) should use the Linux per-thread CPU clock formula"
        );
    }
}

#[test]
fn getcpuclockid_returns_valid_clock_for_live_thread() {
    unsafe {
        let ready = AtomicI32::new(0);
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(cancellable_thread),
                (&ready as *const AtomicI32).cast_mut().cast(),
            ),
            0
        );
        wait_until_running(&ready);
        let mut clock_id: libc::clockid_t = 0;
        assert_eq!(
            pthread_getcpuclockid(thr, &mut clock_id),
            0,
            "pthread_getcpuclockid(thread) should succeed for a live thread"
        );

        let mut ts: libc::timespec = std::mem::zeroed();
        assert_eq!(
            libc::clock_gettime(clock_id, &mut ts),
            0,
            "should be able to read a live thread CPU clock"
        );

        assert_eq!(pthread_cancel(thr), 0);
        assert_eq!(pthread_join(thr, ptr::null_mut()), 0);
    }
}

#[test]
fn getcpuclockid_joined_thread_returns_esrch() {
    unsafe {
        let thr: libc::pthread_t;
        {
            let _guard = ThreadingForceNativeGuard {
                previous: pthread_threading_swap_force_native_for_tests(),
            };
            let mut created: libc::pthread_t = 0;
            assert_eq!(
                pthread_create(
                    &mut created,
                    ptr::null(),
                    Some(noop_thread),
                    ptr::null_mut()
                ),
                0
            );
            assert_eq!(pthread_join(created, ptr::null_mut()), 0);
            thr = created;
        }

        let mut clock_id: libc::clockid_t = 0;
        assert_eq!(
            pthread_getcpuclockid(thr, &mut clock_id),
            libc::ESRCH,
            "joined thread handle should no longer resolve to a CPU clock"
        );
    }
}

// ===========================================================================
// pthread_cancel (cancel a thread that's blocked)
// ===========================================================================

/// When `arg` is non-null it points at an `AtomicI32` this thread sets to 1
/// once it is actually RUNNING with cancellation configured. Pair it with
/// [`wait_until_running`] on the creating side.
///
/// Every "…_live_thread" arm below used to stand in for this with a fixed
/// `sleep(20ms)` after `pthread_create`. That is not a handshake, it is a
/// guess about scheduling latency. On a loaded machine the child had not been
/// scheduled yet, so it had not registered itself, and the call under test
/// returned ESRCH: the failures read `left: 3, right: 0`. Measured on a
/// 64-core worker with five concurrent test binaries, 3 of 8 runs of this
/// binary failed that way, naming a varying subset of the arms — which is why
/// the bead recorded a different set each time it was observed. bd-d3tvn3.
unsafe extern "C" fn cancellable_thread(arg: *mut c_void) -> *mut c_void {
    unsafe {
        // Enable cancellation
        pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, ptr::null_mut());
        pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, ptr::null_mut());
        // Signal readiness only AFTER cancellation is configured, so an arm
        // that cancels immediately cannot race the setup above.
        if !arg.is_null() {
            (*arg.cast::<AtomicI32>()).store(1, Ordering::Release);
        }
        // Sleep loop with cancellation points
        for _ in 0..100 {
            pthread_testcancel();
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        ptr::null_mut()
    }
}

/// Block until a [`cancellable_thread`] reports it is running.
///
/// The 30-second budget bounds the test's RUNTIME; it is not the contract.
/// The assertion is unchanged — the thread must come up — so a genuinely dead
/// thread still fails the arm, just later. Only give-up bounds are generous
/// here; the behavioural assertions stay exact.
fn wait_until_running(ready: &AtomicI32) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while ready.load(Ordering::Acquire) == 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "created thread never reported running within 30s"
        );
        // Sleep rather than yield: this binary runs ~200 tests in parallel, and
        // a busy-spin here would add exactly the CPU pressure that makes the
        // other timing-sensitive arms flaky.
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

#[repr(C)]
struct CancelTransitionCtx {
    ready: AtomicI32,
    go: AtomicI32,
}

struct CancelDisableCtx {
    ready: AtomicI32,
}

unsafe extern "C" fn enable_async_after_pending_cancel(arg: *mut c_void) -> *mut c_void {
    let ctx = unsafe { &*(arg as *const CancelTransitionCtx) };
    unsafe {
        pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, ptr::null_mut());
        pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, ptr::null_mut());
    }
    ctx.ready.store(1, Ordering::Release);
    while ctx.go.load(Ordering::Acquire) == 0 {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    unsafe { pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, ptr::null_mut()) };
    7usize as *mut c_void
}

unsafe extern "C" fn set_async_after_pending_cancel(arg: *mut c_void) -> *mut c_void {
    let ctx = unsafe { &*(arg as *const CancelTransitionCtx) };
    unsafe {
        pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, ptr::null_mut());
        pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, ptr::null_mut());
    }
    ctx.ready.store(1, Ordering::Release);
    while ctx.go.load(Ordering::Acquire) == 0 {
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    unsafe { pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, ptr::null_mut()) };
    9usize as *mut c_void
}

unsafe extern "C" fn host_cancel_disabled_thread(arg: *mut c_void) -> *mut c_void {
    let ctx = unsafe { &*(arg as *const CancelDisableCtx) };
    unsafe {
        pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, ptr::null_mut());
        pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, ptr::null_mut());
    }
    ctx.ready.store(1, Ordering::Release);
    std::thread::sleep(std::time::Duration::from_millis(200));
    7usize as *mut c_void
}

#[test]
fn cancel_running_thread() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let ready = AtomicI32::new(0);
        let mut thr: libc::pthread_t = 0;
        let rc = pthread_create(
            &mut thr,
            ptr::null(),
            Some(cancellable_thread),
            (&ready as *const AtomicI32).cast_mut().cast(),
        );
        assert_eq!(rc, 0);

        wait_until_running(&ready);

        let rc = pthread_cancel(thr);
        assert_eq!(rc, 0, "pthread_cancel should succeed for a live thread");

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_join(thr, &mut retval), 0);
        assert_eq!(
            retval as usize, !0usize,
            "cancelled thread should join with PTHREAD_CANCELED"
        );
    }
}

#[test]
fn enabling_async_cancellation_with_pending_cancel_exits_thread() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut ctx = CancelTransitionCtx {
            ready: AtomicI32::new(0),
            go: AtomicI32::new(0),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(enable_async_after_pending_cancel),
                (&mut ctx as *mut CancelTransitionCtx).cast::<c_void>(),
            ),
            0
        );

        while ctx.ready.load(Ordering::Acquire) == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        assert_eq!(pthread_cancel(thr), 0);
        ctx.go.store(1, Ordering::Release);

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_join(thr, &mut retval), 0);
        assert_eq!(retval as usize, !0usize);
    }
}

#[test]
fn switching_to_async_cancellation_with_pending_cancel_exits_thread() {
    unsafe {
        let _guard = ThreadingForceNativeGuard {
            previous: pthread_threading_swap_force_native_for_tests(),
        };
        let mut ctx = CancelTransitionCtx {
            ready: AtomicI32::new(0),
            go: AtomicI32::new(0),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(set_async_after_pending_cancel),
                (&mut ctx as *mut CancelTransitionCtx).cast::<c_void>(),
            ),
            0
        );

        while ctx.ready.load(Ordering::Acquire) == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        assert_eq!(pthread_cancel(thr), 0);
        ctx.go.store(1, Ordering::Release);

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_join(thr, &mut retval), 0);
        assert_eq!(retval as usize, !0usize);
    }
}

#[test]
fn host_backed_thread_with_cancel_disabled_survives_external_cancel() {
    unsafe {
        let mut ctx = CancelDisableCtx {
            ready: AtomicI32::new(0),
        };
        let mut thr: libc::pthread_t = 0;
        assert_eq!(
            pthread_create(
                &mut thr,
                ptr::null(),
                Some(host_cancel_disabled_thread),
                (&mut ctx as *mut CancelDisableCtx).cast::<c_void>(),
            ),
            0
        );

        while ctx.ready.load(Ordering::Acquire) == 0 {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }

        assert_eq!(pthread_cancel(thr), 0);

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_join(thr, &mut retval), 0);
        assert_eq!(retval as usize, 7);
    }
}

/// A cancellation point opens its asynchronous-cancel window only for a
/// caller outside fl's image: fl's own code (and the Rust std it links) must
/// never start a forced unwind through frames that cannot be unwound
/// (bd-rc0923-epic-eeuy4f.24). Here fl is linked into this test executable, so
/// the executable is "this object" and host libc is outside it.
#[test]
fn only_callers_outside_this_object_get_a_cancellation_window() {
    let hook = __test_address_is_inside_this_object as fn(usize) -> bool as usize;
    assert!(__test_address_is_inside_this_object(hook));
    let this_test = only_callers_outside_this_object_get_a_cancellation_window as fn() as usize;
    assert!(__test_address_is_inside_this_object(this_test));
    // SAFETY: NUL-terminated name; RTLD_DEFAULT searches the global scope.
    let host_getpid = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"getpid".as_ptr()) };
    assert!(!host_getpid.is_null());
    assert!(!__test_address_is_inside_this_object(host_getpid as usize));
    // A backend that cannot report a return address yields null.
    assert!(!__test_address_is_inside_this_object(0));
}

/// glibc's pthread_cancel dereferences its argument as its own thread
/// descriptor, so a thread fl names by its tid (no fl registry knows a thread
/// created by host glibc directly, like this libtest worker; or the main
/// thread) must reach glibc as glibc's handle (bd-rc0923-epic-eeuy4f.24).
#[test]
fn a_self_cancel_reaches_glibc_with_glibcs_own_handle() {
    let fl_name = unsafe { pthread_self() };
    // SAFETY: host pthread_self (fl's symbols are not exported in a test build).
    let host_handle = unsafe { libc::pthread_self() };
    assert_ne!(fl_name, host_handle, "fl names this thread by its tid");
    let (target, is_self) = __test_host_cancel_target(fl_name);
    assert!(is_self);
    assert_eq!(target, host_handle);
    // Another thread's handle passes through unchanged.
    let (other, other_is_self) = __test_host_cancel_target(host_handle ^ 0x1000);
    assert!(!other_is_self);
    assert_eq!(other, host_handle ^ 0x1000);
}

// ===========================================================================
// pthread_setaffinity_np
// ===========================================================================

#[test]
fn setaffinity_np_to_allowed_cpu() {
    unsafe {
        let self_id = pthread_self();
        let cpu = first_allowed_cpu();
        let mut cpuset: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut cpuset);

        let rc = pthread_setaffinity_np(self_id, std::mem::size_of::<libc::cpu_set_t>(), &cpuset);
        assert_eq!(rc, 0, "pthread_setaffinity_np should succeed for self");
    }
}

// ===========================================================================
// pthread_getattr_default_np / pthread_setattr_default_np
// ===========================================================================

#[test]
fn getattr_default_np_succeeds() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        let rc = pthread_getattr_default_np(&mut attr);
        assert_eq!(rc, 0, "getattr_default_np should succeed");
        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn setattr_default_np_roundtrip() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        pthread_attr_init(&mut attr);
        pthread_attr_setstacksize(&mut attr, 4 * 1024 * 1024); // 4 MiB

        let rc = pthread_setattr_default_np(&attr);
        assert_eq!(rc, 0, "setattr_default_np should succeed");

        // Read back defaults
        let mut got: libc::pthread_attr_t = std::mem::zeroed();
        let rc = pthread_getattr_default_np(&mut got);
        assert_eq!(rc, 0);

        let mut stack_size: usize = 0;
        pthread_attr_getstacksize(&got, &mut stack_size);
        assert_eq!(stack_size, 4 * 1024 * 1024);

        pthread_attr_destroy(&mut got);
        pthread_attr_destroy(&mut attr);
    }
}

#[test]
fn setattr_default_np_preserves_affinity_and_sigmask() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(pthread_attr_init(&mut attr), 0);

        let cpu = first_allowed_cpu();
        let mut cpuset: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut cpuset);
        assert_eq!(
            pthread_attr_setaffinity_np(&mut attr, std::mem::size_of::<libc::cpu_set_t>(), &cpuset),
            0
        );

        let mut sigmask: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut sigmask);
        libc::sigaddset(&mut sigmask, libc::SIGUSR1);
        assert_eq!(pthread_attr_setsigmask_np(&mut attr, &sigmask), 0);

        assert_eq!(pthread_setattr_default_np(&attr), 0);

        let mut got: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(pthread_getattr_default_np(&mut got), 0);

        let mut got_cpuset: libc::cpu_set_t = std::mem::zeroed();
        assert_eq!(
            pthread_attr_getaffinity_np(
                &got,
                std::mem::size_of::<libc::cpu_set_t>(),
                &mut got_cpuset
            ),
            0
        );
        assert!(libc::CPU_ISSET(cpu, &got_cpuset));

        let mut got_sigmask: libc::sigset_t = std::mem::zeroed();
        assert_eq!(pthread_attr_getsigmask_np(&got, &mut got_sigmask), 0);
        assert_eq!(libc::sigismember(&got_sigmask, libc::SIGUSR1), 1);

        assert_eq!(pthread_attr_destroy(&mut got), 0);
        assert_eq!(pthread_attr_destroy(&mut attr), 0);
    }
}

#[test]
fn setattr_default_np_rejects_destroyed_attr() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(pthread_attr_init(&mut attr), 0);
        assert_eq!(pthread_attr_destroy(&mut attr), 0);
        assert_eq!(pthread_setattr_default_np(&attr), libc::EINVAL);
    }
}

#[test]
fn thread_create_with_managed_attr_succeeds() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(pthread_attr_init(&mut attr), 0);
        assert_eq!(pthread_attr_setstacksize(&mut attr, 4 * 1024 * 1024), 0);

        let mut thr: libc::pthread_t = 0;
        let rc = pthread_create(&mut thr, &attr, Some(add_ten), 7usize as *mut c_void);
        assert_eq!(rc, 0);

        let mut retval: *mut c_void = ptr::null_mut();
        assert_eq!(pthread_join(thr, &mut retval), 0);
        assert_eq!(retval as usize, 17);
        assert_eq!(pthread_attr_destroy(&mut attr), 0);
    }
}

#[test]
fn thread_create_rejects_destroyed_managed_attr() {
    unsafe {
        let mut attr: libc::pthread_attr_t = std::mem::zeroed();
        assert_eq!(pthread_attr_init(&mut attr), 0);
        assert_eq!(pthread_attr_destroy(&mut attr), 0);

        let mut thr: libc::pthread_t = 0;
        let rc = pthread_create(&mut thr, &attr, Some(add_ten), ptr::null_mut());
        assert_eq!(rc, libc::EINVAL);
    }
}

// ===========================================================================
// pthread_mutex_consistent (for robust mutexes)
// ===========================================================================

#[test]
fn mutex_consistent_rejects_non_robust_mutex_like_host() {
    unsafe {
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        let mut host_mutex: libc::pthread_mutex_t = std::mem::zeroed();
        assert_eq!(pthread_mutex_init(&mut mutex, ptr::null()), 0);
        assert_eq!(libc::pthread_mutex_init(&mut host_mutex, ptr::null()), 0);

        let rc = pthread_mutex_consistent(&mut mutex);
        let host_rc = host_pthread_mutex_consistent(&mut host_mutex);
        assert_eq!(rc, host_rc);
        assert_eq!(rc, libc::EINVAL);

        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
        assert_eq!(libc::pthread_mutex_destroy(&mut host_mutex), 0);
    }
}

unsafe extern "C" fn lock_and_exit(m: *mut c_void) -> *mut c_void {
    unsafe { pthread_mutex_lock(m.cast()) };
    ptr::null_mut()
}

#[test]
fn robust_mutex_recovery_claim_is_exclusive_before_owner_publication() {
    for priority_inherit in [false, true] {
        assert_eq!(
            __test_robust_mutex_unpublished_owner_claim(priority_inherit),
            (libc::EOWNERDEAD, libc::EBUSY),
            "priority inheritance: {priority_inherit}"
        );
    }
}

#[test]
fn robust_mutex_recovery_survives_claimant_exit_before_owner_publication() {
    for priority_inherit in [false, true] {
        assert_eq!(
            __test_robust_mutex_unpublished_owner_exit(priority_inherit),
            (libc::EOWNERDEAD, libc::EOWNERDEAD),
            "priority inheritance: {priority_inherit}"
        );
    }
}

#[test]
fn robust_mutex_pi_owner_died_handoff_preserves_live_owner() {
    for waiters in [false, true] {
        let (result, before, after) = __test_pi_mutex_owner_died_handoff(true, waiters);
        assert_eq!(result, libc::EBUSY, "waiters: {waiters}");
        assert_eq!(
            after, before,
            "a live kernel-handoff owner must retain its word"
        );
    }

    let (result, before, after) = __test_pi_mutex_owner_died_handoff(false, false);
    assert_eq!(result, libc::EOWNERDEAD);
    assert_eq!(before, 0x4000_0000);
    // SAFETY: gettid has no pointer arguments and returns this thread's kernel TID.
    let current_tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
    assert_eq!(
        after, current_tid,
        "an ownerless word must still be recoverable"
    );
}

#[test]
fn robust_mutex_recovery_preserves_mutual_exclusion_under_contention() {
    const CONTENDERS: usize = 4;
    for protocol in [libc::PTHREAD_PRIO_NONE, libc::PTHREAD_PRIO_INHERIT] {
        for shared in [libc::PTHREAD_PROCESS_PRIVATE, libc::PTHREAD_PROCESS_SHARED] {
            // SAFETY: the initialized attr and mutex remain alive until all
            // scoped contenders and the exiting owner have joined.
            unsafe {
                let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
                let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
                assert_eq!(pthread_mutexattr_init(&mut attr), 0);
                assert_eq!(
                    pthread_mutexattr_setrobust(&mut attr, libc::PTHREAD_MUTEX_ROBUST),
                    0
                );
                assert_eq!(pthread_mutexattr_setprotocol(&mut attr, protocol), 0);
                assert_eq!(pthread_mutexattr_setpshared(&mut attr, shared), 0);
                assert_eq!(pthread_mutex_init(&mut mutex, &attr), 0);
                assert_eq!(pthread_mutexattr_destroy(&mut attr), 0);
                let address = (&mut mutex as *mut libc::pthread_mutex_t) as usize;

                for round in 0..8 {
                    let owner = std::thread::spawn(move || {
                        pthread_mutex_lock(address as *mut libc::pthread_mutex_t)
                    });
                    assert_eq!(owner.join().unwrap(), 0);

                    let start = std::sync::Barrier::new(CONTENDERS);
                    let inside = AtomicUsize::new(0);
                    let recoveries = AtomicUsize::new(0);
                    let failures = AtomicUsize::new(0);
                    std::thread::scope(|scope| {
                        for _ in 0..CONTENDERS {
                            scope.spawn(|| {
                                let mutex = address as *mut libc::pthread_mutex_t;
                                let mut deadline: libc::timespec = std::mem::zeroed();
                                assert_eq!(
                                    libc::clock_gettime(libc::CLOCK_REALTIME, &mut deadline),
                                    0
                                );
                                deadline.tv_sec += 5;
                                start.wait();
                                let rc = pthread_mutex_timedlock(mutex, &deadline);
                                if rc != 0 && rc != libc::EOWNERDEAD {
                                    failures.fetch_add(1, Ordering::SeqCst);
                                    return;
                                }
                                if inside.fetch_add(1, Ordering::SeqCst) != 0 {
                                    failures.fetch_add(1, Ordering::SeqCst);
                                }
                                if rc == libc::EOWNERDEAD {
                                    recoveries.fetch_add(1, Ordering::SeqCst);
                                    if pthread_mutex_consistent(mutex) != 0 {
                                        failures.fetch_add(1, Ordering::SeqCst);
                                    }
                                }
                                // Keep the recovered owner inside long enough
                                // for competing waiters to attempt acquisition.
                                for _ in 0..32 {
                                    std::thread::yield_now();
                                }
                                if inside.fetch_sub(1, Ordering::SeqCst) != 1 {
                                    failures.fetch_add(1, Ordering::SeqCst);
                                }
                                if pthread_mutex_unlock(mutex) != 0 {
                                    failures.fetch_add(1, Ordering::SeqCst);
                                }
                            });
                        }
                    });
                    assert_eq!(
                        failures.load(Ordering::SeqCst),
                        0,
                        "protocol={protocol}, shared={shared}, round={round}"
                    );
                    assert_eq!(recoveries.load(Ordering::SeqCst), 1);
                    assert_eq!(inside.load(Ordering::SeqCst), 0);
                }
                assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
            }
        }
    }
}

#[test]
fn robust_mutex_owner_death_eownerdead_consistent() {
    // glibc accepts robust (and process-shared / PI) attributes; a robust
    // mutex whose owner thread exits holding it reports EOWNERDEAD to the next
    // locker, pthread_mutex_consistent repairs it (bd-rc0923-epic-eeuy4f.15).
    unsafe {
        let mut attr: libc::pthread_mutexattr_t = std::mem::zeroed();
        let mut mutex: libc::pthread_mutex_t = std::mem::zeroed();
        pthread_mutexattr_init(&mut attr);
        assert_eq!(
            pthread_mutexattr_setrobust(&mut attr, libc::PTHREAD_MUTEX_ROBUST),
            0
        );
        assert_eq!(pthread_mutex_init(&mut mutex, &attr), 0);
        pthread_mutexattr_destroy(&mut attr);
        assert_eq!(pthread_mutex_consistent(&mut mutex), libc::EINVAL);

        let mut t: libc::pthread_t = 0;
        let m_ptr = (&mut mutex as *mut libc::pthread_mutex_t).cast::<c_void>();
        assert_eq!(
            pthread_create(&mut t, ptr::null(), Some(lock_and_exit), m_ptr),
            0
        );
        assert_eq!(pthread_join(t, ptr::null_mut()), 0);

        assert_eq!(pthread_mutex_lock(&mut mutex), libc::EOWNERDEAD);
        assert_eq!(pthread_mutex_consistent(&mut mutex), 0);
        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);
        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(pthread_mutex_unlock(&mut mutex), libc::EPERM);
    }
}

// ---------------------------------------------------------------------------
// Glibc reserved-namespace aliases:
// __pthread_self / __pthread_setcancelstate / __pthread_setcanceltype
// ---------------------------------------------------------------------------

#[test]
fn under_pthread_self_matches_pthread_self() {
    let a = unsafe { pthread_self() };
    let b = unsafe { __pthread_self() };
    assert_eq!(a, b);
}

#[test]
fn under_pthread_setcancelstate_round_trip() {
    let mut prev: c_int = -1;
    // First call: install ENABLE, capture whatever was prior.
    let rc = unsafe { __pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &mut prev) };
    assert_eq!(rc, 0);
    // Second call: install DISABLE, prev should now be ENABLE.
    let mut prev2: c_int = -1;
    let rc = unsafe { __pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &mut prev2) };
    assert_eq!(rc, 0);
    assert_eq!(prev2, PTHREAD_CANCEL_ENABLE);
    // Restore the original state.
    let _ = unsafe { __pthread_setcancelstate(prev, std::ptr::null_mut()) };
}

#[test]
fn under_pthread_setcancelstate_invalid_returns_einval() {
    let rc = unsafe { __pthread_setcancelstate(99, std::ptr::null_mut()) };
    assert_eq!(rc, libc::EINVAL);
}

#[test]
fn under_pthread_setcanceltype_round_trip() {
    let mut prev: c_int = -1;
    let rc = unsafe { __pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, &mut prev) };
    assert_eq!(rc, 0);
    let mut prev2: c_int = -1;
    let rc = unsafe { __pthread_setcanceltype(PTHREAD_CANCEL_ASYNCHRONOUS, &mut prev2) };
    assert_eq!(rc, 0);
    assert_eq!(prev2, PTHREAD_CANCEL_DEFERRED);
    // Restore the original type.
    let _ = unsafe { __pthread_setcanceltype(prev, std::ptr::null_mut()) };
}

#[test]
fn under_pthread_setcanceltype_invalid_returns_einval() {
    let rc = unsafe { __pthread_setcanceltype(99, std::ptr::null_mut()) };
    assert_eq!(rc, libc::EINVAL);
}

// ---------------------------------------------------------------------------
// Glibc reserved-namespace aliases:
// __pthread_create / __pthread_join / __pthread_detach / __pthread_exit
// ---------------------------------------------------------------------------

unsafe extern "C" fn under_pthread_lifecycle_worker(arg: *mut c_void) -> *mut c_void {
    arg
}

unsafe extern "C" fn under_pthread_lifecycle_exit_worker(arg: *mut c_void) -> *mut c_void {
    unsafe { __pthread_exit(arg) };
}

#[test]
fn under_pthread_create_join_round_trip() {
    let mut tid: libc::pthread_t = 0;
    let sentinel: usize = 0xfeed_face;
    let rc = unsafe {
        __pthread_create(
            &mut tid,
            std::ptr::null(),
            Some(under_pthread_lifecycle_worker),
            sentinel as *mut c_void,
        )
    };
    assert_eq!(rc, 0, "__pthread_create should succeed");
    let mut retval: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { __pthread_join(tid, &mut retval) };
    assert_eq!(rc, 0, "__pthread_join should succeed");
    assert_eq!(retval as usize, sentinel);
}

#[test]
fn under_pthread_detach_does_not_panic() {
    let mut tid: libc::pthread_t = 0;
    let sentinel: usize = 0xc0ffee;
    let rc = unsafe {
        __pthread_create(
            &mut tid,
            std::ptr::null(),
            Some(under_pthread_lifecycle_worker),
            sentinel as *mut c_void,
        )
    };
    assert_eq!(rc, 0);
    let rc = unsafe { __pthread_detach(tid) };
    assert_eq!(rc, 0, "__pthread_detach should succeed on a fresh handle");
}

#[test]
fn under_pthread_exit_propagates_retval_through_join() {
    let mut tid: libc::pthread_t = 0;
    let sentinel: usize = 0xdead_beef;
    let rc = unsafe {
        __pthread_create(
            &mut tid,
            std::ptr::null(),
            Some(under_pthread_lifecycle_exit_worker),
            sentinel as *mut c_void,
        )
    };
    assert_eq!(rc, 0);
    let mut retval: *mut c_void = std::ptr::null_mut();
    let rc = unsafe { __pthread_join(tid, &mut retval) };
    assert_eq!(rc, 0);
    assert_eq!(
        retval as usize, sentinel,
        "__pthread_exit value must propagate through __pthread_join"
    );
}

#[test]
fn under_pthread_create_null_args_return_einval() {
    let rc = unsafe {
        __pthread_create(
            std::ptr::null_mut(),
            std::ptr::null(),
            None,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, libc::EINVAL);
}

// ---------------------------------------------------------------------------
// Glibc reserved-namespace aliases:
// __pthread_cond_wait / __pthread_cond_signal / __pthread_cond_broadcast
// __pthread_kill / __pthread_key_delete
// ---------------------------------------------------------------------------

#[test]
fn under_pthread_cond_signal_wakes_waiter() {
    use std::sync::atomic::{AtomicBool, Ordering};

    static AWAKE: AtomicBool = AtomicBool::new(false);
    static READY: AtomicBool = AtomicBool::new(false);

    let cond = Box::leak(Box::new(unsafe {
        std::mem::zeroed::<libc::pthread_cond_t>()
    }));
    let mutex = Box::leak(Box::new(unsafe {
        std::mem::zeroed::<libc::pthread_mutex_t>()
    }));

    unsafe {
        assert_eq!(pthread_cond_init(cond, std::ptr::null()), 0);
        assert_eq!(pthread_mutex_init(mutex, std::ptr::null()), 0);
    }

    AWAKE.store(false, Ordering::SeqCst);
    READY.store(false, Ordering::SeqCst);

    let cond_addr = cond as *mut _ as usize;
    let mutex_addr = mutex as *mut _ as usize;

    let waiter = std::thread::spawn(move || {
        let cond = cond_addr as *mut libc::pthread_cond_t;
        let mutex = mutex_addr as *mut libc::pthread_mutex_t;
        unsafe {
            assert_eq!(pthread_mutex_lock(mutex), 0);
            READY.store(true, Ordering::SeqCst);
            // Use the alias on the wait side to exercise it.
            assert_eq!(__pthread_cond_wait(cond, mutex), 0);
            AWAKE.store(true, Ordering::SeqCst);
            assert_eq!(pthread_mutex_unlock(mutex), 0);
        }
    });

    // Wait for waiter to enter the cond_wait.
    while !READY.load(Ordering::SeqCst) {
        std::thread::yield_now();
    }
    std::thread::sleep(std::time::Duration::from_millis(20));

    // Signal via the alias.
    unsafe {
        assert_eq!(pthread_mutex_lock(mutex), 0);
        assert_eq!(__pthread_cond_signal(cond), 0);
        assert_eq!(pthread_mutex_unlock(mutex), 0);
    }

    waiter.join().expect("waiter thread should join");
    assert!(AWAKE.load(Ordering::SeqCst), "waiter must have been woken");

    unsafe {
        pthread_cond_destroy(cond);
        pthread_mutex_destroy(mutex);
    }
}

#[test]
fn under_pthread_cond_broadcast_wakes_all_waiters() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    static AWAKE: AtomicUsize = AtomicUsize::new(0);
    static READY: AtomicUsize = AtomicUsize::new(0);

    let cond = Box::leak(Box::new(unsafe {
        std::mem::zeroed::<libc::pthread_cond_t>()
    }));
    let mutex = Box::leak(Box::new(unsafe {
        std::mem::zeroed::<libc::pthread_mutex_t>()
    }));

    unsafe {
        assert_eq!(pthread_cond_init(cond, std::ptr::null()), 0);
        assert_eq!(pthread_mutex_init(mutex, std::ptr::null()), 0);
    }

    AWAKE.store(0, Ordering::SeqCst);
    READY.store(0, Ordering::SeqCst);

    let cond_addr = cond as *mut _ as usize;
    let mutex_addr = mutex as *mut _ as usize;
    const N: usize = 3;

    let waiters: Vec<_> = (0..N)
        .map(|_| {
            std::thread::spawn(move || {
                let cond = cond_addr as *mut libc::pthread_cond_t;
                let mutex = mutex_addr as *mut libc::pthread_mutex_t;
                unsafe {
                    assert_eq!(pthread_mutex_lock(mutex), 0);
                    READY.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(pthread_cond_wait(cond, mutex), 0);
                    AWAKE.fetch_add(1, Ordering::SeqCst);
                    assert_eq!(pthread_mutex_unlock(mutex), 0);
                }
            })
        })
        .collect();

    while READY.load(Ordering::SeqCst) < N {
        std::thread::yield_now();
    }
    std::thread::sleep(std::time::Duration::from_millis(20));

    unsafe {
        assert_eq!(pthread_mutex_lock(mutex), 0);
        assert_eq!(__pthread_cond_broadcast(cond), 0);
        assert_eq!(pthread_mutex_unlock(mutex), 0);
    }

    for w in waiters {
        w.join().expect("waiter thread should join");
    }
    assert_eq!(
        AWAKE.load(Ordering::SeqCst),
        N,
        "broadcast should wake all N waiters"
    );

    unsafe {
        pthread_cond_destroy(cond);
        pthread_mutex_destroy(mutex);
    }
}

#[test]
fn under_pthread_kill_signal_zero_returns_zero_for_self() {
    // Signal 0 is the existence/permission probe — must return 0
    // when the target thread exists.
    let me = unsafe { pthread_self() };
    let rc = unsafe { __pthread_kill(me, 0) };
    assert_eq!(rc, 0);
}

#[test]
fn under_pthread_kill_invalid_signum_returns_einval() {
    let me = unsafe { pthread_self() };
    let rc = unsafe { __pthread_kill(me, 65) };
    assert_eq!(rc, libc::EINVAL);
}

#[test]
fn under_pthread_key_delete_freshly_created_key_returns_zero() {
    let mut key: libc::pthread_key_t = 0;
    let rc = unsafe { pthread_key_create(&mut key, None) };
    assert_eq!(rc, 0);
    let rc = unsafe { __pthread_key_delete(key) };
    assert_eq!(rc, 0);
}

// ---------------------------------------------------------------------------
// Glibc reserved-namespace aliases:
// __pthread_cond_init / __pthread_cond_destroy / __pthread_cond_timedwait
// __pthread_attr_init / __pthread_attr_destroy
// ---------------------------------------------------------------------------

#[test]
fn under_pthread_cond_init_destroy_round_trip() {
    let mut cond: libc::pthread_cond_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { __pthread_cond_init(&mut cond, std::ptr::null()) };
    assert_eq!(rc, 0);
    let rc = unsafe { __pthread_cond_destroy(&mut cond) };
    assert_eq!(rc, 0);
}

#[test]
fn under_pthread_cond_timedwait_returns_etimedout_on_past_deadline() {
    let mut cond: libc::pthread_cond_t = unsafe { std::mem::zeroed() };
    let mut mutex: libc::pthread_mutex_t = unsafe { std::mem::zeroed() };
    unsafe {
        assert_eq!(__pthread_cond_init(&mut cond, std::ptr::null()), 0);
        assert_eq!(pthread_mutex_init(&mut mutex, std::ptr::null()), 0);
    }
    // abstime in the past — timedwait must return ETIMEDOUT immediately.
    let abstime = libc::timespec {
        tv_sec: 1,
        tv_nsec: 0,
    };
    unsafe {
        assert_eq!(pthread_mutex_lock(&mut mutex), 0);
        let rc = __pthread_cond_timedwait(&mut cond, &mut mutex, &abstime);
        assert_eq!(rc, libc::ETIMEDOUT);
        assert_eq!(pthread_mutex_unlock(&mut mutex), 0);
        assert_eq!(__pthread_cond_destroy(&mut cond), 0);
        assert_eq!(pthread_mutex_destroy(&mut mutex), 0);
    }
}

#[test]
fn under_pthread_attr_init_destroy_round_trip() {
    let mut attr: libc::pthread_attr_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { __pthread_attr_init(&mut attr) };
    assert_eq!(rc, 0);
    let rc = unsafe { __pthread_attr_destroy(&mut attr) };
    assert_eq!(rc, 0);
}

#[test]
fn under_pthread_attr_destroy_on_uninitialized_returns_einval() {
    // A zero-initialized attr was never registered as managed —
    // destroy must reject it (matches public pthread_attr_destroy).
    let mut attr: libc::pthread_attr_t = unsafe { std::mem::zeroed() };
    let rc = unsafe { __pthread_attr_destroy(&mut attr) };
    assert_eq!(rc, libc::EINVAL);
}

// ---------------------------------------------------------------------------
// Futex mutex contention (bd-xh08pf)
//
// Relocated from the dead `#[cfg(test)] mod tests` block in pthread_abi.rs. The
// counters it reads were already exposed for exactly this purpose —
// `pthread_mutex_branch_counters_for_tests` (pthread_abi.rs:2372) — so this is a
// relocation rather than a rewrite; the only change is to how it waits.
//
// THE ORIGINAL SLEPT 10 ms and then asserted the wait counter had moved, i.e. it
// assumed the worker had reached the futex within that window. This suite
// already has timing tests that fail under parallel test-binary load
// (bd-d3tvn3), and a fixed sleep is that shape. Replaced with a BOUNDED POLL: it
// waits for the event it needs, up to a generous ceiling, and fails loudly
// naming what it was waiting for. That cannot flake under load; it can only be
// slow.
//
// HONEST LIMIT, which the original shared and did not state: these counters are
// PROCESS-GLOBAL, so `>= before + 1` can also be satisfied by another test
// contending a different mutex concurrently. This is therefore a smoke test that
// contention reaches the futex path, not an attribution of these particular
// increments to this particular mutex. It can pass for the wrong reason; it
// cannot fail spuriously.
// ---------------------------------------------------------------------------

#[test]
fn futex_mutex_contention_increments_wait_and_wake_counters() {
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant};

    let boxed: Box<libc::pthread_mutex_t> = Box::new(unsafe { std::mem::zeroed() });
    let mutex = Box::into_raw(boxed);

    // SAFETY: `mutex` is a live, uniquely-owned mutex object for this test.
    unsafe {
        assert_eq!(pthread_mutex_init(mutex, ptr::null()), 0);
        assert_eq!(pthread_mutex_lock(mutex), 0);
    }

    let before = pthread_mutex_branch_counters_for_tests();
    let barrier = Arc::new(Barrier::new(2));
    let barrier_worker = Arc::clone(&barrier);
    let mutex_addr = mutex as usize;

    let worker = std::thread::spawn(move || {
        barrier_worker.wait();
        // SAFETY: pointer identity is stable for the lifetime of this test, and
        // the main thread does not free the mutex until after the join below.
        unsafe {
            let m = mutex_addr as *mut libc::pthread_mutex_t;
            assert_eq!(pthread_mutex_lock(m), 0);
            assert_eq!(pthread_mutex_unlock(m), 0);
        }
    });

    barrier.wait();

    // Wait for the worker to actually BLOCK, rather than sleeping and hoping.
    // The wait-branch counter moving is the observable that it reached the futex.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if pthread_mutex_branch_counters_for_tests().1 > before.1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "worker never reached the futex wait branch within 5s: before={before:?} \
             now={:?} — the contention path was not exercised",
            pthread_mutex_branch_counters_for_tests()
        );
        std::thread::yield_now();
    }

    // SAFETY: still holding the lock taken above.
    unsafe { assert_eq!(pthread_mutex_unlock(mutex), 0) };
    worker.join().expect("contending worker panicked");

    let after = pthread_mutex_branch_counters_for_tests();
    assert!(
        after.0 > before.0,
        "spin branch counter did not increase: before={before:?} after={after:?}"
    );
    assert!(
        after.1 > before.1,
        "wait branch counter did not increase: before={before:?} after={after:?}"
    );
    assert!(
        after.2 > before.2,
        "wake branch counter did not increase: before={before:?} after={after:?}"
    );

    // SAFETY: the worker has joined, so no other thread references the mutex.
    unsafe {
        assert_eq!(pthread_mutex_destroy(mutex), 0);
        drop(Box::from_raw(mutex));
    }
}
