#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // live host-glibc seteuid/setegid oracle

//! Gate for seteuid/setegid vs live host glibc (bd-nb3egy, and the EINVAL half
//! originally filed as bd-40ymct).
//!
//! Two separable defects, so two kinds of assertion:
//!
//! 1. `(uid_t)-1` rejection. glibc rejects `(uid_t)-1` / `(gid_t)-1` with
//!    EINVAL; fl routed through setreuid/setregid, which read -1 as "no change"
//!    and returned 0. Directly observable from the return value and errno.
//!
//! 2. Which syscall is issued. glibc issues `setresuid(-1, euid, -1)`; fl issued
//!    `setreuid(-1, euid)`, which additionally moves the saved-set-user-ID to the
//!    new euid whenever it differs from the old real UID — destroying the
//!    caller's ability to regain a dropped privilege. That difference is
//!    invisible to an unprivileged test (it cannot move an ID at all), so it is
//!    gated by tracing the syscall the call actually issues.
//!
//! glibc is reached by dlsym, and every arm asserts its glibc entry point is at
//! a different address from fl's, so the gate cannot degrade into fl-vs-fl.
//! No mocks. All cases here change no credentials, so they are safe in-process.

use std::ffi::{c_int, c_void};

unsafe extern "C" {
    fn dlopen(filename: *const i8, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const i8) -> *mut c_void;
    fn __errno_location() -> *mut c_int;
}

/// `seteuid`/`setegid` share this shape (uid_t and gid_t are both u32).
type SetEffectiveIdFn = unsafe extern "C" fn(u32) -> c_int;

fn errno() -> c_int {
    unsafe { *__errno_location() }
}

/// Resolve a symbol from the live host glibc, asserting it is not fl's own.
fn glibc_sym(name: &std::ffi::CStr, fl_addr: usize) -> SetEffectiveIdFn {
    unsafe {
        let handle = dlopen(c"libc.so.6".as_ptr(), 2 /* RTLD_NOW */);
        assert!(!handle.is_null(), "dlopen(libc.so.6) failed");
        let sym = dlsym(handle, name.as_ptr());
        assert!(!sym.is_null(), "dlsym({name:?}) failed");
        assert_ne!(
            sym as usize, fl_addr,
            "{name:?} resolved to fl's own symbol — the two arms are not distinct"
        );
        std::mem::transmute::<*mut c_void, SetEffectiveIdFn>(sym)
    }
}

fn glibc_seteuid() -> SetEffectiveIdFn {
    glibc_sym(
        c"seteuid",
        frankenlibc_abi::unistd_abi::seteuid as *const () as usize,
    )
}

fn glibc_setegid() -> SetEffectiveIdFn {
    glibc_sym(
        c"setegid",
        frankenlibc_abi::unistd_abi::setegid as *const () as usize,
    )
}

#[test]
fn seteuid_minus_one_is_einval_like_glibc() {
    let g_fn = glibc_seteuid();
    let bad = libc::uid_t::MAX; // (uid_t)-1
    unsafe { *__errno_location() = 0 };
    let g = unsafe { g_fn(bad) };
    let g_err = errno();
    unsafe { *__errno_location() = 0 };
    let f = unsafe { frankenlibc_abi::unistd_abi::seteuid(bad) };
    let f_err = errno();
    assert_eq!(f, g, "seteuid(-1) rc: fl={f} glibc={g}");
    assert_eq!(g, -1, "glibc seteuid(-1) must fail");
    assert_eq!(f_err, g_err, "seteuid(-1) errno: fl={f_err} glibc={g_err}");
    assert_eq!(
        g_err,
        libc::EINVAL,
        "glibc seteuid(-1) errno must be EINVAL"
    );
}

#[test]
fn setegid_minus_one_is_einval_like_glibc() {
    let g_fn = glibc_setegid();
    let bad = libc::gid_t::MAX; // (gid_t)-1
    unsafe { *__errno_location() = 0 };
    let g = unsafe { g_fn(bad) };
    let g_err = errno();
    unsafe { *__errno_location() = 0 };
    let f = unsafe { frankenlibc_abi::unistd_abi::setegid(bad) };
    let f_err = errno();
    assert_eq!(f, g, "setegid(-1) rc: fl={f} glibc={g}");
    assert_eq!(g, -1, "glibc setegid(-1) must fail");
    assert_eq!(f_err, g_err, "setegid(-1) errno: fl={f_err} glibc={g_err}");
    assert_eq!(
        g_err,
        libc::EINVAL,
        "glibc setegid(-1) errno must be EINVAL"
    );
}

#[test]
fn seteuid_to_current_euid_succeeds() {
    // Setting the effective uid to its current value is a no-op that must
    // succeed (no privilege needed), in both impls.
    let g_fn = glibc_seteuid();
    let cur = unsafe { libc::geteuid() };
    let f = unsafe { frankenlibc_abi::unistd_abi::seteuid(cur) };
    assert_eq!(f, 0, "fl seteuid(current euid) should succeed");
    let g = unsafe { g_fn(cur) };
    assert_eq!(g, 0, "glibc seteuid(current euid) should succeed");
}

/// Traces which credential syscall a call actually issues.
///
/// The saved-set-ID half of bd-nb3egy cannot be observed from return values by
/// an unprivileged process: it may only set an effective ID to one it already
/// holds, and the kernel leaves the saved ID alone in exactly that case. So we
/// observe the request instead of its effect. x86_64 only — this reads the
/// syscall number and argument registers directly.
#[cfg(target_arch = "x86_64")]
mod issued_syscall {
    use std::ffi::{c_int, c_long, c_void};

    const PTRACE_TRACEME: c_int = 0;
    const PTRACE_KILL: c_int = 8;
    const PTRACE_GETREGS: c_int = 12;
    const PTRACE_SYSCALL: c_int = 24;
    const SIGSTOP: c_int = 19;
    /// x86_64 leaves -ENOSYS in rax at a syscall-ENTRY stop; at the matching
    /// exit stop rax holds the result. Only entry stops carry intact arguments.
    const ENTRY_RAX: u64 = -(libc::ENOSYS as i64) as u64;

    unsafe extern "C" {
        fn fork() -> c_int;
        fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
        fn raise(sig: c_int) -> c_int;
        fn ptrace(request: c_int, pid: c_int, addr: *mut c_void, data: *mut c_void) -> c_long;
        fn _exit(code: c_int) -> !;
    }

    /// A credential syscall as the kernel receives it. Arguments are truncated
    /// to 32 bits because uid_t/gid_t are 32-bit: glibc passes -1 widened from
    /// `long` (0xffff_ffff_ffff_ffff) and fl passes `u32::MAX` (0x0000_0000_ffff_ffff),
    /// which are the same request — the kernel reads only the low half.
    #[derive(Debug, PartialEq, Eq)]
    pub struct Issued {
        pub nr: c_long,
        pub args: [u32; 3],
    }

    fn is_credential_syscall(nr: c_long) -> bool {
        nr == libc::SYS_setuid
            || nr == libc::SYS_setreuid
            || nr == libc::SYS_setresuid
            || nr == libc::SYS_setgid
            || nr == libc::SYS_setregid
            || nr == libc::SYS_setresgid
    }

    fn stopped(status: c_int) -> bool {
        (status & 0xff) == 0x7f
    }

    /// Run `call` in a forked child under ptrace and report the first credential
    /// syscall it issues, or `None` if ptrace is restricted (yama/container).
    ///
    /// The child is single-threaded (fork drops the other threads), which also
    /// keeps glibc on its plain-syscall path instead of the nptl setxid
    /// broadcast, so the trace shows the request itself.
    pub fn observe(call: impl FnOnce()) -> Option<Issued> {
        let null = std::ptr::null_mut::<c_void>();
        unsafe {
            let child = fork();
            assert!(child >= 0, "fork failed");
            if child == 0 {
                // Child: opt into tracing, stop so the parent can attach to the
                // syscall stream, then make the one call under test.
                if ptrace(PTRACE_TRACEME, 0, null, null) != 0 {
                    _exit(2);
                }
                raise(SIGSTOP);
                call();
                _exit(0);
            }

            let mut status: c_int = 0;
            if waitpid(child, &mut status, 0) != child || !stopped(status) {
                ptrace(PTRACE_KILL, child, null, null);
                let _ = waitpid(child, &mut status, 0);
                return None;
            }

            let mut found = None;
            loop {
                if ptrace(PTRACE_SYSCALL, child, null, null) != 0 {
                    break;
                }
                if waitpid(child, &mut status, 0) != child || !stopped(status) {
                    break; // child exited or died before issuing one
                }
                let mut regs: libc::user_regs_struct = std::mem::zeroed();
                if ptrace(
                    PTRACE_GETREGS,
                    child,
                    null,
                    (&raw mut regs).cast::<c_void>(),
                ) != 0
                {
                    break;
                }
                let nr = regs.orig_rax as c_long;
                if regs.rax == ENTRY_RAX && is_credential_syscall(nr) {
                    found = Some(Issued {
                        nr,
                        args: [regs.rdi as u32, regs.rsi as u32, regs.rdx as u32],
                    });
                    break;
                }
            }

            ptrace(PTRACE_KILL, child, null, null);
            let _ = waitpid(child, &mut status, 0);
            found
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[test]
fn seteuid_issues_setresuid_leaving_saved_uid_alone() {
    let g_fn = glibc_seteuid();
    let cur = unsafe { libc::geteuid() };

    let Some(g) = issued_syscall::observe(|| {
        unsafe { g_fn(cur) };
    }) else {
        eprintln!("ptrace restricted; skipping");
        return;
    };
    let f = issued_syscall::observe(|| {
        unsafe { frankenlibc_abi::unistd_abi::seteuid(cur) };
    })
    .expect("ptrace worked for the glibc arm, so it must work for fl's");

    assert_eq!(
        g.nr,
        libc::SYS_setresuid,
        "glibc seteuid must issue setresuid, got nr={}",
        g.nr
    );
    assert_eq!(
        g.args,
        [u32::MAX, cur, u32::MAX],
        "glibc seteuid must issue setresuid(-1, euid, -1)"
    );
    assert_eq!(
        f, g,
        "seteuid issued syscall: fl={f:?} glibc={g:?} — setreuid(-1, euid) would \
         also move the saved-set-user-ID"
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn setegid_issues_setresgid_leaving_saved_gid_alone() {
    let g_fn = glibc_setegid();
    let cur = unsafe { libc::getegid() };

    let Some(g) = issued_syscall::observe(|| {
        unsafe { g_fn(cur) };
    }) else {
        eprintln!("ptrace restricted; skipping");
        return;
    };
    let f = issued_syscall::observe(|| {
        unsafe { frankenlibc_abi::unistd_abi::setegid(cur) };
    })
    .expect("ptrace worked for the glibc arm, so it must work for fl's");

    assert_eq!(
        g.nr,
        libc::SYS_setresgid,
        "glibc setegid must issue setresgid, got nr={}",
        g.nr
    );
    assert_eq!(
        g.args,
        [u32::MAX, cur, u32::MAX],
        "glibc setegid must issue setresgid(-1, egid, -1)"
    );
    assert_eq!(
        f, g,
        "setegid issued syscall: fl={f:?} glibc={g:?} — setregid(-1, egid) would \
         also move the saved-set-group-ID"
    );
}

/// Trace real kernel calls in every pthread: unchanged IDs in an unprivileged
/// process cannot distinguish a process-wide change from a calling-task-only
/// syscall. All credential calls here run in isolated child processes.
#[cfg(all(target_arch = "x86_64", not(feature = "standalone")))]
mod process_wide {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};

    struct Workers {
        ready: AtomicU32,
        stop: AtomicBool,
    }

    extern "C" fn worker(argument: *mut c_void) -> *mut c_void {
        // SAFETY: both workers are joined before releasing this gate.
        let workers = unsafe { &*argument.cast::<Workers>() };
        unsafe { *__errno_location() = libc::EBADF };
        workers.ready.fetch_add(1, Ordering::Release);
        while !workers.stop.load(Ordering::Acquire) {
            std::hint::spin_loop();
        }
        // Internal setxid signal handlers must preserve the interrupted errno.
        usize::from(errno() != libc::EBADF) as *mut c_void
    }

    struct TraceGroup {
        pid: libc::pid_t,
        active: bool,
    }

    impl Drop for TraceGroup {
        fn drop(&mut self) {
            if self.active {
                unsafe {
                    libc::kill(-self.pid, libc::SIGKILL);
                    let mut status = 0;
                    while libc::waitpid(-self.pid, &mut status, libc::__WALL) > 0 {}
                }
            }
        }
    }

    #[repr(C)]
    #[derive(Default)]
    struct Notification {
        id: u64,
        tid: u32,
        flags: u32,
        number: i32,
        architecture: u32,
        instruction_pointer: u64,
        arguments: [u64; 6],
    }

    #[repr(C)]
    struct NotificationReply {
        id: u64,
        value: i64,
        error: i32,
        flags: u32,
    }

    /// Linux seccomp user notifications supply the actual issuing TID without
    /// requiring ptrace. CONTINUE executes each syscall normally: the observer
    /// does not emulate its return value or modify credentials itself. Only a
    /// forked observer and its child inherit this observational filter.
    unsafe fn credential_listener() -> c_int {
        let mut filter = vec![libc::sock_filter {
            code: 0x20, // BPF_LD | BPF_W | BPF_ABS: seccomp_data.nr
            jt: 0,
            jf: 0,
            k: 0,
        }];
        for number in [
            libc::SYS_setuid,
            libc::SYS_setreuid,
            libc::SYS_setresuid,
            libc::SYS_setgid,
            libc::SYS_setregid,
            libc::SYS_setresgid,
            libc::SYS_setgroups,
        ] {
            filter.push(libc::sock_filter {
                code: 0x15, // BPF_JMP | BPF_JEQ | BPF_K
                jt: 0,
                jf: 1,
                k: number as u32,
            });
            filter.push(libc::sock_filter {
                code: 0x06, // BPF_RET | BPF_K
                jt: 0,
                jf: 0,
                k: 0x7fc0_0000, // SECCOMP_RET_USER_NOTIF
            });
        }
        filter.push(libc::sock_filter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0x7fff_0000, // SECCOMP_RET_ALLOW
        });
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return -1;
            }
            libc::syscall(
                libc::SYS_seccomp,
                1, // SECCOMP_SET_MODE_FILTER
                8, // SECCOMP_FILTER_FLAG_NEW_LISTENER
                &program,
            ) as c_int
        }
    }

    fn observe(call: impl FnOnce() -> c_int, may_deny: bool) -> Option<usize> {
        observe_with_errno(call, may_deny, true)
    }

    fn observe_with_errno(
        call: impl FnOnce() -> c_int,
        may_deny: bool,
        preserve_errno: bool,
    ) -> Option<usize> {
        unsafe {
            let observer = libc::fork();
            assert!(observer >= 0, "fork failed");
            if observer == 0 {
                if libc::setpgid(0, 0) != 0 {
                    libc::_exit(81);
                }
                libc::alarm(15);
                let listener = credential_listener();
                if listener < 0 {
                    libc::_exit(77);
                }
                let child = libc::fork();
                if child < 0 {
                    libc::_exit(82);
                }
                if child == 0 {
                    libc::close(listener);
                    libc::alarm(15);
                    let workers = Workers {
                        ready: AtomicU32::new(0),
                        stop: AtomicBool::new(false),
                    };
                    let mut threads = [0 as libc::pthread_t; 2];
                    for thread in &mut threads {
                        if libc::pthread_create(
                            thread,
                            std::ptr::null(),
                            worker,
                            std::ptr::from_ref(&workers).cast_mut().cast(),
                        ) != 0
                        {
                            libc::_exit(78);
                        }
                    }
                    while workers.ready.load(Ordering::Acquire) != 2 {
                        std::hint::spin_loop();
                    }
                    *__errno_location() = libc::E2BIG;
                    let result = call();
                    let error = errno();
                    workers.stop.store(true, Ordering::Release);
                    for thread in threads {
                        let mut value = std::ptr::null_mut();
                        if libc::pthread_join(thread, &mut value) != 0 || !value.is_null() {
                            libc::_exit(79);
                        }
                    }
                    let correct = (result == 0 && (!preserve_errno || error == libc::E2BIG))
                        || (may_deny && result == -1 && error == libc::EPERM);
                    libc::_exit(if correct { 0 } else { 80 });
                }
                let mut issued = [0u32; 3];
                let mut count = 0usize;
                loop {
                    let mut status = 0;
                    let waited = libc::waitpid(child, &mut status, libc::WNOHANG);
                    if waited == child {
                        libc::_exit(
                            if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
                                count as c_int
                            } else {
                                83
                            },
                        );
                    }
                    if waited < 0 && errno() != libc::EINTR {
                        libc::_exit(84);
                    }
                    let mut descriptor = libc::pollfd {
                        fd: listener,
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    if libc::poll(&mut descriptor, 1, 10) <= 0
                        || descriptor.revents & libc::POLLIN == 0
                    {
                        continue;
                    }
                    let mut notification = Notification::default();
                    // _IOWR('!', 0, struct seccomp_notif), from linux/seccomp.h.
                    if libc::ioctl(listener, 0xc050_2100u64, &mut notification) != 0 {
                        if errno() == libc::EINTR || errno() == libc::ENOENT {
                            continue;
                        }
                        libc::_exit(85);
                    }
                    let reply = NotificationReply {
                        id: notification.id,
                        value: 0,
                        error: 0,
                        flags: 1, // SECCOMP_USER_NOTIF_FLAG_CONTINUE
                    };
                    // _IOWR('!', 1, struct seccomp_notif_resp).
                    if libc::ioctl(listener, 0xc018_2101u64, &reply) != 0 {
                        if errno() == libc::ENOENT {
                            continue;
                        }
                        libc::_exit(86);
                    }
                    if !issued[..count].contains(&notification.tid) {
                        if count == issued.len() {
                            libc::_exit(87);
                        }
                        issued[count] = notification.tid;
                        count += 1;
                    }
                }
            }
            let mut group = TraceGroup {
                pid: observer,
                active: true,
            };
            let mut status = 0;
            while libc::waitpid(observer, &mut status, 0) < 0 {
                assert_eq!(errno(), libc::EINTR, "waitpid failed");
            }
            assert!(
                libc::WIFEXITED(status),
                "credential observer failed: {status}"
            );
            group.active = false;
            let result = libc::WEXITSTATUS(status);
            if result == 77 {
                return None;
            }
            assert!(result <= 3, "credential observer error {result}");
            Some(result as usize)
        }
    }

    fn distinct_host_symbol(name: &std::ffi::CStr, implementation: *const ()) -> *const () {
        let handle = unsafe { dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW) };
        assert!(!handle.is_null());
        let host = unsafe { dlsym(handle, name.as_ptr()) };
        assert!(!host.is_null(), "host symbol missing: {name:?}");
        assert_ne!(host.cast_const().cast::<()>(), implementation);
        unsafe { libc::dlclose(handle) };
        // libc is a permanent dependency of the running test process.
        host.cast()
    }

    #[test]
    fn hosted_credential_changes_reach_every_pthread_like_glibc() {
        type SetOne = unsafe extern "C" fn(u32) -> c_int;
        type SetTwo = unsafe extern "C" fn(u32, u32) -> c_int;
        type SetThree = unsafe extern "C" fn(u32, u32, u32) -> c_int;
        type SetGroups = unsafe extern "C" fn(usize, *const u32) -> c_int;
        let cases = [
            (
                c"setuid",
                frankenlibc_abi::unistd_abi::setuid as *const (),
                1,
            ),
            (
                c"seteuid",
                frankenlibc_abi::unistd_abi::seteuid as *const (),
                1,
            ),
            (
                c"setreuid",
                frankenlibc_abi::unistd_abi::setreuid as *const (),
                2,
            ),
            (
                c"setresuid",
                frankenlibc_abi::unistd_abi::setresuid as *const (),
                3,
            ),
            (
                c"setgid",
                frankenlibc_abi::unistd_abi::setgid as *const (),
                1,
            ),
            (
                c"setegid",
                frankenlibc_abi::unistd_abi::setegid as *const (),
                1,
            ),
            (
                c"setregid",
                frankenlibc_abi::unistd_abi::setregid as *const (),
                2,
            ),
            (
                c"setresgid",
                frankenlibc_abi::unistd_abi::setresgid as *const (),
                3,
            ),
            (
                c"setgroups",
                frankenlibc_abi::unistd_abi::setgroups as *const (),
                4,
            ),
        ];
        for (name, implementation, arity) in cases {
            let host = distinct_host_symbol(name, implementation);
            let id = if name.to_bytes().contains(&b'u') {
                unsafe { libc::getuid() }
            } else {
                unsafe { libc::getgid() }
            };
            let invoke = |address: *const ()| unsafe {
                match arity {
                    1 => std::mem::transmute::<*const (), SetOne>(address)(id),
                    2 => std::mem::transmute::<*const (), SetTwo>(address)(u32::MAX, id),
                    3 => {
                        std::mem::transmute::<*const (), SetThree>(address)(u32::MAX, id, u32::MAX)
                    }
                    _ => std::mem::transmute::<*const (), SetGroups>(address)(0, std::ptr::null()),
                }
            };
            let Some(host_threads) = observe(|| invoke(host), arity == 4) else {
                eprintln!("seccomp user notifications unavailable; skipping credential trace");
                return;
            };
            assert_eq!(host_threads, 3, "GNU oracle {name:?}");
            let actual_threads = observe(|| invoke(implementation), arity == 4)
                .expect("seccomp notifications were available for the GNU oracle");
            assert_eq!(
                actual_threads, host_threads,
                "{name:?} left sibling pthreads with their previous credentials"
            );
        }
    }

    static SIGNAL_SETUID: AtomicUsize = AtomicUsize::new(0);
    static SIGNAL_UID: AtomicU32 = AtomicU32::new(0);
    static SIGNAL_RESULT: AtomicI32 = AtomicI32::new(-99);

    #[test]
    fn initgroups_applies_its_result_to_every_host_thread() {
        let implementation = frankenlibc_abi::unistd_abi::initgroups as *const ();
        let host = distinct_host_symbol(c"initgroups", implementation);
        for entry in [host, implementation] {
            let Some(threads) = observe_with_errno(
                || unsafe {
                    let initialize: unsafe extern "C" fn(*const i8, u32) -> c_int =
                        std::mem::transmute(entry);
                    initialize(c"frankenlibc-setxid-no-such-user".as_ptr(), libc::getgid())
                },
                true,
                // NSS lookups may change errno even when initgroups succeeds.
                false,
            ) else {
                eprintln!("seccomp user notifications unavailable; skipping initgroups trace");
                return;
            };
            assert_eq!(threads, 3, "initgroups bypassed coordinated setgroups");
        }
    }

    extern "C" fn change_uid_from_signal(_: c_int) {
        // SAFETY: the isolated child publishes a valid setuid function first.
        let set: unsafe extern "C" fn(u32) -> c_int =
            unsafe { std::mem::transmute(SIGNAL_SETUID.load(Ordering::Acquire)) };
        let result = unsafe { set(SIGNAL_UID.load(Ordering::Relaxed)) };
        SIGNAL_RESULT.store(result, Ordering::Release);
    }

    #[test]
    fn first_setuid_from_signal_handler_coordinates_host_threads() {
        let implementation = frankenlibc_abi::unistd_abi::setuid as *const ();
        let host = distinct_host_symbol(c"setuid", implementation);
        for entry in [host, implementation] {
            let Some(threads) = observe(
                || unsafe {
                    SIGNAL_UID.store(libc::getuid(), Ordering::Relaxed);
                    SIGNAL_SETUID.store(entry as usize, Ordering::Release);
                    let mut action: libc::sigaction = std::mem::zeroed();
                    action.sa_sigaction = change_uid_from_signal as *const () as usize;
                    if libc::sigaction(libc::SIGUSR1, &action, std::ptr::null_mut()) != 0
                        || libc::raise(libc::SIGUSR1) != 0
                    {
                        return -99;
                    }
                    SIGNAL_RESULT.load(Ordering::Acquire)
                },
                false,
            ) else {
                eprintln!("seccomp user notifications unavailable; skipping signal trace");
                return;
            };
            assert_eq!(threads, 3, "signal-context setuid skipped a pthread");
        }
    }

    #[test]
    fn native_backend_selection_does_not_enter_host_setxid() {
        let Some(threads) = observe(
            || unsafe {
                let previous =
                    frankenlibc_abi::pthread_abi::pthread_threading_swap_force_native_for_tests();
                let result = frankenlibc_abi::unistd_abi::setuid(libc::getuid());
                frankenlibc_abi::pthread_abi::pthread_threading_restore_for_tests(previous);
                result
            },
            false,
        ) else {
            eprintln!("seccomp user notifications unavailable; skipping native exclusion trace");
            return;
        };
        // This is a boundary check, not a claim that the native credential
        // protocol is complete: a native TCB must not enter host NPTL's list.
        assert_eq!(threads, 1, "native selection entered host setxid");
    }
}
