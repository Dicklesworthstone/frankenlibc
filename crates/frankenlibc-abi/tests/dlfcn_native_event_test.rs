//! Native event-loop imports, cross-family protocols and version/provider parity.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use frankenlibc_abi::{
    dlfcn_abi as dl, glibc_internal_abi as internal, poll_abi as poll, signal_abi as signal,
    unistd_abi as unistd,
};
use frankenlibc_core::elf::ElfLoader;

#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;

const SOURCE: &str = include_str!("fixtures/native_event_runtime.c");
const CHILD: &str = "FRANKENLIBC_EVENT_RUNTIME_CHILD";
type Open = unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void;
type Close = unsafe extern "C" fn(*mut c_void) -> c_int;
type Sym = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type Function = unsafe extern "C" fn(u32) -> *mut c_void;
type Dynamic = unsafe extern "C" fn(*const c_char, *const c_char, *mut c_int) -> *mut c_void;

fn symbols() -> Vec<(&'static str, &'static str, *const ())> {
    [
        ("poll", "GLIBC_2.2.5", poll::poll as *const ()),
        ("ppoll", "GLIBC_2.4", poll::ppoll as *const ()),
        ("select", "GLIBC_2.2.5", poll::select as *const ()),
        ("pselect", "GLIBC_2.2.5", poll::pselect as *const ()),
        (
            "epoll_create",
            "GLIBC_2.3.2",
            poll::epoll_create as *const (),
        ),
        (
            "epoll_create1",
            "GLIBC_2.9",
            poll::epoll_create1 as *const (),
        ),
        ("epoll_ctl", "GLIBC_2.3.2", poll::epoll_ctl as *const ()),
        ("epoll_wait", "GLIBC_2.3.2", poll::epoll_wait as *const ()),
        ("epoll_pwait", "GLIBC_2.6", poll::epoll_pwait as *const ()),
        ("eventfd", "GLIBC_2.7", poll::eventfd as *const ()),
        (
            "timerfd_create",
            "GLIBC_2.8",
            poll::timerfd_create as *const (),
        ),
        (
            "timerfd_settime",
            "GLIBC_2.8",
            poll::timerfd_settime as *const (),
        ),
        (
            "timerfd_gettime",
            "GLIBC_2.8",
            poll::timerfd_gettime as *const (),
        ),
        ("signal", "GLIBC_2.2.5", signal::signal as *const ()),
        ("raise", "GLIBC_2.2.5", signal::raise as *const ()),
        ("kill", "GLIBC_2.2.5", signal::kill as *const ()),
        ("killpg", "GLIBC_2.2.5", signal::killpg as *const ()),
        (
            "sigemptyset",
            "GLIBC_2.2.5",
            signal::sigemptyset as *const (),
        ),
        ("sigfillset", "GLIBC_2.2.5", signal::sigfillset as *const ()),
        ("sigaddset", "GLIBC_2.2.5", signal::sigaddset as *const ()),
        ("sigdelset", "GLIBC_2.2.5", signal::sigdelset as *const ()),
        (
            "sigismember",
            "GLIBC_2.2.5",
            signal::sigismember as *const (),
        ),
        ("sigandset", "GLIBC_2.2.5", signal::sigandset as *const ()),
        ("sigorset", "GLIBC_2.2.5", signal::sigorset as *const ()),
        (
            "sigisemptyset",
            "GLIBC_2.2.5",
            signal::sigisemptyset as *const (),
        ),
        (
            "sigprocmask",
            "GLIBC_2.2.5",
            signal::sigprocmask as *const (),
        ),
        ("sigpending", "GLIBC_2.2.5", signal::sigpending as *const ()),
        ("sigsuspend", "GLIBC_2.2.5", signal::sigsuspend as *const ()),
        ("sigaction", "GLIBC_2.2.5", signal::sigaction as *const ()),
        (
            "sigaltstack",
            "GLIBC_2.2.5",
            signal::sigaltstack as *const (),
        ),
        (
            "siginterrupt",
            "GLIBC_2.2.5",
            signal::siginterrupt as *const (),
        ),
        ("sigwait", "GLIBC_2.2.5", signal::sigwait as *const ()),
        ("sigqueue", "GLIBC_2.2.5", unistd::sigqueue as *const ()),
        (
            "sigwaitinfo",
            "GLIBC_2.2.5",
            unistd::sigwaitinfo as *const (),
        ),
        (
            "sigtimedwait",
            "GLIBC_2.2.5",
            unistd::sigtimedwait as *const (),
        ),
        ("pause", "GLIBC_2.2.5", signal::pause as *const ()),
        (
            "sigabbrev_np",
            "GLIBC_2.32",
            signal::sigabbrev_np as *const (),
        ),
        (
            "sigdescr_np",
            "GLIBC_2.32",
            signal::sigdescr_np as *const (),
        ),
        ("signalfd", "GLIBC_2.7", unistd::signalfd as *const ()),
        ("tgkill", "GLIBC_2.30", unistd::tgkill as *const ()),
        (
            "__libc_current_sigrtmin",
            "GLIBC_2.2.5",
            signal::__libc_current_sigrtmin as *const (),
        ),
        (
            "__libc_current_sigrtmax",
            "GLIBC_2.2.5",
            signal::__libc_current_sigrtmax as *const (),
        ),
        ("bsd_signal", "GLIBC_2.2.5", unistd::bsd_signal as *const ()),
    ]
    .into_iter()
    .chain(asynchronous_symbols())
    .collect()
}

fn asynchronous_symbols() -> [(&'static str, &'static str, *const ()); 33] {
    [
        (
            "timer_create",
            "GLIBC_2.3.3",
            unistd::timer_create as *const (),
        ),
        (
            "timer_delete",
            "GLIBC_2.3.3",
            unistd::timer_delete as *const (),
        ),
        (
            "timer_settime",
            "GLIBC_2.3.3",
            unistd::timer_settime as *const (),
        ),
        (
            "timer_gettime",
            "GLIBC_2.3.3",
            unistd::timer_gettime as *const (),
        ),
        (
            "timer_getoverrun",
            "GLIBC_2.3.3",
            unistd::timer_getoverrun as *const (),
        ),
        ("aio_read", "GLIBC_2.2.5", unistd::aio_read as *const ()),
        ("aio_write", "GLIBC_2.2.5", unistd::aio_write as *const ()),
        ("aio_error", "GLIBC_2.2.5", unistd::aio_error as *const ()),
        ("aio_return", "GLIBC_2.2.5", unistd::aio_return as *const ()),
        (
            "aio_suspend",
            "GLIBC_2.2.5",
            unistd::aio_suspend as *const (),
        ),
        ("aio_cancel", "GLIBC_2.2.5", unistd::aio_cancel as *const ()),
        ("aio_fsync", "GLIBC_2.2.5", unistd::aio_fsync as *const ()),
        ("aio_init", "GLIBC_2.2.5", unistd::aio_init as *const ()),
        ("lio_listio", "GLIBC_2.4", unistd::lio_listio as *const ()),
        ("aio_read64", "GLIBC_2.2.5", unistd::aio_read64 as *const ()),
        (
            "aio_write64",
            "GLIBC_2.2.5",
            unistd::aio_write64 as *const (),
        ),
        (
            "aio_error64",
            "GLIBC_2.2.5",
            unistd::aio_error64 as *const (),
        ),
        (
            "aio_return64",
            "GLIBC_2.2.5",
            unistd::aio_return64 as *const (),
        ),
        (
            "aio_suspend64",
            "GLIBC_2.2.5",
            unistd::aio_suspend64 as *const (),
        ),
        (
            "aio_cancel64",
            "GLIBC_2.2.5",
            unistd::aio_cancel64 as *const (),
        ),
        (
            "aio_fsync64",
            "GLIBC_2.2.5",
            unistd::aio_fsync64 as *const (),
        ),
        (
            "lio_listio64",
            "GLIBC_2.4",
            unistd::lio_listio64 as *const (),
        ),
        ("mq_open", "GLIBC_2.3.4", unistd::mq_open as *const ()),
        ("mq_close", "GLIBC_2.3.4", unistd::mq_close as *const ()),
        ("mq_unlink", "GLIBC_2.3.4", unistd::mq_unlink as *const ()),
        ("mq_send", "GLIBC_2.3.4", unistd::mq_send as *const ()),
        ("mq_receive", "GLIBC_2.3.4", unistd::mq_receive as *const ()),
        ("mq_getattr", "GLIBC_2.3.4", unistd::mq_getattr as *const ()),
        ("mq_setattr", "GLIBC_2.3.4", unistd::mq_setattr as *const ()),
        (
            "mq_timedsend",
            "GLIBC_2.3.4",
            unistd::mq_timedsend as *const (),
        ),
        (
            "mq_timedreceive",
            "GLIBC_2.3.4",
            unistd::mq_timedreceive as *const (),
        ),
        ("mq_notify", "GLIBC_2.3.4", unistd::mq_notify as *const ()),
        (
            "__mq_open_2",
            "GLIBC_2.7",
            internal::__mq_open_2 as *const (),
        ),
    ]
}

struct Api {
    open: Open,
    close: Close,
    sym: Sym,
    native: bool,
}

impl Api {
    fn new(native: bool) -> Self {
        if native {
            Self {
                open: dl::dlopen,
                close: dl::dlclose,
                sym: dl::dlsym,
                native,
            }
        } else {
            // SAFETY: the oracle rejects our interposed entry points and
            // returns host functions with these exact declared signatures.
            unsafe {
                Self {
                    open: dlsym_oracle::host_fn(c"dlopen", dl::dlopen as *const ()),
                    close: dlsym_oracle::host_fn(c"dlclose", dl::dlclose as *const ()),
                    sym: dlsym_oracle::host_fn(c"dlsym", dl::dlsym as *const ()),
                    native,
                }
            }
        }
    }

    fn open(&self, path: &Path) -> *mut c_void {
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        let handle = unsafe { (self.open)(name.as_ptr(), libc::RTLD_NOW) };
        assert!(!handle.is_null(), "open {path:?}");
        if self.native {
            assert!(
                dl::native_dso_handle_for_tests(handle),
                "host fallback: {path:?}"
            );
        }
        handle
    }

    fn symbol(&self, handle: *mut c_void, name: &CStr) -> *mut c_void {
        let address = unsafe { (self.sym)(handle, name.as_ptr()) };
        assert!(!address.is_null(), "missing {name:?}");
        address
    }
}

struct Fixture {
    path: PathBuf,
}

impl Fixture {
    fn new(got: bool, native: bool) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "frankenlibc-native-event-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir(&dir).unwrap();
        let source = dir.join("fixture.c");
        let path = dir.join("fixture.so");
        std::fs::write(&source, SOURCE).unwrap();
        let mut command = Command::new("gcc");
        command.args([
            "-shared",
            "-fPIC",
            "-O2",
            "-fno-builtin",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wl,--hash-style=both",
        ]);
        if native {
            command.arg("-nostdlib");
        }
        // The GNU oracle links normally so its imports acquire the current
        // header ABI versions. Unversioned glibc timer/list-I/O relocations
        // select older compatibility implementations with different ABIs.
        // The native fixture stays dependency-free to prohibit host fallback.
        if got {
            command.arg("-fno-plt");
        }
        let output = command
            .arg(&source)
            .arg("-o")
            .arg(&path)
            .output()
            .expect("gcc is required");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let bytes = std::fs::read(&path).unwrap();
        let object = ElfLoader::new(0).parse(&bytes).unwrap();
        if native {
            assert!(
                object.needed_libraries.is_empty(),
                "host dependencies would mask missing bindings"
            );
        }
        for (name, _, _) in symbols() {
            assert!(
                object
                    .undefined_symbols()
                    .any(|(_, symbol)| object.symbol_name(symbol) == Some(name)),
                "fixture did not import {name}"
            );
        }
        Self { path }
    }
}

fn exercise(native: bool) {
    let api = Api::new(native);
    for got in [false, true] {
        let fixture = Fixture::new(got, native);
        let handle = api.open(&fixture.path);
        let direct: Function =
            unsafe { std::mem::transmute(api.symbol(handle, c"event_function")) };
        let dynamic: Dynamic = unsafe { std::mem::transmute(api.symbol(handle, c"event_dynamic")) };
        for (index, (name, version, expected)) in symbols().into_iter().enumerate() {
            let actual = unsafe { direct(index as u32) };
            let merged = asynchronous_symbols()
                .iter()
                .any(|(entry, _, _)| *entry == name);
            let old_compatibility = merged && matches!(version, "GLIBC_2.3.3" | "GLIBC_2.4");
            let name = CString::new(name).unwrap();
            let version = CString::new(version).unwrap();
            let expected = if native {
                expected as *mut c_void
            } else {
                unsafe { dlsym_oracle::host_addr(&name, expected) }
            };
            assert_eq!(actual, expected, "wrong provider for {name:?}");
            for required in [std::ptr::null(), version.as_ptr()] {
                let mut error = -1;
                assert_eq!(
                    unsafe { dynamic(name.as_ptr(), required, &mut error) },
                    actual
                );
                assert_eq!(error, 0);
            }
            for requested in [c"GLIBC_2.34", c"FRANKENLIBC_EVENT_MISSING_VERSION"] {
                let mut error = -1;
                let resolved = unsafe { dynamic(name.as_ptr(), requested.as_ptr(), &mut error) };
                if merged && requested == c"GLIBC_2.34" {
                    assert_eq!(resolved, actual);
                    assert_eq!(error, 0);
                } else {
                    assert!(resolved.is_null());
                    assert_eq!(error, 1, "version rejection must set dlerror");
                }
            }
            if native && old_compatibility {
                let mut error = -1;
                assert!(
                    unsafe { dynamic(name.as_ptr(), c"GLIBC_2.2.5".as_ptr(), &mut error) }
                        .is_null()
                );
                assert_eq!(error, 1, "incompatible historical ABI must be rejected");
            }
        }
        type Run = unsafe extern "C" fn() -> c_int;
        for name in [
            c"event_readiness_protocol",
            c"event_epoll_socket_protocol",
            c"event_timer_protocol",
            c"event_signal_sets_protocol",
            c"event_signal_wait_protocol",
            c"event_signal_handler_protocol",
            c"event_posix_timer_protocol",
        ] {
            let run: Run = unsafe { std::mem::transmute(api.symbol(handle, name)) };
            assert_eq!(unsafe { run() }, 0, "{name:?}: failing C protocol line");
        }
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(fixture.path.with_extension("data"))
            .unwrap();
        type RunAio = unsafe extern "C" fn(c_int) -> c_int;
        let run: RunAio = unsafe { std::mem::transmute(api.symbol(handle, c"event_aio_protocol")) };
        assert_eq!(unsafe { run(file.as_raw_fd()) }, 0, "AIO protocol line");
        let queue_name = CString::new(format!(
            "/{}",
            fixture
                .path
                .parent()
                .unwrap()
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
        ))
        .unwrap();
        type RunQueue = unsafe extern "C" fn(*const c_char) -> c_int;
        let queue: RunQueue =
            unsafe { std::mem::transmute(api.symbol(handle, c"event_mqueue_protocol")) };
        assert_eq!(
            unsafe { queue(queue_name.as_ptr()) },
            0,
            "message queue protocol line"
        );
        assert_eq!(unsafe { (api.close)(handle) }, 0);
    }
}

#[test]
fn native_event_runtime_protocols_and_versions() {
    if let Ok(provider) = std::env::var(CHILD) {
        assert!(matches!(provider.as_str(), "host" | "native"));
        exercise(provider == "native");
        return;
    }
    // A fresh process owns each runtime policy and loader namespace. A host
    // fallback cannot count as a successful native test, even in interpose mode.
    for (provider, mode) in [
        ("host", "strict"),
        ("native", "strict"),
        ("native", "hardened"),
    ] {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "native_event_runtime_protocols_and_versions",
                "--nocapture",
            ])
            .env(CHILD, provider)
            .env("FRANKENLIBC_MODE", mode);
        // SAFETY: this child-side hook makes only an async-signal-safe raw
        // syscall before exec. Every harness thread inherits SIGUSR1 blocked;
        // the fixture unblocks only its current thread. Process-directed queue
        // delivery therefore returns from the callback on that thread before
        // dlclose can unmap its code, rather than racing another harness thread.
        unsafe {
            command.pre_exec(|| {
                let mask = 1u64 << (libc::SIGUSR1 - 1);
                frankenlibc_core::syscall::sys_rt_sigprocmask(
                    libc::SIG_BLOCK,
                    (&raw const mask).cast(),
                    std::ptr::null_mut(),
                    std::mem::size_of::<u64>(),
                )
                .map_err(std::io::Error::from_raw_os_error)
            });
        }
        let mut child = command.spawn().unwrap();
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                assert!(status.success(), "{provider}/{mode}: {status}");
                break;
            }
            if start.elapsed() > Duration::from_secs(40) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("{provider}/{mode}: timeout");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}
