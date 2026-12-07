//! Event-loop runtime bindings for native plugins.
//!
//! Keep readiness waits, signals, event counters, timers and deadline clocks in
//! the same errno and cancellation domain as the socket and descriptor
//! frontends. Both native relocation binding and caller-relative lookup consume
//! this table.

use crate::{
    glibc_internal_abi as internal, poll_abi as poll, signal_abi as signal, stdlib_abi as stdlib,
    time_abi as time, unistd_abi as unistd,
};

pub(super) fn address(name: &str, version: Option<&str>) -> Option<u64> {
    if let Some(address) = asynchronous_address(name, version) {
        return Some(address);
    }
    if let Some(address) = clock_address(name, version) {
        return Some(address);
    }
    if let Some(address) = signal_address(name, version) {
        return Some(address);
    }
    let introduced = match name {
        "poll" | "select" | "pselect" => "GLIBC_2.2.5",
        "ppoll" => "GLIBC_2.4",
        "epoll_create" | "epoll_ctl" | "epoll_wait" => "GLIBC_2.3.2",
        "epoll_pwait" => "GLIBC_2.6",
        "epoll_create1" => "GLIBC_2.9",
        "eventfd" => "GLIBC_2.7",
        "timerfd_create" | "timerfd_settime" | "timerfd_gettime" => "GLIBC_2.8",
        "epoll_pwait2" => "GLIBC_2.35",
        _ => return None,
    };
    let supported = if cfg!(target_arch = "aarch64") && introduced != "GLIBC_2.35" {
        "GLIBC_2.17"
    } else {
        introduced
    };
    if version.is_some_and(|version| version != supported) {
        return None;
    }
    // Preserve the C-unwind cancellation points; do not add an adapter with
    // a narrower ABI or resolve the host's implementation by symbol name.
    let function = match name {
        "poll" => poll::poll as *const (),
        "ppoll" => poll::ppoll as *const (),
        "select" => poll::select as *const (),
        "pselect" => poll::pselect as *const (),
        "epoll_create" => poll::epoll_create as *const (),
        "epoll_create1" => poll::epoll_create1 as *const (),
        "epoll_ctl" => poll::epoll_ctl as *const (),
        "epoll_wait" => poll::epoll_wait as *const (),
        "epoll_pwait" => poll::epoll_pwait as *const (),
        "epoll_pwait2" => unistd::epoll_pwait2 as *const (),
        "eventfd" => poll::eventfd as *const (),
        "timerfd_create" => poll::timerfd_create as *const (),
        "timerfd_settime" => poll::timerfd_settime as *const (),
        "timerfd_gettime" => poll::timerfd_gettime as *const (),
        _ => return None,
    };
    Some(function as usize as u64)
}

fn asynchronous_address(name: &str, version: Option<&str>) -> Option<u64> {
    let (function, introduced) = match name {
        // The older x86-64 GLIBC_2.2.5 timer entry points use integer handles,
        // not the pointer-sized timer_t accepted by the native frontends.
        "timer_create" => (unistd::timer_create as *const (), "GLIBC_2.3.3"),
        "timer_delete" => (unistd::timer_delete as *const (), "GLIBC_2.3.3"),
        "timer_settime" => (unistd::timer_settime as *const (), "GLIBC_2.3.3"),
        "timer_gettime" => (unistd::timer_gettime as *const (), "GLIBC_2.3.3"),
        "timer_getoverrun" => (unistd::timer_getoverrun as *const (), "GLIBC_2.3.3"),
        "aio_read" => (unistd::aio_read as *const (), "GLIBC_2.2.5"),
        "aio_write" => (unistd::aio_write as *const (), "GLIBC_2.2.5"),
        "aio_error" => (unistd::aio_error as *const (), "GLIBC_2.2.5"),
        "aio_return" => (unistd::aio_return as *const (), "GLIBC_2.2.5"),
        "aio_suspend" => (unistd::aio_suspend as *const (), "GLIBC_2.2.5"),
        "aio_cancel" => (unistd::aio_cancel as *const (), "GLIBC_2.2.5"),
        "aio_fsync" => (unistd::aio_fsync as *const (), "GLIBC_2.2.5"),
        "aio_init" => (unistd::aio_init as *const (), "GLIBC_2.2.5"),
        // GLIBC_2.4 introduced the current list completion semantics. Keep
        // the distinct compatibility implementation out of this provider.
        "lio_listio" => (unistd::lio_listio as *const (), "GLIBC_2.4"),
        "aio_read64" => (unistd::aio_read64 as *const (), "GLIBC_2.2.5"),
        "aio_write64" => (unistd::aio_write64 as *const (), "GLIBC_2.2.5"),
        "aio_error64" => (unistd::aio_error64 as *const (), "GLIBC_2.2.5"),
        "aio_return64" => (unistd::aio_return64 as *const (), "GLIBC_2.2.5"),
        "aio_suspend64" => (unistd::aio_suspend64 as *const (), "GLIBC_2.2.5"),
        "aio_cancel64" => (unistd::aio_cancel64 as *const (), "GLIBC_2.2.5"),
        "aio_fsync64" => (unistd::aio_fsync64 as *const (), "GLIBC_2.2.5"),
        "lio_listio64" => (unistd::lio_listio64 as *const (), "GLIBC_2.4"),
        "mq_open" => (unistd::mq_open as *const (), "GLIBC_2.3.4"),
        "mq_close" => (unistd::mq_close as *const (), "GLIBC_2.3.4"),
        "mq_unlink" => (unistd::mq_unlink as *const (), "GLIBC_2.3.4"),
        "mq_send" => (unistd::mq_send as *const (), "GLIBC_2.3.4"),
        "mq_receive" => (unistd::mq_receive as *const (), "GLIBC_2.3.4"),
        "mq_getattr" => (unistd::mq_getattr as *const (), "GLIBC_2.3.4"),
        "mq_setattr" => (unistd::mq_setattr as *const (), "GLIBC_2.3.4"),
        "mq_timedsend" => (unistd::mq_timedsend as *const (), "GLIBC_2.3.4"),
        "mq_timedreceive" => (unistd::mq_timedreceive as *const (), "GLIBC_2.3.4"),
        "mq_notify" => (unistd::mq_notify as *const (), "GLIBC_2.3.4"),
        "__mq_open_2" => (internal::__mq_open_2 as *const (), "GLIBC_2.7"),
        _ => return None,
    };
    let baseline = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        introduced
    };
    // The librt interfaces moved into libc at GLIBC_2.34. Both versions
    // share the same native state, errno and cancellation frontends.
    if version.is_some_and(|requested| requested != baseline && requested != "GLIBC_2.34") {
        return None;
    }
    Some(function as usize as u64)
}

fn signal_address(name: &str, version: Option<&str>) -> Option<u64> {
    let (function, introduced) = match name {
        "signal" => (signal::signal as *const (), "GLIBC_2.2.5"),
        "bsd_signal" => (unistd::bsd_signal as *const (), "GLIBC_2.2.5"),
        "sysv_signal" => (unistd::sysv_signal as *const (), "GLIBC_2.2.5"),
        "__sysv_signal" => (internal::__sysv_signal as *const (), "GLIBC_2.2.5"),
        "sighold" => (signal::sighold as *const (), "GLIBC_2.2.5"),
        "sigignore" => (signal::sigignore as *const (), "GLIBC_2.2.5"),
        "sigrelse" => (signal::sigrelse as *const (), "GLIBC_2.2.5"),
        "sigblock" => (unistd::sigblock as *const (), "GLIBC_2.2.5"),
        "sigsetmask" => (unistd::sigsetmask as *const (), "GLIBC_2.2.5"),
        "sigpause" => (unistd::sigpause as *const (), "GLIBC_2.2.5"),
        "__sigpause" => (internal::__sigpause as *const (), "GLIBC_2.2.5"),
        "__xpg_sigpause" => (internal::__xpg_sigpause as *const (), "GLIBC_2.2.5"),
        "sigset" => (unistd::sigset as *const (), "GLIBC_2.2.5"),
        "ssignal" => (unistd::ssignal as *const (), "GLIBC_2.2.5"),
        "gsignal" => (unistd::gsignal as *const (), "GLIBC_2.2.5"),
        "psiginfo" => (signal::psiginfo as *const (), "GLIBC_2.10"),
        "raise" => (signal::raise as *const (), "GLIBC_2.2.5"),
        "kill" => (signal::kill as *const (), "GLIBC_2.2.5"),
        "killpg" => (signal::killpg as *const (), "GLIBC_2.2.5"),
        "sigemptyset" => (signal::sigemptyset as *const (), "GLIBC_2.2.5"),
        "sigfillset" => (signal::sigfillset as *const (), "GLIBC_2.2.5"),
        "sigaddset" => (signal::sigaddset as *const (), "GLIBC_2.2.5"),
        "sigdelset" => (signal::sigdelset as *const (), "GLIBC_2.2.5"),
        "sigismember" => (signal::sigismember as *const (), "GLIBC_2.2.5"),
        "sigandset" => (signal::sigandset as *const (), "GLIBC_2.2.5"),
        "sigorset" => (signal::sigorset as *const (), "GLIBC_2.2.5"),
        "sigisemptyset" => (signal::sigisemptyset as *const (), "GLIBC_2.2.5"),
        "sigprocmask" => (signal::sigprocmask as *const (), "GLIBC_2.2.5"),
        "sigpending" => (signal::sigpending as *const (), "GLIBC_2.2.5"),
        "sigsuspend" => (signal::sigsuspend as *const (), "GLIBC_2.2.5"),
        "sigaction" => (signal::sigaction as *const (), "GLIBC_2.2.5"),
        "sigaltstack" => (signal::sigaltstack as *const (), "GLIBC_2.2.5"),
        "siginterrupt" => (signal::siginterrupt as *const (), "GLIBC_2.2.5"),
        "sigwait" => (signal::sigwait as *const (), "GLIBC_2.2.5"),
        "sigqueue" => (unistd::sigqueue as *const (), "GLIBC_2.2.5"),
        "sigwaitinfo" => (unistd::sigwaitinfo as *const (), "GLIBC_2.2.5"),
        "sigtimedwait" => (unistd::sigtimedwait as *const (), "GLIBC_2.2.5"),
        "pause" => (signal::pause as *const (), "GLIBC_2.2.5"),
        "__libc_current_sigrtmin" => (signal::__libc_current_sigrtmin as *const (), "GLIBC_2.2.5"),
        "__libc_current_sigrtmax" => (signal::__libc_current_sigrtmax as *const (), "GLIBC_2.2.5"),
        "signalfd" => (unistd::signalfd as *const (), "GLIBC_2.7"),
        "tgkill" => (unistd::tgkill as *const (), "GLIBC_2.30"),
        "sigabbrev_np" => (signal::sigabbrev_np as *const (), "GLIBC_2.32"),
        "sigdescr_np" => (signal::sigdescr_np as *const (), "GLIBC_2.32"),
        _ => return None,
    };
    // AArch64 starts at GLIBC_2.17. Later additions retain their introduction
    // version on both architectures; these APIs did not gain GLIBC_2.34 aliases.
    let supported = if cfg!(target_arch = "aarch64")
        && matches!(introduced, "GLIBC_2.2.5" | "GLIBC_2.7" | "GLIBC_2.10")
    {
        "GLIBC_2.17"
    } else {
        introduced
    };
    if version.is_some_and(|requested| requested != supported) {
        return None;
    }
    // Bind the actual frontends, including C-unwind signal waits, so imported
    // calls and dlsym/dlvsym use the same handler, mask and cancellation state.
    Some(function as usize as u64)
}

fn clock_address(name: &str, version: Option<&str>) -> Option<u64> {
    let baseline = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        "GLIBC_2.2.5"
    };
    let (function, primary, secondary) = match name {
        "clock_gettime" => (
            time::clock_gettime as *const (),
            baseline,
            Some("GLIBC_2.17"),
        ),
        "clock_getres" => (
            time::clock_getres as *const (),
            baseline,
            Some("GLIBC_2.17"),
        ),
        "clock_settime" => (
            time::clock_settime as *const (),
            baseline,
            Some("GLIBC_2.17"),
        ),
        "clock_nanosleep" => (
            time::clock_nanosleep as *const (),
            baseline,
            Some("GLIBC_2.17"),
        ),
        "clock_getcpuclockid" => (
            unistd::clock_getcpuclockid as *const (),
            baseline,
            Some("GLIBC_2.17"),
        ),
        "timespec_get" => (
            time::timespec_get as *const (),
            if cfg!(target_arch = "aarch64") {
                baseline
            } else {
                "GLIBC_2.16"
            },
            None,
        ),
        "timespec_getres" => (time::timespec_getres as *const (), "GLIBC_2.34", None),
        "gettimeofday" => (time::gettimeofday as *const (), baseline, None),
        "time" => (time::time as *const (), baseline, None),
        "clock" => (time::clock as *const (), baseline, None),
        "sleep" => (unistd::sleep as *const (), baseline, None),
        "usleep" => (unistd::usleep as *const (), baseline, None),
        "alarm" => (unistd::alarm as *const (), baseline, None),
        "ualarm" => (stdlib::ualarm as *const (), baseline, None),
        "getitimer" => (unistd::getitimer as *const (), baseline, None),
        "setitimer" => (unistd::setitimer as *const (), baseline, None),
        "times" => (internal::times as *const (), baseline, None),
        _ => return None,
    };
    if version.is_some_and(|requested| requested != primary && Some(requested) != secondary) {
        return None;
    }
    Some(function as usize as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_deadline_clock_bindings_have_exact_compatibility_versions() {
        let baseline = if cfg!(target_arch = "aarch64") {
            "GLIBC_2.17"
        } else {
            "GLIBC_2.2.5"
        };
        for (name, function, moved) in [
            ("clock_gettime", time::clock_gettime as *const (), true),
            ("clock_getres", time::clock_getres as *const (), true),
            ("gettimeofday", time::gettimeofday as *const (), false),
            ("time", time::time as *const (), false),
            ("clock", time::clock as *const (), false),
        ] {
            let expected = Some(function as usize as u64);
            assert_eq!(address(name, None), expected, "{name}");
            assert_eq!(address(name, Some(baseline)), expected, "{name}");
            assert_eq!(
                address(name, Some("GLIBC_2.17")),
                if moved || cfg!(target_arch = "aarch64") {
                    expected
                } else {
                    None
                },
                "{name}"
            );
            for unsupported in ["GLIBC_2.34", "GLIBC_PRIVATE", "GLIBC_9.99", ""] {
                assert_eq!(address(name, Some(unsupported)), None, "{name}");
            }
        }
        assert_eq!(clock_address("timerfd_create", None), None);
        assert_eq!(address("not_a_clock_function", None), None);
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn native_deadline_dso_arms_absolute_timer_and_times_out_condition_wait() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "frankenlibc-native-deadline-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir(&directory).unwrap();
        let source = directory.join("deadline.c");
        let library = directory.join("deadline.so");
        std::fs::write(&source, DEADLINES).unwrap();
        let output = Command::new("cc")
            .args([
                "-shared",
                "-fPIC",
                "-nostdlib",
                "-O2",
                "-fno-stack-protector",
                "-Wall",
                "-Wextra",
                "-Werror",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&library)
            .output()
            .expect("C compiler required for the native deadline DSO test");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let name = CString::new(library.as_os_str().as_bytes()).unwrap();
        // SAFETY: the self-contained fixture exports the declared C function
        // and closes its timer descriptor before returning. Keep it mapped
        // until all clock, timer and condition-variable operations finish.
        unsafe {
            let handle = crate::dlfcn_abi::dlopen(name.as_ptr(), libc::RTLD_NOW);
            assert!(!handle.is_null(), "native deadline DSO failed to load");
            assert_eq!(handle as usize & 0xff, 0x4d, "host fallback is not a pass");
            let entry = crate::dlfcn_abi::dlsym(handle, c"native_deadline_frontends".as_ptr());
            assert!(!entry.is_null());
            let run: unsafe extern "C" fn() -> i32 = std::mem::transmute(entry);
            let result = run();
            assert_eq!(crate::dlfcn_abi::dlclose(handle), 0);
            assert_eq!(result, 0, "native deadline fixture failed");
        }
        // Retain process-unique temporary fixtures for diagnosis.
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    const DEADLINES: &str = r#"
#define _GNU_SOURCE
#include <time.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <poll.h>
#include <pthread.h>
#include <unistd.h>
#include <stdint.h>
#include <errno.h>
#include <limits.h>
#include <dlfcn.h>

int native_deadline_frontends(void) {
    struct timespec now, resolution, after;
    struct timeval wall;
    time_t stored = 0;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return 1;
    if (clock_getres(CLOCK_MONOTONIC, &resolution)) return 2;
    if (resolution.tv_sec < 0 || resolution.tv_nsec < 0 || resolution.tv_nsec >= 1000000000)
        return 3;
    if (clock_getres(CLOCK_MONOTONIC, 0)) return 4;
    if (gettimeofday(&wall, 0) || wall.tv_usec < 0 || wall.tv_usec >= 1000000) return 5;
    time_t value = time(&stored);
    if (value == (time_t)-1 || value != stored || clock() == (clock_t)-1) return 6;

    struct itimerspec timer = {0};
    timer.it_value = now;
    timer.it_value.tv_nsec += 1000000;
    if (timer.it_value.tv_nsec >= 1000000000) {
        ++timer.it_value.tv_sec;
        timer.it_value.tv_nsec -= 1000000000;
    }
    int fd = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC);
    if (fd < 0) return 7;
    int result = 0;
    if (timerfd_settime(fd, TFD_TIMER_ABSTIME, &timer, 0)) result = 8;
    struct pollfd ready = {fd, POLLIN, 0};
    if (!result && (poll(&ready, 1, 2000) != 1 || !(ready.revents & POLLIN))) result = 9;
    uint64_t count = 0;
    if (!result && (read(fd, &count, sizeof(count)) != sizeof(count) || count < 1)) result = 10;
    if (!result && clock_gettime(CLOCK_MONOTONIC, &after)) result = 11;
    if (!result && (after.tv_sec < timer.it_value.tv_sec ||
        (after.tv_sec == timer.it_value.tv_sec && after.tv_nsec < timer.it_value.tv_nsec)))
        result = 12;
    close(fd);
    if (result) return result;

    /* An expired absolute pthread deadline must reacquire its mutex. */
    pthread_mutex_t mutex;
    pthread_cond_t condition;
    if (pthread_mutex_init(&mutex, 0) || pthread_cond_init(&condition, 0)) return 13;
    if (clock_gettime(CLOCK_REALTIME, &now)) return 14;
    if (pthread_mutex_lock(&mutex)) return 15;
    if (pthread_cond_timedwait(&condition, &mutex, &now) != ETIMEDOUT) return 16;
    if (pthread_mutex_trylock(&mutex) != EBUSY) return 17;
    if (pthread_mutex_unlock(&mutex)) return 18;
    if (pthread_cond_destroy(&condition) || pthread_mutex_destroy(&mutex)) return 19;

    errno = 0;
    if (clock_gettime(INT_MAX, &now) != -1 || errno != EINVAL) return 20;
    if (dlsym(RTLD_DEFAULT, "clock_gettime") != (void *)clock_gettime) return 21;
    if (dlvsym(RTLD_DEFAULT, "clock_gettime", "GLIBC_2.17") != (void *)clock_gettime)
        return 22;
#if defined(__x86_64__)
    if (dlvsym(RTLD_DEFAULT, "clock_gettime", "GLIBC_2.2.5") != (void *)clock_gettime)
        return 23;
#endif
    if (dlvsym(RTLD_DEFAULT, "clock_gettime", "GLIBC_2.34") != 0) return 24;
    if (!dlerror() || dlerror()) return 25;
    return 0;
}
"#;
}
