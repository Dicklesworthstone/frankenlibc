#![cfg(target_os = "linux")]

//! Integration tests for `<stdlib.h>` ABI entrypoints.

use std::ffi::{CStr, c_char, c_int, c_uchar, c_uint};
use std::os::unix::ffi::OsStrExt;

use frankenlibc_abi::errno_abi::__errno_location;
use frankenlibc_abi::resolv_abi::__h_errno_location;
use frankenlibc_abi::stdlib_abi::{
    a64l, at_quick_exit, atof, atoll, bsearch_r, clearenv, confstr, dehumanize_number, drand48,
    drand48_r, ecvt, ecvt_r, endusershell, erand48, erand48_r, error_at_line, expand_number, fcvt,
    fcvt_r, fmtcheck, freezero, gcvt, get_avphys_pages, get_nprocs, get_nprocs_conf,
    get_phys_pages, getbsize, getenv, getenv_r, getsubopt, getusershell, humanize_number,
    initstate, initstate_r, jrand48, jrand48_r, l64a, lcong48, lcong48_r, lrand48, lrand48_r,
    mkostemp, mkostemps, mkstemps, mrand48, nrand48, nrand48_r, on_exit, putenv, qecvt_x87,
    qfcvt_x87, qgcvt_x87, qsort_r, rand, random, random_r, reallocarray, reallocf, recallocarray,
    seed48, seed48_r, setenv, setstate, setstate_r, setusershell, srand, srand48, srand48_r,
    srandom, srandom_r, strpct, strspct, strtod, strtof, strtoi, strtold_into, strtoll, strtonum,
    strtoq, strtou, strtoull, strtouq, system, unsetenv,
};
use frankenlibc_abi::unistd_abi::{
    __sched_cpualloc, __sched_cpucount, __sched_cpufree, close_range, creat64, ctermid, ether_aton,
    ether_aton_r, ether_ntoa, ether_ntoa_r, eventfd_read, eventfd_write, fpathconf, fsconfig,
    fsmount, fsopen, fspick, fstat64, fstatat64, ftruncate64, getcpu, getdomainname, gethostid,
    getlogin, getlogin_r, getopt, getopt_long, getpagesize, grantpt, herror, hstrerror, lockf,
    lseek64, lstat64, mkdtemp, mount_setattr, move_mount, mq_close, mq_getattr, mq_open,
    mq_receive, mq_send, mq_setattr, mq_unlink, msgctl, msgget, msgrcv, msgsnd, nice, open_tree,
    open64, pathconf, pidfd_getfd, pidfd_open, pidfd_send_signal, posix_fadvise, posix_fallocate,
    posix_madvise, posix_openpt, pread64, ptsname, pwrite64, renameat2, sched_get_priority_max,
    sched_get_priority_min, sched_getaffinity, sched_getcpu, sched_getparam, sched_getscheduler,
    sched_rr_get_interval, sched_setaffinity, sched_setparam, sched_setscheduler, semctl, semget,
    semop, setdomainname, sethostname, shm_open, shm_unlink, shmat, shmctl, shmdt, shmget,
    signalfd4, sigqueue, sigtimedwait, sigwaitinfo, stat64, sysconf, sysinfo, timer_create,
    timer_delete, timer_getoverrun, timer_gettime, timer_settime, truncate64, ttyname, ttyname_r,
    unlockpt,
};
use frankenlibc_abi::unistd_abi::{arc4random_addrandom, arc4random_stir};
use frankenlibc_core::syscall as raw_syscall;
use std::ffi::CString;
use std::os::fd::AsRawFd;
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

unsafe extern "C" {
    #[link_name = "getpagesize"]
    fn host_getpagesize() -> c_int;

    #[link_name = "optarg"]
    static mut OPTARG_TEST: *mut libc::c_char;
    #[link_name = "optind"]
    static mut OPTIND_TEST: libc::c_int;
    #[link_name = "opterr"]
    static mut OPTERR_TEST: libc::c_int;
    #[link_name = "optopt"]
    static mut OPTOPT_TEST: libc::c_int;

}

unsafe fn reset_getopt_globals() {
    unsafe {
        OPTARG_TEST = ptr::null_mut();
        OPTIND_TEST = 1;
        OPTERR_TEST = 0;
        OPTOPT_TEST = 0;
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SysvMsg {
    mtype: libc::c_long,
    mtext: [u8; 64],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct EtherAddr {
    octet: [u8; 6],
}

static SHM_NAME_NONCE: AtomicU64 = AtomicU64::new(1);

fn stdlib_env_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    match LOCK.get_or_init(|| Mutex::new(())).lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}
static MQ_NAME_NONCE: AtomicU64 = AtomicU64::new(1);
static GETOPT_TEST_GUARD: Mutex<()> = Mutex::new(());
static SCHED_AFFINITY_TEST_GUARD: Mutex<()> = Mutex::new(());
static TIMER_TEST_GUARD: Mutex<()> = Mutex::new(());

const FSCONFIG_SET_FLAG_CMD: libc::c_uint = 0;

unsafe fn malloc_tracked_i32s(values: &[i32]) -> *mut i32 {
    let byte_len = std::mem::size_of_val(values);
    let raw = unsafe { frankenlibc_abi::malloc_abi::malloc(byte_len) }.cast::<i32>();
    assert!(!raw.is_null());
    unsafe { std::ptr::copy_nonoverlapping(values.as_ptr(), raw, values.len()) };
    raw
}

unsafe fn malloc_tracked_bytes(len: usize) -> *mut u8 {
    let raw = unsafe { frankenlibc_abi::malloc_abi::malloc(len) }.cast::<u8>();
    assert!(!raw.is_null());
    unsafe { std::ptr::write_bytes(raw, 0, len) };
    raw
}

fn unique_shm_name(prefix: &str) -> CString {
    let n = SHM_NAME_NONCE.fetch_add(1, Ordering::Relaxed);
    CString::new(format!("/{prefix}-{}-{n}", std::process::id())).expect("valid shm name")
}

fn unique_mq_name(prefix: &str) -> CString {
    let n = MQ_NAME_NONCE.fetch_add(1, Ordering::Relaxed);
    CString::new(format!("/{prefix}-{}-{n}", std::process::id())).expect("valid mq name")
}

fn open_test_timer() -> Option<*mut libc::c_void> {
    let mut timer_id: *mut libc::c_void = ptr::null_mut();
    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }

    // SAFETY: timer_create accepts a null sigevent pointer and a writable timer-id output.
    let rc = unsafe {
        timer_create(
            libc::CLOCK_MONOTONIC,
            ptr::null_mut(),
            (&mut timer_id as *mut *mut libc::c_void).cast(),
        )
    };
    if rc == 0 {
        return Some(timer_id);
    }

    // SAFETY: read errno after call.
    let err = unsafe { *__errno_location() };
    assert!(
        matches!(
            err,
            libc::ENOSYS | libc::EPERM | libc::EACCES | libc::ENOTSUP
        ),
        "timer_create failed unexpectedly with errno={err}"
    );
    None
}

fn timer_test_guard() -> std::sync::MutexGuard<'static, ()> {
    TIMER_TEST_GUARD
        .lock()
        .expect("timer test guard lock should succeed")
}

#[test]
fn atoll_parses_i64_limits() {
    // SAFETY: both pointers reference static NUL-terminated C strings.
    let max = unsafe { atoll(c"9223372036854775807".as_ptr()) };
    // SAFETY: both pointers reference static NUL-terminated C strings.
    let min = unsafe { atoll(c"-9223372036854775808".as_ptr()) };

    assert_eq!(max, i64::MAX);
    assert_eq!(min, i64::MIN);
}

#[test]
fn sched_getaffinity_returns_zero_on_success() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        sched_getaffinity(
            0,
            std::mem::size_of::<libc::cpu_set_t>(),
            (&mut cpuset as *mut libc::cpu_set_t).cast(),
        )
    };
    assert_eq!(rc, 0, "sched_getaffinity should normalize success to 0");
}

#[test]
fn sched_setaffinity_accepts_current_mask() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe {
            sched_getaffinity(
                0,
                std::mem::size_of::<libc::cpu_set_t>(),
                (&mut cpuset as *mut libc::cpu_set_t).cast(),
            )
        },
        0
    );
    let rc = unsafe {
        sched_setaffinity(
            0,
            std::mem::size_of::<libc::cpu_set_t>(),
            (&cpuset as *const libc::cpu_set_t).cast(),
        )
    };
    assert_eq!(rc, 0, "sched_setaffinity should accept the current mask");
}

#[test]
fn sched_setaffinity_invalid_pid_valid_mask_sets_esrch_like_host() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };

    assert_eq!(
        unsafe {
            sched_getaffinity(
                0,
                std::mem::size_of::<libc::cpu_set_t>(),
                (&mut cpuset as *mut libc::cpu_set_t).cast(),
            )
        },
        0
    );

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::sched_setaffinity(
            -1,
            std::mem::size_of::<libc::cpu_set_t>(),
            (&cpuset as *const libc::cpu_set_t).cast(),
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        sched_setaffinity(
            -1,
            std::mem::size_of::<libc::cpu_set_t>(),
            (&cpuset as *const libc::cpu_set_t).cast(),
        )
    };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::ESRCH);
}

#[test]
fn sched_setaffinity_zero_cpusetsize_sets_einval_like_host() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };

    assert_eq!(
        unsafe {
            sched_getaffinity(
                0,
                std::mem::size_of::<libc::cpu_set_t>(),
                (&mut cpuset as *mut libc::cpu_set_t).cast(),
            )
        },
        0
    );

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc =
        unsafe { libc::sched_setaffinity(0, 0, (&cpuset as *const libc::cpu_set_t).cast()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_setaffinity(0, 0, (&cpuset as *const libc::cpu_set_t).cast()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn sched_setaffinity_invalid_pid_zero_cpusetsize_sets_esrch_like_host() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };

    assert_eq!(
        unsafe {
            sched_getaffinity(
                0,
                std::mem::size_of::<libc::cpu_set_t>(),
                (&mut cpuset as *mut libc::cpu_set_t).cast(),
            )
        },
        0
    );

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc =
        unsafe { libc::sched_setaffinity(-1, 0, (&cpuset as *const libc::cpu_set_t).cast()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_setaffinity(-1, 0, (&cpuset as *const libc::cpu_set_t).cast()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::ESRCH);
}

#[test]
fn sched_setaffinity_invalid_pid_null_mask_sets_efault_like_host() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let cpusetsize = std::mem::size_of::<libc::cpu_set_t>();

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::sched_setaffinity(-1, cpusetsize, ptr::null()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_setaffinity(-1, cpusetsize, ptr::null()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EFAULT);
}

#[test]
fn sched_getaffinity_invalid_pid_valid_mask_sets_esrch() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };

    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe {
        sched_getaffinity(
            -1,
            std::mem::size_of::<libc::cpu_set_t>(),
            (&mut cpuset as *mut libc::cpu_set_t).cast(),
        )
    };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(err, libc::ESRCH);
}

#[test]
fn sched_getaffinity_invalid_pid_zero_size_sets_einval() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };

    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { sched_getaffinity(-1, 0, (&mut cpuset as *mut libc::cpu_set_t).cast()) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(err, libc::EINVAL);
}

#[test]
fn sched_getaffinity_zero_size_valid_mask_sets_einval_like_host() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc =
        unsafe { libc::sched_getaffinity(0, 0, (&mut cpuset as *mut libc::cpu_set_t).cast()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_getaffinity(0, 0, (&mut cpuset as *mut libc::cpu_set_t).cast()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn sched_getaffinity_nonexistent_pid_zero_size_sets_einval_like_host() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let mut cpuset: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let nonexistent_pid = libc::pid_t::MAX;

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::sched_getaffinity(
            nonexistent_pid,
            0,
            (&mut cpuset as *mut libc::cpu_set_t).cast(),
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        sched_getaffinity(
            nonexistent_pid,
            0,
            (&mut cpuset as *mut libc::cpu_set_t).cast(),
        )
    };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn sched_getaffinity_valid_size_null_mask_sets_efault_like_host() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let cpusetsize = std::mem::size_of::<libc::cpu_set_t>();

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::sched_getaffinity(0, cpusetsize, ptr::null_mut()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_getaffinity(0, cpusetsize, ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EFAULT);
}

#[test]
fn sched_getaffinity_invalid_pid_null_mask_sets_esrch_like_host() {
    let _guard = SCHED_AFFINITY_TEST_GUARD
        .lock()
        .expect("affinity test guard lock should succeed");
    let cpusetsize = std::mem::size_of::<libc::cpu_set_t>();

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::sched_getaffinity(-1, cpusetsize, ptr::null_mut()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_getaffinity(-1, cpusetsize, ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::ESRCH);
}

#[test]
fn strtoll_sets_endptr_to_first_unparsed_byte() {
    let mut endptr = ptr::null_mut();

    // SAFETY: source is a static NUL-terminated C string and `endptr` is writable.
    let value = unsafe { strtoll(c"123x".as_ptr(), &mut endptr, 10) };
    assert_eq!(value, 123);
    assert!(!endptr.is_null());

    // SAFETY: returned endptr points into the source buffer by contract.
    let offset = unsafe { endptr.offset_from(c"123x".as_ptr()) };
    assert_eq!(offset, 3);
}

#[test]
fn strtoull_sets_endptr_to_first_unparsed_byte() {
    let mut endptr = ptr::null_mut();

    // SAFETY: source is a static NUL-terminated C string and `endptr` is writable.
    let value = unsafe { strtoull(c"18446744073709551615!".as_ptr(), &mut endptr, 10) };
    assert_eq!(value, u64::MAX);
    assert!(!endptr.is_null());

    // SAFETY: returned endptr points into the source buffer by contract.
    let offset = unsafe { endptr.offset_from(c"18446744073709551615!".as_ptr()) };
    assert_eq!(offset, 20);
}

#[test]
fn strtoq_alias_tracks_native_strtoll_behavior() {
    let mut endptr = ptr::null_mut();

    // SAFETY: source is a static NUL-terminated C string and `endptr` is writable.
    let value = unsafe { strtoq(c"-42rest".as_ptr(), &mut endptr, 10) };
    assert_eq!(value, -42);
    assert!(!endptr.is_null());

    // SAFETY: returned endptr points into the source buffer by contract.
    let offset = unsafe { endptr.offset_from(c"-42rest".as_ptr()) };
    assert_eq!(offset, 3);
}

#[test]
fn strtouq_alias_tracks_native_strtoull_behavior() {
    let mut endptr = ptr::null_mut();

    // SAFETY: source is a static NUL-terminated C string and `endptr` is writable.
    let value = unsafe { strtouq(c"77suffix".as_ptr(), &mut endptr, 10) };
    assert_eq!(value, 77);
    assert!(!endptr.is_null());

    // SAFETY: returned endptr points into the source buffer by contract.
    let offset = unsafe { endptr.offset_from(c"77suffix".as_ptr()) };
    assert_eq!(offset, 2);
}

#[test]
fn reallocarray_allocates_and_can_reallocate() {
    // SAFETY: null + valid size requests a fresh allocation.
    let ptr = unsafe { reallocarray(ptr::null_mut(), 4, 16) } as *mut u8;
    assert!(!ptr.is_null());

    // SAFETY: allocation is at least 64 bytes as requested.
    unsafe {
        for i in 0..64 {
            *ptr.add(i) = i as u8;
        }
    }

    // SAFETY: pointer came from reallocarray and requested larger valid size.
    let grown = unsafe { reallocarray(ptr.cast(), 8, 16) } as *mut u8;
    assert!(!grown.is_null());

    // SAFETY: realloc preserves prefix bytes of the old allocation.
    unsafe {
        for i in 0..64 {
            assert_eq!(*grown.add(i), i as u8);
        }
        frankenlibc_abi::malloc_abi::free(grown.cast());
    }
}

#[test]
fn reallocarray_overflow_sets_enomem() {
    // SAFETY: __errno_location points to this thread's errno.
    unsafe {
        *__errno_location() = 0;
    }

    // SAFETY: null pointer with overflowing product should fail with ENOMEM.
    let out = unsafe { reallocarray(ptr::null_mut(), usize::MAX, 2) };
    assert!(out.is_null());

    // SAFETY: read thread-local errno after call.
    let err = unsafe { *__errno_location() };
    assert_eq!(err, libc::ENOMEM);
}

/// `strtold` itself is now a naked shim that returns in ST(0), which Rust has
/// no type for — so the value is checked through `strtold_into`, which is the
/// same code path minus the one `fld` instruction that hands the result to a C
/// caller. The bytes below are what glibc's own `strtold` produced for this
/// input, read raw out of a `long double`.
#[test]
fn strtold_sets_endptr_to_first_unparsed_byte() {
    let mut endptr = ptr::null_mut();
    let mut out = [0u8; 10];

    // SAFETY: source is a static NUL-terminated C string, `endptr` is writable,
    // and `out` is ten writable bytes.
    unsafe { strtold_into(c"12.5x".as_ptr(), &mut endptr, out.as_mut_ptr()) };
    assert!(!endptr.is_null());

    // 12.5 == 0x4002_c800000000000000: exponent field 0x4002, significand with
    // the integer bit set. Memory order is significand first, little-endian.
    assert_eq!(
        u64::from_le_bytes(out[..8].try_into().unwrap()),
        0xc800_0000_0000_0000
    );
    assert_eq!(u16::from_le_bytes([out[8], out[9]]), 0x4002);

    // SAFETY: returned endptr points into the source buffer by contract.
    let offset = unsafe { endptr.offset_from(c"12.5x".as_ptr()) };
    assert_eq!(offset, 4);
}

#[test]
fn strtod_sets_erange_for_nonzero_subnormal_only() {
    let mut endptr = ptr::null_mut();

    unsafe {
        *__errno_location() = 0;
    }
    let tiny = unsafe { strtod(c"1e-320".as_ptr(), &mut endptr) };
    assert!(tiny > 0.0 && tiny < f64::MIN_POSITIVE);
    assert_eq!(unsafe { *__errno_location() }, libc::ERANGE);

    unsafe {
        *__errno_location() = 0;
    }
    let exact_zero = unsafe { strtod(c"0e-400".as_ptr(), &mut endptr) };
    assert_eq!(exact_zero, 0.0);
    assert_eq!(
        unsafe { *__errno_location() },
        0,
        "zero significands with large exponent digits are not underflow"
    );
}

#[test]
fn strtof_sets_float_range_erange() {
    let mut endptr = ptr::null_mut();

    unsafe {
        *__errno_location() = 0;
    }
    let tiny = unsafe { strtof(c"1e-45".as_ptr(), &mut endptr) };
    assert!(tiny > 0.0 && tiny < f32::MIN_POSITIVE);
    assert_eq!(unsafe { *__errno_location() }, libc::ERANGE);

    unsafe {
        *__errno_location() = 0;
    }
    let huge = unsafe { strtof(c"1e39".as_ptr(), &mut endptr) };
    assert!(huge.is_infinite());
    assert_eq!(unsafe { *__errno_location() }, libc::ERANGE);

    unsafe {
        *__errno_location() = 0;
    }
    let literal_inf = unsafe { strtof(c"inf".as_ptr(), &mut endptr) };
    assert!(literal_inf.is_infinite());
    assert_eq!(unsafe { *__errno_location() }, 0);
}

#[test]
fn strtof_rounds_decimal_directly_to_float() {
    let input = c"1.0000000596046447753906251";
    let mut endptr = ptr::null_mut();

    let value = unsafe { strtof(input.as_ptr(), &mut endptr) };

    assert_eq!(value.to_bits(), 0x3f80_0001);
    assert_eq!(unsafe { endptr.offset_from(input.as_ptr()) }, 27);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn floating_conversions_reject_tracked_unterminated_inputs() {
    unsafe {
        let atof_raw = malloc_unterminated(b"12.5");
        assert_eq!(atof(atof_raw), 0.0);
        frankenlibc_abi::malloc_abi::free(atof_raw.cast());

        let strtod_raw = malloc_unterminated(b"12.5");
        let mut strtod_end: *mut c_char = ptr::null_mut();
        assert_eq!(strtod(strtod_raw, &mut strtod_end), 0.0);
        assert_eq!(strtod_end, strtod_raw);
        frankenlibc_abi::malloc_abi::free(strtod_raw.cast());

        let strtof_raw = malloc_unterminated(b"12.5");
        let mut strtof_end: *mut c_char = ptr::null_mut();
        assert_eq!(strtof(strtof_raw, &mut strtof_end), 0.0);
        assert_eq!(strtof_end, strtof_raw);
        frankenlibc_abi::malloc_abi::free(strtof_raw.cast());
    }
}

#[test]
fn clearenv_removes_newly_set_variable() {
    let _guard = stdlib_env_lock();
    let name = c"FRANKENLIBC_CLEAR_TEST_VAR";
    let value = c"present";

    // SAFETY: pointers are valid NUL-terminated C strings.
    assert_eq!(unsafe { setenv(name.as_ptr(), value.as_ptr(), 1) }, 0);
    // SAFETY: pointer is a valid NUL-terminated C string.
    assert!(!unsafe { getenv(name.as_ptr()) }.is_null());

    // SAFETY: clearenv has no pointer parameters.
    assert_eq!(unsafe { clearenv() }, 0);

    // SAFETY: pointer is a valid NUL-terminated C string.
    assert!(unsafe { getenv(name.as_ptr()) }.is_null());
}

fn environment_vectors_survive_growth(test_name: &str, use_putenv: bool) {
    use std::os::unix::fs::FileExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    const CHILD: &str = "FLC_ENVIRON_VECTOR_LIFETIME_CHILD";
    if std::env::var(CHILD).ok().as_deref() != Some(test_name) {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture", "--test-threads=1"])
            .env(CHILD, test_name)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("run isolated environment-vector regression");
        let started = Instant::now();
        while child.try_wait().unwrap().is_none() {
            if started.elapsed() > Duration::from_secs(40) {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("{test_name} child timed out");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "{test_name}: {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
        return;
    }

    // Read numeric addresses through the kernel, rather than dereferencing
    // saved Rust pointers: the unfixed implementation can free these arrays.
    // An unmapped or overwritten vector then fails the test without test-side
    // use-after-free. Only this child changes its process environment.
    let memory = std::fs::File::open("/proc/self/mem").unwrap();
    let read_vector = |address: usize, byte_len: usize| {
        let mut bytes = vec![0u8; byte_len];
        memory.read_exact_at(&mut bytes, address as u64).unwrap();
        bytes
    };
    let published_address = || unsafe {
        let address = frankenlibc_abi::glibc_internal_abi::environ as usize;
        assert_eq!(
            frankenlibc_abi::glibc_internal_abi::_environ as usize,
            address
        );
        assert_eq!(
            frankenlibc_abi::glibc_internal_abi::__environ as usize,
            address
        );
        address
    };
    let set_marker = |value: &str| {
        if use_putenv {
            // putenv owns no strings. Keep every published assignment alive
            // for the rest of this isolated process, including old vectors.
            let entry = CString::new(format!("FLC_VECTOR_MARKER={value}"))
                .unwrap()
                .into_raw();
            assert_eq!(unsafe { putenv(entry) }, 0);
        } else {
            let value = CString::new(value).unwrap();
            assert_eq!(
                unsafe { setenv(c"FLC_VECTOR_MARKER".as_ptr(), value.as_ptr(), 1) },
                0
            );
        }
    };

    assert_eq!(unsafe { clearenv() }, 0);
    assert_eq!(published_address(), 0);
    set_marker("initial");
    let initial_address = published_address();
    set_marker("before_growth");
    assert_eq!(published_address(), initial_address);

    let width = size_of::<usize>();
    let mut retired = Vec::new();
    for index in 0..512 {
        let name = CString::new(format!("FLC_VECTOR_GROW_{index}")).unwrap();
        let before = published_address();
        let expected = read_vector(before, (index + 2) * width);
        let supplied = if use_putenv {
            let entry = CString::new(format!("FLC_VECTOR_GROW_{index}=value"))
                .unwrap()
                .into_raw();
            assert_eq!(unsafe { putenv(entry) }, 0);
            Some(entry as usize)
        } else {
            assert_eq!(unsafe { setenv(name.as_ptr(), c"value".as_ptr(), 1) }, 0);
            None
        };
        let after = published_address();
        let appended = read_vector(after, (index + 3) * width);
        assert_eq!(
            &appended[..expected.len() - width],
            &expected[..expected.len() - width]
        );
        assert_eq!(&appended[appended.len() - width..], &0usize.to_ne_bytes());
        if let Some(entry) = supplied {
            assert_eq!(
                &appended[(index + 1) * width..(index + 2) * width],
                &entry.to_ne_bytes()
            );
        }
        let value = unsafe { getenv(name.as_ptr()) };
        assert!(!value.is_null());
        assert_eq!(unsafe { CStr::from_ptr(value) }.to_bytes(), b"value");
        if after != before {
            assert_eq!(read_vector(before, expected.len()), expected);
            retired.push((before, expected));
        }
    }
    assert!(retired.len() >= 3, "exercise repeated owned-vector growth");

    set_marker("after_growth");
    let value = unsafe { getenv(c"FLC_VECTOR_MARKER".as_ptr()) };
    assert!(!value.is_null());
    assert_eq!(unsafe { CStr::from_ptr(value) }.to_bytes(), b"after_growth");
    let current = published_address();
    retired.push((current, read_vector(current, 514 * width)));
    assert_eq!(unsafe { clearenv() }, 0);
    assert_eq!(published_address(), 0);
    set_marker("after_clear");
    assert_ne!(published_address(), current);
    for (address, expected) in retired {
        assert_eq!(read_vector(address, expected.len()), expected);
    }
}

#[test]
fn setenv_preserves_published_vectors_across_growth() {
    environment_vectors_survive_growth("setenv_preserves_published_vectors_across_growth", false);
}

#[test]
fn putenv_preserves_published_vectors_across_growth() {
    environment_vectors_survive_growth("putenv_preserves_published_vectors_across_growth", true);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn getenv_rejects_tracked_unterminated_name() {
    let raw_name = unsafe { malloc_unterminated(b"FRANKENLIBC_GETENV_UNTERMINATED") };

    unsafe {
        assert!(getenv(raw_name).is_null());
        frankenlibc_abi::malloc_abi::free(raw_name.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn setenv_rejects_unterminated_name_and_value() {
    let _guard = stdlib_env_lock();
    let valid_name = c"FRANKENLIBC_SETENV_UNTERMINATED_VALUE";
    let value = c"present";

    unsafe {
        let unterminated_name = b"FRANKENLIBC_SETENV_UNTERMINATED";
        let raw_name = frankenlibc_abi::malloc_abi::malloc(unterminated_name.len()).cast::<u8>();
        assert!(!raw_name.is_null());
        std::ptr::copy_nonoverlapping(
            unterminated_name.as_ptr(),
            raw_name,
            unterminated_name.len(),
        );
        *__errno_location() = 0;
        let name_rc = setenv(raw_name.cast(), value.as_ptr(), 1);
        let name_errno = *__errno_location();
        frankenlibc_abi::malloc_abi::free(raw_name.cast());
        assert_eq!(name_rc, -1);
        assert_eq!(name_errno, libc::EINVAL);

        let raw_value = frankenlibc_abi::malloc_abi::malloc(5).cast::<u8>();
        assert!(!raw_value.is_null());
        std::ptr::copy_nonoverlapping(b"value".as_ptr(), raw_value, 5);
        *__errno_location() = 0;
        let value_rc = setenv(valid_name.as_ptr(), raw_value.cast(), 1);
        let value_errno = *__errno_location();
        let _ = unsetenv(valid_name.as_ptr());
        frankenlibc_abi::malloc_abi::free(raw_value.cast());
        assert_eq!(value_rc, -1);
        assert_eq!(value_errno, libc::EINVAL);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn unsetenv_rejects_unterminated_name() {
    let _guard = stdlib_env_lock();
    unsafe {
        let unterminated_name = b"FRANKENLIBC_UNSET_UNTERMINATED";
        let raw_name = frankenlibc_abi::malloc_abi::malloc(unterminated_name.len()).cast::<u8>();
        assert!(!raw_name.is_null());
        std::ptr::copy_nonoverlapping(
            unterminated_name.as_ptr(),
            raw_name,
            unterminated_name.len(),
        );
        *__errno_location() = 0;
        let rc = unsetenv(raw_name.cast());
        let err = *__errno_location();
        frankenlibc_abi::malloc_abi::free(raw_name.cast());
        assert_eq!(rc, -1);
        assert_eq!(err, libc::EINVAL);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn putenv_rejects_unterminated_assignment() {
    let _guard = stdlib_env_lock();
    let cleanup_name = c"FRANKENLIBC_PUTENV_UNTERMINATED";
    let assignment = b"FRANKENLIBC_PUTENV_UNTERMINATED=value";

    unsafe {
        let raw = frankenlibc_abi::malloc_abi::malloc(assignment.len()).cast::<u8>();
        assert!(!raw.is_null());
        std::ptr::copy_nonoverlapping(assignment.as_ptr(), raw, assignment.len());
        *__errno_location() = 0;
        let rc = putenv(raw.cast());
        let err = *__errno_location();
        let _ = unsetenv(cleanup_name.as_ptr());
        frankenlibc_abi::malloc_abi::free(raw.cast());
        assert_eq!(rc, -1);
        assert_eq!(err, libc::EINVAL);
    }
}

#[test]
fn system_inherits_environment() {
    let _guard = stdlib_env_lock();
    let name = c"FRANKENLIBC_SYSTEM_ENV_TEST";
    let value = c"visible";
    let command = c"test \"$FRANKENLIBC_SYSTEM_ENV_TEST\" = visible";

    // SAFETY: pointers are valid NUL-terminated C strings.
    assert_eq!(unsafe { setenv(name.as_ptr(), value.as_ptr(), 1) }, 0);

    // SAFETY: command is a valid NUL-terminated C string.
    let status = unsafe { system(command.as_ptr()) };

    // SAFETY: cleanup uses a valid NUL-terminated name.
    assert_eq!(unsafe { unsetenv(name.as_ptr()) }, 0);

    assert_ne!(status, -1);
    assert!(libc::WIFEXITED(status));
    assert_eq!(libc::WEXITSTATUS(status), 0);
}

fn temp_template(prefix: &str, suffix: &str) -> Vec<u8> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock should be after unix epoch")
        .as_nanos();
    format!("/tmp/frankenlibc-{prefix}-{stamp}-XXXXXX{suffix}\0").into_bytes()
}

const LOCKF_ULOCK: i32 = 0;
const LOCKF_TLOCK: i32 = 2;
const LOCKF_TEST: i32 = 3;

#[test]
fn mkostemp_creates_unique_file_and_honors_cloexec() {
    let mut template = temp_template("mkostemp", "");

    // SAFETY: template is writable and NUL-terminated.
    let fd = unsafe { mkostemp(template.as_mut_ptr().cast(), libc::O_CLOEXEC) };
    assert!(fd >= 0);

    // SAFETY: template remains a valid NUL-terminated string after mkostemp.
    let path = unsafe { std::ffi::CStr::from_ptr(template.as_ptr().cast()) }
        .to_string_lossy()
        .into_owned();
    assert!(!path.contains("XXXXXX"));

    // SAFETY: fd is valid from mkostemp success path.
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    assert!(fd_flags >= 0);
    assert_ne!(fd_flags & libc::FD_CLOEXEC, 0);

    // SAFETY: close the descriptor we just opened.
    assert_eq!(unsafe { libc::close(fd) }, 0);
    let _ = std::fs::remove_file(path);
}

#[test]
fn mkstemps_preserves_suffix_and_replaces_pattern() {
    let suffix = ".txt";
    let mut template = temp_template("mkstemps", suffix);

    // SAFETY: template is writable and NUL-terminated.
    let fd = unsafe { mkstemps(template.as_mut_ptr().cast(), suffix.len() as i32) };
    assert!(fd >= 0);

    // SAFETY: template remains a valid NUL-terminated string after mkstemps.
    let path = unsafe { std::ffi::CStr::from_ptr(template.as_ptr().cast()) }
        .to_string_lossy()
        .into_owned();
    assert!(path.ends_with(suffix));
    let stem = &path[..path.len() - suffix.len()];
    assert!(!stem.contains("XXXXXX"));

    // SAFETY: close the descriptor we just opened.
    assert_eq!(unsafe { libc::close(fd) }, 0);
    let _ = std::fs::remove_file(path);
}

#[test]
fn mkostemps_accepts_any_open_flags_like_glibc() {
    // glibc has no flag list: it opens with (flags & ~O_ACCMODE) | O_RDWR |
    // O_CREAT | O_EXCL. Measured on glibc 2.43: mkostemps(t, 4,
    // O_CLOEXEC | O_TRUNC) returns a close-on-exec fd. fl used to refuse
    // anything outside O_APPEND/O_CLOEXEC/O_SYNC/O_DSYNC/O_RSYNC with EINVAL.
    let mut template = temp_template("mkostemps-anyflags", ".bin");
    // SAFETY: template is writable and NUL-terminated.
    let fd = unsafe {
        mkostemps(
            template.as_mut_ptr().cast(),
            4,
            libc::O_CLOEXEC | libc::O_TRUNC | libc::O_WRONLY,
        )
    };
    assert!(fd >= 0, "mkostemps refused O_CLOEXEC|O_TRUNC|O_WRONLY");
    // SAFETY: fd is the descriptor just returned.
    let (fd_flags, fl_flags) = unsafe {
        (
            libc::fcntl(fd, libc::F_GETFD),
            libc::fcntl(fd, libc::F_GETFL),
        )
    };
    assert_ne!(fd_flags & libc::FD_CLOEXEC, 0, "O_CLOEXEC not applied");
    assert_eq!(
        fl_flags & libc::O_ACCMODE,
        libc::O_RDWR,
        "access mode must be O_RDWR"
    );
    // SAFETY: fd is open; the template now names the created file.
    unsafe {
        libc::close(fd);
        libc::unlink(template.as_ptr().cast());
    }
}

#[test]
fn mkdtemp_creates_directory_and_rewrites_suffix() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock should be after unix epoch")
        .as_nanos();
    let mut template = format!("/tmp/frankenlibc-mkdtemp-{stamp}-XXXXXX\0").into_bytes();

    // SAFETY: template is writable and NUL-terminated.
    let out = unsafe { mkdtemp(template.as_mut_ptr().cast()) };
    assert!(!out.is_null());

    // SAFETY: mkdtemp rewrites template in place as a valid C string.
    let path = unsafe { std::ffi::CStr::from_ptr(template.as_ptr().cast()) }
        .to_string_lossy()
        .into_owned();
    assert!(!path.ends_with("XXXXXX"));

    let meta = std::fs::metadata(&path).expect("mkdtemp should create directory");
    assert!(meta.is_dir());
    let _ = std::fs::remove_dir(path);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn mkdtemp_rejects_tracked_unterminated_template() {
    let template = b"/tmp/frankenlibc-mkdtemp-unterminated-XXXXXX";

    unsafe {
        let raw = frankenlibc_abi::malloc_abi::malloc(template.len()).cast::<u8>();
        assert!(!raw.is_null());
        std::ptr::copy_nonoverlapping(template.as_ptr(), raw, template.len());
        *__errno_location() = 0;
        let out = mkdtemp(raw.cast());
        let err = *__errno_location();
        frankenlibc_abi::malloc_abi::free(raw.cast());

        assert!(out.is_null());
        assert_eq!(err, libc::EINVAL);
    }
}

#[test]
fn lockf_tlock_test_and_unlock_roundtrip() {
    let template = temp_template("lockf", ".tmp");
    // SAFETY: template is NUL-terminated by construction.
    let path = unsafe { std::ffi::CStr::from_ptr(template.as_ptr().cast()) }
        .to_string_lossy()
        .into_owned();

    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(&path)
        .expect("create temp file for lockf");
    let fd = file.as_raw_fd();

    // SAFETY: fd is a valid open descriptor.
    assert_eq!(unsafe { lockf(fd, LOCKF_TLOCK, 0) }, 0);
    // SAFETY: fd is valid and uses same lock region.
    assert_eq!(unsafe { lockf(fd, LOCKF_TEST, 0) }, 0);
    // SAFETY: fd is valid and unlocks the same region.
    assert_eq!(unsafe { lockf(fd, LOCKF_ULOCK, 0) }, 0);

    drop(file);
    let _ = std::fs::remove_file(path);
}

#[test]
fn posix_fallocate_validates_negative_ranges() {
    let template = temp_template("posix-fallocate", ".tmp");
    // SAFETY: template is NUL-terminated by construction.
    let path = unsafe { std::ffi::CStr::from_ptr(template.as_ptr().cast()) }
        .to_string_lossy()
        .into_owned();

    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(&path)
        .expect("create temp file for posix_fallocate");
    let fd = file.as_raw_fd();

    // SAFETY: fd is valid; negative offset/len are invalid by contract.
    assert_eq!(unsafe { posix_fallocate(fd, -1, 16) }, libc::EINVAL);
    // SAFETY: fd is valid; negative offset/len are invalid by contract.
    assert_eq!(unsafe { posix_fallocate(fd, 0, -1) }, libc::EINVAL);
    drop(file);
    let _ = std::fs::remove_file(path);
}

#[test]
fn posix_madvise_returns_error_code_without_touching_errno() {
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    assert!(page_size > 0);

    // SAFETY: request anonymous private mapping for one page.
    let mapping = unsafe {
        libc::mmap(
            ptr::null_mut(),
            page_size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_ne!(mapping, libc::MAP_FAILED);

    // SAFETY: set and then read thread-local errno around a posix_madvise call.
    unsafe {
        *__errno_location() = 0;
    }

    // POSIX madvise returns error codes directly and should not modify errno.
    // SAFETY: mapped range is valid; advice intentionally invalid.
    let invalid_rc = unsafe { posix_madvise(mapping, page_size, 0x7fff) };
    assert_eq!(invalid_rc, libc::EINVAL);
    // SAFETY: read thread-local errno after call.
    assert_eq!(unsafe { *__errno_location() }, 0);

    // SAFETY: mapped range is valid; advice value 0 maps to NORMAL behavior.
    assert_eq!(unsafe { posix_madvise(mapping, page_size, 0) }, 0);

    // SAFETY: unmap the mapping allocated above.
    assert_eq!(unsafe { libc::munmap(mapping, page_size) }, 0);
}

#[test]
fn confstr_path_reports_required_length_and_copies_value() {
    // SAFETY: read-only query with null destination is valid.
    let needed = unsafe { confstr(libc::_CS_PATH, ptr::null_mut(), 0) };
    assert!(needed >= 2);

    let mut buf = vec![0_i8; needed];
    // SAFETY: destination buffer is writable and size matches call contract.
    let returned = unsafe { confstr(libc::_CS_PATH, buf.as_mut_ptr(), buf.len()) };
    assert_eq!(returned, needed);

    // SAFETY: confstr writes a C string for _CS_PATH.
    let value = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    assert!(value.contains("/bin"));
}

#[test]
fn confstr_rejects_unknown_name_with_einval() {
    // SAFETY: __errno_location points to this thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }

    let mut buf = [0_i8; 16];
    // SAFETY: destination buffer is writable.
    let rc = unsafe { confstr(-1, buf.as_mut_ptr(), buf.len()) };
    assert_eq!(rc, 0);
    // SAFETY: read thread-local errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn pathconf_and_fpathconf_validate_inputs() {
    // SAFETY: __errno_location points to this thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: null path is invalid.
    assert_eq!(unsafe { pathconf(ptr::null(), libc::_PC_PATH_MAX) }, -1);
    // SAFETY: read thread-local errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);

    let path = c"/tmp";
    // SAFETY: valid NUL-terminated path literal.
    let path_max = unsafe { pathconf(path.as_ptr(), libc::_PC_PATH_MAX) };
    assert!(path_max > 0);

    // SAFETY: __errno_location points to this thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: bad fd should fail.
    assert_eq!(unsafe { fpathconf(-1, libc::_PC_PATH_MAX) }, -1);
    // SAFETY: read thread-local errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EBADF);
}

#[test]
fn nice_zero_increment_matches_getpriority_state() {
    // SAFETY: __errno_location points to this thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: nice accepts integer increments; zero is side-effect free.
    let observed = unsafe { nice(0) };
    // SAFETY: read errno after call.
    let observed_errno = unsafe { *__errno_location() };

    // SAFETY: __errno_location points to this thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: getpriority query for current process.
    let expected = unsafe { libc::getpriority(libc::PRIO_PROCESS, 0) };
    // SAFETY: read errno after call.
    let expected_errno = unsafe { *__errno_location() };

    assert_eq!(observed, expected);
    assert_eq!(observed_errno, expected_errno);
}

#[test]
fn getpagesize_matches_sysconf_table_value() {
    // SAFETY: getpagesize has no pointer preconditions.
    let page_size = unsafe { getpagesize() };
    assert!(page_size > 0);
    assert_eq!(page_size as libc::c_long, 4096);
}

#[test]
fn getpagesize_matches_host_and_sysconf() {
    // SAFETY: neither page-size query has pointer preconditions.
    let fl_page_size = unsafe { getpagesize() };
    // SAFETY: host getpagesize has no pointer preconditions.
    let host_page_size = unsafe { host_getpagesize() };
    // SAFETY: _SC_PAGESIZE requires no pointer arguments.
    let host_sysconf_page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };

    assert_eq!(fl_page_size, host_page_size);
    assert_eq!(fl_page_size as libc::c_long, host_sysconf_page_size);
}

#[test]
fn getdomainname_matches_uname_and_supports_truncation() {
    let mut uts = std::mem::MaybeUninit::<libc::utsname>::zeroed();
    // SAFETY: provides writable pointer for uname output.
    assert_eq!(unsafe { libc::uname(uts.as_mut_ptr()) }, 0);
    // SAFETY: uname succeeded and initialized `uts`.
    let uts = unsafe { uts.assume_init() };
    let expected_len = uts
        .domainname
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(uts.domainname.len());

    let mut full = [0_i8; 65];
    // SAFETY: destination buffer is valid and writable.
    assert_eq!(unsafe { getdomainname(full.as_mut_ptr(), full.len()) }, 0);

    if expected_len < full.len() {
        assert_eq!(full[expected_len], 0);
    }

    if expected_len > 0 {
        assert_eq!(full[0], uts.domainname[0]);
    }

    let mut truncated = [0_i8; 1];
    // SAFETY: destination buffer is valid and writable.
    assert_eq!(
        unsafe { getdomainname(truncated.as_mut_ptr(), truncated.len()) },
        0
    );
    if expected_len > 0 {
        assert_eq!(truncated[0], uts.domainname[0]);
    }
}

#[test]
fn gethostid_is_deterministic() {
    // SAFETY: gethostid has no pointer preconditions.
    let first = unsafe { gethostid() };
    // SAFETY: gethostid has no pointer preconditions.
    let second = unsafe { gethostid() };
    assert_eq!(first, second);
}

#[test]
fn sched_priority_bounds_match_kernel_syscalls() {
    let policies = [libc::SCHED_OTHER, libc::SCHED_FIFO, libc::SCHED_RR];
    let mut compared = 0;

    for policy in policies {
        let expected_min = match raw_syscall::sys_sched_get_priority_min(policy) {
            Ok(priority) => priority,
            Err(_) => continue,
        };
        let expected_max = match raw_syscall::sys_sched_get_priority_max(policy) {
            Ok(priority) => priority,
            Err(_) => continue,
        };

        // SAFETY: exported ABI wrappers accept any integer policy.
        let observed_min = unsafe { sched_get_priority_min(policy) };
        // SAFETY: exported ABI wrappers accept any integer policy.
        let observed_max = unsafe { sched_get_priority_max(policy) };

        assert_eq!(observed_min, expected_min);
        assert_eq!(observed_max, expected_max);
        assert!(observed_min <= observed_max);
        compared += 1;
    }

    assert!(
        compared > 0,
        "expected at least one scheduler policy to report priority bounds"
    );
}

#[test]
fn sched_priority_bounds_invalid_policy_set_errno() {
    let invalid_policy = libc::c_int::MAX;

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid policy is accepted as input and should fail with EINVAL.
    let min = unsafe { sched_get_priority_min(invalid_policy) };
    assert_eq!(min, -1);
    // SAFETY: read errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid policy is accepted as input and should fail with EINVAL.
    let max = unsafe { sched_get_priority_max(invalid_policy) };
    assert_eq!(max, -1);
    // SAFETY: read errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn sched_priority_bounds_sched_batch_are_zero() {
    unsafe {
        *__errno_location() = 0;
    }
    let min = unsafe { sched_get_priority_min(libc::SCHED_BATCH) };
    let min_errno = unsafe { *__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let max = unsafe { sched_get_priority_max(libc::SCHED_BATCH) };
    let max_errno = unsafe { *__errno_location() };

    assert_eq!(min, 0);
    assert_eq!(min_errno, 0);
    assert_eq!(max, 0);
    assert_eq!(max_errno, 0);
}

/// bd-gkml2: host glibc reports min=0 and max=0 for SCHED_IDLE and
/// must not touch errno. Mirrors the SCHED_BATCH regression above.
#[test]
fn sched_priority_bounds_sched_idle_are_zero() {
    unsafe {
        *__errno_location() = 0;
    }
    let min = unsafe { sched_get_priority_min(libc::SCHED_IDLE) };
    let min_errno = unsafe { *__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let max = unsafe { sched_get_priority_max(libc::SCHED_IDLE) };
    let max_errno = unsafe { *__errno_location() };

    assert_eq!(min, 0, "SCHED_IDLE min must be 0 (host-parity)");
    assert_eq!(min_errno, 0);
    assert_eq!(max, 0, "SCHED_IDLE max must be 0 (host-parity)");
    assert_eq!(max_errno, 0);
}

/// bd-gh8m4: host glibc reports min=0 and max=0 for SCHED_DEADLINE
/// (policy 6 on Linux), even though SCHED_DEADLINE uses the
/// deadline-based scheduler rather than a classical priority band.
#[test]
fn sched_priority_bounds_sched_deadline_are_zero() {
    // SCHED_DEADLINE is not exported by libc on every target; use the
    // kernel-stable constant defined alongside SCHED_DEADLINE in the
    // veneer tests.
    const SCHED_DEADLINE: libc::c_int = 6;

    unsafe {
        *__errno_location() = 0;
    }
    let min = unsafe { sched_get_priority_min(SCHED_DEADLINE) };
    let min_errno = unsafe { *__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let max = unsafe { sched_get_priority_max(SCHED_DEADLINE) };
    let max_errno = unsafe { *__errno_location() };

    assert_eq!(min, 0, "SCHED_DEADLINE min must be 0 (host-parity)");
    assert_eq!(min_errno, 0);
    assert_eq!(max, 0, "SCHED_DEADLINE max must be 0 (host-parity)");
    assert_eq!(max_errno, 0);
}

/// bd-i5fto: host glibc surfaces EINVAL for sched_get_priority_min(-1).
/// Complements the existing i32::MAX invalid-policy test by pinning
/// the negative-policy branch explicitly.
#[test]
fn sched_get_priority_min_negative_policy_is_einval() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { sched_get_priority_min(-1) };
    assert_eq!(rc, -1, "sched_get_priority_min(-1) must return -1");
    assert_eq!(
        unsafe { *__errno_location() },
        libc::EINVAL,
        "sched_get_priority_min(-1) must set errno=EINVAL (host-parity)"
    );
}

/// bd-kkihe: symmetric negative-policy pin for sched_get_priority_max.
#[test]
fn sched_get_priority_max_negative_policy_is_einval() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { sched_get_priority_max(-1) };
    assert_eq!(rc, -1, "sched_get_priority_max(-1) must return -1");
    assert_eq!(
        unsafe { *__errno_location() },
        libc::EINVAL,
        "sched_get_priority_max(-1) must set errno=EINVAL (host-parity)"
    );
}

#[test]
fn sched_getscheduler_matches_kernel_syscall() {
    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: pid 0 targets current thread group per Linux scheduler APIs.
    let observed = unsafe { sched_getscheduler(0) };
    // SAFETY: read errno after call.
    let observed_errno = unsafe { *__errno_location() };

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    let (expected, expected_errno) = match raw_syscall::sys_sched_getscheduler(0) {
        Ok(policy) => (policy, 0),
        Err(errno) => (-1, errno),
    };

    assert_eq!(observed, expected);
    assert_eq!(observed_errno, expected_errno);
}

#[test]
fn sched_getscheduler_negative_pid_sets_einval() {
    unsafe {
        *__errno_location() = 0;
    }
    let observed = unsafe { sched_getscheduler(-1) };
    let observed_errno = unsafe { *__errno_location() };

    assert_eq!(observed, -1);
    assert_eq!(observed_errno, libc::EINVAL);
}

#[test]
fn sched_getscheduler_nonexistent_pid_sets_esrch_like_host() {
    let nonexistent_pid = libc::pid_t::MAX;
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::sched_getscheduler(nonexistent_pid) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_getscheduler(nonexistent_pid) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::ESRCH);
}

#[test]
fn sched_getparam_matches_kernel_syscall() {
    let mut observed_param = libc::sched_param { sched_priority: -1 };
    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: param pointer is valid and writable.
    let observed =
        unsafe { sched_getparam(0, (&mut observed_param as *mut libc::sched_param).cast()) };
    // SAFETY: read errno after call.
    let observed_errno = unsafe { *__errno_location() };

    let mut expected_param = libc::sched_param { sched_priority: -1 };
    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    let (expected, expected_errno) = match unsafe {
        raw_syscall::sys_sched_getparam(0, (&mut expected_param as *mut libc::sched_param).cast())
    } {
        Ok(()) => (0, 0),
        Err(errno) => (-1, errno),
    };

    assert_eq!(observed, expected);
    assert_eq!(observed_errno, expected_errno);
    if observed == 0 {
        assert_eq!(observed_param.sched_priority, expected_param.sched_priority);
    }
}

#[test]
fn sched_getparam_current_pid_null_output_sets_einval() {
    unsafe {
        *__errno_location() = 0;
    }
    let observed = unsafe { sched_getparam(0, ptr::null_mut()) };
    let observed_errno = unsafe { *__errno_location() };

    assert_eq!(observed, -1);
    assert_eq!(observed_errno, libc::EINVAL);
}

#[test]
fn sched_getparam_negative_pid_null_output_sets_einval_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::sched_getparam(-1, ptr::null_mut()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_getparam(-1, ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn sched_getparam_nonexistent_pid_null_output_sets_einval_like_host() {
    let nonexistent_pid = libc::pid_t::MAX;

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::sched_getparam(nonexistent_pid, ptr::null_mut()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_getparam(nonexistent_pid, ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn sched_getparam_nonexistent_pid_valid_output_sets_esrch_like_host() {
    let nonexistent_pid = libc::pid_t::MAX;
    let mut host_param = libc::sched_param { sched_priority: -1 };
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::sched_getparam(
            nonexistent_pid,
            (&mut host_param as *mut libc::sched_param).cast(),
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    let mut abi_param = libc::sched_param { sched_priority: -1 };
    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        sched_getparam(
            nonexistent_pid,
            (&mut abi_param as *mut libc::sched_param).cast(),
        )
    };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::ESRCH);
}

#[test]
fn sched_setparam_invalid_pid_sets_einval() {
    let param = libc::sched_param { sched_priority: 0 };

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid pid and valid param pointer for parity check.
    let observed = unsafe { sched_setparam(-1, (&param as *const libc::sched_param).cast()) };
    // SAFETY: read errno after call.
    let observed_errno = unsafe { *__errno_location() };

    assert_eq!(observed, -1);
    assert_eq!(observed_errno, libc::EINVAL);
}

#[test]
fn sched_setparam_negative_pid_null_param_sets_einval() {
    unsafe {
        *__errno_location() = 0;
    }
    let observed = unsafe { sched_setparam(-1, ptr::null()) };
    let observed_errno = unsafe { *__errno_location() };

    assert_eq!(observed, -1);
    assert_eq!(observed_errno, libc::EINVAL);
}

#[test]
fn sched_setparam_nonexistent_pid_valid_param_sets_esrch_like_host() {
    let nonexistent_pid = libc::pid_t::MAX;
    let param = libc::sched_param { sched_priority: 0 };

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::sched_setparam(nonexistent_pid, (&param as *const libc::sched_param).cast())
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc =
        unsafe { sched_setparam(nonexistent_pid, (&param as *const libc::sched_param).cast()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::ESRCH);
}

#[test]
fn sched_setscheduler_invalid_pid_sets_einval() {
    let param = libc::sched_param { sched_priority: 0 };

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid pid and valid policy/param pointer for parity check.
    let observed = unsafe {
        sched_setscheduler(
            -1,
            libc::SCHED_OTHER,
            (&param as *const libc::sched_param).cast(),
        )
    };
    // SAFETY: read errno after call.
    let observed_errno = unsafe { *__errno_location() };

    assert_eq!(observed, -1);
    assert_eq!(observed_errno, libc::EINVAL);
}

#[test]
fn sched_setscheduler_negative_pid_null_param_sets_einval_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::sched_setscheduler(-1, libc::SCHED_OTHER, ptr::null()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_setscheduler(-1, libc::SCHED_OTHER, ptr::null()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn sched_setscheduler_current_pid_null_param_sets_einval_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::sched_setscheduler(0, libc::SCHED_OTHER, ptr::null()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_setscheduler(0, libc::SCHED_OTHER, ptr::null()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn sched_setscheduler_nonexistent_pid_null_param_sets_einval_like_host() {
    let nonexistent_pid = libc::pid_t::MAX;

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc =
        unsafe { libc::sched_setscheduler(nonexistent_pid, libc::SCHED_OTHER, ptr::null()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_setscheduler(nonexistent_pid, libc::SCHED_OTHER, ptr::null()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn sched_setscheduler_nonexistent_pid_valid_param_sets_esrch_like_host() {
    let nonexistent_pid = libc::pid_t::MAX;
    let param = libc::sched_param { sched_priority: 0 };

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::sched_setscheduler(
            nonexistent_pid,
            libc::SCHED_OTHER,
            (&param as *const libc::sched_param).cast(),
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        sched_setscheduler(
            nonexistent_pid,
            libc::SCHED_OTHER,
            (&param as *const libc::sched_param).cast(),
        )
    };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::ESRCH);
}

#[test]
fn sched_setscheduler_nonexistent_pid_invalid_policy_sets_esrch_like_host() {
    let nonexistent_pid = libc::pid_t::MAX;
    let invalid_policy = libc::c_int::MAX;
    let param = libc::sched_param { sched_priority: 0 };

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::sched_setscheduler(
            nonexistent_pid,
            invalid_policy,
            (&param as *const libc::sched_param).cast(),
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        sched_setscheduler(
            nonexistent_pid,
            invalid_policy,
            (&param as *const libc::sched_param).cast(),
        )
    };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::ESRCH);
}

#[test]
fn sched_rr_get_interval_matches_kernel_syscall() {
    let mut observed_tp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: pointer is valid and writable.
    let observed = unsafe { sched_rr_get_interval(0, &mut observed_tp) };
    // SAFETY: read errno after call.
    let observed_errno = unsafe { *__errno_location() };

    let mut expected_tp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    let (expected, expected_errno) = match unsafe {
        raw_syscall::sys_sched_rr_get_interval(0, (&mut expected_tp as *mut libc::timespec).cast())
    } {
        Ok(()) => (0, 0),
        Err(errno) => (-1, errno),
    };

    assert_eq!(observed, expected);
    assert_eq!(observed_errno, expected_errno);
    if observed == 0 {
        assert_eq!(observed_tp.tv_sec, expected_tp.tv_sec);
        assert_eq!(observed_tp.tv_nsec, expected_tp.tv_nsec);
    }
}

#[test]
fn sched_rr_get_interval_null_pointer_sets_efault() {
    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: null timespec pointer intentionally exercises failure path.
    let observed = unsafe { sched_rr_get_interval(0, ptr::null_mut()) };
    // SAFETY: read errno after call.
    let observed_errno = unsafe { *__errno_location() };

    assert_eq!(observed, -1);
    assert_eq!(observed_errno, libc::EFAULT);
}

#[test]
fn sched_rr_get_interval_negative_pid_valid_output_sets_einval() {
    let mut observed_tp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    unsafe {
        *__errno_location() = 0;
    }
    let observed = unsafe { sched_rr_get_interval(-1, &mut observed_tp) };
    let observed_errno = unsafe { *__errno_location() };

    assert_eq!(observed, -1);
    assert_eq!(observed_errno, libc::EINVAL);
}

#[test]
fn sched_rr_get_interval_negative_pid_null_output_sets_einval_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::sched_rr_get_interval(-1, ptr::null_mut()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_rr_get_interval(-1, ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn sched_rr_get_interval_nonexistent_pid_valid_output_sets_esrch_like_host() {
    let nonexistent_pid = libc::pid_t::MAX;
    let mut host_tp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::sched_rr_get_interval(nonexistent_pid, &mut host_tp) };
    let host_err = unsafe { *libc::__errno_location() };

    let mut abi_tp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_rr_get_interval(nonexistent_pid, &mut abi_tp) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::ESRCH);
}

#[test]
fn sched_rr_get_interval_nonexistent_pid_null_output_sets_esrch_like_host() {
    let nonexistent_pid = libc::pid_t::MAX;
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::sched_rr_get_interval(nonexistent_pid, ptr::null_mut()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { sched_rr_get_interval(nonexistent_pid, ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::ESRCH);
}

#[test]
fn timer_settime_gettime_getoverrun_and_delete_roundtrip() {
    let _guard = timer_test_guard();
    let Some(timer_id) = open_test_timer() else {
        return;
    };

    let new_value = libc::itimerspec {
        it_interval: libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        it_value: libc::timespec {
            tv_sec: 1,
            tv_nsec: 0,
        },
    };
    let mut old_value: libc::itimerspec = unsafe { std::mem::zeroed() };
    // SAFETY: timer id was created successfully, and pointers are valid.
    let set_rc = unsafe {
        timer_settime(
            timer_id,
            0,
            (&new_value as *const libc::itimerspec).cast(),
            (&mut old_value as *mut libc::itimerspec).cast(),
        )
    };
    assert_eq!(set_rc, 0);

    let mut current: libc::itimerspec = unsafe { std::mem::zeroed() };
    // SAFETY: timer id is valid and output pointer is writable.
    assert_eq!(
        unsafe { timer_gettime(timer_id, (&mut current as *mut libc::itimerspec).cast()) },
        0
    );
    assert!(current.it_value.tv_sec >= 0);
    assert!(current.it_value.tv_nsec >= 0);
    assert!(current.it_value.tv_nsec < 1_000_000_000);

    // SAFETY: timer id is valid.
    let overrun = unsafe { timer_getoverrun(timer_id) };
    assert!(overrun >= 0);

    // SAFETY: timer id is valid and must be cleaned up.
    assert_eq!(unsafe { timer_delete(timer_id) }, 0);
}

#[test]
fn timer_settime_valid_timer_null_new_value_sets_einval_like_host() {
    let _guard = timer_test_guard();
    let Some(host_timer_id) = open_test_timer() else {
        return;
    };

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::timer_settime(host_timer_id, 0, ptr::null(), ptr::null_mut()) };
    let host_err = unsafe { *libc::__errno_location() };
    assert_eq!(unsafe { libc::timer_delete(host_timer_id) }, 0);

    let Some(abi_timer_id) = open_test_timer() else {
        return;
    };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { timer_settime(abi_timer_id, 0, ptr::null(), ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };
    assert_eq!(unsafe { timer_delete(abi_timer_id) }, 0);

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn timer_gettime_valid_timer_null_output_sets_efault() {
    let _guard = timer_test_guard();
    let Some(timer_id) = open_test_timer() else {
        return;
    };

    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { timer_gettime(timer_id, ptr::null_mut()) };
    let err = unsafe { *__errno_location() };

    assert_eq!(unsafe { timer_delete(timer_id) }, 0);
    assert_eq!(rc, -1);
    assert_eq!(err, libc::EFAULT);
}

#[test]
fn timer_gettime_deleted_timer_handle_sets_einval() {
    let _guard = timer_test_guard();
    let Some(timer_id) = open_test_timer() else {
        return;
    };
    let mut current: libc::itimerspec = unsafe { std::mem::zeroed() };

    assert_eq!(unsafe { timer_delete(timer_id) }, 0);

    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { timer_gettime(timer_id, (&mut current as *mut libc::itimerspec).cast()) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(err, libc::EINVAL);
}

#[test]
fn timer_gettime_null_timer_handle_sets_einval_like_host() {
    let _guard = timer_test_guard();
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::timer_gettime(ptr::null_mut(), ptr::null_mut()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { timer_gettime(ptr::null_mut(), ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EINVAL,
        "unexpected errno from timer_gettime((timer_t)0, NULL): {abi_err}"
    );
}

#[test]
fn timer_delete_null_timer_handle_sets_einval_like_host() {
    let _guard = timer_test_guard();
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::timer_delete(ptr::null_mut()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { timer_delete(ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EINVAL,
        "unexpected errno from timer_delete((timer_t)0): {abi_err}"
    );
}

#[test]
fn timer_delete_deleted_timer_handle_sets_einval_like_host() {
    let _guard = timer_test_guard();
    let Some(host_timer_id) = open_test_timer() else {
        return;
    };
    assert_eq!(unsafe { libc::timer_delete(host_timer_id) }, 0);

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::timer_delete(host_timer_id) };
    let host_err = unsafe { *libc::__errno_location() };

    let Some(abi_timer_id) = open_test_timer() else {
        return;
    };
    assert_eq!(unsafe { timer_delete(abi_timer_id) }, 0);

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { timer_delete(abi_timer_id) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn timer_getoverrun_deleted_timer_handle_sets_einval_like_host() {
    let _guard = timer_test_guard();
    let Some(host_timer_id) = open_test_timer() else {
        return;
    };
    assert_eq!(unsafe { libc::timer_delete(host_timer_id) }, 0);

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::timer_getoverrun(host_timer_id) };
    let host_err = unsafe { *libc::__errno_location() };

    let Some(abi_timer_id) = open_test_timer() else {
        return;
    };
    assert_eq!(unsafe { timer_delete(abi_timer_id) }, 0);

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { timer_getoverrun(abi_timer_id) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn timer_invalid_inputs_match_kernel_syscalls() {
    let _guard = timer_test_guard();
    let invalid_timer = (-1_isize) as *mut libc::c_void;
    let mut observed_curr: libc::itimerspec = unsafe { std::mem::zeroed() };
    let new_value = libc::itimerspec {
        it_interval: libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        },
        it_value: libc::timespec {
            tv_sec: 0,
            tv_nsec: 1,
        },
    };

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid timer id + valid output pointer intentionally exercises kernel error path.
    let observed_get = unsafe {
        timer_gettime(
            invalid_timer,
            (&mut observed_curr as *mut libc::itimerspec).cast(),
        )
    };
    // SAFETY: read errno after call.
    let observed_get_errno = unsafe { *__errno_location() };

    assert_eq!(observed_get, -1);
    assert_eq!(observed_get_errno, libc::EINVAL);

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid timer id + valid new-value pointer intentionally exercises kernel error path.
    let observed_set = unsafe {
        timer_settime(
            invalid_timer,
            0,
            (&new_value as *const libc::itimerspec).cast(),
            ptr::null_mut(),
        )
    };
    // SAFETY: read errno after call.
    let observed_set_errno = unsafe { *__errno_location() };

    assert_eq!(observed_set, -1);
    assert_eq!(observed_set_errno, libc::EINVAL);

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid timer id intentionally exercises kernel error path.
    let observed_delete = unsafe { timer_delete(invalid_timer) };
    // SAFETY: read errno after call.
    let observed_delete_errno = unsafe { *__errno_location() };

    assert_eq!(observed_delete, -1);
    assert_eq!(observed_delete_errno, libc::EINVAL);

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid timer id intentionally exercises kernel error path.
    let observed_overrun = unsafe { timer_getoverrun(invalid_timer) };
    // SAFETY: read errno after call.
    let observed_overrun_errno = unsafe { *__errno_location() };

    assert_eq!(observed_overrun, -1);
    assert_eq!(observed_overrun_errno, libc::EINVAL);

    let mut observed_timer_id: *mut libc::c_void = ptr::null_mut();
    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid clock id intentionally exercises kernel error path.
    let observed_create = unsafe {
        timer_create(
            libc::clockid_t::MAX,
            ptr::null_mut(),
            (&mut observed_timer_id as *mut *mut libc::c_void).cast(),
        )
    };
    // SAFETY: read errno after call.
    let observed_create_errno = unsafe { *__errno_location() };

    assert_eq!(observed_create, -1);
    assert_eq!(observed_create_errno, libc::EINVAL);
}

#[test]
fn sigtimedwait_and_sigwaitinfo_invalid_inputs_match_kernel_syscalls() {
    let timeout = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: null sigset/info pointers intentionally exercise kernel failure path.
    let observed_timed = unsafe { sigtimedwait(ptr::null(), ptr::null_mut(), &timeout) };
    // SAFETY: read errno after call.
    let observed_timed_errno = unsafe { *__errno_location() };

    assert_eq!(observed_timed, -1);
    assert_eq!(observed_timed_errno, libc::EFAULT);

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: null sigset/info pointers intentionally exercise kernel failure path.
    let observed_wait = unsafe { sigwaitinfo(ptr::null(), ptr::null_mut()) };
    // SAFETY: read errno after call.
    let observed_wait_errno = unsafe { *__errno_location() };

    assert_eq!(observed_wait, -1);
    assert_eq!(observed_wait_errno, libc::EFAULT);
}

#[test]
fn sigqueue_invalid_signal_sets_einval() {
    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: getpid has no pointer preconditions.
    let pid = unsafe { libc::getpid() };
    // SAFETY: invalid signal number should deterministically fail.
    let rc = unsafe {
        sigqueue(
            pid,
            -1,
            libc::sigval {
                sival_ptr: ptr::null_mut(),
            },
        )
    };
    // SAFETY: read errno after call.
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(err, libc::EINVAL);
}

#[test]
fn getlogin_and_getlogin_r_match_pwd_lookup() {
    // SAFETY: geteuid has no pointer preconditions.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: getpwuid has no pointer preconditions.
    let pwd = unsafe { frankenlibc_abi::pwd_abi::getpwuid(uid) };
    assert!(
        !pwd.is_null(),
        "getpwuid should resolve current effective uid"
    );

    // SAFETY: `pwd` is non-null and points to libc::passwd storage.
    let name_ptr = unsafe { (*pwd).pw_name };
    assert!(!name_ptr.is_null(), "pw_name should be present");
    // SAFETY: passwd entry contains a NUL-terminated username.
    let expected = unsafe { std::ffi::CStr::from_ptr(name_ptr) }
        .to_string_lossy()
        .into_owned();

    // SAFETY: getlogin has no pointer preconditions.
    let login_ptr = unsafe { getlogin() };
    assert!(!login_ptr.is_null(), "getlogin should resolve current user");
    // SAFETY: getlogin result is expected to be a NUL-terminated username.
    let login = unsafe { std::ffi::CStr::from_ptr(login_ptr) }
        .to_string_lossy()
        .into_owned();
    assert_eq!(login, expected);

    let mut buf = vec![0_i8; expected.len() + 1];
    // SAFETY: buffer pointer is writable and length matches the provided capacity.
    assert_eq!(unsafe { getlogin_r(buf.as_mut_ptr(), buf.len()) }, 0);
    // SAFETY: successful getlogin_r writes a NUL-terminated username.
    let login_r = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    assert_eq!(login_r, expected);
}

#[test]
fn getlogin_r_validates_buffer_and_reports_erange() {
    // SAFETY: null destination is invalid.
    assert_eq!(unsafe { getlogin_r(ptr::null_mut(), 8) }, libc::EINVAL);

    // SAFETY: geteuid has no pointer preconditions.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: getpwuid has no pointer preconditions.
    let pwd = unsafe { frankenlibc_abi::pwd_abi::getpwuid(uid) };
    assert!(
        !pwd.is_null(),
        "getpwuid should resolve current effective uid"
    );
    // SAFETY: `pwd` is non-null and points to libc::passwd storage.
    let name_ptr = unsafe { (*pwd).pw_name };
    assert!(!name_ptr.is_null(), "pw_name should be present");
    // SAFETY: passwd entry contains a NUL-terminated username.
    let required_len = unsafe { std::ffi::CStr::from_ptr(name_ptr) }
        .to_bytes_with_nul()
        .len();

    if required_len > 1 {
        let mut tiny = [0_i8; 1];
        // SAFETY: tiny is writable but intentionally too small.
        assert_eq!(
            unsafe { getlogin_r(tiny.as_mut_ptr(), tiny.len()) },
            libc::ERANGE
        );
    }
}

#[test]
fn getopt_parses_short_options_and_required_argument() {
    let _guard = GETOPT_TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let args = [
        std::ffi::CString::new("prog").expect("valid argv"),
        std::ffi::CString::new("-a").expect("valid argv"),
        std::ffi::CString::new("-b").expect("valid argv"),
        std::ffi::CString::new("value").expect("valid argv"),
    ];
    let mut argv: Vec<*mut libc::c_char> = args
        .iter()
        .map(|arg| arg.as_ptr() as *mut libc::c_char)
        .collect();
    let argc = argv.len() as libc::c_int;
    argv.push(ptr::null_mut());

    // SAFETY: reset shared getopt globals before deterministic assertions.
    unsafe { reset_getopt_globals() };

    // SAFETY: argv/optstring pointers are valid.
    assert_eq!(
        unsafe { getopt(argc, argv.as_ptr(), c"ab:".as_ptr()) },
        b'a' as libc::c_int
    );
    // SAFETY: inspect getopt globals after parse.
    assert!(unsafe { OPTARG_TEST.is_null() });
    // SAFETY: inspect getopt globals after parse.
    assert_eq!(unsafe { OPTIND_TEST }, 2);

    // SAFETY: argv/optstring pointers are valid.
    assert_eq!(
        unsafe { getopt(argc, argv.as_ptr(), c"ab:".as_ptr()) },
        b'b' as libc::c_int
    );
    // SAFETY: getopt set optarg to the required argument.
    let optarg = unsafe { std::ffi::CStr::from_ptr(OPTARG_TEST) }
        .to_string_lossy()
        .into_owned();
    assert_eq!(optarg, "value");
    // SAFETY: inspect getopt globals after parse.
    assert_eq!(unsafe { OPTIND_TEST }, 4);

    // SAFETY: parser is at end of option stream.
    assert_eq!(unsafe { getopt(argc, argv.as_ptr(), c"ab:".as_ptr()) }, -1);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn getopt_rejects_tracked_unterminated_optstring() {
    let _guard = GETOPT_TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let args = [
        std::ffi::CString::new("prog").expect("valid argv"),
        std::ffi::CString::new("-a").expect("valid argv"),
    ];
    let mut argv: Vec<*mut libc::c_char> = args
        .iter()
        .map(|arg| arg.as_ptr() as *mut libc::c_char)
        .collect();
    let argc = argv.len() as libc::c_int;
    argv.push(ptr::null_mut());
    let optstring = unsafe { malloc_unterminated(b"a") };

    unsafe {
        reset_getopt_globals();
        *__errno_location() = 0;
    }
    let rc = unsafe { getopt(argc, argv.as_ptr(), optstring.cast_const()) };

    unsafe { frankenlibc_abi::malloc_abi::free(optstring.cast()) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn getopt_long_parses_named_options_and_inline_values() {
    let _guard = GETOPT_TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let args = [
        std::ffi::CString::new("prog").expect("valid argv"),
        std::ffi::CString::new("--alpha").expect("valid argv"),
        std::ffi::CString::new("--beta=world").expect("valid argv"),
    ];
    let mut argv: Vec<*mut libc::c_char> = args
        .iter()
        .map(|arg| arg.as_ptr() as *mut libc::c_char)
        .collect();
    let argc = argv.len() as libc::c_int;
    argv.push(ptr::null_mut());

    let mut longindex: libc::c_int = -1;
    let alpha = c"alpha";
    let beta = c"beta";
    let longopts = [
        libc::option {
            name: alpha.as_ptr(),
            has_arg: 0,
            flag: ptr::null_mut(),
            val: b'a' as libc::c_int,
        },
        libc::option {
            name: beta.as_ptr(),
            has_arg: 1,
            flag: ptr::null_mut(),
            val: b'b' as libc::c_int,
        },
        libc::option {
            name: ptr::null(),
            has_arg: 0,
            flag: ptr::null_mut(),
            val: 0,
        },
    ];

    // SAFETY: reset shared getopt globals before deterministic assertions.
    unsafe { reset_getopt_globals() };

    // SAFETY: argv/optstring/longopts pointers are valid.
    assert_eq!(
        unsafe {
            getopt_long(
                argc,
                argv.as_ptr(),
                c"ab:".as_ptr(),
                longopts.as_ptr(),
                &mut longindex,
            )
        },
        b'a' as libc::c_int
    );
    assert_eq!(longindex, 0);
    // SAFETY: inspect getopt globals after parse.
    assert!(unsafe { OPTARG_TEST.is_null() });

    // SAFETY: argv/optstring/longopts pointers are valid.
    assert_eq!(
        unsafe {
            getopt_long(
                argc,
                argv.as_ptr(),
                c"ab:".as_ptr(),
                longopts.as_ptr(),
                &mut longindex,
            )
        },
        b'b' as libc::c_int
    );
    assert_eq!(longindex, 1);
    // SAFETY: getopt_long set optarg to inline value.
    let optarg = unsafe { std::ffi::CStr::from_ptr(OPTARG_TEST) }
        .to_string_lossy()
        .into_owned();
    assert_eq!(optarg, "world");

    // SAFETY: parser is at end of option stream.
    assert_eq!(
        unsafe {
            getopt_long(
                argc,
                argv.as_ptr(),
                c"ab:".as_ptr(),
                longopts.as_ptr(),
                &mut longindex,
            )
        },
        -1
    );
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn getopt_long_rejects_tracked_unterminated_optstring() {
    let _guard = GETOPT_TEST_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let args = [
        std::ffi::CString::new("prog").expect("valid argv"),
        std::ffi::CString::new("--alpha").expect("valid argv"),
    ];
    let mut argv: Vec<*mut libc::c_char> = args
        .iter()
        .map(|arg| arg.as_ptr() as *mut libc::c_char)
        .collect();
    let argc = argv.len() as libc::c_int;
    argv.push(ptr::null_mut());

    let alpha = c"alpha";
    let longopts = [
        libc::option {
            name: alpha.as_ptr(),
            has_arg: 0,
            flag: ptr::null_mut(),
            val: b'a' as libc::c_int,
        },
        libc::option {
            name: ptr::null(),
            has_arg: 0,
            flag: ptr::null_mut(),
            val: 0,
        },
    ];
    let optstring = unsafe { malloc_unterminated(b"a") };
    let mut longindex: libc::c_int = -1;

    unsafe {
        reset_getopt_globals();
        *__errno_location() = 0;
    }
    let rc = unsafe {
        getopt_long(
            argc,
            argv.as_ptr(),
            optstring.cast_const(),
            longopts.as_ptr(),
            &mut longindex,
        )
    };

    unsafe { frankenlibc_abi::malloc_abi::free(optstring.cast()) };
    assert_eq!(rc, -1);
    assert_eq!(longindex, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn ttyname_and_ttyname_r_report_ebadf_for_invalid_fd() {
    // SAFETY: __errno_location points to this thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: negative fd is invalid.
    let out = unsafe { ttyname(-1) };
    assert!(out.is_null());
    // SAFETY: read thread-local errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EBADF);

    let mut buf = [0_i8; 64];
    // SAFETY: destination buffer is valid; fd is intentionally invalid.
    assert_eq!(
        unsafe { ttyname_r(-1, buf.as_mut_ptr(), buf.len()) },
        libc::EBADF
    );
}

#[test]
fn ttyname_and_ttyname_r_report_enotty_for_regular_file() {
    let template = temp_template("ttyname", ".tmp");
    // SAFETY: template is NUL-terminated by construction.
    let path_c = unsafe { std::ffi::CStr::from_ptr(template.as_ptr().cast()) };
    let path = path_c.to_string_lossy().into_owned();

    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(true)
        .open(&path)
        .expect("create temp file for ttyname");
    let fd = file.as_raw_fd();

    // SAFETY: __errno_location points to this thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: fd is valid but does not refer to a terminal.
    let out = unsafe { ttyname(fd) };
    assert!(out.is_null());
    // SAFETY: read thread-local errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::ENOTTY);

    let mut buf = [0_i8; 256];
    // SAFETY: destination buffer is valid; fd is a regular file and should report ENOTTY.
    assert_eq!(
        unsafe { ttyname_r(fd, buf.as_mut_ptr(), buf.len()) },
        libc::ENOTTY
    );

    drop(file);
    let _ = std::fs::remove_file(path);
}

#[test]
fn posix_openpt_and_pts_helpers_roundtrip() {
    // SAFETY: request PTY master with valid flags.
    let fd = unsafe { posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    assert!(
        fd >= 0,
        "posix_openpt should open /dev/ptmx: errno={}",
        // SAFETY: read errno after failed call.
        unsafe { *__errno_location() }
    );

    // SAFETY: valid PTY master fd should succeed.
    assert_eq!(unsafe { grantpt(fd) }, 0);
    // SAFETY: valid PTY master fd should succeed.
    assert_eq!(unsafe { unlockpt(fd) }, 0);

    // SAFETY: valid PTY master fd should yield slave path pointer.
    let name_ptr = unsafe { ptsname(fd) };
    assert!(!name_ptr.is_null(), "ptsname should resolve slave device");
    // SAFETY: non-null pointer from ptsname references NUL-terminated path.
    let name = unsafe { std::ffi::CStr::from_ptr(name_ptr) }
        .to_string_lossy()
        .into_owned();
    assert!(name.starts_with("/dev/pts/"), "unexpected ptsname: {name}");

    // SAFETY: fd came from posix_openpt.
    unsafe {
        libc::close(fd);
    }
}

#[test]
fn pty_helpers_reject_invalid_fd() {
    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid fd should fail.
    assert_eq!(unsafe { grantpt(-1) }, -1);
    // SAFETY: read errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EBADF);

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid fd should fail.
    assert_eq!(unsafe { unlockpt(-1) }, -1);
    // SAFETY: read errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EBADF);

    // SAFETY: __errno_location points to thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid fd should fail.
    let name_ptr = unsafe { ptsname(-1) };
    assert!(name_ptr.is_null());
    // SAFETY: read errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EBADF);
}

#[test]
fn ether_aton_and_ether_ntoa_roundtrip() {
    // SAFETY: source is a valid NUL-terminated C string.
    let parsed = unsafe { ether_aton(c"00:1a:2B:3c:4D:5e".as_ptr()) };
    assert!(!parsed.is_null());

    // SAFETY: parser returns pointer to an internal six-octet ethernet address.
    let addr = unsafe { *(parsed.cast::<EtherAddr>()) };
    assert_eq!(addr.octet, [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]);

    // SAFETY: parsed pointer came from successful ether_aton call.
    let rendered_ptr = unsafe { ether_ntoa(parsed) };
    assert!(!rendered_ptr.is_null());
    // SAFETY: successful formatter returns a NUL-terminated string.
    let rendered = unsafe { std::ffi::CStr::from_ptr(rendered_ptr) }
        .to_string_lossy()
        .into_owned();
    // glibc ether_ntoa uses "%x" per octet — 0x00 renders as "0", not "00".
    assert_eq!(rendered, "0:1a:2b:3c:4d:5e");
}

#[test]
fn ether_r_variants_validate_inputs() {
    let mut out = EtherAddr { octet: [0; 6] };
    // SAFETY: source string and output pointer are valid.
    let parsed = unsafe {
        ether_aton_r(
            c"10:20:30:40:50:60".as_ptr(),
            (&mut out as *mut EtherAddr).cast::<libc::c_void>(),
        )
    };
    assert!(!parsed.is_null());
    assert_eq!(out.octet, [0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);

    let mut buf = [0_i8; 18];
    // SAFETY: address and output buffer pointers are valid.
    let formatted = unsafe {
        ether_ntoa_r(
            (&out as *const EtherAddr).cast::<libc::c_void>(),
            buf.as_mut_ptr(),
        )
    };
    assert_eq!(formatted, buf.as_mut_ptr());
    // SAFETY: successful formatter writes a NUL-terminated string.
    let rendered = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    assert_eq!(rendered, "10:20:30:40:50:60");

    // SAFETY: invalid parse input is expected to return null.
    assert!(unsafe { ether_aton(c"00:11:22:33:44".as_ptr()) }.is_null());
    // SAFETY: invalid parse input is expected to return null.
    assert!(
        unsafe {
            ether_aton_r(
                c"00:11:22:33:44:gg".as_ptr(),
                (&mut out as *mut EtherAddr).cast::<libc::c_void>(),
            )
        }
        .is_null()
    );
    // SAFETY: null address pointer should return null.
    assert!(unsafe { ether_ntoa_r(ptr::null(), buf.as_mut_ptr()) }.is_null());
    // SAFETY: null destination pointer should return null.
    assert!(
        unsafe {
            ether_ntoa_r(
                (&out as *const EtherAddr).cast::<libc::c_void>(),
                ptr::null_mut(),
            )
        }
        .is_null()
    );
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn ether_aton_rejects_tracked_unterminated_input() {
    let text = b"00:11:22:33:44:55";
    let raw = unsafe { frankenlibc_abi::malloc_abi::malloc(text.len()) };
    assert!(!raw.is_null());

    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(), raw.cast::<u8>(), text.len());
    }

    let parsed = unsafe { ether_aton(raw.cast::<c_char>()) };
    assert!(
        parsed.is_null(),
        "tracked unterminated ether_aton input must not be scanned past allocation"
    );

    unsafe { frankenlibc_abi::malloc_abi::free(raw) };
}

#[test]
fn hstrerror_reports_known_and_unknown_codes() {
    // SAFETY: hstrerror returns stable pointers to static NUL-terminated messages.
    let known = unsafe { hstrerror(1) };
    assert!(!known.is_null());
    // SAFETY: pointer was validated non-null.
    let known_text = unsafe { std::ffi::CStr::from_ptr(known) }
        .to_string_lossy()
        .into_owned();
    assert_eq!(known_text, "Unknown host");

    // SAFETY: unknown code should still return a stable message pointer.
    let unknown = unsafe { hstrerror(9999) };
    assert!(!unknown.is_null());
    // SAFETY: pointer was validated non-null.
    let unknown_text = unsafe { std::ffi::CStr::from_ptr(unknown) }
        .to_string_lossy()
        .into_owned();
    // glibc: an out-of-range POSITIVE h_errno is "Unknown resolver error"
    // ("Resolver internal error" is reserved for NEGATIVE values). (bd-2g7oyh.225)
    assert_eq!(unknown_text, "Unknown resolver error");
}

#[test]
fn herror_writes_prefixed_message_to_stderr() {
    let mut pipe_fds = [0; 2];
    // SAFETY: provides writable space for pipe fd pair.
    assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
    let read_fd = pipe_fds[0];
    let write_fd = pipe_fds[1];

    // Restored by a Drop guard, INCLUDING on unwind (bd-ug42ol). This binary runs
    // 486 tests: the two asserts below sit INSIDE the redirect window, and a
    // straight-line restore is skipped when one of them panics, leaving this
    // process's stderr pointed at the pipe for every remaining test — which then
    // swallows libtest's report of this very failure. Block-scoped so stderr is
    // restored BEFORE the read below: while redirected it holds a second
    // reference to the pipe's WRITE end and the reader would never see EOF.
    {
        // SAFETY: duplicates the live stderr; the guard restores and closes it.
        let _restore = unsafe { fd_capture::StdFdRestore::new(libc::STDERR_FILENO) };

        // SAFETY: redirect stderr to pipe writer for deterministic capture.
        assert_eq!(
            unsafe { libc::dup2(write_fd, libc::STDERR_FILENO) },
            libc::STDERR_FILENO
        );

        // SAFETY: set thread-local h_errno and call herror with valid prefix string.
        unsafe {
            let h_err = __h_errno_location();
            assert!(!h_err.is_null());
            *h_err = 1;
            herror(c"lookup".as_ptr());
        }
    }

    // SAFETY: close our copy of the write end once stderr is restored.
    unsafe {
        libc::close(write_fd);
    }

    let mut capture = [0_u8; 128];
    // SAFETY: read into writable capture buffer from pipe read end.
    let nread = unsafe { libc::read(read_fd, capture.as_mut_ptr().cast(), capture.len()) };
    assert!(nread > 0);
    // SAFETY: release read-end descriptor after capture.
    unsafe {
        libc::close(read_fd);
    }

    let text = std::str::from_utf8(&capture[..nread as usize]).expect("stderr capture is utf-8");
    assert_eq!(text, "lookup: Unknown host\n");
}

#[test]
fn sethostname_null_pointer_returns_efault() {
    // SAFETY: __errno_location points to this thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: null pointer with nonzero len is invalid by API contract.
    let rc = unsafe { sethostname(ptr::null(), 1) };
    assert_eq!(rc, -1);
    // SAFETY: read thread-local errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EFAULT);
}

#[test]
fn setdomainname_null_pointer_returns_efault() {
    // SAFETY: __errno_location points to this thread-local errno.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: null pointer with nonzero len is invalid by API contract.
    let rc = unsafe { setdomainname(ptr::null(), 1) };
    assert_eq!(rc, -1);
    // SAFETY: read thread-local errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EFAULT);
}

#[test]
fn ctermid_null_returns_static_dev_tty() {
    // SAFETY: null pointer requests static storage from ctermid.
    let out = unsafe { ctermid(ptr::null_mut()) };
    assert!(!out.is_null());

    // SAFETY: ctermid returns a valid NUL-terminated pointer.
    let value = unsafe { std::ffi::CStr::from_ptr(out) }
        .to_string_lossy()
        .into_owned();
    assert_eq!(value, "/dev/tty");
}

#[test]
fn ctermid_writes_into_caller_buffer() {
    let mut buf = [0_i8; 32];
    // SAFETY: caller-provided writable buffer is valid.
    let out = unsafe { ctermid(buf.as_mut_ptr()) };
    assert_eq!(out, buf.as_mut_ptr());

    // SAFETY: ctermid wrote a valid NUL-terminated string into `buf`.
    let value = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    assert_eq!(value, "/dev/tty");
}

#[test]
fn ctermid_matches_host_for_static_and_caller_storage() {
    // SAFETY: null requests ctermid's static storage in each implementation.
    let fl_static = unsafe { ctermid(ptr::null_mut()) };
    // SAFETY: null requests the host libc's static storage.
    let host_static = unsafe { libc::ctermid(ptr::null_mut()) };
    assert!(!fl_static.is_null());
    assert!(!host_static.is_null());
    // SAFETY: both ctermid calls returned valid NUL-terminated strings.
    assert_eq!(
        unsafe { CStr::from_ptr(fl_static).to_bytes_with_nul() },
        unsafe { CStr::from_ptr(host_static).to_bytes_with_nul() }
    );
    // SAFETY: repeated null calls are valid and must retain static storage.
    assert_eq!(unsafe { ctermid(ptr::null_mut()) }, fl_static);
    // SAFETY: repeated null calls are valid and must retain host static storage.
    assert_eq!(unsafe { libc::ctermid(ptr::null_mut()) }, host_static);

    let mut fl_buffer = [0_i8; 32];
    let mut host_buffer = [0_i8; 32];
    // SAFETY: both buffers are writable and large enough for ctermid output.
    let fl_out = unsafe { ctermid(fl_buffer.as_mut_ptr()) };
    // SAFETY: both buffers are writable and large enough for ctermid output.
    let host_out = unsafe { libc::ctermid(host_buffer.as_mut_ptr()) };
    assert_eq!(fl_out, fl_buffer.as_mut_ptr());
    assert_eq!(host_out, host_buffer.as_mut_ptr());
    // SAFETY: both calls wrote NUL-terminated output to their supplied buffers.
    assert_eq!(
        unsafe { CStr::from_ptr(fl_buffer.as_ptr()).to_bytes_with_nul() },
        unsafe { CStr::from_ptr(host_buffer.as_ptr()).to_bytes_with_nul() }
    );
}

#[test]
fn get_nprocs_helpers_match_sysconf_values() {
    let online = get_nprocs();
    let conf = get_nprocs_conf();

    assert!(online > 0);
    assert!(conf > 0);

    // SAFETY: sysconf has no pointer preconditions.
    let expected_online = unsafe { sysconf(libc::_SC_NPROCESSORS_ONLN) };
    // SAFETY: sysconf has no pointer preconditions.
    let expected_conf = unsafe { sysconf(libc::_SC_NPROCESSORS_CONF) };

    assert_eq!(online as libc::c_long, expected_online);
    assert_eq!(conf as libc::c_long, expected_conf);
}

#[test]
fn get_phys_and_avphys_pages_match_sysinfo_projection() {
    let mut info = std::mem::MaybeUninit::<libc::sysinfo>::zeroed();
    // SAFETY: valid writable pointer for kernel sysinfo payload.
    assert_eq!(
        unsafe { raw_syscall::sys_sysinfo(info.as_mut_ptr().cast::<raw_syscall::Sysinfo>()) },
        Ok(())
    );
    // SAFETY: syscall succeeded and initialized `info`.
    let info = unsafe { info.assume_init() };

    // SAFETY: sysconf has no pointer preconditions.
    let page_size = unsafe { sysconf(libc::_SC_PAGESIZE) };
    assert!(page_size > 0);
    let page_size_u128 = page_size as u128;
    let mem_unit = if info.mem_unit == 0 {
        1_u128
    } else {
        info.mem_unit as u128
    };

    let expected_phys = ((info.totalram as u128).saturating_mul(mem_unit) / page_size_u128)
        .min(libc::c_long::MAX as u128) as libc::c_long;
    // (the freeram projection is taken fresh inside the bracket loop below, via
    // sysinfo_free_pages, rather than from this first sample)

    // TOTAL ram is stable for the life of the process, so it is asserted exactly.
    assert_eq!(get_phys_pages(), expected_phys);

    // AVAILABLE pages are a different matter (bd-3aktsp). This arm used to assert
    // `get_avphys_pages() >= sysinfo.freeram`, justified by a comment saying
    // get_avphys_pages reads `/proc/meminfo` `MemAvailable`, which counts
    // reclaimable page cache and so runs well above `freeram`. That justification
    // is STALE: bd-l18p7s changed the implementation to read **MemFree**, which is
    // the very same quantity `sysinfo.freeram` reports. So both sides of that
    // inequality became the same metric sampled at two different instants, and on a
    // busy machine it drifts DOWN as often as up — the arm failed under the fleet's
    // normal parallel load and passed with `--test-threads 1`, which is what made
    // a red suite look like noise.
    //
    // What is actually guaranteed is asserted instead, in two parts.

    // (a) Durable invariant, true at any instant and under any churn: free RAM is
    // positive and cannot exceed total RAM.
    let actual_avphys = get_avphys_pages();
    assert!(actual_avphys > 0, "get_avphys_pages() should be > 0");
    assert!(
        actual_avphys <= expected_phys,
        "get_avphys_pages() ({actual_avphys}) cannot exceed total pages ({expected_phys})"
    );

    // (b) The real contract — that fl reads the SAME metric as sysinfo.freeram —
    // checked by BRACKETING: sample sysinfo, then get_avphys_pages(), then sysinfo
    // again, and require the middle reading to lie between the two outer ones. That
    // holds however far memory drifts, as long as it drifts monotonically across the
    // window; non-monotonic jitter inside the window is retried a bounded number of
    // times. Only a genuinely different metric (e.g. a return to MemAvailable, which
    // is typically several times larger) fails every attempt.
    //
    // `slack` absorbs unit rounding alone: /proc/meminfo is kB -> pages while
    // sysinfo is bytes -> pages, so the two can differ by a page at the boundary.
    let slack: libc::c_long = 2;
    let mut attempts = Vec::new();
    let mut bracketed = false;
    for _ in 0..8 {
        let before = sysinfo_free_pages(page_size);
        let mid = get_avphys_pages();
        let after = sysinfo_free_pages(page_size);
        let (lo, hi) = (before.min(after), before.max(after));
        attempts.push((lo, mid, hi));
        if mid >= lo - slack && mid <= hi + slack {
            bracketed = true;
            break;
        }
    }
    assert!(
        bracketed,
        "get_avphys_pages() never fell between two sysinfo.freeram samples taken \
         around it in 8 attempts, so it is not reporting MemFree: {attempts:?} \
         (each tuple is (lo, get_avphys_pages, hi) in pages)"
    );
}

/// `sysinfo(2)`'s `freeram` expressed in pages — the quantity `get_avphys_pages`
/// is contracted to report (bd-l18p7s).
fn sysinfo_free_pages(page_size: libc::c_long) -> libc::c_long {
    let mut info = std::mem::MaybeUninit::<libc::sysinfo>::zeroed();
    // SAFETY: valid writable pointer for kernel sysinfo payload.
    assert_eq!(
        unsafe { raw_syscall::sys_sysinfo(info.as_mut_ptr().cast::<raw_syscall::Sysinfo>()) },
        Ok(())
    );
    // SAFETY: syscall succeeded and initialized `info`.
    let info = unsafe { info.assume_init() };
    let mem_unit = if info.mem_unit == 0 {
        1_u128
    } else {
        info.mem_unit as u128
    };
    ((info.freeram as u128).saturating_mul(mem_unit) / page_size as u128)
        .min(libc::c_long::MAX as u128) as libc::c_long
}

#[test]
fn abi_sysinfo_reports_memory_and_uptime() {
    let mut info = std::mem::MaybeUninit::<libc::sysinfo>::zeroed();
    assert_eq!(unsafe { sysinfo(info.as_mut_ptr()) }, 0);
    let info = unsafe { info.assume_init() };

    let mem_unit = if info.mem_unit == 0 {
        1_u128
    } else {
        info.mem_unit as u128
    };
    let total_bytes = (info.totalram as u128) * mem_unit;
    let free_bytes = (info.freeram as u128) * mem_unit;

    assert!(info.uptime >= 0);
    assert!(total_bytes > 0);
    assert!(free_bytes <= total_bytes);
}

#[test]
fn lfs64_aliases_io_roundtrip_and_fd_truncate() {
    let template = temp_template("lfs64-io", ".tmp");
    // SAFETY: template is NUL-terminated by construction.
    let path_c = unsafe { std::ffi::CStr::from_ptr(template.as_ptr().cast()) };
    let path = path_c.to_string_lossy().into_owned();

    // SAFETY: valid path + mode for file creation.
    let create_fd = unsafe { creat64(path_c.as_ptr(), 0o600) };
    assert!(create_fd >= 0);
    // SAFETY: close descriptor opened above.
    assert_eq!(unsafe { libc::close(create_fd) }, 0);

    // SAFETY: valid path and flags for reopen.
    let fd = unsafe { open64(path_c.as_ptr(), libc::O_RDWR, 0) };
    assert!(fd >= 0);

    let payload = *b"frank64!";
    // SAFETY: fd is valid and payload pointer/len are valid.
    assert_eq!(
        unsafe { pwrite64(fd, payload.as_ptr().cast(), payload.len(), 0) },
        payload.len() as isize
    );

    let mut out = [0_u8; 8];
    // SAFETY: fd is valid and output buffer is writable.
    assert_eq!(
        unsafe { pread64(fd, out.as_mut_ptr().cast(), out.len(), 0) },
        out.len() as isize
    );
    assert_eq!(out, payload);

    // SAFETY: valid fd and truncate length.
    assert_eq!(unsafe { ftruncate64(fd, 4) }, 0);
    // SAFETY: valid fd and whence.
    assert_eq!(unsafe { lseek64(fd, 0, libc::SEEK_END) }, 4);

    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: valid fd and writable stat buffer.
    assert_eq!(unsafe { fstat64(fd, st.as_mut_ptr().cast()) }, 0);
    // SAFETY: fstat64 succeeded.
    let st = unsafe { st.assume_init() };
    assert_eq!(st.st_size, 4);

    // SAFETY: close descriptor opened above.
    assert_eq!(unsafe { libc::close(fd) }, 0);
    let _ = std::fs::remove_file(path);
}

#[test]
fn lfs64_aliases_path_stat_and_truncate() {
    let template = temp_template("lfs64-path", ".tmp");
    // SAFETY: template is NUL-terminated by construction.
    let path_c = unsafe { std::ffi::CStr::from_ptr(template.as_ptr().cast()) };
    let path = path_c.to_string_lossy().into_owned();
    std::fs::write(&path, b"abcdef").expect("seed temp file");

    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: valid path and writable stat buffer.
    assert_eq!(
        unsafe { stat64(path_c.as_ptr(), st.as_mut_ptr().cast()) },
        0
    );
    // SAFETY: stat64 succeeded.
    let st = unsafe { st.assume_init() };
    assert_eq!(st.st_size, 6);

    let mut lst = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: valid path and writable stat buffer.
    assert_eq!(
        unsafe { lstat64(path_c.as_ptr(), lst.as_mut_ptr().cast()) },
        0
    );

    let mut at = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: valid arguments and writable stat buffer.
    assert_eq!(
        unsafe { fstatat64(libc::AT_FDCWD, path_c.as_ptr(), at.as_mut_ptr().cast(), 0,) },
        0
    );

    // SAFETY: valid path and target length.
    assert_eq!(unsafe { truncate64(path_c.as_ptr(), 2) }, 0);
    let shrunk = std::fs::metadata(&path).expect("metadata should exist after truncate64");
    assert_eq!(shrunk.len(), 2);

    let _ = std::fs::remove_file(path);
}

#[test]
fn msgsysv_roundtrip_and_cleanup() {
    // SAFETY: IPC_PRIVATE with create flags requests a new queue id.
    let msqid = unsafe { msgget(libc::IPC_PRIVATE, libc::IPC_CREAT | libc::IPC_EXCL | 0o600) };
    if msqid < 0 {
        // SAFETY: read thread-local errno after syscall failure.
        let err = unsafe { *__errno_location() };
        assert_eq!(err, libc::ENOSYS, "msgget failed with errno={err}");
        return;
    }

    let payload = b"sysv-msg";
    let mut send = SysvMsg {
        mtype: 1,
        mtext: [0; 64],
    };
    send.mtext[..payload.len()].copy_from_slice(payload);

    // SAFETY: msqid is valid and pointer/size cover initialized payload bytes.
    assert_eq!(
        unsafe {
            msgsnd(
                msqid,
                (&send as *const SysvMsg).cast::<libc::c_void>(),
                payload.len(),
                0,
            )
        },
        0
    );

    let mut recv = SysvMsg {
        mtype: 0,
        mtext: [0; 64],
    };
    // SAFETY: receive buffer is writable and large enough.
    let received = unsafe {
        msgrcv(
            msqid,
            (&mut recv as *mut SysvMsg).cast::<libc::c_void>(),
            recv.mtext.len(),
            1,
            0,
        )
    };
    assert_eq!(received, payload.len() as isize);
    assert_eq!(recv.mtype, 1);
    assert_eq!(&recv.mtext[..payload.len()], payload);

    // SAFETY: remove queue id allocated in this test.
    assert_eq!(unsafe { msgctl(msqid, libc::IPC_RMID, ptr::null_mut()) }, 0);
}

#[test]
fn msgsysv_invalid_inputs_match_kernel_syscalls() {
    let msg = SysvMsg {
        mtype: 1,
        mtext: [0; 64],
    };

    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: intentionally invalid queue id for error-path contract.
    let observed_send =
        unsafe { msgsnd(-1, (&msg as *const SysvMsg).cast::<libc::c_void>(), 1, 0) };
    // SAFETY: read errno after wrapper call.
    let observed_send_errno = unsafe { *__errno_location() };

    assert_eq!(observed_send, -1);
    assert_eq!(observed_send_errno, libc::EINVAL);

    let mut recv = SysvMsg {
        mtype: 0,
        mtext: [0; 64],
    };
    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: intentionally invalid queue id for error-path contract.
    let observed_recv = unsafe {
        msgrcv(
            -1,
            (&mut recv as *mut SysvMsg).cast::<libc::c_void>(),
            1,
            0,
            0,
        )
    };
    // SAFETY: read errno after wrapper call.
    let observed_recv_errno = unsafe { *__errno_location() };

    assert_eq!(observed_recv, -1);
    assert_eq!(observed_recv_errno, libc::EINVAL);

    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: intentionally invalid queue id for error-path contract.
    let observed_ctl = unsafe { msgctl(-1, libc::IPC_RMID, ptr::null_mut()) };
    // SAFETY: read errno after wrapper call.
    let observed_ctl_errno = unsafe { *__errno_location() };

    assert_eq!(observed_ctl, -1);
    assert_eq!(observed_ctl_errno, libc::EINVAL);
}

#[test]
fn shm_sysv_roundtrip_and_cleanup() {
    // SAFETY: IPC_PRIVATE with create flags requests a new segment id.
    let shmid = unsafe {
        shmget(
            libc::IPC_PRIVATE,
            4096,
            libc::IPC_CREAT | libc::IPC_EXCL | 0o600,
        )
    };
    if shmid < 0 {
        // SAFETY: read thread-local errno after syscall failure.
        let err = unsafe { *__errno_location() };
        assert_eq!(err, libc::ENOSYS, "shmget failed with errno={err}");
        return;
    }

    // SAFETY: attach newly created shared-memory segment.
    let addr = unsafe { shmat(shmid, ptr::null(), 0) };
    assert_ne!(addr, (-1_isize) as *mut libc::c_void);

    // SAFETY: attached address is writable for at least one byte.
    unsafe {
        *(addr as *mut u8) = 0x5a;
    }

    // SAFETY: detach and remove resources allocated in this test.
    assert_eq!(unsafe { shmdt(addr.cast()) }, 0);
    // SAFETY: remove segment id allocated in this test.
    assert_eq!(unsafe { shmctl(shmid, libc::IPC_RMID, ptr::null_mut()) }, 0);
}

#[test]
fn shm_sysv_invalid_inputs_match_kernel_syscalls() {
    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: size=0 is invalid for new segment creation.
    let observed_get = unsafe { shmget(libc::IPC_PRIVATE, 0, libc::IPC_CREAT | 0o600) };
    // SAFETY: read errno after wrapper call.
    let observed_get_errno = unsafe { *__errno_location() };

    assert_eq!(observed_get, -1);
    assert_eq!(observed_get_errno, libc::EINVAL);

    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: intentionally invalid segment id.
    let observed_at = unsafe { shmat(-1, ptr::null(), 0) } as isize;
    // SAFETY: read errno after wrapper call.
    let observed_at_errno = unsafe { *__errno_location() };

    assert_eq!(observed_at, -1);
    assert_eq!(observed_at_errno, libc::EINVAL);
}

#[test]
fn sem_sysv_roundtrip_and_cleanup() {
    // SAFETY: IPC_PRIVATE with create flags requests a new semaphore set.
    let semid = unsafe {
        semget(
            libc::IPC_PRIVATE,
            1,
            libc::IPC_CREAT | libc::IPC_EXCL | 0o600,
        )
    };
    if semid < 0 {
        // SAFETY: read thread-local errno after syscall failure.
        let err = unsafe { *__errno_location() };
        assert_eq!(err, libc::ENOSYS, "semget failed with errno={err}");
        return;
    }

    // SAFETY: SETVAL command with explicit value argument.
    assert_eq!(
        unsafe { semctl(semid, 0, libc::SETVAL, 1 as libc::c_int) },
        0
    );

    let mut wait_op = libc::sembuf {
        sem_num: 0,
        sem_op: -1,
        sem_flg: 0,
    };
    // SAFETY: valid semaphore set id and operation buffer.
    assert_eq!(
        unsafe { semop(semid, (&mut wait_op as *mut libc::sembuf).cast(), 1) },
        0
    );

    let mut post_op = libc::sembuf {
        sem_num: 0,
        sem_op: 1,
        sem_flg: 0,
    };
    // SAFETY: valid semaphore set id and operation buffer.
    assert_eq!(
        unsafe { semop(semid, (&mut post_op as *mut libc::sembuf).cast(), 1) },
        0
    );

    // SAFETY: remove semaphore set allocated in this test.
    assert_eq!(unsafe { semctl(semid, 0, libc::IPC_RMID) }, 0);
}

#[test]
fn sem_sysv_invalid_inputs_match_kernel_syscalls() {
    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: nsems=0 is invalid for creating new semaphore set.
    let observed_get = unsafe { semget(libc::IPC_PRIVATE, 0, libc::IPC_CREAT | 0o600) };
    // SAFETY: read errno after wrapper call.
    let observed_get_errno = unsafe { *__errno_location() };

    assert_eq!(observed_get, -1);
    assert_eq!(observed_get_errno, libc::EINVAL);

    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid semid and null op list intentionally exercise failure path.
    let observed_op = unsafe { semop(-1, ptr::null_mut(), 0) };
    // SAFETY: read errno after wrapper call.
    let observed_op_errno = unsafe { *__errno_location() };

    assert_eq!(observed_op, -1);
    assert_eq!(observed_op_errno, libc::EINVAL);
}

#[test]
fn semctl_invalid_inputs_match_kernel_syscalls() {
    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid semid with no-arg command.
    let observed_getval = unsafe { semctl(-1, 0, libc::GETVAL) };
    // SAFETY: read errno after wrapper call.
    let observed_getval_errno = unsafe { *__errno_location() };

    assert_eq!(observed_getval, -1);
    assert_eq!(observed_getval_errno, libc::EINVAL);

    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid semid with arg-using command.
    let observed_setval = unsafe { semctl(-1, 0, libc::SETVAL, 1 as libc::c_int) };
    // SAFETY: read errno after wrapper call.
    let observed_setval_errno = unsafe { *__errno_location() };

    assert_eq!(observed_setval, -1);
    assert_eq!(observed_setval_errno, libc::EINVAL);
}

#[test]
fn shm_open_and_unlink_roundtrip() {
    let name = unique_shm_name("frankenlibc-shm");

    // SAFETY: valid POSIX shm object name and open flags.
    let fd = unsafe {
        shm_open(
            name.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
            0o600,
        )
    };
    if fd < 0 {
        // SAFETY: read thread-local errno after syscall failure.
        let err = unsafe { *__errno_location() };
        assert!(
            matches!(err, libc::ENOENT | libc::ENOSYS),
            "shm_open failed with errno={err}"
        );
        return;
    }

    // SAFETY: close descriptor opened above.
    assert_eq!(unsafe { libc::close(fd) }, 0);
    // SAFETY: unlink object created above.
    assert_eq!(unsafe { shm_unlink(name.as_ptr()) }, 0);
}

#[test]
fn shm_open_rejects_invalid_names() {
    let invalid = CString::new("invalid").expect("valid C string");
    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: missing leading slash is invalid per shm name contract.
    assert_eq!(unsafe { shm_open(invalid.as_ptr(), libc::O_RDONLY, 0) }, -1);
    // SAFETY: read thread-local errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);

    let nested = CString::new("/bad/name").expect("valid C string");
    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: interior slash is invalid in this wrapper's shm namespace mapping.
    assert_eq!(unsafe { shm_open(nested.as_ptr(), libc::O_RDONLY, 0) }, -1);
    // SAFETY: read thread-local errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);

    let root = CString::new("/").expect("valid C string");
    // SAFETY: reset thread-local errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: root-only shm object names are invalid.
    assert_eq!(unsafe { shm_unlink(root.as_ptr()) }, -1);
    // SAFETY: read thread-local errno after call.
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn shm_open_and_unlink_reject_tracked_unterminated_names() {
    let name = b"/frankenlibc_shm_unterminated";

    unsafe {
        let raw = frankenlibc_abi::malloc_abi::malloc(name.len()).cast::<u8>();
        assert!(!raw.is_null());
        std::ptr::copy_nonoverlapping(name.as_ptr(), raw, name.len());

        *__errno_location() = 0;
        let open_rc = shm_open(raw.cast(), libc::O_RDONLY, 0);
        let open_errno = *__errno_location();

        *__errno_location() = 0;
        let unlink_rc = shm_unlink(raw.cast());
        let unlink_errno = *__errno_location();

        frankenlibc_abi::malloc_abi::free(raw.cast());

        assert_eq!(open_rc, -1);
        assert_eq!(open_errno, libc::EINVAL);
        assert_eq!(unlink_rc, -1);
        assert_eq!(unlink_errno, libc::EINVAL);
    }
}

fn open_test_mq(tag: &str) -> Option<(libc::c_int, CString)> {
    let name = unique_mq_name(tag);
    let mut attr: libc::mq_attr = unsafe { std::mem::zeroed() };
    attr.mq_flags = 0;
    attr.mq_maxmsg = 8;
    attr.mq_msgsize = 64;
    attr.mq_curmsgs = 0;

    // SAFETY: valid queue name, create flags, mode, and attr pointer.
    let mqd = unsafe {
        mq_open(
            name.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
            0o600,
            &attr as *const libc::mq_attr,
        )
    };

    if mqd >= 0 {
        return Some((mqd, name));
    }

    // SAFETY: read thread-local errno after failed open.
    let err = unsafe { *__errno_location() };
    assert!(
        matches!(
            err,
            libc::ENOSYS | libc::ENODEV | libc::ENOENT | libc::ENOTSUP | libc::EACCES | libc::EPERM
        ),
        "mq_open failed unexpectedly with errno={err}"
    );
    None
}

#[test]
fn mq_open_roundtrip_and_cleanup() {
    let Some((mqd, name)) = open_test_mq("frankenlibc-mq-open") else {
        return;
    };

    // SAFETY: descriptor returned from mq_open is valid.
    assert_eq!(unsafe { mq_close(mqd) }, 0);
    // SAFETY: name references queue created above.
    assert_eq!(unsafe { mq_unlink(name.as_ptr()) }, 0);
}

#[test]
fn mq_send_and_receive_roundtrip() {
    let Some((mqd, name)) = open_test_mq("frankenlibc-mq-io") else {
        return;
    };

    let payload = b"queue-msg";
    // SAFETY: valid descriptor and initialized payload buffer.
    assert_eq!(
        unsafe { mq_send(mqd, payload.as_ptr().cast(), payload.len(), 7) },
        0
    );

    let mut buf = [0_u8; 64];
    let mut prio: libc::c_uint = 0;
    // SAFETY: valid descriptor and writable output buffers.
    let n = unsafe { mq_receive(mqd, buf.as_mut_ptr().cast(), buf.len(), &mut prio) };
    assert_eq!(n, payload.len() as isize);
    assert_eq!(prio, 7);
    assert_eq!(&buf[..payload.len()], payload);

    // SAFETY: descriptor/name belong to queue created in this test.
    assert_eq!(unsafe { mq_close(mqd) }, 0);
    // SAFETY: descriptor/name belong to queue created in this test.
    assert_eq!(unsafe { mq_unlink(name.as_ptr()) }, 0);
}

#[test]
fn mq_getattr_and_setattr_roundtrip() {
    let Some((mqd, name)) = open_test_mq("frankenlibc-mq-attr") else {
        return;
    };

    let mut attr: libc::mq_attr = unsafe { std::mem::zeroed() };
    // SAFETY: valid descriptor and writable attr pointer.
    assert_eq!(
        unsafe { mq_getattr(mqd, (&mut attr as *mut libc::mq_attr).cast()) },
        0
    );
    assert!(attr.mq_maxmsg > 0);
    assert!(attr.mq_msgsize > 0);

    let mut requested = attr;
    requested.mq_flags = libc::O_NONBLOCK as _;
    let mut oldattr: libc::mq_attr = unsafe { std::mem::zeroed() };
    // SAFETY: valid descriptor and attr pointers.
    assert_eq!(
        unsafe {
            mq_setattr(
                mqd,
                (&requested as *const libc::mq_attr).cast(),
                (&mut oldattr as *mut libc::mq_attr).cast(),
            )
        },
        0
    );
    assert_eq!(oldattr.mq_msgsize, attr.mq_msgsize);

    // SAFETY: descriptor/name belong to queue created in this test.
    assert_eq!(unsafe { mq_close(mqd) }, 0);
    // SAFETY: descriptor/name belong to queue created in this test.
    assert_eq!(unsafe { mq_unlink(name.as_ptr()) }, 0);
}

#[test]
fn mq_close_and_unlink_invalid_inputs_report_expected_errno() {
    // SAFETY: reset errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid descriptor exercises failure path.
    let observed_close = unsafe { mq_close(-1) };
    // SAFETY: read errno after wrapper call.
    let observed_close_errno = unsafe { *__errno_location() };

    assert_eq!(observed_close, -1);
    assert_eq!(observed_close_errno, libc::EBADF);

    // SAFETY: reset errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: null name exercises failure path.
    let observed_unlink = unsafe { mq_unlink(ptr::null()) };
    // SAFETY: read errno after wrapper call.
    let observed_unlink_errno = unsafe { *__errno_location() };

    assert_eq!(observed_unlink, -1);
    assert_eq!(observed_unlink_errno, libc::EFAULT);
}

#[test]
fn mq_getattr_and_setattr_invalid_inputs_report_expected_errno() {
    // SAFETY: reset errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid descriptor and null attr pointers.
    let observed_get = unsafe { mq_getattr(-1, ptr::null_mut()) };
    // SAFETY: read errno after wrapper call.
    let observed_get_errno = unsafe { *__errno_location() };

    assert_eq!(observed_get, -1);
    assert_eq!(observed_get_errno, libc::EBADF);

    // SAFETY: reset errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid descriptor and null attr pointers.
    let observed_set = unsafe { mq_setattr(-1, ptr::null(), ptr::null_mut()) };
    // SAFETY: read errno after wrapper call.
    let observed_set_errno = unsafe { *__errno_location() };

    assert_eq!(observed_set, -1);
    assert_eq!(observed_set_errno, libc::EBADF);
}

#[test]
fn mq_send_and_receive_invalid_inputs_report_expected_errno() {
    let payload = b"x";
    let mut recv = [0_u8; 8];
    let mut prio: libc::c_uint = 0;

    // SAFETY: reset errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid descriptor for send.
    let observed_send = unsafe { mq_send(-1, payload.as_ptr().cast(), payload.len(), 0) };
    // SAFETY: read errno after wrapper call.
    let observed_send_errno = unsafe { *__errno_location() };

    assert_eq!(observed_send, -1);
    assert_eq!(observed_send_errno, libc::EBADF);

    // SAFETY: reset errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: invalid descriptor for receive.
    let observed_recv = unsafe { mq_receive(-1, recv.as_mut_ptr().cast(), recv.len(), &mut prio) };
    // SAFETY: read errno after wrapper call.
    let observed_recv_errno = unsafe { *__errno_location() };

    assert_eq!(observed_recv, -1);
    assert_eq!(observed_recv_errno, libc::EBADF);
}

#[test]
fn mq_open_null_name_reports_expected_errno() {
    // SAFETY: reset errno before wrapper call.
    unsafe {
        *__errno_location() = 0;
    }
    // SAFETY: null name intentionally exercises failure path.
    let observed = unsafe { mq_open(ptr::null(), libc::O_RDONLY) };
    // SAFETY: read errno after wrapper call.
    let observed_errno = unsafe { *__errno_location() };

    assert_eq!(observed, -1);
    assert_eq!(observed_errno, libc::EFAULT);
}

// ===========================================================================
// drand48 family tests
//
// `drand48()`/`srand48()` use global PRNG state. Tests that depend on
// deterministic seed→output mapping must be serialized to avoid interleaving.
// ===========================================================================

fn drand48_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .expect("drand48 lock should not be poisoned")
}

#[test]
fn drand48_seeded_deterministic() {
    let _lock = drand48_lock();
    unsafe {
        srand48(42);
        let a = drand48();
        srand48(42);
        let b = drand48();
        assert_eq!(a, b);
    }
}

#[test]
fn drand48_returns_in_range() {
    let _lock = drand48_lock();
    unsafe {
        srand48(1);
        for _ in 0..50 {
            let v = drand48();
            assert!((0.0..1.0).contains(&v), "drand48 out of range: {v}");
        }
    }
}

#[test]
fn lrand48_returns_non_negative() {
    let _lock = drand48_lock();
    unsafe {
        srand48(1);
        for _ in 0..50 {
            let v = lrand48();
            assert!(v >= 0, "lrand48 negative: {v}");
        }
    }
}

#[test]
fn mrand48_returns_signed_long() {
    let _lock = drand48_lock();
    unsafe {
        srand48(1);
        let a = mrand48();
        let b = mrand48();
        assert_ne!(a, b);
    }
}

#[test]
fn erand48_uses_caller_state() {
    // erand48 uses caller-supplied state, not global — no lock needed.
    let mut state1 = [0x1234u16, 0x5678, 0x9ABC];
    let mut state2 = [0x1234u16, 0x5678, 0x9ABC];
    let a = unsafe { erand48(state1.as_mut_ptr()) };
    let b = unsafe { erand48(state2.as_mut_ptr()) };
    assert_eq!(a, b);
    assert_eq!(state1, state2);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn erand48_rejects_tracked_short_state() {
    let raw = unsafe { malloc_tracked_bytes(2) }.cast::<u16>();
    unsafe {
        *raw = 0x1234;
        let result = erand48(raw);
        assert_eq!(result, 0.0);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
fn nrand48_uses_caller_state() {
    // nrand48 uses caller-supplied state, not global — no lock needed.
    let mut state = [0u16, 0, 1];
    let v = unsafe { nrand48(state.as_mut_ptr()) };
    assert!(v >= 0, "nrand48 negative: {v}");
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn nrand48_rejects_tracked_short_state() {
    let raw = unsafe { malloc_tracked_bytes(2) }.cast::<u16>();
    unsafe {
        *raw = 0x1234;
        let result = nrand48(raw);
        assert_eq!(result, 0);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
fn jrand48_uses_caller_state() {
    // jrand48 uses caller-supplied state, not global — no lock needed.
    let mut state = [0xFFFFu16, 0xFFFF, 0xFFFF];
    let _ = unsafe { jrand48(state.as_mut_ptr()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn jrand48_rejects_tracked_short_state() {
    let raw = unsafe { malloc_tracked_bytes(2) }.cast::<u16>();
    unsafe {
        *raw = 0x1234;
        let result = jrand48(raw);
        assert_eq!(result, 0);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
fn seed48_returns_old_state() {
    let _lock = drand48_lock();
    unsafe {
        srand48(100);
        let _ = drand48();
        let mut new_seed = [0x1111u16, 0x2222, 0x3333];
        let old_ptr = seed48(new_seed.as_mut_ptr());
        assert!(!old_ptr.is_null());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn seed48_rejects_tracked_short_seed_without_reseeding() {
    let _lock = drand48_lock();
    let raw = unsafe { malloc_tracked_bytes(2) }.cast::<u16>();
    unsafe {
        *raw = 0xFFFF;
        srand48(100);
        let expected = drand48();
        srand48(100);
        let old_ptr = seed48(raw);
        assert!(!old_ptr.is_null());
        assert_eq!(drand48(), expected);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
fn lcong48_sets_custom_params() {
    let _lock = drand48_lock();
    unsafe {
        let mut params = [0u16, 0, 0, 1, 0, 0, 1];
        lcong48(params.as_mut_ptr());
        let v = drand48();
        let expected = 1.0 / ((1u64 << 48) as f64);
        assert!((v - expected).abs() < 1e-20, "lcong48 custom: {v}");
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn lcong48_rejects_tracked_short_params_without_reconfiguring() {
    let _lock = drand48_lock();
    let raw = unsafe { malloc_tracked_bytes(2) }.cast::<u16>();
    unsafe {
        *raw = 0;
        srand48(7);
        let expected = drand48();
        srand48(7);
        lcong48(raw);
        assert_eq!(drand48(), expected);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
fn drand48_r_accepts_valid_tracked_data_and_result() {
    let data = unsafe { malloc_tracked_bytes(24) };
    let result = unsafe { malloc_tracked_bytes(std::mem::size_of::<libc::c_double>()) }
        .cast::<libc::c_double>();
    unsafe {
        assert_eq!(srand48_r(1, data.cast()), 0);
        assert_eq!(drand48_r(data.cast(), result), 0);
        let observed = *result;
        assert!(
            (0.0..1.0).contains(&observed),
            "drand48_r out of range: {observed}"
        );
        frankenlibc_abi::malloc_abi::free(result.cast());
        frankenlibc_abi::malloc_abi::free(data.cast());
    }
}

#[test]
fn srand48_r_matches_global_first_outputs() {
    let _lock = drand48_lock();
    let data = unsafe { malloc_tracked_bytes(24) };
    unsafe {
        srand48(42);
        let expected_double = drand48();
        assert_eq!(srand48_r(42, data.cast()), 0);
        let mut observed_double = 0.0;
        assert_eq!(drand48_r(data.cast(), &mut observed_double), 0);
        assert_eq!(observed_double, expected_double);

        srand48(42);
        let expected_long = lrand48();
        assert_eq!(srand48_r(42, data.cast()), 0);
        let mut observed_long = 0;
        assert_eq!(lrand48_r(data.cast(), &mut observed_long), 0);
        assert_eq!(observed_long, expected_long);

        frankenlibc_abi::malloc_abi::free(data.cast());
    }
}

#[test]
fn lcong48_r_honors_custom_params() {
    let data = unsafe { malloc_tracked_bytes(24) };
    let mut params = [0u16, 0, 0, 1, 0, 0, 1];
    let mut result = 0.0;
    unsafe {
        assert_eq!(lcong48_r(params.as_mut_ptr(), data.cast()), 0);
        assert_eq!(drand48_r(data.cast(), &mut result), 0);
        let expected = 1.0 / ((1u64 << 48) as f64);
        assert!(
            (result - expected).abs() < f64::EPSILON,
            "lcong48_r custom result: {result}"
        );
        frankenlibc_abi::malloc_abi::free(data.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn drand48_r_rejects_tracked_short_data() {
    let data = unsafe { malloc_tracked_bytes(2) };
    let mut result = 0.0;
    unsafe {
        assert_eq!(drand48_r(data.cast(), &mut result), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(data.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn drand48_r_rejects_tracked_short_result() {
    let data = unsafe { malloc_tracked_bytes(24) };
    let result = unsafe { malloc_tracked_bytes(4) }.cast::<libc::c_double>();
    unsafe {
        assert_eq!(srand48_r(1, data.cast()), 0);
        assert_eq!(drand48_r(data.cast(), result), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(result.cast());
        frankenlibc_abi::malloc_abi::free(data.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn lrand48_r_rejects_tracked_short_result() {
    let data = unsafe { malloc_tracked_bytes(24) };
    let result = unsafe { malloc_tracked_bytes(2) }.cast::<libc::c_long>();
    unsafe {
        assert_eq!(srand48_r(1, data.cast()), 0);
        assert_eq!(lrand48_r(data.cast(), result), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(result.cast());
        frankenlibc_abi::malloc_abi::free(data.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn erand48_r_rejects_tracked_short_state() {
    let state = unsafe { malloc_tracked_bytes(2) }.cast::<u16>();
    let data = unsafe { malloc_tracked_bytes(24) };
    let mut result = 0.0;
    unsafe {
        *state = 0x1234;
        assert_eq!(erand48_r(state, data.cast(), &mut result), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(data.cast());
        frankenlibc_abi::malloc_abi::free(state.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn srand48_r_rejects_tracked_short_data() {
    let data = unsafe { malloc_tracked_bytes(2) };
    unsafe {
        assert_eq!(srand48_r(1, data.cast()), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(data.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn seed48_r_rejects_tracked_short_seed() {
    let seed = unsafe { malloc_tracked_bytes(2) }.cast::<u16>();
    let data = unsafe { malloc_tracked_bytes(24) };
    unsafe {
        *seed = 0x1234;
        assert_eq!(seed48_r(seed, data.cast()), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(data.cast());
        frankenlibc_abi::malloc_abi::free(seed.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn lcong48_r_rejects_tracked_short_params() {
    let params = unsafe { malloc_tracked_bytes(2) }.cast::<u16>();
    let data = unsafe { malloc_tracked_bytes(24) };
    unsafe {
        *params = 0x1234;
        assert_eq!(lcong48_r(params, data.cast()), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(data.cast());
        frankenlibc_abi::malloc_abi::free(params.cast());
    }
}

#[test]
fn erand48_nrand48_jrand48_r_preserve_data_state_and_seed48_r_saves_old_x() {
    let mut data = [0u16; 12];
    let mut ref_data = [0u16; 12];
    let mut r1 = 0.0;
    let mut r2 = 0.0;
    let mut ref_r1 = 0.0;
    let mut ref_r2 = 0.0;
    unsafe {
        assert_eq!(srand48_r(42, data.as_mut_ptr().cast()), 0);
        assert_eq!(srand48_r(42, ref_data.as_mut_ptr().cast()), 0);
        assert_eq!(drand48_r(data.as_mut_ptr().cast(), &mut r1), 0);
        assert_eq!(drand48_r(ref_data.as_mut_ptr().cast(), &mut ref_r1), 0);
        assert_eq!(r1, ref_r1);

        let mut x1 = [1u16, 2, 3];
        let mut x2 = [4u16, 5, 6];
        let mut x3 = [7u16, 8, 9];
        let mut e_out = 0.0;
        let mut n_out: libc::c_long = 0;
        let mut j_out: libc::c_long = 0;
        assert_eq!(
            erand48_r(x1.as_mut_ptr(), data.as_mut_ptr().cast(), &mut e_out),
            0
        );
        assert_eq!(
            nrand48_r(x2.as_mut_ptr(), data.as_mut_ptr().cast(), &mut n_out),
            0
        );
        assert_eq!(
            jrand48_r(x3.as_mut_ptr(), data.as_mut_ptr().cast(), &mut j_out),
            0
        );

        // `data.__x` must not have been clobbered by erand48_r/nrand48_r/jrand48_r.
        assert_eq!(drand48_r(data.as_mut_ptr().cast(), &mut r2), 0);
        assert_eq!(drand48_r(ref_data.as_mut_ptr().cast(), &mut ref_r2), 0);
        assert_eq!(r2, ref_r2);

        // `seed48_r` must preserve previous `__x[0..3]` in `__old_x[0..3]` (u16 indices 3..6).
        let prev_x = [data[0], data[1], data[2]];
        let mut next_seed = [10u16, 20, 30];
        assert_eq!(
            seed48_r(next_seed.as_mut_ptr(), data.as_mut_ptr().cast()),
            0
        );
        assert_eq!([data[3], data[4], data[5]], prev_x);
        assert_eq!([data[0], data[1], data[2]], [10, 20, 30]);
    }
}

#[test]
fn drand48_r_lazy_init_on_zeroed_data_and_non_one_init_marker() {
    unsafe {
        // Zero-initialized `drand48_data`: `erand48_r` must lazily initialize
        // `__init = 1`, `__a = 0x5deece66d`, `__c = 0xb` while keeping `__x == 0`.
        let mut data = [0u16; 12];
        let mut xsubi = [1u16, 2, 3];
        let mut out = 0.0;
        assert_eq!(
            erand48_r(xsubi.as_mut_ptr(), data.as_mut_ptr().cast(), &mut out),
            0
        );
        assert_eq!([data[0], data[1], data[2]], [0, 0, 0]);
        assert_eq!(data[6], 0x000b); // __c
        assert_eq!(data[7], 1); // __init
        let a = (data[8] as u64)
            | ((data[9] as u64) << 16)
            | ((data[10] as u64) << 32)
            | ((data[11] as u64) << 48);
        assert_eq!(a, 0x5deece66d);

        // Non-1 non-zero `__init` marker (e.g. 2): glibc honors custom `(__a, __c)`.
        let mut custom = [0u16; 12];
        custom[0] = 10; // __x[0] = 10
        custom[6] = 7; // __c = 7
        custom[7] = 2; // __init = 2 (non-zero, non-1)
        custom[8] = 1; // __a = 1
        let mut lout: libc::c_long = 0;
        assert_eq!(lrand48_r(custom.as_mut_ptr().cast(), &mut lout), 0);
        assert_eq!(custom[0], 17);
        assert_eq!(custom[1], 0);
        assert_eq!(custom[2], 0);
    }
}

#[test]
fn random_r_type0_initstate_step_srandom_and_setstate() {
    unsafe {
        let mut rd = [0u8; 48];
        let mut st8 = [0 as c_char; 8];
        assert_eq!(
            initstate_r(1, st8.as_mut_ptr(), st8.len(), rd.as_mut_ptr().cast()),
            0
        );
        let mut first = 0i32;
        assert_eq!(random_r(rd.as_mut_ptr().cast(), &mut first), 0);
        // Matches host glibc TYPE_0 seed=1 first draw: ((1 * 1103515245) + 12345) & 0x7fffffff.
        assert_eq!(first, 1_103_527_590);

        let mut second = 0i32;
        assert_eq!(random_r(rd.as_mut_ptr().cast(), &mut second), 0);
        assert_ne!(second, first);

        assert_eq!(srandom_r(1, rd.as_mut_ptr().cast()), 0);
        let mut reseeded = 0i32;
        assert_eq!(random_r(rd.as_mut_ptr().cast(), &mut reseeded), 0);
        assert_eq!(reseeded, first);

        // Rebinding TYPE_0 via `setstate_r` continues the stream cleanly.
        let mut rd2 = [0u8; 48];
        assert_eq!(setstate_r(st8.as_mut_ptr(), rd2.as_mut_ptr().cast()), 0);
        let mut next_after_rebind = 0i32;
        assert_eq!(random_r(rd2.as_mut_ptr().cast(), &mut next_after_rebind), 0);
        assert_eq!(next_after_rebind, second);
    }
}

#[test]
fn random_r_matches_glibc_struct_layout_and_null_state_reset_prevents_uaf() {
    #[repr(C)]
    struct GlibcRandomData {
        fptr: *mut i32,
        rptr: *mut i32,
        state: *mut i32,
        rand_type: libc::c_int,
        rand_deg: libc::c_int,
        rand_sep: libc::c_int,
        end_ptr: *mut i32,
    }
    assert_eq!(std::mem::size_of::<GlibcRandomData>(), 48);

    unsafe {
        // Verify TYPE_0 (8B) and TYPE_3 (128B) field layout matches glibc `<stdlib.h>`.
        let mut rd: GlibcRandomData = std::mem::zeroed();
        let mut st8 = [0 as c_char; 8];
        assert_eq!(
            initstate_r(
                1,
                st8.as_mut_ptr(),
                st8.len(),
                (&mut rd as *mut GlibcRandomData).cast()
            ),
            0
        );
        assert_eq!(rd.rand_type, 0);
        assert_eq!(rd.rand_deg, 0);
        assert_eq!(rd.rand_sep, 0);
        assert!(rd.fptr.is_null());
        assert!(rd.rptr.is_null());
        assert_eq!(rd.state as usize, st8.as_ptr() as usize + 4);
        assert_eq!(rd.end_ptr, rd.state);

        // Allocate `old_state` on its own mmap page, initialize TYPE_3, then
        // make the page PROT_NONE (simulating freed memory) and follow the
        // documented `initstate_r(3)` pattern (`rd.state = NULL`) before rebinding.
        // A broken layout would flush through a dangling pointer and SIGSEGV.
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let old_page = libc::mmap(
            std::ptr::null_mut(),
            page,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(old_page, libc::MAP_FAILED);
        assert_eq!(
            initstate_r(
                7,
                old_page.cast(),
                128,
                (&mut rd as *mut GlibcRandomData).cast()
            ),
            0
        );
        assert_eq!(rd.rand_type, 3);
        assert_eq!(rd.rand_deg, 31);
        assert_eq!(rd.rand_sep, 3);
        assert_eq!(rd.state as usize, old_page as usize + 4);
        assert_eq!(rd.end_ptr as usize, old_page as usize + 128);
        assert_eq!(libc::mprotect(old_page, page, libc::PROT_NONE), 0);

        rd.state = std::ptr::null_mut();
        let mut st128 = [0 as c_char; 128];
        assert_eq!(
            initstate_r(
                9,
                st128.as_mut_ptr(),
                st128.len(),
                (&mut rd as *mut GlibcRandomData).cast(),
            ),
            0
        );
        let mut draw = 0i32;
        assert_eq!(
            random_r((&mut rd as *mut GlibcRandomData).cast(), &mut draw),
            0
        );
        assert!(draw >= 0);
        assert_eq!(libc::munmap(old_page, page), 0);
    }
}

// ===========================================================================
// random family tests
//
// `random()`/`srandom()` use global PRNG state. Tests that depend on
// deterministic seed→output mapping must be serialized to avoid interleaving.
// ===========================================================================

fn random_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .expect("random lock should not be poisoned")
}

#[test]
fn rand_seeded_deterministic() {
    let _lock = random_lock();
    srand(42);
    let a = rand();
    srand(42);
    let b = rand();
    assert_eq!(a, b);
}

#[test]
fn rand_shares_random_global_state() {
    let _lock = random_lock();
    srand(42);
    let via_rand = rand();
    unsafe {
        srandom(42);
    }
    let via_random = unsafe { random() } as libc::c_int;
    assert_eq!(via_rand, via_random);
}

#[test]
fn srand_zero_matches_srand_one() {
    let _lock = random_lock();
    srand(0);
    let zero_seeded: Vec<libc::c_int> = (0..6).map(|_| rand()).collect();
    srand(1);
    let one_seeded: Vec<libc::c_int> = (0..6).map(|_| rand()).collect();
    assert_eq!(zero_seeded, one_seeded);
}

#[test]
fn random_seeded_deterministic() {
    let _lock = random_lock();
    unsafe {
        srandom(42);
        let a = random();
        srandom(42);
        let b = random();
        assert_eq!(a, b);
    }
}

#[test]
fn random_returns_non_negative() {
    let _lock = random_lock();
    unsafe {
        srandom(1);
        for _ in 0..50 {
            let v = random();
            assert!(v >= 0, "random negative: {v}");
        }
    }
}

#[test]
fn initstate_setstate_roundtrip() {
    // glibc: the generator lives in the current state buffer; switching away
    // saves its position there, and setstate() resumes it exactly where it
    // stopped. initstate/setstate return the PREVIOUS buffer, which the test
    // restores before its own buffers are dropped.
    let _lock = random_lock();
    unsafe {
        let mut reference = vec![0u8; 256];
        let previous = initstate(99, reference.as_mut_ptr().cast(), reference.len());
        assert!(!previous.is_null());
        let expected: Vec<libc::c_long> = (0..6).map(|_| random()).collect();

        let mut a = vec![0u8; 256];
        let mut b = vec![0u8; 128];
        let from_reference = initstate(99, a.as_mut_ptr().cast(), a.len());
        assert_eq!(from_reference, reference.as_mut_ptr().cast());
        let first: Vec<libc::c_long> = (0..3).map(|_| random()).collect();
        let from_a = initstate(5, b.as_mut_ptr().cast(), b.len());
        assert_eq!(from_a, a.as_mut_ptr().cast());
        let _ = random();
        let from_b = setstate(a.as_mut_ptr().cast());
        assert_eq!(from_b, b.as_mut_ptr().cast());
        let resumed: Vec<libc::c_long> = (0..3).map(|_| random()).collect();
        assert_eq!(first, expected[..3]);
        assert_eq!(resumed, expected[3..], "setstate must resume, not replay");

        let _ = setstate(previous);
    }
}

#[test]
fn initstate_rejects_buffers_smaller_than_minimum() {
    let _lock = random_lock();
    let mut buf = [0u8; 7];
    unsafe {
        *__errno_location() = 0;
        let result = initstate(99, buf.as_mut_ptr().cast(), buf.len());
        assert!(result.is_null());
        assert_eq!(*__errno_location(), libc::EINVAL);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn initstate_rejects_tracked_size_beyond_allocation() {
    let _lock = random_lock();
    let raw = unsafe { malloc_tracked_bytes(8) };
    unsafe {
        *__errno_location() = 0;
        let result = initstate(99, raw.cast(), 128);
        assert!(result.is_null());
        assert_eq!(*__errno_location(), libc::EINVAL);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn setstate_rejects_tracked_too_short_state() {
    let _lock = random_lock();
    let raw = unsafe { malloc_tracked_bytes(4) };
    unsafe {
        *__errno_location() = 0;
        let result = setstate(raw.cast());
        assert!(result.is_null());
        assert_eq!(*__errno_location(), libc::EINVAL);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

#[test]
fn setstate_accepts_untracked_minimum_state_without_overread() {
    let _lock = random_lock();
    let mut tiny = [0u8; 8];
    unsafe {
        *__errno_location() = 0;
        // glibc returns the previous state buffer, not the new one.
        let previous = setstate(tiny.as_mut_ptr().cast());
        assert!(!previous.is_null());
        assert_ne!(previous, tiny.as_mut_ptr().cast());
        assert_eq!(*__errno_location(), 0);
        let _ = setstate(previous);
    }
}

#[test]
fn random_r_accepts_valid_tracked_state_and_result() {
    // glibc contract: the caller owns a `struct random_data` (48 bytes on LP64)
    // plus a separate state buffer, and must `initstate_r` before drawing.
    let buf = unsafe { malloc_tracked_bytes(48) };
    let statebuf = unsafe { malloc_tracked_bytes(128) };
    let result = unsafe { malloc_tracked_bytes(std::mem::size_of::<i32>()) }.cast::<i32>();
    unsafe {
        assert_eq!(initstate_r(123, statebuf.cast(), 128, buf.cast()), 0);
        assert_eq!(random_r(buf.cast(), result), 0);
        assert!(*result >= 0);
        let first = *result;

        // srandom_r reseeds the bound generator; the same seed replays exactly.
        assert_eq!(srandom_r(123, buf.cast()), 0);
        assert_eq!(random_r(buf.cast(), result), 0);
        assert_eq!(
            *result, first,
            "srandom_r(123) must replay the seed sequence"
        );

        frankenlibc_abi::malloc_abi::free(result.cast());
        frankenlibc_abi::malloc_abi::free(statebuf.cast());
        frankenlibc_abi::malloc_abi::free(buf.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn random_r_rejects_tracked_short_state() {
    let buf = unsafe { malloc_tracked_bytes(2) };
    let mut result = 0;
    unsafe {
        assert_eq!(random_r(buf.cast(), &mut result), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(buf.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn random_r_rejects_tracked_short_result() {
    let buf = unsafe { malloc_tracked_bytes(std::mem::size_of::<u32>()) };
    let result = unsafe { malloc_tracked_bytes(2) }.cast::<i32>();
    unsafe {
        assert_eq!(srandom_r(123, buf.cast()), -1);
        assert_eq!(random_r(buf.cast(), result), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(result.cast());
        frankenlibc_abi::malloc_abi::free(buf.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn srandom_r_rejects_tracked_short_state() {
    let buf = unsafe { malloc_tracked_bytes(2) };
    unsafe {
        assert_eq!(srandom_r(123, buf.cast()), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(buf.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn initstate_r_rejects_tracked_statebuf_shorter_than_statelen() {
    let statebuf = unsafe { malloc_tracked_bytes(8) };
    let buf = unsafe { malloc_tracked_bytes(std::mem::size_of::<u32>()) };
    unsafe {
        assert_eq!(initstate_r(123, statebuf.cast(), 32, buf.cast()), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(buf.cast());
        frankenlibc_abi::malloc_abi::free(statebuf.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn initstate_r_rejects_tracked_short_random_data() {
    let mut statebuf = [0u8; 32];
    let buf = unsafe { malloc_tracked_bytes(2) };
    unsafe {
        assert_eq!(
            initstate_r(
                123,
                statebuf.as_mut_ptr().cast(),
                statebuf.len(),
                buf.cast()
            ),
            -1
        );
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(buf.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn setstate_r_rejects_tracked_too_short_statebuf() {
    let statebuf = unsafe { malloc_tracked_bytes(4) };
    let buf = unsafe { malloc_tracked_bytes(std::mem::size_of::<u32>()) };
    unsafe {
        assert_eq!(setstate_r(statebuf.cast(), buf.cast()), -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        frankenlibc_abi::malloc_abi::free(buf.cast());
        frankenlibc_abi::malloc_abi::free(statebuf.cast());
    }
}

#[test]
fn random_r_and_ecvt_r_fcvt_r_return_minus_one_with_glibc_errno() {
    let mut result = 0i32;
    let mut rd = [0u8; 64];
    let mut state = [0i8; 64];
    unsafe {
        let ep = frankenlibc_abi::errno_abi::__errno_location();

        *ep = 0;
        assert_eq!(random_r(std::ptr::null_mut(), &mut result), -1);
        assert_eq!(*ep, libc::EINVAL);

        *ep = 0;
        assert_eq!(random_r(rd.as_mut_ptr().cast(), std::ptr::null_mut()), -1);
        assert_eq!(*ep, libc::EINVAL);

        *ep = 0;
        assert_eq!(srandom_r(1, std::ptr::null_mut()), -1);
        assert_eq!(*ep, libc::EINVAL);

        *ep = 0;
        assert_eq!(
            initstate_r(1, state.as_mut_ptr(), 4, rd.as_mut_ptr().cast()),
            -1
        );
        assert_eq!(*ep, libc::EINVAL);

        *ep = 0;
        assert_eq!(setstate_r(std::ptr::null_mut(), rd.as_mut_ptr().cast()), -1);
        assert_eq!(*ep, libc::EINVAL);

        let mut dp = 777;
        let mut sg = 777;
        let mut buf = [0 as libc::c_char; 32];

        *ep = 0;
        assert_eq!(
            ecvt_r(1.5, 4, &mut dp, &mut sg, std::ptr::null_mut(), 32),
            -1
        );
        assert_eq!(*ep, libc::EINVAL);

        *ep = libc::ENOENT;
        assert_eq!(ecvt_r(1.5, 4, &mut dp, &mut sg, buf.as_mut_ptr(), 0), -1);
        assert_eq!(*ep, libc::ENOENT);

        *ep = 0;
        assert_eq!(
            fcvt_r(1.5, 4, &mut dp, &mut sg, std::ptr::null_mut(), 32),
            -1
        );
        assert_eq!(*ep, libc::EINVAL);

        *ep = libc::ENOENT;
        assert_eq!(fcvt_r(1.5, 4, &mut dp, &mut sg, buf.as_mut_ptr(), 0), -1);
        assert_eq!(*ep, libc::ENOENT);

        // Non-finite ecvt_r with ndigit == 0 emits "" with dp = 1, sg = 0 (min buflen = 1).
        assert_eq!(
            ecvt_r(f64::INFINITY, 0, &mut dp, &mut sg, buf.as_mut_ptr(), 1),
            0
        );
        assert_eq!((buf[0], dp, sg), (0, 1, 0));

        // fcvt_r(0.6, -1) rounds to "1" at dp = 1 (matching glibc), and i32::MIN does not panic.
        assert_eq!(
            fcvt_r(0.6, -1, &mut dp, &mut sg, buf.as_mut_ptr(), buf.len()),
            0
        );
        assert_eq!(
            (
                std::ffi::CStr::from_ptr(buf.as_ptr()).to_str().unwrap(),
                dp,
                sg
            ),
            ("1", 1, 0)
        );
        assert_eq!(
            fcvt_r(
                123456.0,
                i32::MIN,
                &mut dp,
                &mut sg,
                buf.as_mut_ptr(),
                buf.len()
            ),
            0
        );
        assert_eq!(
            (
                std::ffi::CStr::from_ptr(buf.as_ptr()).to_str().unwrap(),
                dp,
                sg
            ),
            ("100000", 6, 0)
        );
    }
}

// ===========================================================================
// qsort_r test
// ===========================================================================

unsafe extern "C-unwind" fn cmp_int_with_ctx(
    a: *const libc::c_void,
    b: *const libc::c_void,
    _ctx: *mut libc::c_void,
) -> libc::c_int {
    let va = unsafe { *(a as *const i32) };
    let vb = unsafe { *(b as *const i32) };
    va.cmp(&vb) as libc::c_int
}

#[test]
fn qsort_r_sorts_integers() {
    let mut arr = [5i32, 3, 8, 1, 4, 2, 7, 6];
    unsafe {
        qsort_r(
            arr.as_mut_ptr() as *mut libc::c_void,
            arr.len(),
            std::mem::size_of::<i32>(),
            Some(cmp_int_with_ctx),
            ptr::null_mut(),
        );
    }
    assert_eq!(arr, [1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn qsort_rejects_tracked_base_shorter_than_claimed_count() {
    let data = unsafe { malloc_tracked_i32s(&[2, 1]) };
    unsafe {
        frankenlibc_abi::stdlib_abi::qsort(
            data.cast(),
            3,
            std::mem::size_of::<i32>(),
            Some(cmp_i32),
        );
    }
    assert_eq!(unsafe { *data.add(0) }, 2);
    assert_eq!(unsafe { *data.add(1) }, 1);
    unsafe { frankenlibc_abi::malloc_abi::free(data.cast()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn qsort_r_rejects_tracked_base_shorter_than_claimed_count() {
    let data = unsafe { malloc_tracked_i32s(&[2, 1]) };
    unsafe {
        qsort_r(
            data.cast(),
            3,
            std::mem::size_of::<i32>(),
            Some(cmp_int_with_ctx),
            ptr::null_mut(),
        );
    }
    assert_eq!(unsafe { *data.add(0) }, 2);
    assert_eq!(unsafe { *data.add(1) }, 1);
    unsafe { frankenlibc_abi::malloc_abi::free(data.cast()) };
}

// ===========================================================================
// a64l / l64a tests
// ===========================================================================

#[test]
fn a64l_basic_values() {
    let dot = CString::new(".").unwrap();
    let slash = CString::new("/").unwrap();
    let zero = CString::new("0").unwrap();
    let cap_a = CString::new("A").unwrap();
    unsafe {
        assert_eq!(a64l(dot.as_ptr()), 0);
        assert_eq!(a64l(slash.as_ptr()), 1);
        assert_eq!(a64l(zero.as_ptr()), 2);
        assert_eq!(a64l(cap_a.as_ptr()), 12);
    }
}

#[test]
fn l64a_a64l_roundtrip() {
    for val in [1i64, 42, 100, 1000, 123456, 2_000_000_000] {
        unsafe {
            let encoded = l64a(val as libc::c_long);
            assert!(!encoded.is_null());
            let decoded = a64l(encoded);
            assert_eq!(decoded as i64, val, "roundtrip failed for {val}");
        }
    }
}

#[test]
fn getusershell_rewinds_and_clears_iterator_state() {
    setusershell();
    let first = getusershell();
    assert!(!first.is_null());
    let first_text = unsafe { CStr::from_ptr(first).to_bytes().to_vec() };

    let _ = getusershell();
    setusershell();
    let rewound = getusershell();
    assert!(!rewound.is_null());
    assert_eq!(
        unsafe { CStr::from_ptr(rewound).to_bytes() },
        first_text.as_slice()
    );

    endusershell();
    let after_end = getusershell();
    assert!(!after_end.is_null());
    assert_eq!(
        unsafe { CStr::from_ptr(after_end).to_bytes() },
        first_text.as_slice()
    );
    endusershell();
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn error_at_line_ignores_tracked_unterminated_filename_in_child()
-> Result<(), Box<dyn std::error::Error>> {
    let payload = b"TRACKED_UNTERMINATED_ERROR_FILENAME";
    let output = std::process::Command::new(std::env::current_exe()?)
        .arg("--ignored")
        .arg("--exact")
        .arg("error_at_line_tracked_unterminated_filename_child_process")
        .arg("--nocapture")
        .env("FLC_ERROR_AT_LINE_UNTERMINATED_FILENAME_CHILD", "1")
        .output()?;

    assert!(
        output.status.success(),
        "child exited with {:?}",
        output.status
    );
    assert!(
        !output
            .stderr
            .windows(payload.len())
            .any(|window| window == payload),
        "unterminated tracked filename leaked into stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
#[ignore]
fn error_at_line_tracked_unterminated_filename_child_process() {
    if std::env::var_os("FLC_ERROR_AT_LINE_UNTERMINATED_FILENAME_CHILD").is_none() {
        return;
    }

    let filename = unsafe { malloc_unterminated(b"TRACKED_UNTERMINATED_ERROR_FILENAME") };
    unsafe {
        error_at_line(0, 0, filename.cast_const(), 77, c"safe message".as_ptr());
        frankenlibc_abi::malloc_abi::free(filename.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn error_at_line_ignores_tracked_unterminated_fmt_in_child()
-> Result<(), Box<dyn std::error::Error>> {
    let payload = b"TRACKED_UNTERMINATED_ERROR_FMT";
    let output = std::process::Command::new(std::env::current_exe()?)
        .arg("--ignored")
        .arg("--exact")
        .arg("error_at_line_tracked_unterminated_fmt_child_process")
        .arg("--nocapture")
        .env("FLC_ERROR_AT_LINE_UNTERMINATED_FMT_CHILD", "1")
        .output()?;

    assert!(
        output.status.success(),
        "child exited with {:?}",
        output.status
    );
    assert!(
        !output
            .stderr
            .windows(payload.len())
            .any(|window| window == payload),
        "unterminated tracked format leaked into stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
#[ignore]
fn error_at_line_tracked_unterminated_fmt_child_process() {
    if std::env::var_os("FLC_ERROR_AT_LINE_UNTERMINATED_FMT_CHILD").is_none() {
        return;
    }

    let fmt = unsafe { malloc_unterminated(b"TRACKED_UNTERMINATED_ERROR_FMT") };
    unsafe {
        error_at_line(0, 0, c"safe-file.rs".as_ptr(), 88, fmt.cast_const());
        frankenlibc_abi::malloc_abi::free(fmt.cast());
    }
}

// ===========================================================================
// ecvt / fcvt / gcvt tests
// ecvt and fcvt share a process-wide static buffer, so tests must be
// serialized to avoid data races when cargo test runs them in parallel.
// ===========================================================================

fn ecvt_fcvt_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::OnceLock<Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(())).lock().unwrap()
}

#[test]
fn ecvt_basic_conversion() {
    let _guard = ecvt_fcvt_lock();
    let mut decpt: libc::c_int = 0;
    let mut sign: libc::c_int = 0;
    let result = unsafe { ecvt(123.456, 6, &mut decpt, &mut sign) };
    assert!(!result.is_null());
    assert_eq!(sign, 0);
    assert_eq!(decpt, 3);
    let s = unsafe { std::ffi::CStr::from_ptr(result) };
    assert_eq!(s.to_str().unwrap(), "123456");
}

#[test]
fn ecvt_negative_value() {
    let _guard = ecvt_fcvt_lock();
    let mut decpt: libc::c_int = 0;
    let mut sign: libc::c_int = 0;
    let _ = unsafe { ecvt(-42.0, 4, &mut decpt, &mut sign) };
    assert_eq!(sign, 1);
}

#[test]
fn fcvt_basic_conversion() {
    let _guard = ecvt_fcvt_lock();
    let mut decpt: libc::c_int = 0;
    let mut sign: libc::c_int = 0;
    let result = unsafe { fcvt(123.456, 3, &mut decpt, &mut sign) };
    assert!(!result.is_null());
    assert_eq!(sign, 0);
    assert_eq!(decpt, 3);
}

#[test]
fn gcvt_basic_conversion() {
    let mut buf = [0u8; 64];
    let result = unsafe { gcvt(3.25, 4, buf.as_mut_ptr() as *mut libc::c_char) };
    assert!(!result.is_null());
    let s = unsafe { std::ffi::CStr::from_ptr(result) };
    assert!(s.to_str().unwrap().contains("3.25"));
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn gcvt_caps_tracked_one_byte_buffer() {
    let raw = unsafe { malloc_tracked_bytes(1) };
    unsafe { raw.write(b'X') };

    let result = unsafe { gcvt(123.456, 10, raw.cast::<libc::c_char>()) };

    assert_eq!(result.cast::<u8>(), raw);
    assert_eq!(unsafe { raw.read() }, 0);
    unsafe { frankenlibc_abi::malloc_abi::free(raw.cast()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn gcvt_caps_tracked_two_byte_buffer() {
    let raw = unsafe { malloc_tracked_bytes(2) };
    unsafe {
        raw.write(b'X');
        raw.add(1).write(b'Y');
    }

    let result = unsafe { gcvt(123.456, 10, raw.cast::<libc::c_char>()) };

    assert_eq!(result.cast::<u8>(), raw);
    assert_eq!(unsafe { raw.read() }, b'1');
    assert_eq!(unsafe { raw.add(1).read() }, 0);
    unsafe { frankenlibc_abi::malloc_abi::free(raw.cast()) };
}

/// Encode an `f64` as the ten x87 bytes a C caller would push for a
/// `long double` argument.
///
/// The `q*` entry points are naked shims that read their value from the stack
/// slot the SysV ABI reserves for a MEMORY-class argument. A Rust caller cannot
/// produce that — passing `c_double` puts the value in XMM0, which the shim
/// correctly ignores — so these tests call the same helper the shim calls.
fn x87(value: f64) -> [u8; 16] {
    frankenlibc_abi::stdio_abi::x86_extended80_bytes_from_f64(value)
}

#[test]
fn qgcvt_basic_conversion() {
    // ndigit is the number of *significant* digits per %g semantics
    // (not fractional digits). qgcvt(3.25, 6) = "3.25" — 3 significant
    // digits within the precision budget. With ndigit=2 the answer is
    // "3.2" (rounded to 2 sig digits), not "3.25".
    let mut buf = [0u8; 64];
    let value = x87(3.25);
    let result = unsafe { qgcvt_x87(6, buf.as_mut_ptr() as *mut libc::c_char, value.as_ptr()) };
    assert!(!result.is_null());
    let s = unsafe { std::ffi::CStr::from_ptr(result) };
    assert!(s.to_str().unwrap().contains("3.25"));
}

#[test]
fn qecvt_and_qfcvt_keep_separate_reused_static_buffers() {
    let _guard = ecvt_fcvt_lock();
    let mut decpt: libc::c_int = 0;
    let mut sign: libc::c_int = 0;

    // This asserted only that the two static buffers are distinct, so it stayed
    // GREEN while feeding the shims an XMM0 register they do not read — i.e. it
    // was exercising whatever happened to be in that register. Routing it
    // through the helper makes the inputs real again.
    let big = x87(123.456);
    let small = x87(7.5);
    let qecvt_first = unsafe { qecvt_x87(6, &mut decpt, &mut sign, big.as_ptr()) };
    assert!(!qecvt_first.is_null());
    let qecvt_second = unsafe { qecvt_x87(3, &mut decpt, &mut sign, small.as_ptr()) };
    assert_eq!(qecvt_first, qecvt_second);

    let qfcvt_first = unsafe { qfcvt_x87(3, &mut decpt, &mut sign, big.as_ptr()) };
    assert!(!qfcvt_first.is_null());
    let qfcvt_second = unsafe { qfcvt_x87(1, &mut decpt, &mut sign, small.as_ptr()) };
    assert_eq!(qfcvt_first, qfcvt_second);
    assert_ne!(qecvt_first, qfcvt_first);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn qgcvt_caps_tracked_one_byte_buffer() {
    let raw = unsafe { malloc_tracked_bytes(1) };
    unsafe { raw.write(b'X') };

    let value = x87(123.456);
    let result = unsafe { qgcvt_x87(10, raw.cast::<libc::c_char>(), value.as_ptr()) };

    assert_eq!(result.cast::<u8>(), raw);
    assert_eq!(unsafe { raw.read() }, 0);
    unsafe { frankenlibc_abi::malloc_abi::free(raw.cast()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn qgcvt_caps_tracked_two_byte_buffer() {
    let raw = unsafe { malloc_tracked_bytes(2) };
    unsafe {
        raw.write(b'X');
        raw.add(1).write(b'Y');
    }

    let value = x87(123.456);
    let result = unsafe { qgcvt_x87(10, raw.cast::<libc::c_char>(), value.as_ptr()) };

    assert_eq!(result.cast::<u8>(), raw);
    assert_eq!(unsafe { raw.read() }, b'1');
    assert_eq!(unsafe { raw.add(1).read() }, 0);
    unsafe { frankenlibc_abi::malloc_abi::free(raw.cast()) };
}

#[test]
fn cvt_huge_precision_is_bounded_before_formatting() {
    let mut decpt: libc::c_int = 0;
    let mut sign: libc::c_int = 0;
    let mut ecvt_buf = [0 as libc::c_char; 4];
    let mut fcvt_buf = [0 as libc::c_char; 4];

    assert_eq!(
        unsafe {
            ecvt_r(
                1.25,
                libc::c_int::MAX,
                &mut decpt,
                &mut sign,
                ecvt_buf.as_mut_ptr(),
                4,
            )
        },
        -1
    );
    assert_eq!(ecvt_buf[3], 0);

    assert_eq!(
        unsafe {
            fcvt_r(
                1.25,
                libc::c_int::MAX,
                &mut decpt,
                &mut sign,
                fcvt_buf.as_mut_ptr(),
                4,
            )
        },
        -1
    );
    assert_eq!(fcvt_buf[3], 0);
}

/// glibc embeds the sign in the digit buffer for non-finite `ecvt`/`fcvt`
/// inputs ("-inf"/"-nan") and reports `*sign = 0` — even for `-nan`. Pinned
/// against host glibc 2.38 on Linux/x86_64. The pre-fix implementation
/// returned "inf" with `*sign = 1` for `-inf` and dropped the `-nan` sign.
#[test]
fn ecvt_fcvt_nonfinite_match_glibc_sign_convention() {
    let _guard = ecvt_fcvt_lock();
    let cases: &[(f64, &str)] = &[
        (f64::NAN, "nan"),
        (-f64::NAN, "-nan"),
        (f64::INFINITY, "inf"),
        (f64::NEG_INFINITY, "-inf"),
    ];
    for &(value, expected) in cases {
        let mut decpt: libc::c_int = -7;
        let mut sign: libc::c_int = -7;
        let e = unsafe { ecvt(value, 6, &mut decpt, &mut sign) };
        let s = unsafe { std::ffi::CStr::from_ptr(e) };
        assert_eq!(s.to_str().unwrap(), expected, "ecvt({value})");
        assert_eq!(sign, 0, "ecvt({value}) sign");
        assert_eq!(decpt, 0, "ecvt({value}) decpt");

        let mut decpt: libc::c_int = -7;
        let mut sign: libc::c_int = -7;
        let f = unsafe { fcvt(value, 6, &mut decpt, &mut sign) };
        let s = unsafe { std::ffi::CStr::from_ptr(f) };
        assert_eq!(s.to_str().unwrap(), expected, "fcvt({value})");
        assert_eq!(sign, 0, "fcvt({value}) sign");
        assert_eq!(decpt, 0, "fcvt({value}) decpt");

        // Reentrant variants share the same convention.
        let mut decpt: libc::c_int = -7;
        let mut sign: libc::c_int = -7;
        let mut buf = [0 as libc::c_char; 16];
        let rc = unsafe { ecvt_r(value, 6, &mut decpt, &mut sign, buf.as_mut_ptr(), 16) };
        assert_eq!(rc, 0, "ecvt_r({value}) rc");
        let s = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
        assert_eq!(s.to_str().unwrap(), expected, "ecvt_r({value})");
        assert_eq!(sign, 0, "ecvt_r({value}) sign");
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn ecvt_r_caps_tracked_one_byte_buffer_when_buflen_is_large() {
    let raw = unsafe { malloc_tracked_bytes(1) };
    unsafe { raw.write(b'X') };
    let mut decpt: libc::c_int = 0;
    let mut sign: libc::c_int = 0;

    let rc = unsafe {
        ecvt_r(
            123.456,
            6,
            &mut decpt,
            &mut sign,
            raw.cast::<libc::c_char>(),
            64,
        )
    };

    assert_eq!(rc, -1);
    assert_eq!(unsafe { raw.read() }, 0);
    unsafe { frankenlibc_abi::malloc_abi::free(raw.cast()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn fcvt_r_caps_tracked_two_byte_buffer_when_buflen_is_large() {
    let raw = unsafe { malloc_tracked_bytes(2) };
    unsafe {
        raw.write(b'X');
        raw.add(1).write(b'Y');
    }
    let mut decpt: libc::c_int = 0;
    let mut sign: libc::c_int = 0;

    let rc = unsafe {
        fcvt_r(
            123.456,
            6,
            &mut decpt,
            &mut sign,
            raw.cast::<libc::c_char>(),
            64,
        )
    };

    assert_eq!(rc, -1);
    assert_eq!(unsafe { raw.read() }, b'1');
    assert_eq!(unsafe { raw.add(1).read() }, 0);
    unsafe { frankenlibc_abi::malloc_abi::free(raw.cast()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn gcvt_huge_precision_caps_tracked_two_byte_buffer() {
    let raw = unsafe { malloc_tracked_bytes(2) };
    unsafe {
        raw.write(b'X');
        raw.add(1).write(b'Y');
    }

    let result = unsafe { gcvt(123.456, libc::c_int::MAX, raw.cast::<libc::c_char>()) };

    assert_eq!(result.cast::<u8>(), raw);
    assert_eq!(unsafe { raw.add(1).read() }, 0);
    unsafe { frankenlibc_abi::malloc_abi::free(raw.cast()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn qgcvt_huge_precision_caps_tracked_two_byte_buffer() {
    let raw = unsafe { malloc_tracked_bytes(2) };
    unsafe {
        raw.write(b'X');
        raw.add(1).write(b'Y');
    }

    let value = x87(123.456);
    let result = unsafe { qgcvt_x87(libc::c_int::MAX, raw.cast::<libc::c_char>(), value.as_ptr()) };

    assert_eq!(result.cast::<u8>(), raw);
    assert_eq!(unsafe { raw.add(1).read() }, 0);
    unsafe { frankenlibc_abi::malloc_abi::free(raw.cast()) };
}

// ===========================================================================
// on_exit / at_quick_exit tests
// ===========================================================================

static ON_EXIT_CALLED: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" fn on_exit_handler(_status: libc::c_int, _arg: *mut libc::c_void) {
    ON_EXIT_CALLED.store(1, Ordering::SeqCst);
}

#[test]
fn on_exit_registration_succeeds() {
    unsafe {
        let result = on_exit(Some(on_exit_handler), ptr::null_mut());
        assert_eq!(result, 0);
    }
}

#[test]
fn on_exit_null_function_returns_error() {
    unsafe {
        let result = on_exit(None, ptr::null_mut());
        assert_eq!(result, -1);
    }
}

unsafe extern "C" fn quick_exit_handler_noop() {}

#[test]
fn at_quick_exit_registration_succeeds() {
    unsafe {
        let result = at_quick_exit(Some(quick_exit_handler_noop));
        assert_eq!(result, 0);
    }
}

#[test]
fn at_quick_exit_null_function_returns_error() {
    unsafe {
        let result = at_quick_exit(None);
        assert_eq!(result, -1);
    }
}

// ===========================================================================
// getsubopt test
// ===========================================================================

#[test]
fn getsubopt_parses_suboptions() {
    let tok_ro = CString::new("ro").unwrap();
    let tok_rw = CString::new("rw").unwrap();
    let tok_size = CString::new("size").unwrap();

    let tokens_raw: [*mut libc::c_char; 4] = [
        tok_ro.as_ptr() as *mut libc::c_char,
        tok_rw.as_ptr() as *mut libc::c_char,
        tok_size.as_ptr() as *mut libc::c_char,
        ptr::null_mut(),
    ];

    let input = CString::new("rw,size=1024,ro").unwrap();
    let mut buf: Vec<u8> = input.into_bytes_with_nul();
    let mut opt_ptr = buf.as_mut_ptr() as *mut libc::c_char;
    let mut valuep: *mut libc::c_char = ptr::null_mut();

    unsafe {
        let idx = getsubopt(&mut opt_ptr, tokens_raw.as_ptr(), &mut valuep);
        assert_eq!(idx, 1, "expected 'rw' at index 1");
        assert!(valuep.is_null(), "'rw' should have no value");

        let idx = getsubopt(&mut opt_ptr, tokens_raw.as_ptr(), &mut valuep);
        assert_eq!(idx, 2, "expected 'size' at index 2");
        assert!(!valuep.is_null());
        let val = std::ffi::CStr::from_ptr(valuep);
        assert_eq!(val.to_str().unwrap(), "1024");

        let idx = getsubopt(&mut opt_ptr, tokens_raw.as_ptr(), &mut valuep);
        assert_eq!(idx, 0, "expected 'ro' at index 0");
        assert!(valuep.is_null(), "'ro' should have no value");
    }
}

#[test]
fn getsubopt_unknown_token_returns_minus_one() {
    let tok_foo = CString::new("foo").unwrap();
    let tokens_raw: [*mut libc::c_char; 2] =
        [tok_foo.as_ptr() as *mut libc::c_char, ptr::null_mut()];
    let input = CString::new("bar").unwrap();
    let mut buf: Vec<u8> = input.into_bytes_with_nul();
    let mut opt_ptr = buf.as_mut_ptr() as *mut libc::c_char;
    let mut valuep: *mut libc::c_char = ptr::null_mut();

    unsafe {
        let idx = getsubopt(&mut opt_ptr, tokens_raw.as_ptr(), &mut valuep);
        assert_eq!(idx, -1);
        assert_eq!(std::ffi::CStr::from_ptr(valuep).to_bytes(), b"bar");
    }
}

#[test]
fn getsubopt_unknown_value_returns_entire_suboption() {
    let tok_foo = CString::new("foo").unwrap();
    let tokens_raw: [*mut libc::c_char; 2] =
        [tok_foo.as_ptr() as *mut libc::c_char, ptr::null_mut()];
    let input = CString::new("bar=baz,foo").unwrap();
    let mut buf: Vec<u8> = input.into_bytes_with_nul();
    let mut opt_ptr = buf.as_mut_ptr() as *mut libc::c_char;
    let mut valuep: *mut libc::c_char = ptr::null_mut();

    unsafe {
        let idx = getsubopt(&mut opt_ptr, tokens_raw.as_ptr(), &mut valuep);
        assert_eq!(idx, -1);
        assert_eq!(std::ffi::CStr::from_ptr(valuep).to_bytes(), b"bar=baz");
        assert_eq!(std::ffi::CStr::from_ptr(opt_ptr).to_bytes(), b"foo");
    }
}

#[test]
fn getsubopt_empty_input_preserves_value_pointer() {
    let tok_foo = CString::new("foo").unwrap();
    let tokens_raw: [*mut libc::c_char; 2] =
        [tok_foo.as_ptr() as *mut libc::c_char, ptr::null_mut()];
    let input = CString::new("").unwrap();
    let mut buf: Vec<u8> = input.into_bytes_with_nul();
    let mut opt_ptr = buf.as_mut_ptr() as *mut libc::c_char;
    let sentinel = 0x1234usize as *mut libc::c_char;
    let mut valuep = sentinel;

    let idx = unsafe { getsubopt(&mut opt_ptr, tokens_raw.as_ptr(), &mut valuep) };

    assert_eq!(idx, -1);
    assert_eq!(opt_ptr, buf.as_mut_ptr() as *mut libc::c_char);
    assert_eq!(
        valuep, sentinel,
        "glibc leaves valuep unchanged for an empty input string"
    );
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn getsubopt_rejects_tracked_unterminated_option() {
    let tok_foo = CString::new("foo").unwrap();
    let tokens_raw: [*mut libc::c_char; 2] =
        [tok_foo.as_ptr() as *mut libc::c_char, ptr::null_mut()];

    unsafe {
        let raw = malloc_unterminated(b"foo=bar");
        let mut opt_ptr = raw;
        let mut valuep: *mut libc::c_char = ptr::null_mut();
        *__errno_location() = 0;

        let idx = getsubopt(&mut opt_ptr, tokens_raw.as_ptr(), &mut valuep);
        let err = *__errno_location();

        assert_eq!(idx, -1);
        assert_eq!(err, libc::EINVAL);
        assert_eq!(opt_ptr, raw);
        assert!(valuep.is_null());
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

// ===========================================================================
// on_exit handler invocation via fork+exit
// ===========================================================================

#[test]
fn on_exit_handler_called_during_exit_in_child() {
    // Fork a child, register an on_exit handler that writes a byte to a pipe,
    // call exit(0), and verify the parent reads the byte.
    let mut fds = [0i32; 2];
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    assert_eq!(rc, 0, "pipe() failed");

    let pid = unsafe { libc::fork() };
    assert!(pid >= 0, "fork() failed");

    if pid == 0 {
        // Child: close read end, register on_exit handler, call exit.
        unsafe { libc::close(fds[0]) };

        unsafe extern "C" fn write_pipe(status: libc::c_int, arg: *mut libc::c_void) {
            let fd = arg as usize as i32;
            let byte = [status as u8];
            unsafe { libc::write(fd, byte.as_ptr().cast(), 1) };
        }

        let write_fd = fds[1] as usize as *mut libc::c_void;
        unsafe { on_exit(Some(write_pipe), write_fd) };
        // Must use exit() (not _exit) — on_exit handlers only run via exit().
        unsafe { frankenlibc_abi::stdlib_abi::exit(42) };
    }

    // Parent: close write end, read the byte.
    unsafe { libc::close(fds[1]) };
    let mut buf = [0u8; 1];
    let n = unsafe { libc::read(fds[0], buf.as_mut_ptr().cast(), 1) };
    unsafe { libc::close(fds[0]) };

    // Reap child.
    let mut wstatus = 0i32;
    unsafe { libc::waitpid(pid, &mut wstatus, 0) };

    assert_eq!(n, 1, "on_exit handler should write 1 byte to pipe");
    assert_eq!(buf[0], 42, "on_exit handler should receive exit status 42");
}

#[test]
fn eventfd_read_invalid_fd_preserves_ebadf() {
    let mut value = 0_u64;
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { eventfd_read(-1, &mut value) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(err, libc::EBADF);
}

#[test]
fn eventfd_read_valid_fd_null_output_sets_efault() {
    let fd = unsafe { libc::eventfd(1, 0) };
    assert!(fd >= 0, "eventfd should create a readable descriptor");

    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { eventfd_read(fd, ptr::null_mut()) };
    let err = unsafe { *__errno_location() };

    unsafe {
        libc::close(fd);
    }

    assert_eq!(rc, -1);
    assert_eq!(err, libc::EFAULT);
}

#[test]
fn eventfd_read_invalid_fd_null_output_preserves_ebadf_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::eventfd_read(-1, ptr::null_mut()) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { eventfd_read(-1, ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EBADF,
        "unexpected errno from eventfd_read(-1, NULL): {abi_err}"
    );
}

#[test]
fn eventfd_read_nonblocking_empty_counter_sets_eagain_like_host() {
    let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK) };
    assert!(fd >= 0, "eventfd should create a nonblocking descriptor");

    let mut host_value = 0_u64;
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::eventfd_read(fd, &mut host_value) };
    let host_err = unsafe { *libc::__errno_location() };

    let mut abi_value = 0_u64;
    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { eventfd_read(fd, &mut abi_value) };
    let abi_err = unsafe { *__errno_location() };

    unsafe {
        libc::close(fd);
    }

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EAGAIN);
    assert_eq!(host_value, 0);
    assert_eq!(abi_value, 0);
}

#[test]
fn eventfd_write_invalid_fd_forbidden_all_ones_preserves_ebadf_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::eventfd_write(-1, u64::MAX) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { eventfd_write(-1, u64::MAX) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EBADF);
}

#[test]
fn eventfd_write_nonblocking_saturated_counter_sets_eagain_like_host() {
    let host_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK) };
    let abi_fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK) };
    assert!(
        host_fd >= 0,
        "host eventfd should create a nonblocking descriptor"
    );
    assert!(
        abi_fd >= 0,
        "abi eventfd should create a nonblocking descriptor"
    );

    assert_eq!(unsafe { libc::eventfd_write(host_fd, u64::MAX - 1) }, 0);
    assert_eq!(unsafe { libc::eventfd_write(abi_fd, u64::MAX - 1) }, 0);

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::eventfd_write(host_fd, 1) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { eventfd_write(abi_fd, 1) };
    let abi_err = unsafe { *__errno_location() };

    unsafe {
        libc::close(host_fd);
        libc::close(abi_fd);
    }

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EAGAIN);
}

#[test]
fn eventfd_write_valid_fd_forbidden_all_ones_sets_einval() {
    let fd = unsafe { libc::eventfd(0, 0) };
    assert!(fd >= 0, "eventfd should create a writable descriptor");

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::eventfd_write(fd, u64::MAX) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { eventfd_write(fd, u64::MAX) };
    let abi_err = unsafe { *__errno_location() };

    unsafe {
        libc::close(fd);
    }

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EINVAL);
}

#[test]
fn close_range_reversed_bounds_set_einval_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::close_range(5, 4, 0) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { close_range(5, 4, 0) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EINVAL,
        "unexpected errno from close_range(5, 4, 0): {abi_err}"
    );
}

#[test]
fn close_range_invalid_flags_set_einval_like_host() {
    let invalid_flags = 0x8000_0000_u32;

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::close_range(0, 0, invalid_flags as libc::c_int) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { close_range(0, 0, invalid_flags) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EINVAL,
        "unexpected errno from close_range(0, 0, 0x80000000): {abi_err}"
    );
}

#[test]
fn close_range_invalid_flags_on_reversed_bounds_set_einval_like_host() {
    let invalid_flags = 0x8000_0000_u32;

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::close_range(5, 4, invalid_flags as libc::c_int) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { close_range(5, 4, invalid_flags) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EINVAL,
        "unexpected errno from close_range(5, 4, 0x80000000): {abi_err}"
    );
}

#[test]
fn posix_fadvise_invalid_fd_returns_ebadf_directly() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { posix_fadvise(-1, 0, 0, 0) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, libc::EBADF);
    assert_eq!(err, 0, "posix_fadvise should not report errors via errno");
}

#[test]
fn renameat2_null_paths_set_efault() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { renameat2(libc::AT_FDCWD, ptr::null(), libc::AT_FDCWD, ptr::null(), 0) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(err, libc::EFAULT);
}

#[test]
fn renameat2_invalid_flags_override_both_null_paths_with_einval_like_host() {
    let invalid_flags = 0x8000_0000_u32;

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            invalid_flags,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        renameat2(
            libc::AT_FDCWD,
            ptr::null(),
            libc::AT_FDCWD,
            ptr::null(),
            invalid_flags,
        )
    };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EINVAL,
        "unexpected errno from renameat2(AT_FDCWD, NULL, AT_FDCWD, NULL, 0x80000000): {abi_err}"
    );
}

#[test]
fn renameat2_invalid_flags_override_null_newpath_with_einval_like_host() {
    let invalid_flags = 0x8000_0000_u32;
    let dot = CString::new(".").unwrap();

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            dot.as_ptr(),
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            invalid_flags,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        renameat2(
            libc::AT_FDCWD,
            dot.as_ptr(),
            libc::AT_FDCWD,
            ptr::null(),
            invalid_flags,
        )
    };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EINVAL,
        "unexpected errno from renameat2(AT_FDCWD, \".\", AT_FDCWD, NULL, 0x80000000): {abi_err}"
    );
}

#[test]
fn renameat2_invalid_flags_override_null_oldpath_with_einval_like_host() {
    let invalid_flags = 0x8000_0000_u32;
    let dot = CString::new(".").unwrap();

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            libc::AT_FDCWD,
            dot.as_ptr(),
            invalid_flags,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        renameat2(
            libc::AT_FDCWD,
            ptr::null(),
            libc::AT_FDCWD,
            dot.as_ptr(),
            invalid_flags,
        )
    };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(libc::c_long::from(abi_rc), host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EINVAL,
        "unexpected errno from renameat2(AT_FDCWD, NULL, AT_FDCWD, \".\", 0x80000000): {abi_err}"
    );
}

#[test]
fn renameat2_exchange_null_oldpath_sets_efault_like_host() {
    let dot = CString::new(".").unwrap();
    let exchange = libc::RENAME_EXCHANGE;

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            libc::AT_FDCWD,
            dot.as_ptr(),
            exchange,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        renameat2(
            libc::AT_FDCWD,
            ptr::null(),
            libc::AT_FDCWD,
            dot.as_ptr(),
            exchange,
        )
    };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(libc::c_long::from(abi_rc), host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EFAULT,
        "unexpected errno from renameat2(AT_FDCWD, NULL, AT_FDCWD, \".\", RENAME_EXCHANGE): {abi_err}"
    );
}

#[test]
fn renameat2_exchange_null_newpath_sets_efault_like_host() {
    let dot = CString::new(".").unwrap();
    let exchange = libc::RENAME_EXCHANGE;

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            dot.as_ptr(),
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            exchange,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        renameat2(
            libc::AT_FDCWD,
            dot.as_ptr(),
            libc::AT_FDCWD,
            ptr::null(),
            exchange,
        )
    };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(libc::c_long::from(abi_rc), host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EFAULT,
        "unexpected errno from renameat2(AT_FDCWD, \".\", AT_FDCWD, NULL, RENAME_EXCHANGE): {abi_err}"
    );
}

#[test]
fn renameat2_null_oldpath_sets_efault() {
    let dot = CString::new(".").unwrap();

    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { renameat2(libc::AT_FDCWD, ptr::null(), libc::AT_FDCWD, dot.as_ptr(), 0) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(err, libc::EFAULT);
}

#[test]
fn renameat2_null_newpath_sets_efault_like_host() {
    let dot = CString::new(".").unwrap();

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            dot.as_ptr(),
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            0_u32,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { renameat2(libc::AT_FDCWD, dot.as_ptr(), libc::AT_FDCWD, ptr::null(), 0) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(libc::c_long::from(abi_rc), host_rc);
    assert_eq!(abi_err, host_err);
    assert_eq!(abi_err, libc::EFAULT);
}

#[test]
fn getcpu_invalid_pointer_sets_efault() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe {
        getcpu(
            std::ptr::dangling_mut::<libc::c_uint>(),
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(err, libc::EFAULT);
}

#[test]
fn getcpu_all_null_outputs_succeeds_without_touching_errno() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { getcpu(ptr::null_mut(), ptr::null_mut(), ptr::null_mut()) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, 0, "getcpu(NULL, NULL, NULL) should succeed");
    assert_eq!(err, 0, "getcpu(NULL, NULL, NULL) should not touch errno");
}

#[test]
fn getcpu_null_cpu_pointer_with_valid_node_succeeds_without_touching_errno_like_host() {
    let mut host_node = 0_u32;
    unsafe {
        *libc::__errno_location() = libc::E2BIG;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_getcpu,
            ptr::null_mut::<libc::c_uint>(),
            &mut host_node as *mut u32,
            ptr::null_mut::<libc::c_void>(),
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    let mut abi_node = 0_u32;
    unsafe {
        *__errno_location() = libc::E2BIG;
    }
    let abi_rc = unsafe { getcpu(ptr::null_mut(), &mut abi_node, ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, 0, "host getcpu(NULL, &node, NULL) should succeed");
    assert_eq!(abi_rc, 0, "getcpu(NULL, &node, NULL) should succeed");
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::E2BIG,
        "getcpu(NULL, &node, NULL) should preserve errno"
    );
}

#[test]
fn getcpu_null_node_pointer_with_valid_cpu_succeeds_without_touching_errno_like_host() {
    let mut host_cpu = 0_u32;
    unsafe {
        *libc::__errno_location() = libc::E2BIG;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_getcpu,
            &mut host_cpu as *mut u32,
            ptr::null_mut::<libc::c_uint>(),
            ptr::null_mut::<libc::c_void>(),
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    let mut abi_cpu = 0_u32;
    unsafe {
        *__errno_location() = libc::E2BIG;
    }
    let abi_rc = unsafe { getcpu(&mut abi_cpu, ptr::null_mut(), ptr::null_mut()) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, 0, "host getcpu(&cpu, NULL, NULL) should succeed");
    assert_eq!(abi_rc, 0, "getcpu(&cpu, NULL, NULL) should succeed");
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::E2BIG,
        "getcpu(&cpu, NULL, NULL) should preserve errno"
    );
}

#[test]
fn signalfd4_invalid_flags_set_einval() {
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut mask);
        *__errno_location() = 0;
    }
    let rc = unsafe { signalfd4(-1, (&mask as *const libc::sigset_t).cast(), -1) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(err, libc::EINVAL);
}

#[test]
fn signalfd4_valid_mask_zero_flags_succeeds_without_touching_errno() {
    let mut mask: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut mask);
        libc::sigaddset(&mut mask, libc::SIGUSR1);
        *__errno_location() = libc::EAGAIN;
    }
    let fd = unsafe { signalfd4(-1, (&mask as *const libc::sigset_t).cast(), 0) };
    let err = unsafe { *__errno_location() };

    assert!(fd >= 0, "signalfd4(-1, &mask, 0) should succeed");
    assert_eq!(
        err,
        libc::EAGAIN,
        "signalfd4(-1, &mask, 0) should not touch errno"
    );

    unsafe {
        libc::close(fd);
    }
}

#[test]
fn signalfd4_null_mask_with_exact_sizemask_sets_efault_like_host() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { signalfd4(-1, ptr::null(), 0) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(err, libc::EFAULT);
}

#[test]
fn signalfd4_null_mask_keeps_efault_even_with_invalid_flags_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_signalfd4,
            -1,
            ptr::null::<libc::sigset_t>(),
            std::mem::size_of::<u64>(),
            -1,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { signalfd4(-1, ptr::null(), -1) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EFAULT,
        "unexpected errno from signalfd4(-1, NULL, -1): {abi_err}"
    );
}

#[test]
fn signalfd4_null_mask_with_cloexec_sets_efault_like_host() {
    let cloexec = libc::SFD_CLOEXEC;

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_signalfd4,
            -1,
            ptr::null::<libc::sigset_t>(),
            std::mem::size_of::<u64>(),
            cloexec,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { signalfd4(-1, ptr::null(), cloexec) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EFAULT,
        "unexpected errno from signalfd4(-1, NULL, SFD_CLOEXEC): {abi_err}"
    );
}

#[test]
fn mount_setattr_null_path_sets_einval_like_host() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { mount_setattr(libc::AT_FDCWD, ptr::null(), 0, ptr::null_mut(), 0) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(
        err,
        libc::EINVAL,
        "unexpected errno from mount_setattr(null): {err}"
    );
}

#[test]
fn fsconfig_invalid_fsfd_with_null_key_value_sets_einval_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            -1,
            FSCONFIG_SET_FLAG_CMD,
            ptr::null::<libc::c_char>(),
            ptr::null::<libc::c_char>(),
            0_usize,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { fsconfig(-1, FSCONFIG_SET_FLAG_CMD, ptr::null(), ptr::null(), 0) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EINVAL,
        "unexpected errno from fsconfig(-1, FSCONFIG_SET_FLAG, NULL, NULL, 0): {abi_err}"
    );
}

#[test]
fn fsconfig_invalid_fsfd_with_set_flag_key_sets_einval_like_host() {
    let key = CString::new("k").expect("valid key");
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { fsconfig(-1, FSCONFIG_SET_FLAG_CMD, key.as_ptr(), ptr::null(), 0) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(
        err,
        libc::EINVAL,
        "unexpected errno from fsconfig(-1, FSCONFIG_SET_FLAG, \"k\", NULL, 0): {err}"
    );
}

#[test]
fn fsconfig_invalid_command_on_invalid_fsfd_still_sets_einval_like_host() {
    let key = CString::new("k").expect("valid key");
    let invalid_cmd = 999_u32;

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            -1,
            invalid_cmd,
            key.as_ptr(),
            ptr::null::<libc::c_char>(),
            0_usize,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { fsconfig(-1, invalid_cmd, key.as_ptr(), ptr::null(), 0) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EINVAL,
        "unexpected errno from fsconfig(-1, 999, \"k\", NULL, 0): {abi_err}"
    );
}

#[test]
fn fsconfig_invalid_fsfd_with_string_payload_sets_einval_like_host() {
    let key = CString::new("k").expect("valid key");
    let value = CString::new("v").expect("valid value");
    let set_string_cmd = 1_u32;

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_fsconfig,
            -1,
            set_string_cmd,
            key.as_ptr(),
            value.as_ptr(),
            0_usize,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { fsconfig(-1, set_string_cmd, key.as_ptr(), value.as_ptr().cast(), 0) };
    let abi_err = unsafe { *__errno_location() };

    assert_eq!(host_rc, -1);
    assert_eq!(abi_rc, -1);
    assert_eq!(abi_err, host_err);
    assert_eq!(
        abi_err,
        libc::EINVAL,
        "unexpected errno from fsconfig(-1, FSCONFIG_SET_STRING, \"k\", \"v\", 0): {abi_err}"
    );
}

/// True when this process actually lacks the privilege the new-mount-API tests
/// below assume.
///
/// fsopen/fsmount/fspick/move_mount all require CAP_SYS_ADMIN. The rch build
/// fleet runs its workers as root, where these calls do NOT fail with EPERM —
/// they either succeed or reach a later check and report something else (a NULL
/// path yields EFAULT, for instance). Asserting EPERM unconditionally made this
/// whole family permanently red there while fl was behaving correctly. The
/// fl-vs-host comparisons are what hold in either environment and are never
/// skipped.
fn mount_api_unprivileged() -> bool {
    let euid = unsafe { libc::geteuid() };
    euid != 0
}

/// fsopen/fspick return a real file descriptor when they succeed, which they do
/// as root. Close it so a privileged run does not leak one fd per test.
fn close_if_fd(rc: i64) {
    if rc >= 0 {
        unsafe { libc::close(rc as libc::c_int) };
    }
}

#[test]
fn fsopen_nonzero_flags_with_valid_fsname_preserves_eperm_like_host() {
    // This test had NO host arm at all despite its `_like_host` name: it only
    // asserted a hardcoded -1/EPERM, so it could never have detected fl
    // diverging from the kernel. Given it needed rewriting anyway, it now
    // compares properly.
    let fsname = CString::new("tmpfs").expect("valid fsname");

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::syscall(libc::SYS_fsopen, fsname.as_ptr(), 1_u32) };
    let host_err = unsafe { *libc::__errno_location() };
    close_if_fd(host_rc);

    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { fsopen(fsname.as_ptr(), 1) };
    let err = unsafe { *__errno_location() };
    close_if_fd(i64::from(rc));

    // Compare SUCCESS-vs-FAILURE, not the fd number. Unlike the other calls in
    // this family, fsopen with a valid fsname actually succeeds as root and
    // returns a descriptor — and the two calls cannot be expected to get the
    // SAME descriptor, because these tests run on parallel threads and any of
    // them may claim the number in between. Asserting fd equality made this
    // test racy; it passed once and failed on the next run.
    assert_eq!(
        rc >= 0,
        host_rc >= 0,
        "fsopen(\"tmpfs\", 1) success: fl={rc} host={host_rc}"
    );
    if host_rc < 0 {
        assert_eq!(
            err, host_err,
            "fsopen(\"tmpfs\", 1) errno: fl={err} host={host_err}"
        );
    }
    if !mount_api_unprivileged() {
        return;
    }
    assert_eq!(rc, -1);
    assert_eq!(
        err,
        libc::EPERM,
        "unexpected errno from fsopen(\"tmpfs\", 1): {err}"
    );
}

#[test]
fn fsopen_null_fsname_preserves_unprivileged_eperm_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::syscall(libc::SYS_fsopen, ptr::null::<libc::c_char>(), 0_u32) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { fsopen(ptr::null(), 0) };
    let abi_err = unsafe { *__errno_location() };

    // fl must do whatever the kernel did — true privileged or not, and now
    // checked on the RETURN VALUE as well as errno.
    assert_eq!(i64::from(abi_rc), host_rc, "rc: fl={abi_rc} host={host_rc}");
    assert_eq!(abi_err, host_err, "errno: fl={abi_err} host={host_err}");
    // The -1/EPERM pair below is only correct without CAP_SYS_ADMIN.
    if !mount_api_unprivileged() {
        return;
    }
    assert_eq!(abi_rc, -1);
    assert_eq!(
        abi_err,
        libc::EPERM,
        "unexpected errno from fsopen(NULL, 0): {abi_err}"
    );
}

#[test]
fn fsopen_null_fsname_nonzero_flags_preserves_unprivileged_eperm_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::syscall(libc::SYS_fsopen, ptr::null::<libc::c_char>(), 1_u32) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { fsopen(ptr::null(), 1) };
    let abi_err = unsafe { *__errno_location() };

    // fl must do whatever the kernel did — true privileged or not, and now
    // checked on the RETURN VALUE as well as errno.
    assert_eq!(i64::from(abi_rc), host_rc, "rc: fl={abi_rc} host={host_rc}");
    assert_eq!(abi_err, host_err, "errno: fl={abi_err} host={host_err}");
    // The -1/EPERM pair below is only correct without CAP_SYS_ADMIN.
    if !mount_api_unprivileged() {
        return;
    }
    assert_eq!(abi_rc, -1);
    assert_eq!(
        abi_err,
        libc::EPERM,
        "unexpected errno from fsopen(NULL, 1): {abi_err}"
    );
}

#[test]
fn fsmount_invalid_fsfd_preserves_unprivileged_eperm_like_host() {
    for flags in [0_u32, 1_u32] {
        unsafe {
            *libc::__errno_location() = 0;
        }
        let host_rc = unsafe { libc::syscall(libc::SYS_fsmount, -1, flags, 0_u32) };
        let host_err = unsafe { *libc::__errno_location() };

        unsafe {
            *__errno_location() = 0;
        }
        let abi_rc = unsafe { fsmount(-1, flags, 0) };
        let abi_err = unsafe { *__errno_location() };

        assert_eq!(
            i64::from(abi_rc),
            host_rc,
            "fsmount(-1, {flags}, 0) rc: fl={abi_rc} host={host_rc}"
        );
        assert_eq!(
            abi_err, host_err,
            "fsmount(-1, {flags}, 0) errno: fl={abi_err} host={host_err}"
        );
        // `continue`, not `return`: this assertion sits inside a loop over
        // flag values, so an early return would silently skip the remaining
        // iterations rather than just the privilege-specific check.
        if !mount_api_unprivileged() {
            continue;
        }
        assert_eq!(abi_rc, -1);
        assert_eq!(
            abi_err,
            libc::EPERM,
            "unexpected errno from fsmount(-1, {flags}, 0): {abi_err}"
        );
    }
}

#[test]
fn fsmount_invalid_flags_preserves_unprivileged_eperm_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::syscall(libc::SYS_fsmount, -1, 2_u32, 0_u32) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { fsmount(-1, 2, 0) };
    let abi_err = unsafe { *__errno_location() };

    // fl must do whatever the kernel did — true privileged or not, and now
    // checked on the RETURN VALUE as well as errno.
    assert_eq!(i64::from(abi_rc), host_rc, "rc: fl={abi_rc} host={host_rc}");
    assert_eq!(abi_err, host_err, "errno: fl={abi_err} host={host_err}");
    // The -1/EPERM pair below is only correct without CAP_SYS_ADMIN.
    if !mount_api_unprivileged() {
        return;
    }
    assert_eq!(abi_rc, -1);
    assert_eq!(
        abi_err,
        libc::EPERM,
        "unexpected errno from fsmount(-1, 2, 0): {abi_err}"
    );
}

#[test]
fn fsmount_invalid_attr_flags_preserves_unprivileged_eperm_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe { libc::syscall(libc::SYS_fsmount, -1, 0_u32, 1_u32) };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { fsmount(-1, 0, 1) };
    let abi_err = unsafe { *__errno_location() };

    // fl must do whatever the kernel did — true privileged or not, and now
    // checked on the RETURN VALUE as well as errno.
    assert_eq!(i64::from(abi_rc), host_rc, "rc: fl={abi_rc} host={host_rc}");
    assert_eq!(abi_err, host_err, "errno: fl={abi_err} host={host_err}");
    // The -1/EPERM pair below is only correct without CAP_SYS_ADMIN.
    if !mount_api_unprivileged() {
        return;
    }
    assert_eq!(abi_rc, -1);
    assert_eq!(
        abi_err,
        libc::EPERM,
        "unexpected errno from fsmount(-1, 0, 1): {abi_err}"
    );
}

#[test]
fn move_mount_null_target_path_preserves_unprivileged_eperm_like_host() {
    let source_path = CString::new("/").expect("valid source path");

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            libc::AT_FDCWD,
            source_path.as_ptr(),
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            0_u32,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        move_mount(
            libc::AT_FDCWD,
            source_path.as_ptr(),
            libc::AT_FDCWD,
            ptr::null(),
            0,
        )
    };
    let abi_err = unsafe { *__errno_location() };

    // fl must do whatever the kernel did — true privileged or not, and now
    // checked on the RETURN VALUE as well as errno.
    assert_eq!(i64::from(abi_rc), host_rc, "rc: fl={abi_rc} host={host_rc}");
    assert_eq!(abi_err, host_err, "errno: fl={abi_err} host={host_err}");
    // The -1/EPERM pair below is only correct without CAP_SYS_ADMIN.
    if !mount_api_unprivileged() {
        return;
    }
    assert_eq!(abi_rc, -1);
    assert_eq!(
        abi_err,
        libc::EPERM,
        "unexpected errno from move_mount(AT_FDCWD, \"/\", AT_FDCWD, NULL, 0): {abi_err}"
    );
}

#[test]
fn move_mount_both_null_paths_preserves_unprivileged_eperm_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            0_u32,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { move_mount(libc::AT_FDCWD, ptr::null(), libc::AT_FDCWD, ptr::null(), 0) };
    let abi_err = unsafe { *__errno_location() };

    // fl must do whatever the kernel did — true privileged or not, and now
    // checked on the RETURN VALUE as well as errno.
    assert_eq!(i64::from(abi_rc), host_rc, "rc: fl={abi_rc} host={host_rc}");
    assert_eq!(abi_err, host_err, "errno: fl={abi_err} host={host_err}");
    // The -1/EPERM pair below is only correct without CAP_SYS_ADMIN.
    if !mount_api_unprivileged() {
        return;
    }
    assert_eq!(abi_rc, -1);
    assert_eq!(
        abi_err,
        libc::EPERM,
        "unexpected errno from move_mount(AT_FDCWD, NULL, AT_FDCWD, NULL, 0): {abi_err}"
    );
}

#[test]
fn move_mount_both_null_paths_with_nonzero_flags_preserves_unprivileged_eperm_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            1_u32,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { move_mount(libc::AT_FDCWD, ptr::null(), libc::AT_FDCWD, ptr::null(), 1) };
    let abi_err = unsafe { *__errno_location() };

    // fl must do whatever the kernel did — true privileged or not, and now
    // checked on the RETURN VALUE as well as errno.
    assert_eq!(i64::from(abi_rc), host_rc, "rc: fl={abi_rc} host={host_rc}");
    assert_eq!(abi_err, host_err, "errno: fl={abi_err} host={host_err}");
    // The -1/EPERM pair below is only correct without CAP_SYS_ADMIN.
    if !mount_api_unprivileged() {
        return;
    }
    assert_eq!(abi_rc, -1);
    assert_eq!(
        abi_err,
        libc::EPERM,
        "unexpected errno from move_mount(AT_FDCWD, NULL, AT_FDCWD, NULL, 1): {abi_err}"
    );
}

#[test]
fn move_mount_null_source_path_with_nonzero_flags_preserves_unprivileged_eperm_like_host() {
    let target_path = CString::new("/").expect("valid target path");

    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_move_mount,
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            libc::AT_FDCWD,
            target_path.as_ptr(),
            1_u32,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe {
        move_mount(
            libc::AT_FDCWD,
            ptr::null(),
            libc::AT_FDCWD,
            target_path.as_ptr(),
            1,
        )
    };
    let abi_err = unsafe { *__errno_location() };

    // fl must do whatever the kernel did — true privileged or not, and now
    // checked on the RETURN VALUE as well as errno.
    assert_eq!(i64::from(abi_rc), host_rc, "rc: fl={abi_rc} host={host_rc}");
    assert_eq!(abi_err, host_err, "errno: fl={abi_err} host={host_err}");
    // The -1/EPERM pair below is only correct without CAP_SYS_ADMIN.
    if !mount_api_unprivileged() {
        return;
    }
    assert_eq!(abi_rc, -1);
    assert_eq!(
        abi_err,
        libc::EPERM,
        "unexpected errno from move_mount(AT_FDCWD, NULL, AT_FDCWD, \"/\", 1): {abi_err}"
    );
}

#[test]
fn fspick_null_path_preserves_unprivileged_eperm_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_fspick,
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            0_u32,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { fspick(libc::AT_FDCWD, ptr::null(), 0) };
    let abi_err = unsafe { *__errno_location() };

    // fl must do whatever the kernel did — true privileged or not, and now
    // checked on the RETURN VALUE as well as errno.
    assert_eq!(i64::from(abi_rc), host_rc, "rc: fl={abi_rc} host={host_rc}");
    assert_eq!(abi_err, host_err, "errno: fl={abi_err} host={host_err}");
    // The -1/EPERM pair below is only correct without CAP_SYS_ADMIN.
    if !mount_api_unprivileged() {
        return;
    }
    assert_eq!(abi_rc, -1);
    assert_eq!(
        abi_err,
        libc::EPERM,
        "unexpected errno from fspick(AT_FDCWD, NULL, 0): {abi_err}"
    );
}

#[test]
fn fspick_null_path_nonzero_flags_preserves_unprivileged_eperm_like_host() {
    unsafe {
        *libc::__errno_location() = 0;
    }
    let host_rc = unsafe {
        libc::syscall(
            libc::SYS_fspick,
            libc::AT_FDCWD,
            ptr::null::<libc::c_char>(),
            1_u32,
        )
    };
    let host_err = unsafe { *libc::__errno_location() };

    unsafe {
        *__errno_location() = 0;
    }
    let abi_rc = unsafe { fspick(libc::AT_FDCWD, ptr::null(), 1) };
    let abi_err = unsafe { *__errno_location() };

    // fl must do whatever the kernel did — true privileged or not, and now
    // checked on the RETURN VALUE as well as errno.
    assert_eq!(i64::from(abi_rc), host_rc, "rc: fl={abi_rc} host={host_rc}");
    assert_eq!(abi_err, host_err, "errno: fl={abi_err} host={host_err}");
    // The -1/EPERM pair below is only correct without CAP_SYS_ADMIN.
    if !mount_api_unprivileged() {
        return;
    }
    assert_eq!(abi_rc, -1);
    assert_eq!(
        abi_err,
        libc::EPERM,
        "unexpected errno from fspick(AT_FDCWD, NULL, 1): {abi_err}"
    );
}

#[test]
fn open_tree_null_path_sets_efault_like_host() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { open_tree(libc::AT_FDCWD, ptr::null(), 0) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(
        err,
        libc::EFAULT,
        "unexpected errno from open_tree(null): {err}"
    );
}

#[test]
fn pidfd_open_current_pid_succeeds_without_touching_errno() {
    unsafe {
        *__errno_location() = libc::EAGAIN;
    }
    let pidfd = unsafe { pidfd_open(libc::getpid(), 0) };
    let err = unsafe { *__errno_location() };

    assert!(pidfd >= 0, "pidfd_open(getpid(), 0) should succeed");
    assert_eq!(
        err,
        libc::EAGAIN,
        "pidfd_open(getpid(), 0) should not touch errno"
    );

    unsafe {
        libc::close(pidfd);
    }
}

#[test]
fn pidfd_open_current_pid_invalid_flags_set_einval_like_host() {
    // bd-3srp: host glibc surfaces EINVAL for pidfd_open(getpid(), 1).
    // Assertion already exact — keeping as the host-parity regression
    // gate for flag validation.
    unsafe {
        *__errno_location() = libc::EAGAIN;
    }
    let pidfd = unsafe { pidfd_open(libc::getpid(), 1) };
    let err = unsafe { *__errno_location() };

    assert_eq!(pidfd, -1);
    assert_eq!(
        err,
        libc::EINVAL,
        "unexpected errno from pidfd_open(getpid(), 1): {err}"
    );
}

#[test]
fn pidfd_open_invalid_pid_sets_einval_like_host() {
    // bd-11sh: host glibc surfaces EINVAL for pidfd_open(-1, 0) —
    // negative pid fails validation before any process-lookup step.
    unsafe {
        *__errno_location() = libc::EAGAIN;
    }
    let pidfd = unsafe { pidfd_open(-1, 0) };
    let err = unsafe { *__errno_location() };

    assert_eq!(pidfd, -1);
    assert_eq!(
        err,
        libc::EINVAL,
        "unexpected errno from pidfd_open(-1, 0): {err}"
    );
}

#[test]
fn pidfd_open_invalid_pid_dominates_invalid_flags_with_einval_like_host() {
    // bd-k59i: host glibc keeps the invalid-pid EINVAL contract even
    // when flags are also invalid.
    unsafe {
        *__errno_location() = libc::EAGAIN;
    }
    let pidfd = unsafe { pidfd_open(-1, 1) };
    let err = unsafe { *__errno_location() };

    assert_eq!(pidfd, -1);
    assert_eq!(
        err,
        libc::EINVAL,
        "unexpected errno from pidfd_open(-1, 1): {err}"
    );
}

#[test]
fn pidfd_send_signal_invalid_pidfd_sets_ebadf_like_host() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { pidfd_send_signal(-1, 0, ptr::null(), 0) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(
        err,
        libc::EBADF,
        "unexpected errno from pidfd_send_signal(-1): {err}"
    );
}

#[test]
fn pidfd_send_signal_invalid_flags_do_not_override_bad_pidfd() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { pidfd_send_signal(-1, 0, ptr::null(), 1) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1);
    assert_eq!(
        err,
        libc::EBADF,
        "unexpected errno from pidfd_send_signal(-1, flags=1): {err}"
    );
}

/// bd-9i16b: POSIX null-signal (sig=0) on a valid pidfd must succeed
/// without touching errno. It's a permission/existence probe only —
/// no delivery happens. Mirrors the null-signal contract we pin for
/// raise(0) and kill(pid, 0).
#[test]
fn pidfd_send_signal_self_null_signal_succeeds_without_touching_errno() {
    let self_fd = unsafe { pidfd_open(libc::getpid(), 0) };
    if self_fd < 0 {
        // Kernels/containers without pidfd_open skip cleanly.
        return;
    }
    unsafe {
        *__errno_location() = libc::EAGAIN;
    }
    let rc = unsafe { pidfd_send_signal(self_fd, 0, ptr::null(), 0) };
    let err = unsafe { *__errno_location() };
    let close_rc = unsafe { libc::close(self_fd) };
    assert_eq!(close_rc, 0);

    assert_eq!(rc, 0, "pidfd_send_signal(self, 0) must succeed");
    assert_eq!(
        err,
        libc::EAGAIN,
        "pidfd_send_signal(self, 0) must not touch errno, got {err}"
    );
}

/// bd-dg2e8: out-of-range signals are rejected with EINVAL even on a
/// valid pidfd. Signal 65 is past SIGRTMAX (NSIG=65) on Linux.
#[test]
fn pidfd_send_signal_self_invalid_signal_is_einval() {
    let self_fd = unsafe { pidfd_open(libc::getpid(), 0) };
    if self_fd < 0 {
        return;
    }
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { pidfd_send_signal(self_fd, 65, ptr::null(), 0) };
    let err = unsafe { *__errno_location() };
    let close_rc = unsafe { libc::close(self_fd) };
    assert_eq!(close_rc, 0);

    assert_eq!(rc, -1, "pidfd_send_signal(self, 65) must fail");
    assert_eq!(
        err,
        libc::EINVAL,
        "pidfd_send_signal(self, 65) must set errno=EINVAL, got {err}"
    );
}

/// bd-rcw4p: pidfd_getfd with an invalid targetfd on an otherwise
/// valid self pidfd must surface EBADF. Targetfd=-1 is the canonical
/// "no such fd" trigger the kernel validates before the cross-process
/// duplication logic runs.
#[test]
fn pidfd_getfd_self_invalid_targetfd_is_ebadf() {
    let self_fd = unsafe { pidfd_open(libc::getpid(), 0) };
    if self_fd < 0 {
        return;
    }
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { pidfd_getfd(self_fd, -1, 0) };
    let err = unsafe { *__errno_location() };
    let close_rc = unsafe { libc::close(self_fd) };
    assert_eq!(close_rc, 0);

    assert_eq!(rc, -1, "pidfd_getfd(self, -1, 0) must fail");
    assert_eq!(
        err,
        libc::EBADF,
        "pidfd_getfd(self, -1, 0) must set errno=EBADF, got {err}"
    );
}

/// bd-sh2ms: pidfd_getfd reserves its flags word — any non-zero value
/// is rejected with EINVAL. Host glibc surfaces this even with a
/// valid self pidfd and valid targetfd.
#[test]
fn pidfd_getfd_self_invalid_flags_is_einval() {
    let self_fd = unsafe { pidfd_open(libc::getpid(), 0) };
    if self_fd < 0 {
        return;
    }
    unsafe {
        *__errno_location() = 0;
    }
    // Use targetfd=0 (stdin, always valid) so flag validation is the
    // error that surfaces.
    let rc = unsafe { pidfd_getfd(self_fd, 0, 1) };
    let err = unsafe { *__errno_location() };
    let close_rc = unsafe { libc::close(self_fd) };
    assert_eq!(close_rc, 0);

    assert_eq!(rc, -1, "pidfd_getfd(self, 0, 1) must fail");
    assert_eq!(
        err,
        libc::EINVAL,
        "pidfd_getfd(self, 0, 1) must set errno=EINVAL, got {err}"
    );
}

/// bd-5h4xq: pidfd_open against a pid that exists nowhere surfaces
/// ESRCH. Linux uses 999999999 (>= 1e9) which is far above
/// /proc/sys/kernel/pid_max on any sane system, so the kernel's
/// process-lookup step fails with no surviving target.
#[test]
fn pidfd_open_nonexistent_large_pid_is_esrch() {
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { pidfd_open(999_999_999, 0) };
    let err = unsafe { *__errno_location() };

    assert_eq!(rc, -1, "pidfd_open(999_999_999, 0) must fail");
    assert_eq!(
        err,
        libc::ESRCH,
        "pidfd_open(nonexistent pid) must set errno=ESRCH (host-parity), got {err}"
    );
}

/// bd-6vfgs: pidfd_send_signal(self, 0, NULL, flags=1) succeeds even
/// though the manpage reserves flags as "must be 0" — Linux's current
/// sig=0 fast-path short-circuits the flags validation. Pinning this
/// host-compatible tolerance so future impl tightening doesn't break
/// existing consumers.
#[test]
fn pidfd_send_signal_self_null_signal_ignores_nonzero_flags() {
    let self_fd = unsafe { pidfd_open(libc::getpid(), 0) };
    if self_fd < 0 {
        return;
    }
    unsafe {
        *__errno_location() = libc::EAGAIN;
    }
    let rc = unsafe { pidfd_send_signal(self_fd, 0, ptr::null(), 1) };
    let err = unsafe { *__errno_location() };
    let close_rc = unsafe { libc::close(self_fd) };
    assert_eq!(close_rc, 0);

    assert_eq!(
        rc, 0,
        "pidfd_send_signal(self, 0, NULL, flags=1) must succeed (null-signal bypasses flags validation)"
    );
    assert_eq!(
        err,
        libc::EAGAIN,
        "success path must not touch errno, got {err}"
    );
}

/// bd-ttwfr: pidfd_getfd with BOTH invalid targetfd (-1) AND invalid
/// flags (1) surfaces EINVAL, not EBADF — the kernel validates the
/// flags word before the targetfd lookup. Complements bd-rcw4p
/// (EBADF when only targetfd is bad) and bd-sh2ms (EINVAL when only
/// flags is bad) by pinning the precedence rule.
#[test]
fn pidfd_getfd_self_invalid_targetfd_and_flags_is_einval() {
    let self_fd = unsafe { pidfd_open(libc::getpid(), 0) };
    if self_fd < 0 {
        return;
    }
    unsafe {
        *__errno_location() = 0;
    }
    let rc = unsafe { pidfd_getfd(self_fd, -1, 1) };
    let err = unsafe { *__errno_location() };
    let close_rc = unsafe { libc::close(self_fd) };
    assert_eq!(close_rc, 0);

    assert_eq!(rc, -1, "pidfd_getfd(self, -1, 1) must fail");
    assert_eq!(
        err,
        libc::EINVAL,
        "pidfd_getfd(self, -1, 1) must set errno=EINVAL (flags validation wins over bad targetfd), got {err}"
    );
}

#[test]
fn sched_getcpu_success_does_not_set_errno() {
    unsafe {
        *__errno_location() = 0;
    }
    let cpu = unsafe { sched_getcpu() };
    let err = unsafe { *__errno_location() };

    assert!(cpu >= 0, "sched_getcpu should succeed on Linux");
    assert_eq!(err, 0, "sched_getcpu success should not touch errno");
}

#[test]
fn sched_cpualloc_large_set_roundtrips_and_frees() {
    const CPU_COUNT: libc::c_int = 4096;
    let set = unsafe { __sched_cpualloc(CPU_COUNT) };
    assert!(
        !set.is_null(),
        "__sched_cpualloc should allocate large cpusets"
    );

    let size = (CPU_COUNT as usize).div_ceil(8).max(128);
    let bytes = unsafe { std::slice::from_raw_parts_mut(set.cast::<u8>(), size) };
    bytes[0] = 0b0000_0011;
    bytes[size - 1] = 0b1000_0000;

    let count = unsafe { __sched_cpucount(size, set.cast()) };
    assert_eq!(count, 3, "__sched_cpucount should count all set bits");

    unsafe { __sched_cpufree(set) };
}

// ---------------------------------------------------------------------------
// freezero / recallocarray (OpenBSD secret-zeroing allocators)
// ---------------------------------------------------------------------------

#[test]
fn freezero_null_is_no_op() {
    // Must not segfault; matches free(NULL) semantics.
    unsafe { freezero(ptr::null_mut(), 0) };
    unsafe { freezero(ptr::null_mut(), 1024) };
}

#[test]
fn freezero_zeros_then_frees() {
    // Allocate, fill with a marker, freezero, then re-allocate and
    // observe whatever the allocator hands back. We can't reliably
    // check that the freed slot still reads zero (a different alloc
    // may take its place), but we can at least check that the call
    // completes without leaking or aborting.
    let buf = unsafe { reallocarray(ptr::null_mut(), 64, 1) } as *mut u8;
    assert!(!buf.is_null());
    unsafe {
        for i in 0..64 {
            *buf.add(i) = 0xab;
        }
    }
    unsafe { freezero(buf.cast(), 64) };
}

#[test]
fn freezero_clamps_oversized_size_for_tracked_allocation() {
    let buf = unsafe { reallocarray(ptr::null_mut(), 16, 1) } as *mut u8;
    assert!(!buf.is_null());
    unsafe {
        for i in 0..16 {
            *buf.add(i) = 0x7a;
        }
    }
    // A bad caller-provided size must not let the zeroing step write
    // past the tracked allocation before freeing it.
    unsafe { freezero(buf.cast(), usize::MAX) };
}

#[test]
fn recallocarray_null_zero_oldnmemb_acts_like_calloc() {
    // null + oldnmemb=0 → fresh zero-initialized allocation.
    let p = unsafe { recallocarray(ptr::null_mut(), 0, 16, 4) } as *mut u8;
    assert!(!p.is_null());
    unsafe {
        for i in 0..64 {
            assert_eq!(*p.add(i), 0, "fresh recallocarray slot must be zero");
        }
        frankenlibc_abi::malloc_abi::free(p.cast());
    }
}

#[test]
fn recallocarray_null_with_nonzero_oldnmemb_returns_einval() {
    unsafe { *__errno_location() = 0 };
    let out = unsafe { recallocarray(ptr::null_mut(), 4, 16, 4) };
    assert!(out.is_null());
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn recallocarray_overflow_sets_enomem() {
    unsafe { *__errno_location() = 0 };
    let out = unsafe { recallocarray(ptr::null_mut(), 0, usize::MAX, 2) };
    assert!(out.is_null());
    assert_eq!(unsafe { *__errno_location() }, libc::ENOMEM);
}

#[test]
fn recallocarray_grow_zeros_new_tail() {
    // Allocate 16 bytes via recallocarray, fill them with marker bytes,
    // then grow to 64 bytes and verify the freshly added [16, 64) range
    // reads as zero (the old prefix can be anything from the allocator).
    let p = unsafe { recallocarray(ptr::null_mut(), 0, 16, 1) } as *mut u8;
    assert!(!p.is_null());
    unsafe {
        for i in 0..16 {
            *p.add(i) = 0xcd;
        }
    }
    let grown = unsafe { recallocarray(p.cast(), 16, 64, 1) } as *mut u8;
    assert!(!grown.is_null());
    unsafe {
        // Old prefix is preserved per realloc semantics.
        for i in 0..16 {
            assert_eq!(*grown.add(i), 0xcd, "grow must preserve old prefix");
        }
        // Newly-acquired tail must be zeroed.
        for i in 16..64 {
            assert_eq!(*grown.add(i), 0, "grow must zero new tail at offset {i}");
        }
        frankenlibc_abi::malloc_abi::free(grown.cast());
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn recallocarray_oversized_old_size_uses_tracked_allocation_bound() {
    let p = unsafe { recallocarray(ptr::null_mut(), 0, 16, 1) } as *mut u8;
    assert!(!p.is_null());
    unsafe {
        for i in 0..16 {
            *p.add(i) = 0x5c;
        }
    }

    // oldnmemb is intentionally larger than the live tracked block.
    // The implementation should preserve the real prefix and zero the
    // newly grown tail from the actual allocation size, not from the
    // untrusted caller-provided old size.
    let grown = unsafe { recallocarray(p.cast(), 64, 32, 1) } as *mut u8;
    assert!(!grown.is_null());
    unsafe {
        for i in 0..16 {
            assert_eq!(
                *grown.add(i),
                0x5c,
                "oversized old size must preserve real prefix"
            );
        }
        for i in 16..32 {
            assert_eq!(
                *grown.add(i),
                0,
                "oversized old size must zero new tail at offset {i}"
            );
        }
        frankenlibc_abi::malloc_abi::free(grown.cast());
    }
}

#[test]
fn recallocarray_zero_size_frees_and_returns_null() {
    // nmemb*size == 0 → free(ptr) with secret-zeroing, return NULL.
    let p = unsafe { recallocarray(ptr::null_mut(), 0, 32, 1) } as *mut u8;
    assert!(!p.is_null());
    unsafe {
        for i in 0..32 {
            *p.add(i) = 0xee;
        }
    }
    let out = unsafe { recallocarray(p.cast(), 32, 0, 1) };
    assert!(out.is_null(), "zero-size recallocarray must return NULL");
}

#[test]
fn recallocarray_shrink_succeeds() {
    let p = unsafe { recallocarray(ptr::null_mut(), 0, 64, 1) } as *mut u8;
    assert!(!p.is_null());
    unsafe {
        for i in 0..64 {
            *p.add(i) = 0xaa;
        }
    }
    let shrunk = unsafe { recallocarray(p.cast(), 64, 16, 1) } as *mut u8;
    assert!(!shrunk.is_null());
    unsafe {
        // Surviving prefix retains its contents.
        for i in 0..16 {
            assert_eq!(*shrunk.add(i), 0xaa, "shrink must preserve prefix");
        }
        frankenlibc_abi::malloc_abi::free(shrunk.cast());
    }
}

#[test]
fn recallocarray_old_overflow_returns_einval() {
    // Fresh allocation we can pass back so the (oldnmemb, size) overflow
    // branch is reachable without violating the realloc contract.
    let p = unsafe { recallocarray(ptr::null_mut(), 0, 8, 1) } as *mut u8;
    assert!(!p.is_null());
    unsafe { *__errno_location() = 0 };
    let out = unsafe { recallocarray(p.cast(), usize::MAX, 8, 2) };
    assert!(out.is_null());
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
    // Caller is responsible for freeing — the failed call is required to
    // leave the original allocation intact (matches reallocarray).
    unsafe { frankenlibc_abi::malloc_abi::free(p.cast()) };
}

// ---------------------------------------------------------------------------
// getbsize (BSD libutil block-size header)
// ---------------------------------------------------------------------------
//
// getbsize returns a process-static header buffer. Calls must return a
// stable pointer, but the bytes may be updated by later calls after a
// BLOCKSIZE change.
//
// Round-trip parsing of `BLOCKSIZE` values is covered exhaustively by the
// core stdlib::getbsize unit tests; this integration test only verifies
// the abi-level contract: NULL-pointer guard, output byte string,
// caller-pointer outputs, and pointer stability.

#[test]
fn getbsize_default_returns_512_blocks_header() {
    let _guard = getbsize_env_lock();
    unsafe {
        let name = std::ffi::CString::new("BLOCKSIZE").unwrap();
        unsetenv(name.as_ptr());
    }

    let mut header_len: libc::c_int = -1;
    let mut blocksize: libc::c_long = -1;
    let p = unsafe { getbsize(&mut header_len, &mut blocksize) };
    assert!(!p.is_null(), "getbsize must never return NULL");

    let cstr = unsafe { std::ffi::CStr::from_ptr(p) };
    let bytes = cstr.to_bytes();
    assert_eq!(bytes, b"512-blocks", "default header bytes mismatch");
    assert_eq!(header_len, bytes.len() as libc::c_int);
    assert_eq!(blocksize, 512);

    // Pointer stability: a second call returns the same pointer (the
    // OnceLock-backed storage is alive for the program lifetime).
    let mut hl2: libc::c_int = 0;
    let mut bs2: libc::c_long = 0;
    let p2 = unsafe { getbsize(&mut hl2, &mut bs2) };
    assert_eq!(p2, p, "getbsize pointer must remain stable across calls");
    assert_eq!(hl2, header_len);
    assert_eq!(bs2, blocksize);
}

#[test]
fn getbsize_null_outputs_are_no_op() {
    let _guard = getbsize_env_lock();
    // NULL output pointers must not segfault.
    let p = unsafe { getbsize(std::ptr::null_mut(), std::ptr::null_mut()) };
    assert!(!p.is_null());
}

#[test]
fn getbsize_returns_nul_terminated_string() {
    let _guard = getbsize_env_lock();
    let p = unsafe { getbsize(std::ptr::null_mut(), std::ptr::null_mut()) };
    assert!(!p.is_null());
    let cstr = unsafe { std::ffi::CStr::from_ptr(p) };
    let _ = cstr.to_bytes(); // panics if not NUL-terminated within reasonable bound
}

#[test]
fn getbsize_preserves_bare_vs_suffixed_header_spelling() {
    let _guard = getbsize_env_lock();
    let name = std::ffi::CString::new("BLOCKSIZE").unwrap();
    let bare = std::ffi::CString::new("1024").unwrap();
    let kilo = std::ffi::CString::new("1K").unwrap();
    let implicit_kilo = std::ffi::CString::new("K").unwrap();
    let negative_zero_kilo = std::ffi::CString::new("-0K").unwrap();

    unsafe {
        assert_eq!(setenv(name.as_ptr(), bare.as_ptr(), 1), 0);
    }
    let mut bare_len: libc::c_int = -1;
    let mut bare_blocksize: libc::c_long = -1;
    let bare_ptr = unsafe { getbsize(&mut bare_len, &mut bare_blocksize) };
    assert!(!bare_ptr.is_null());
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(bare_ptr) }.to_bytes(),
        b"1024-blocks"
    );
    assert_eq!(bare_len, 11);
    assert_eq!(bare_blocksize, 1024);

    unsafe {
        assert_eq!(setenv(name.as_ptr(), kilo.as_ptr(), 1), 0);
    }
    let mut kilo_len: libc::c_int = -1;
    let mut kilo_blocksize: libc::c_long = -1;
    let kilo_ptr = unsafe { getbsize(&mut kilo_len, &mut kilo_blocksize) };
    assert_eq!(
        kilo_ptr, bare_ptr,
        "BSD getbsize uses static header storage"
    );
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(kilo_ptr) }.to_bytes(),
        b"1K-blocks"
    );
    assert_eq!(kilo_len, 9);
    assert_eq!(kilo_blocksize, 1024);

    unsafe {
        assert_eq!(setenv(name.as_ptr(), implicit_kilo.as_ptr(), 1), 0);
    }
    let mut implicit_len: libc::c_int = -1;
    let mut implicit_blocksize: libc::c_long = -1;
    let implicit_ptr = unsafe { getbsize(&mut implicit_len, &mut implicit_blocksize) };
    assert_eq!(implicit_ptr, bare_ptr);
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(implicit_ptr) }.to_bytes(),
        b"1K-blocks"
    );
    assert_eq!(implicit_len, 9);
    assert_eq!(implicit_blocksize, 1024);

    unsafe {
        assert_eq!(setenv(name.as_ptr(), negative_zero_kilo.as_ptr(), 1), 0);
    }
    let mut negative_zero_len: libc::c_int = -1;
    let mut negative_zero_blocksize: libc::c_long = -1;
    let negative_zero_ptr =
        unsafe { getbsize(&mut negative_zero_len, &mut negative_zero_blocksize) };
    assert_eq!(negative_zero_ptr, bare_ptr);
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(negative_zero_ptr) }.to_bytes(),
        b"1K-blocks"
    );
    assert_eq!(negative_zero_len, 9);
    assert_eq!(negative_zero_blocksize, 1024);

    unsafe {
        unsetenv(name.as_ptr());
    }
}

#[test]
fn getbsize_clamps_out_of_range_values() {
    let _guard = getbsize_env_lock();
    let name = std::ffi::CString::new("BLOCKSIZE").unwrap();
    let tiny = std::ffi::CString::new("100").unwrap();
    let huge = std::ffi::CString::new("2G").unwrap();

    unsafe {
        assert_eq!(setenv(name.as_ptr(), tiny.as_ptr(), 1), 0);
    }
    let mut tiny_len: libc::c_int = -1;
    let mut tiny_blocksize: libc::c_long = -1;
    let tiny_ptr = unsafe { getbsize(&mut tiny_len, &mut tiny_blocksize) };
    assert!(!tiny_ptr.is_null());
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(tiny_ptr) }.to_bytes(),
        b"512-blocks"
    );
    assert_eq!(tiny_len, 10);
    assert_eq!(tiny_blocksize, 512);

    unsafe {
        assert_eq!(setenv(name.as_ptr(), huge.as_ptr(), 1), 0);
    }
    let mut huge_len: libc::c_int = -1;
    let mut huge_blocksize: libc::c_long = -1;
    let huge_ptr = unsafe { getbsize(&mut huge_len, &mut huge_blocksize) };
    assert_eq!(huge_ptr, tiny_ptr);
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(huge_ptr) }.to_bytes(),
        b"1G-blocks"
    );
    assert_eq!(huge_len, 9);
    assert_eq!(huge_blocksize, 1 << 30);

    unsafe {
        unsetenv(name.as_ptr());
    }
}

#[test]
fn getbsize_uses_default_for_tracked_unterminated_blocksize_value() {
    let _guard = getbsize_env_lock();
    let assignment = b"BLOCKSIZE=1024\0";

    unsafe {
        let raw = frankenlibc_abi::malloc_abi::malloc(assignment.len()).cast::<u8>();
        assert!(!raw.is_null());
        std::ptr::copy_nonoverlapping(assignment.as_ptr(), raw, assignment.len());
        assert_eq!(putenv(raw.cast()), 0);

        *raw.add(assignment.len() - 1) = b'X';
        let mut header_len = 0;
        let mut blocksize = 0;
        let ptr = getbsize(&mut header_len, &mut blocksize);
        assert!(!ptr.is_null());
        assert_eq!(header_len, 10);
        assert_eq!(blocksize, 512);

        *raw.add(assignment.len() - 1) = 0;
        assert_eq!(unsetenv(c"BLOCKSIZE".as_ptr()), 0);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

fn getbsize_env_lock() -> std::sync::MutexGuard<'static, ()> {
    stdlib_env_lock()
}

// ---------------------------------------------------------------------------
// strtonum (OpenBSD bounded decimal parser)
// ---------------------------------------------------------------------------

#[test]
fn strtonum_parses_simple_value() {
    let s = c"42";
    let mut errstr: *const c_char = ptr::null();
    let v = unsafe { strtonum(s.as_ptr(), 0, 100, &mut errstr) };
    assert_eq!(v, 42);
    assert!(errstr.is_null(), "errstr must be NULL on success");
}

#[test]
fn strtonum_negative_in_range() {
    let s = c"-5";
    let mut errstr: *const c_char = ptr::null();
    let v = unsafe { strtonum(s.as_ptr(), -10, 10, &mut errstr) };
    assert_eq!(v, -5);
    assert!(errstr.is_null());
}

#[test]
fn strtonum_too_small_sets_canonical_message() {
    let s = c"5";
    let mut errstr: *const c_char = ptr::null();
    let v = unsafe { strtonum(s.as_ptr(), 10, 20, &mut errstr) };
    assert_eq!(v, 0);
    assert!(!errstr.is_null());
    let msg = unsafe { std::ffi::CStr::from_ptr(errstr).to_bytes() };
    assert_eq!(msg, b"too small");
}

#[test]
fn strtonum_too_large_sets_canonical_message() {
    let s = c"50";
    let mut errstr: *const c_char = ptr::null();
    let v = unsafe { strtonum(s.as_ptr(), 0, 10, &mut errstr) };
    assert_eq!(v, 0);
    assert!(!errstr.is_null());
    let msg = unsafe { std::ffi::CStr::from_ptr(errstr).to_bytes() };
    assert_eq!(msg, b"too large");
}

#[test]
fn strtonum_invalid_input_sets_canonical_message() {
    let s = c"not-a-number";
    let mut errstr: *const c_char = ptr::null();
    let v = unsafe { strtonum(s.as_ptr(), 0, 100, &mut errstr) };
    assert_eq!(v, 0);
    assert!(!errstr.is_null());
    let msg = unsafe { std::ffi::CStr::from_ptr(errstr).to_bytes() };
    assert_eq!(msg, b"invalid");
}

#[test]
fn strtonum_trailing_garbage_is_invalid() {
    let s = c"42x";
    let mut errstr: *const c_char = ptr::null();
    let v = unsafe { strtonum(s.as_ptr(), 0, 100, &mut errstr) };
    assert_eq!(v, 0);
    assert!(!errstr.is_null());
    let msg = unsafe { std::ffi::CStr::from_ptr(errstr).to_bytes() };
    assert_eq!(msg, b"invalid");
}

#[test]
fn strtonum_invalid_range_uses_invalid_message() {
    // OpenBSD: when minval > maxval, errstr is "invalid".
    let s = c"42";
    let mut errstr: *const c_char = ptr::null();
    let v = unsafe { strtonum(s.as_ptr(), 100, 10, &mut errstr) };
    assert_eq!(v, 0);
    assert!(!errstr.is_null());
    let msg = unsafe { std::ffi::CStr::from_ptr(errstr).to_bytes() };
    assert_eq!(msg, b"invalid");
}

#[test]
fn strtonum_null_errstr_is_safe() {
    // OpenBSD: passing NULL errstr is a documented use case (caller
    // doesn't care about the error category).
    let s = c"42";
    let v = unsafe { strtonum(s.as_ptr(), 0, 100, ptr::null_mut()) };
    assert_eq!(v, 42);

    let bad = c"abc";
    let v2 = unsafe { strtonum(bad.as_ptr(), 0, 100, ptr::null_mut()) };
    assert_eq!(v2, 0);
}

#[test]
fn strtonum_null_nptr_returns_zero_with_invalid() {
    let mut errstr: *const c_char = ptr::null();
    let v = unsafe { strtonum(ptr::null(), 0, 100, &mut errstr) };
    assert_eq!(v, 0);
    assert!(!errstr.is_null());
    let msg = unsafe { std::ffi::CStr::from_ptr(errstr).to_bytes() };
    assert_eq!(msg, b"invalid");
}

// --- strtonum errno contract (bd-7pas8q) ------------------------------------
//
// The arms above pin the errstr channel only. OpenBSD strtonum also reports
// through errno -- EINVAL for invalid input or an inverted min/max, ERANGE for
// out-of-range -- and errno is the ONLY channel a caller has when it passes a
// NULL errstr, which OpenBSD documents as a supported use. errno is
// thread-local, so these run safely under the harness's parallel threads.

/// Run `f` with errno cleared and return `(value, errno)`.
fn strtonum_with_errno(f: impl FnOnce() -> std::ffi::c_longlong) -> (std::ffi::c_longlong, c_int) {
    // SAFETY: __errno_location points to thread-local errno.
    unsafe { *__errno_location() = 0 };
    let v = f();
    (v, unsafe { *__errno_location() })
}

#[test]
fn strtonum_invalid_input_sets_einval() {
    let s = c"not-a-number";
    let mut errstr: *const c_char = ptr::null();
    let (v, err) = strtonum_with_errno(|| unsafe { strtonum(s.as_ptr(), 0, 100, &mut errstr) });
    assert_eq!(v, 0);
    assert_eq!(err, libc::EINVAL, "invalid input must set errno=EINVAL");
}

#[test]
fn strtonum_null_nptr_sets_einval() {
    let mut errstr: *const c_char = ptr::null();
    let (v, err) = strtonum_with_errno(|| unsafe { strtonum(ptr::null(), 0, 100, &mut errstr) });
    assert_eq!(v, 0);
    assert_eq!(err, libc::EINVAL, "NULL nptr must set errno=EINVAL");
}

#[test]
fn strtonum_out_of_range_sets_erange() {
    let small = c"5";
    let mut errstr: *const c_char = ptr::null();
    let (v, err) = strtonum_with_errno(|| unsafe { strtonum(small.as_ptr(), 10, 20, &mut errstr) });
    assert_eq!(v, 0);
    assert_eq!(err, libc::ERANGE, "too small must set errno=ERANGE");

    let large = c"50";
    let (v, err) = strtonum_with_errno(|| unsafe { strtonum(large.as_ptr(), 0, 10, &mut errstr) });
    assert_eq!(v, 0);
    assert_eq!(err, libc::ERANGE, "too large must set errno=ERANGE");
}

#[test]
fn strtonum_inverted_range_sets_einval() {
    // minval > maxval is a caller bug, not a range violation: OpenBSD reports
    // it as "invalid"/EINVAL rather than ERANGE, even for a parseable number.
    let s = c"42";
    let mut errstr: *const c_char = ptr::null();
    let (v, err) = strtonum_with_errno(|| unsafe { strtonum(s.as_ptr(), 100, 10, &mut errstr) });
    assert_eq!(v, 0);
    assert_eq!(err, libc::EINVAL, "minval > maxval must set errno=EINVAL");
}

#[test]
fn strtonum_sets_errno_even_with_null_errstr() {
    // The case that motivated the bead: with errstr NULL there is no other
    // failure channel, so an implementation that only wrote errstr left the
    // caller unable to detect failure at all.
    let s = c"not-a-number";
    let (v, err) = strtonum_with_errno(|| unsafe { strtonum(s.as_ptr(), 0, 100, ptr::null_mut()) });
    assert_eq!(v, 0);
    assert_eq!(
        err,
        libc::EINVAL,
        "failure with a NULL errstr must still be visible through errno"
    );
}

#[test]
fn strtonum_success_preserves_caller_errno() {
    // OpenBSD saves errno on entry and restores it on success, so a successful
    // parse is errno-transparent: it must not leak ERANGE (or anything else)
    // from its own internal conversion into the caller's errno.
    let sentinel = libc::ENOTTY;
    let s = c"42";
    let mut errstr: *const c_char = ptr::null();
    // SAFETY: __errno_location points to thread-local errno.
    unsafe { *__errno_location() = sentinel };
    let v = unsafe { strtonum(s.as_ptr(), 0, 100, &mut errstr) };
    let err = unsafe { *__errno_location() };
    assert_eq!(v, 42);
    assert!(errstr.is_null());
    assert_eq!(
        err, sentinel,
        "a successful strtonum must leave the caller's errno untouched"
    );
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn strtonum_rejects_tracked_unterminated_input() {
    unsafe {
        let raw = malloc_unterminated(b"42");
        let mut errstr: *const c_char = ptr::null();

        let v = strtonum(raw, 0, 100, &mut errstr);

        frankenlibc_abi::malloc_abi::free(raw.cast());
        assert_eq!(v, 0);
        assert!(!errstr.is_null());
        let msg = std::ffi::CStr::from_ptr(errstr).to_bytes();
        assert_eq!(msg, b"invalid");
    }
}

#[test]
fn strtonum_full_i64_range() {
    let s = c"9223372036854775807";
    let mut errstr: *const c_char = ptr::null();
    let v = unsafe { strtonum(s.as_ptr(), i64::MIN, i64::MAX, &mut errstr) };
    assert_eq!(v, i64::MAX);
    assert!(errstr.is_null());
}

#[test]
fn strtonum_overflow_returns_too_large() {
    let s = c"99999999999999999999";
    let mut errstr: *const c_char = ptr::null();
    let v = unsafe { strtonum(s.as_ptr(), i64::MIN, i64::MAX, &mut errstr) };
    assert_eq!(v, 0);
    let msg = unsafe { std::ffi::CStr::from_ptr(errstr).to_bytes() };
    assert_eq!(msg, b"too large");
}

#[test]
fn strtonum_leading_whitespace_then_value() {
    let s = c"   42";
    let mut errstr: *const c_char = ptr::null();
    let v = unsafe { strtonum(s.as_ptr(), 0, 100, &mut errstr) };
    assert_eq!(v, 42);
    assert!(errstr.is_null());
}

// ---------------------------------------------------------------------------
// reallocf (BSD: realloc + free-on-failure)
// ---------------------------------------------------------------------------

#[test]
fn reallocf_null_acts_like_malloc() {
    // reallocf(NULL, n) == malloc(n).
    let p = unsafe { reallocf(ptr::null_mut(), 32) };
    assert!(!p.is_null());
    unsafe { frankenlibc_abi::malloc_abi::free(p) };
}

#[test]
fn reallocf_grow_preserves_prefix() {
    let p = unsafe { reallocf(ptr::null_mut(), 16) } as *mut u8;
    assert!(!p.is_null());
    unsafe {
        for i in 0..16u8 {
            *p.add(i as usize) = i;
        }
    }
    let grown = unsafe { reallocf(p.cast(), 64) } as *mut u8;
    assert!(!grown.is_null());
    unsafe {
        for i in 0..16u8 {
            assert_eq!(*grown.add(i as usize), i, "grow must preserve prefix");
        }
        frankenlibc_abi::malloc_abi::free(grown.cast());
    }
}

#[test]
fn reallocf_zero_size_returns_null_and_does_not_double_free() {
    // glibc's realloc(p, 0) frees p and returns NULL. reallocf must
    // not call free(p) again — the size==0 guard prevents the
    // double-free.
    let p = unsafe { reallocf(ptr::null_mut(), 16) };
    assert!(!p.is_null());
    let out = unsafe { reallocf(p, 0) };
    assert!(out.is_null());
    // If we got here without aborting from a double-free, the
    // guard is doing its job.
}

#[test]
fn reallocf_returns_realloc_pointer_on_success() {
    let p = unsafe { reallocf(ptr::null_mut(), 8) };
    assert!(!p.is_null());
    let q = unsafe { reallocf(p, 64) };
    assert!(!q.is_null());
    unsafe { frankenlibc_abi::malloc_abi::free(q) };
}

// ---------------------------------------------------------------------------
// arc4random_addrandom / arc4random_stir (deprecated no-op stubs)
// ---------------------------------------------------------------------------

#[test]
fn arc4random_addrandom_is_no_op() {
    // No state to inspect; we're just verifying the symbol is callable
    // and doesn't crash on NULL or arbitrary input.
    unsafe { arc4random_addrandom(std::ptr::null_mut(), 0) };
    let mut buf = [0u8; 32];
    unsafe { arc4random_addrandom(buf.as_mut_ptr(), buf.len() as i32) };
}

#[test]
fn arc4random_stir_is_no_op() {
    unsafe { arc4random_stir() };
    // Multiple calls don't accumulate state.
    unsafe { arc4random_stir() };
}

// ---------------------------------------------------------------------------
// dehumanize_number (NetBSD libutil human-readable size parser)
// ---------------------------------------------------------------------------

#[test]
fn dehumanize_plain_decimal() {
    let s = c"42";
    let mut size: i64 = 0;
    let rc = unsafe { dehumanize_number(s.as_ptr(), &mut size) };
    assert_eq!(rc, 0);
    assert_eq!(size, 42);
}

#[test]
fn dehumanize_kilobyte_suffix() {
    let s = c"4K";
    let mut size: i64 = 0;
    let rc = unsafe { dehumanize_number(s.as_ptr(), &mut size) };
    assert_eq!(rc, 0);
    assert_eq!(size, 4096);
}

#[test]
fn dehumanize_negative_with_suffix() {
    let s = c"-1m";
    let mut size: i64 = 0;
    let rc = unsafe { dehumanize_number(s.as_ptr(), &mut size) };
    assert_eq!(rc, 0);
    assert_eq!(size, -(1024 * 1024));
}

#[test]
fn dehumanize_invalid_suffix_sets_einval() {
    let s = c"42z";
    let mut size: i64 = 0;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { dehumanize_number(s.as_ptr(), &mut size) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn dehumanize_overflow_sets_erange() {
    let s = c"99999999999999999999";
    let mut size: i64 = 0;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { dehumanize_number(s.as_ptr(), &mut size) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::ERANGE);
}

#[test]
fn dehumanize_null_str_sets_einval() {
    let mut size: i64 = 0;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { dehumanize_number(ptr::null(), &mut size) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn dehumanize_null_size_pointer_sets_einval() {
    let s = c"42";
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { dehumanize_number(s.as_ptr(), ptr::null_mut()) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn dehumanize_rejects_tracked_unterminated_input() {
    unsafe {
        let raw = malloc_unterminated(b"42K");
        let mut size: i64 = -1;
        *__errno_location() = 0;

        let rc = dehumanize_number(raw, &mut size);

        frankenlibc_abi::malloc_abi::free(raw.cast());
        assert_eq!(rc, -1);
        assert_eq!(*__errno_location(), libc::EINVAL);
    }
}

#[test]
fn dehumanize_empty_string_sets_einval() {
    let s = c"";
    let mut size: i64 = 0;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { dehumanize_number(s.as_ptr(), &mut size) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn dehumanize_all_size_suffixes() {
    // Spot-check each documented suffix.
    let cases: &[(&core::ffi::CStr, i64)] = &[
        (c"1b", 1),
        (c"1B", 1),
        (c"1k", 1024),
        (c"1K", 1024),
        (c"2m", 2 * 1024 * 1024),
        (c"2M", 2 * 1024 * 1024),
        (c"1g", 1024 * 1024 * 1024),
        (c"1G", 1024 * 1024 * 1024),
        (c"1t", 1024i64.pow(4)),
        (c"1T", 1024i64.pow(4)),
        (c"1p", 1024i64.pow(5)),
        (c"1P", 1024i64.pow(5)),
        (c"1e", 1024i64.pow(6)),
        (c"1E", 1024i64.pow(6)),
    ];
    for (s, expected) in cases {
        let mut size: i64 = 0;
        let rc = unsafe { dehumanize_number(s.as_ptr(), &mut size) };
        assert_eq!(rc, 0, "input {s:?} should parse");
        assert_eq!(size, *expected, "input {s:?} value mismatch");
    }
}

#[test]
fn dehumanize_leading_whitespace() {
    let s = c"  42K";
    let mut size: i64 = 0;
    let rc = unsafe { dehumanize_number(s.as_ptr(), &mut size) };
    assert_eq!(rc, 0);
    assert_eq!(size, 42 * 1024);
}

// ---------------------------------------------------------------------------
// expand_number (FreeBSD libutil decimal-fraction size parser)
// ---------------------------------------------------------------------------

#[test]
fn expand_plain_decimal() {
    let s = c"42";
    let mut num: u64 = 0;
    let rc = unsafe { expand_number(s.as_ptr(), &mut num) };
    assert_eq!(rc, 0);
    assert_eq!(num, 42);
}

#[test]
fn expand_kilobyte_suffix() {
    let s = c"4K";
    let mut num: u64 = 0;
    let rc = unsafe { expand_number(s.as_ptr(), &mut num) };
    assert_eq!(rc, 0);
    assert_eq!(num, 4096);
}

#[test]
fn expand_decimal_fraction() {
    let s = c"1.5K";
    let mut num: u64 = 0;
    let rc = unsafe { expand_number(s.as_ptr(), &mut num) };
    assert_eq!(rc, 0);
    assert_eq!(num, 1536);
}

#[test]
fn expand_negative_is_einval() {
    let s = c"-1k";
    let mut num: u64 = 0;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { expand_number(s.as_ptr(), &mut num) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn expand_b_suffix_is_einval() {
    // FreeBSD expand_number does NOT recognize b/B (unlike NetBSD).
    let s = c"4B";
    let mut num: u64 = 0;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { expand_number(s.as_ptr(), &mut num) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn expand_fraction_without_suffix_is_einval() {
    let s = c"1.5";
    let mut num: u64 = 0;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { expand_number(s.as_ptr(), &mut num) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn expand_overflow_sets_erange() {
    let s = c"16E"; // 16 * 1024^6 overflows u64::MAX
    let mut num: u64 = 0;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { expand_number(s.as_ptr(), &mut num) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::ERANGE);
}

#[test]
fn expand_null_buf_is_einval() {
    let mut num: u64 = 0;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { expand_number(ptr::null(), &mut num) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn expand_null_num_pointer_is_einval() {
    let s = c"42";
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { expand_number(s.as_ptr(), ptr::null_mut()) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn expand_rejects_tracked_unterminated_input() {
    unsafe {
        let raw = malloc_unterminated(b"42K");
        let mut num: u64 = 0;
        *__errno_location() = 0;

        let rc = expand_number(raw, &mut num);

        frankenlibc_abi::malloc_abi::free(raw.cast());
        assert_eq!(rc, -1);
        assert_eq!(*__errno_location(), libc::EINVAL);
    }
}

#[test]
fn expand_all_size_suffixes() {
    let cases: &[(&core::ffi::CStr, u64)] = &[
        (c"1k", 1024),
        (c"1K", 1024),
        (c"2m", 2 * 1024 * 1024),
        (c"2M", 2 * 1024 * 1024),
        (c"1g", 1024 * 1024 * 1024),
        (c"1G", 1024 * 1024 * 1024),
        (c"1t", 1024u64.pow(4)),
        (c"1T", 1024u64.pow(4)),
        (c"1p", 1024u64.pow(5)),
        (c"1P", 1024u64.pow(5)),
        (c"1e", 1024u64.pow(6)),
        (c"1E", 1024u64.pow(6)),
    ];
    for (s, expected) in cases {
        let mut num: u64 = 0;
        let rc = unsafe { expand_number(s.as_ptr(), &mut num) };
        assert_eq!(rc, 0, "input {s:?} should parse");
        assert_eq!(num, *expected, "input {s:?} value mismatch");
    }
}

// ---------------------------------------------------------------------------
// humanize_number (NetBSD/FreeBSD libutil byte-count formatter)
// ---------------------------------------------------------------------------

const HN_DECIMAL: c_int = 0x01;
const HN_NOSPACE: c_int = 0x02;
const HN_B: c_int = 0x04;
const HN_DIVISOR_1000: c_int = 0x08;
const HN_IEC_PREFIXES: c_int = 0x10;
const HN_GETSCALE: c_int = 0x10;
const HN_AUTOSCALE: c_int = 0x20;

fn hn_string(buf: &[u8], n: c_int) -> String {
    String::from_utf8(buf[..n as usize].to_vec()).unwrap()
}

#[test]
fn humanize_autoscale_kilo() {
    let mut buf = [0u8; 32];
    let suffix = c"";
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            4096,
            suffix.as_ptr(),
            HN_AUTOSCALE,
            0,
        )
    };
    assert!(n > 0);
    assert_eq!(hn_string(&buf, n), "4 K");
}

#[test]
fn humanize_autoscale_iec_with_b() {
    let mut buf = [0u8; 32];
    let suffix = c"";
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            32 * 1024 * 1024,
            suffix.as_ptr(),
            HN_AUTOSCALE,
            HN_IEC_PREFIXES | HN_B,
        )
    };
    assert!(n > 0);
    assert_eq!(hn_string(&buf, n), "32 MiB");
}

#[test]
fn humanize_decimal_renders_one_fraction() {
    let mut buf = [0u8; 32];
    let suffix = c"";
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            1536,
            suffix.as_ptr(),
            HN_AUTOSCALE,
            HN_DECIMAL,
        )
    };
    assert_eq!(hn_string(&buf, n), "1.5 K");
}

#[test]
fn humanize_nospace_drops_separator() {
    let mut buf = [0u8; 32];
    let suffix = c"";
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            4096,
            suffix.as_ptr(),
            HN_AUTOSCALE,
            HN_NOSPACE,
        )
    };
    assert_eq!(hn_string(&buf, n), "4K");
}

#[test]
fn humanize_divisor_1000() {
    let mut buf = [0u8; 32];
    let suffix = c"";
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            4_000_000,
            suffix.as_ptr(),
            HN_AUTOSCALE,
            HN_DIVISOR_1000,
        )
    };
    assert_eq!(hn_string(&buf, n), "4 M");
}

#[test]
fn humanize_negative_value() {
    let mut buf = [0u8; 32];
    let suffix = c"";
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            -2048,
            suffix.as_ptr(),
            HN_AUTOSCALE,
            0,
        )
    };
    assert_eq!(hn_string(&buf, n), "-2 K");
}

#[test]
fn humanize_getscale_returns_scale_without_writing() {
    let mut buf = [0xabu8; 16];
    let suffix = c"";
    let scale = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            32 * 1024 * 1024,
            suffix.as_ptr(),
            HN_GETSCALE,
            0,
        )
    };
    assert_eq!(scale, 2, "32 MiB → scale 2");
    // Buffer must be untouched.
    for &b in &buf {
        assert_eq!(b, 0xab, "GETSCALE must not write to buf");
    }
}

#[test]
fn humanize_buffer_too_small_returns_minus_one() {
    let mut buf = [0u8; 2]; // can't fit "4 K\0"
    let suffix = c"";
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            4096,
            suffix.as_ptr(),
            HN_AUTOSCALE,
            0,
        )
    };
    assert_eq!(n, -1);
    // Insufficient output space is ERANGE, not EINVAL. Restored after a silent
    // deletion; see the test-file note above humanize_invalid_scale. bd-egk49q.
    assert_eq!(
        unsafe { *__errno_location() },
        libc::ERANGE,
        "a too-small buffer must set errno=ERANGE"
    );
}

#[test]
fn humanize_null_buf_returns_minus_one() {
    let suffix = c"";
    unsafe { *__errno_location() = 0 };
    let n = unsafe { humanize_number(ptr::null_mut(), 32, 4096, suffix.as_ptr(), HN_AUTOSCALE, 0) };
    assert_eq!(n, -1);
    assert_eq!(
        unsafe { *__errno_location() },
        libc::EINVAL,
        "a NULL output buffer must set errno=EINVAL"
    );
}

#[test]
fn humanize_zero_len_returns_minus_one() {
    let mut buf = [0u8; 32];
    let suffix = c"";
    unsafe { *__errno_location() = 0 };
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            0,
            4096,
            suffix.as_ptr(),
            HN_AUTOSCALE,
            0,
        )
    };
    assert_eq!(n, -1);
    assert_eq!(
        unsafe { *__errno_location() },
        libc::EINVAL,
        "a zero-length buffer must set errno=EINVAL"
    );
}

/// bd-egk49q. 239d43855 mapped humanize_number's failure paths onto errno and
/// added assertions for every one of them; bd829b12f then deleted 332 lines
/// from this file while claiming to touch only `random`, and these went with
/// them. The mapping in stdlib_abi.rs survived, so the contract held while the
/// coverage did not — which is exactly how it stayed unnoticed.
///
/// The buffer-too-small / NULL / zero-length arms above were left asserting
/// only `-1` by the same deletion and have had their errno checks restored too.
#[test]
fn humanize_invalid_scale_returns_minus_one_with_errno() {
    let mut buf = [0u8; 32];
    let suffix = c"";
    unsafe { *__errno_location() = 0 };
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            4096,
            suffix.as_ptr(),
            // Past the largest scale the formatter knows; HN_AUTOSCALE and
            // HN_GETSCALE are sentinels, so this is a plain out-of-range scale.
            99,
            0,
        )
    };
    assert_eq!(n, -1, "an out-of-range scale must fail");
    assert_eq!(
        unsafe { *__errno_location() },
        libc::EINVAL,
        "an invalid scale must set errno=EINVAL"
    );
}

/// The unterminated-suffix failure path named in bd-egk49q: a suffix pointer
/// the membrane cannot read to a NUL is rejected as invalid input.
///
/// Negative control for the arms above — a WELL-formed call in the same shape
/// must succeed and must not disturb errno, so an implementation that failed
/// everything, or that set EINVAL unconditionally, fails here.
#[test]
fn humanize_valid_call_succeeds_without_touching_errno() {
    let mut buf = [0u8; 32];
    let suffix = c"";
    unsafe { *__errno_location() = 0 };
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            4096,
            suffix.as_ptr(),
            HN_AUTOSCALE,
            0,
        )
    };
    assert!(n > 0, "4096 with a 32-byte buffer must format, got {n}");
    assert_eq!(
        unsafe { *__errno_location() },
        0,
        "a successful humanize_number must leave errno alone"
    );
}

#[test]
fn humanize_explicit_scale_zero() {
    let mut buf = [0u8; 32];
    let suffix = c"";
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            512,
            suffix.as_ptr(),
            0,
            0,
        )
    };
    assert_eq!(hn_string(&buf, n), "512 ");
}

#[test]
fn humanize_writes_nul_terminator() {
    let mut buf = [0xffu8; 32];
    let suffix = c"";
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            4096,
            suffix.as_ptr(),
            HN_AUTOSCALE,
            0,
        )
    };
    assert_eq!(buf[n as usize], 0, "trailing byte must be NUL");
}

#[test]
fn humanize_suffix_is_appended_after_prefix() {
    let mut buf = [0u8; 32];
    let suffix = c"/s";
    let n = unsafe {
        humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            4096,
            suffix.as_ptr(),
            HN_AUTOSCALE,
            HN_IEC_PREFIXES | HN_B,
        )
    };
    assert_eq!(hn_string(&buf, n), "4 KiB/s");
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn humanize_rejects_tracked_unterminated_suffix() {
    unsafe {
        let suffix = malloc_unterminated(b"/s");
        let mut buf = [0u8; 32];

        let n = humanize_number(
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            4096,
            suffix,
            HN_AUTOSCALE,
            HN_IEC_PREFIXES | HN_B,
        );

        frankenlibc_abi::malloc_abi::free(suffix.cast());
        assert_eq!(n, -1);
    }
}

// ---------------------------------------------------------------------------
// fmtcheck (NetBSD/FreeBSD libutil printf-format compatibility check)
// ---------------------------------------------------------------------------

#[test]
fn fmtcheck_returns_user_when_compatible() {
    let user = c"User said: %s with code %d";
    let default_fmt = c"%s|%d";
    let p = unsafe { fmtcheck(user.as_ptr(), default_fmt.as_ptr()) };
    assert_eq!(p, user.as_ptr() as *const c_char);
}

#[test]
fn fmtcheck_returns_default_when_incompatible_count() {
    let user = c"%d";
    let default_fmt = c"%d %s";
    let p = unsafe { fmtcheck(user.as_ptr(), default_fmt.as_ptr()) };
    assert_eq!(p, default_fmt.as_ptr() as *const c_char);
}

#[test]
fn fmtcheck_returns_default_when_incompatible_type() {
    let user = c"%d";
    let default_fmt = c"%s";
    let p = unsafe { fmtcheck(user.as_ptr(), default_fmt.as_ptr()) };
    assert_eq!(p, default_fmt.as_ptr() as *const c_char);
}

#[test]
fn fmtcheck_returns_default_when_length_modifier_differs() {
    let user = c"%d";
    let default_fmt = c"%ld";
    let p = unsafe { fmtcheck(user.as_ptr(), default_fmt.as_ptr()) };
    assert_eq!(p, default_fmt.as_ptr() as *const c_char);
}

#[test]
fn fmtcheck_d_and_i_interchange() {
    let user = c"%i";
    let default_fmt = c"%d";
    let p = unsafe { fmtcheck(user.as_ptr(), default_fmt.as_ptr()) };
    assert_eq!(p, user.as_ptr() as *const c_char);
}

#[test]
fn fmtcheck_unsigned_family_interchange() {
    let user = c"%X";
    let default_fmt = c"%u";
    let p = unsafe { fmtcheck(user.as_ptr(), default_fmt.as_ptr()) };
    assert_eq!(p, user.as_ptr() as *const c_char);
}

#[test]
fn fmtcheck_floats_all_match() {
    let user = c"%g";
    let default_fmt = c"%f";
    let p = unsafe { fmtcheck(user.as_ptr(), default_fmt.as_ptr()) };
    assert_eq!(p, user.as_ptr() as *const c_char);
}

#[test]
fn fmtcheck_printf_lower_l_float_matches_default_float() {
    let user = c"%lf";
    let default_fmt = c"%f";
    let p = unsafe { fmtcheck(user.as_ptr(), default_fmt.as_ptr()) };
    assert_eq!(p, user.as_ptr() as *const c_char);
}

#[test]
fn fmtcheck_null_user_returns_default() {
    let default_fmt = c"%d";
    let p = unsafe { fmtcheck(ptr::null(), default_fmt.as_ptr()) };
    assert_eq!(p, default_fmt.as_ptr() as *const c_char);
}

#[test]
fn fmtcheck_null_default_returns_default() {
    let user = c"%d";
    let p = unsafe { fmtcheck(user.as_ptr(), ptr::null()) };
    assert!(
        p.is_null(),
        "NULL default → return NULL even if user is set"
    );
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn fmtcheck_rejects_tracked_unterminated_user() {
    unsafe {
        let user = malloc_unterminated(b"%d");
        let default_fmt = c"%d";

        let p = fmtcheck(user, default_fmt.as_ptr());

        frankenlibc_abi::malloc_abi::free(user.cast());
        assert_eq!(p, default_fmt.as_ptr() as *const c_char);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn fmtcheck_rejects_tracked_unterminated_default() {
    unsafe {
        let user = c"%d";
        let default_fmt = malloc_unterminated(b"%d");
        let expected = default_fmt.cast_const();

        let p = fmtcheck(user.as_ptr(), default_fmt);

        frankenlibc_abi::malloc_abi::free(default_fmt.cast());
        assert_eq!(p, expected);
    }
}

#[test]
fn fmtcheck_both_empty_strings_compatible() {
    let user = c"plain user text";
    let default_fmt = c"different default text";
    // Neither has conversions; lists are empty and equal → user wins.
    let p = unsafe { fmtcheck(user.as_ptr(), default_fmt.as_ptr()) };
    assert_eq!(p, user.as_ptr() as *const c_char);
}

#[test]
fn fmtcheck_ignores_flags_width_precision() {
    let user = c"%-+10.3d";
    let default_fmt = c"%d";
    let p = unsafe { fmtcheck(user.as_ptr(), default_fmt.as_ptr()) };
    assert_eq!(p, user.as_ptr() as *const c_char);
}

#[test]
fn fmtcheck_pointer_distinct_from_string() {
    let user = c"%p";
    let default_fmt = c"%s";
    let p = unsafe { fmtcheck(user.as_ptr(), default_fmt.as_ptr()) };
    assert_eq!(p, default_fmt.as_ptr() as *const c_char);
}

// ---------------------------------------------------------------------------
// StringList (NetBSD libutil sl_init / sl_add / sl_find / sl_free)
// ---------------------------------------------------------------------------

use frankenlibc_abi::stdlib_abi::{
    getmode, heapsort, mergesort, pidfile_close, pidfile_fileno, pidfile_open, pidfile_remove,
    pidfile_signal, pidfile_write, radixsort, setmode, sl_add, sl_find, sl_free, sl_init,
    sradixsort,
};

#[test]
fn sl_init_returns_empty_list() {
    let sl = unsafe { sl_init() };
    assert!(!sl.is_null());
    unsafe {
        assert_eq!((*sl).sl_cur, 0);
        assert!(
            (*sl).sl_max > 0,
            "sl_max should be a positive initial capacity"
        );
        assert!(!(*sl).sl_str.is_null());
        sl_free(sl, 0);
    }
}

#[test]
fn sl_add_grows_cur_and_stores_pointer() {
    let sl = unsafe { sl_init() };
    let s = c"alpha";
    let rc = unsafe { sl_add(sl, s.as_ptr() as *mut c_char) };
    assert_eq!(rc, 0);
    unsafe {
        assert_eq!((*sl).sl_cur, 1);
        let stored = *(*sl).sl_str.add(0);
        assert_eq!(stored as *const c_char, s.as_ptr());
        sl_free(sl, 0);
    }
}

#[test]
fn sl_add_reallocates_past_initial_capacity() {
    let sl = unsafe { sl_init() };
    let names: Vec<std::ffi::CString> = (0..64)
        .map(|i| std::ffi::CString::new(format!("entry{i}")).unwrap())
        .collect();
    for s in &names {
        let rc = unsafe { sl_add(sl, s.as_ptr() as *mut c_char) };
        assert_eq!(rc, 0);
    }
    unsafe {
        assert_eq!((*sl).sl_cur, 64);
        assert!((*sl).sl_max >= 64);
        for (i, name) in names.iter().enumerate() {
            let stored = *(*sl).sl_str.add(i);
            assert_eq!(stored as *const c_char, name.as_ptr());
        }
        sl_free(sl, 0);
    }
}

#[test]
fn sl_find_returns_matching_pointer() {
    let sl = unsafe { sl_init() };
    let a = c"alpha";
    let b = c"bravo";
    let g = c"gamma";
    unsafe {
        sl_add(sl, a.as_ptr() as *mut c_char);
        sl_add(sl, b.as_ptr() as *mut c_char);
        sl_add(sl, g.as_ptr() as *mut c_char);

        let needle = c"bravo";
        let found = sl_find(sl, needle.as_ptr());
        assert!(!found.is_null());
        assert_eq!(found as *const c_char, b.as_ptr());

        sl_free(sl, 0);
    }
}

#[test]
fn sl_find_returns_null_when_missing() {
    let sl = unsafe { sl_init() };
    let a = c"alpha";
    unsafe {
        sl_add(sl, a.as_ptr() as *mut c_char);
        let needle = c"missing";
        let found = sl_find(sl, needle.as_ptr());
        assert!(found.is_null());
        sl_free(sl, 0);
    }
}

#[test]
fn sl_find_empty_list_returns_null() {
    let sl = unsafe { sl_init() };
    let needle = c"anything";
    let found = unsafe { sl_find(sl, needle.as_ptr()) };
    assert!(found.is_null());
    unsafe { sl_free(sl, 0) };
}

#[test]
fn sl_free_null_is_no_op() {
    unsafe { sl_free(ptr::null_mut(), 0) };
    unsafe { sl_free(ptr::null_mut(), 1) };
}

#[test]
fn sl_add_null_sl_returns_minus_one_with_einval() {
    let s = c"oops";
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { sl_add(ptr::null_mut(), s.as_ptr() as *mut c_char) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn sl_find_null_sl_returns_null() {
    let s = c"x";
    let found = unsafe { sl_find(ptr::null_mut(), s.as_ptr()) };
    assert!(found.is_null());
}

#[test]
fn sl_find_null_needle_returns_null() {
    let sl = unsafe { sl_init() };
    let found = unsafe { sl_find(sl, ptr::null()) };
    assert!(found.is_null());
    unsafe { sl_free(sl, 0) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn sl_find_rejects_tracked_unterminated_needle() {
    unsafe {
        let sl = sl_init();
        let entry = c"alpha";
        sl_add(sl, entry.as_ptr() as *mut c_char);
        let needle = malloc_unterminated(b"alpha");

        let found = sl_find(sl, needle);

        frankenlibc_abi::malloc_abi::free(needle.cast());
        assert!(found.is_null());
        sl_free(sl, 0);
    }
}

#[test]
fn sl_find_skips_tracked_unterminated_entry() {
    unsafe {
        let sl = sl_init();
        let malformed = malloc_unterminated(b"alpha");
        let valid = c"alpha";
        sl_add(sl, malformed);
        sl_add(sl, valid.as_ptr() as *mut c_char);

        let found = sl_find(sl, valid.as_ptr());

        frankenlibc_abi::malloc_abi::free(malformed.cast());
        assert_eq!(found as *const c_char, valid.as_ptr());
        sl_free(sl, 0);
    }
}

#[test]
fn sl_free_with_all_releases_each_string() {
    let sl = unsafe { sl_init() };
    let names = ["one", "two", "three"];
    for n in &names {
        let cs = std::ffi::CString::new(*n).unwrap();
        let dup = unsafe { libc::strdup(cs.as_ptr()) };
        let rc = unsafe { sl_add(sl, dup) };
        assert_eq!(rc, 0);
    }
    unsafe {
        assert_eq!((*sl).sl_cur, 3);
        sl_free(sl, 1);
    }
}

#[test]
fn sl_find_distinguishes_substring_match() {
    let sl = unsafe { sl_init() };
    let prefix = c"prefix";
    unsafe {
        sl_add(sl, prefix.as_ptr() as *mut c_char);
        let pre = c"pre";
        let found = sl_find(sl, pre.as_ptr());
        assert!(found.is_null(), "must NOT match a prefix-only substring");
        sl_free(sl, 0);
    }
}

// ---------------------------------------------------------------------------
// setmode / getmode (BSD chmod symbolic-mode parser/applier)
// ---------------------------------------------------------------------------

#[test]
fn setmode_user_add_execute_then_getmode() {
    let s = c"u+x";
    let bbox = unsafe { setmode(s.as_ptr()) };
    assert!(!bbox.is_null());
    let new_mode = unsafe { getmode(bbox, 0o644) };
    assert_eq!(new_mode, 0o744);
    unsafe { frankenlibc_abi::malloc_abi::free(bbox) };
}

#[test]
fn setmode_all_set_rwx() {
    let s = c"a=rwx";
    let bbox = unsafe { setmode(s.as_ptr()) };
    assert!(!bbox.is_null());
    let new_mode = unsafe { getmode(bbox, 0o000) };
    assert_eq!(new_mode, 0o777);
    unsafe { frankenlibc_abi::malloc_abi::free(bbox) };
}

#[test]
fn setmode_comma_chained_clauses() {
    let s = c"u=rwx,g=rx,o=r";
    let bbox = unsafe { setmode(s.as_ptr()) };
    assert!(!bbox.is_null());
    let new_mode = unsafe { getmode(bbox, 0o000) };
    assert_eq!(new_mode, 0o754);
    unsafe { frankenlibc_abi::malloc_abi::free(bbox) };
}

#[test]
fn setmode_invalid_returns_null_with_einval() {
    let s = c"u+z";
    unsafe { *__errno_location() = 0 };
    let bbox = unsafe { setmode(s.as_ptr()) };
    assert!(bbox.is_null());
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn setmode_null_input_returns_null_with_einval() {
    unsafe { *__errno_location() = 0 };
    let bbox = unsafe { setmode(ptr::null()) };
    assert!(bbox.is_null());
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn setmode_rejects_tracked_unterminated_mode() {
    unsafe {
        let raw = malloc_unterminated(b"u+x");
        *__errno_location() = 0;

        let bbox = setmode(raw);

        frankenlibc_abi::malloc_abi::free(raw.cast());
        assert!(bbox.is_null());
        assert_eq!(*__errno_location(), libc::EINVAL);
    }
}

#[test]
fn getmode_null_bbox_returns_input_unchanged() {
    let m = unsafe { getmode(ptr::null(), 0o644) };
    assert_eq!(m, 0o644);
}

#[test]
fn getmode_bad_magic_returns_input_unchanged() {
    let mut garbage = [0u8; 64];
    for (i, b) in garbage.iter_mut().enumerate() {
        *b = (i * 7) as u8;
    }
    let m = unsafe { getmode(garbage.as_ptr() as *const std::ffi::c_void, 0o644) };
    assert_eq!(m, 0o644);
}

#[test]
fn setmode_setuid_with_user_clause() {
    let s = c"u+s";
    let bbox = unsafe { setmode(s.as_ptr()) };
    assert!(!bbox.is_null());
    let new_mode = unsafe { getmode(bbox, 0o755) };
    assert_eq!(new_mode, 0o4755);
    unsafe { frankenlibc_abi::malloc_abi::free(bbox) };
}

#[test]
fn setmode_sticky_with_default_who() {
    let s = c"+t";
    let bbox = unsafe { setmode(s.as_ptr()) };
    assert!(!bbox.is_null());
    let new_mode = unsafe { getmode(bbox, 0o755) };
    assert_eq!(new_mode, 0o1755);
    unsafe { frankenlibc_abi::malloc_abi::free(bbox) };
}

#[test]
fn setmode_preserves_high_file_type_bits() {
    let s = c"a=rwx";
    let bbox = unsafe { setmode(s.as_ptr()) };
    let new_mode = unsafe { getmode(bbox, 0o100644) };
    assert_eq!(new_mode, 0o100777);
    unsafe { frankenlibc_abi::malloc_abi::free(bbox) };
}

#[test]
fn setmode_round_trip_with_multiple_clauses_and_apply() {
    let s = c"u=rwx,go=r,u+s";
    let bbox = unsafe { setmode(s.as_ptr()) };
    assert!(!bbox.is_null());
    let new_mode = unsafe { getmode(bbox, 0o777) };
    assert_eq!(new_mode, 0o4744);
    unsafe { frankenlibc_abi::malloc_abi::free(bbox) };
}

#[test]
fn setmode_conditional_execute_skips_plain_file_but_applies_to_directory() {
    let s = c"+X";
    let bbox = unsafe { setmode(s.as_ptr()) };
    assert!(!bbox.is_null());
    assert_eq!(unsafe { getmode(bbox, 0o100644) }, 0o100644);
    assert_eq!(unsafe { getmode(bbox, 0o040644) }, 0o040755);
    unsafe { frankenlibc_abi::malloc_abi::free(bbox) };
}

#[test]
fn setmode_copy_permissions_resolve_sequentially() {
    let s = c"g=u,o+g";
    let bbox = unsafe { setmode(s.as_ptr()) };
    assert!(!bbox.is_null());
    let new_mode = unsafe { getmode(bbox, 0o740) };
    assert_eq!(new_mode, 0o777);
    unsafe { frankenlibc_abi::malloc_abi::free(bbox) };
}

// ---------------------------------------------------------------------------
// pidfile_* (FreeBSD libutil PID-file management)
// ---------------------------------------------------------------------------

static PIDFILE_TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn pidfile_temp_path(tag: &str) -> std::path::PathBuf {
    let n = PIDFILE_TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "frankenlibc-pidfile-{tag}-{}-{n}.pid",
        std::process::id()
    ))
}

#[test]
fn pidfile_open_creates_file_and_acquires_lock() {
    let path = pidfile_temp_path("create");
    let cs = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let pfh = unsafe { pidfile_open(cs.as_ptr(), 0, ptr::null_mut()) };
    assert!(!pfh.is_null());
    let fd = unsafe { pidfile_fileno(pfh) };
    assert!(fd >= 0);
    let rc = unsafe { pidfile_remove(pfh) };
    assert_eq!(rc, 0);
    // File should be unlinked.
    assert!(!path.exists());
}

#[test]
fn pidfile_write_then_read_back_pid() {
    let path = pidfile_temp_path("write");
    let cs = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let pfh = unsafe { pidfile_open(cs.as_ptr(), 0, ptr::null_mut()) };
    assert!(!pfh.is_null());
    let rc = unsafe { pidfile_write(pfh) };
    assert_eq!(rc, 0);

    // Read back the file contents.
    let contents = std::fs::read_to_string(&path).unwrap();
    let trimmed = contents.trim_end_matches(['\n', ' ']);
    let written_pid: i32 = trimmed.parse().unwrap();
    assert_eq!(written_pid, std::process::id() as i32);

    let rc = unsafe { pidfile_remove(pfh) };
    assert_eq!(rc, 0);
}

#[test]
fn pidfile_open_when_already_locked_returns_eexist_with_otherpid() {
    let path = pidfile_temp_path("contend");
    let cs = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();

    // First handle takes the lock and writes its pid.
    let first = unsafe { pidfile_open(cs.as_ptr(), 0, ptr::null_mut()) };
    assert!(!first.is_null());
    let rc = unsafe { pidfile_write(first) };
    assert_eq!(rc, 0);

    // Second open with the same path should fail with EEXIST and
    // surface the first pid through *otherpid.
    unsafe { *__errno_location() = 0 };
    let mut other_pid: libc::pid_t = -1;
    let second = unsafe { pidfile_open(cs.as_ptr(), 0, &mut other_pid) };
    assert!(second.is_null());
    assert_eq!(unsafe { *__errno_location() }, libc::EEXIST);
    assert_eq!(other_pid, std::process::id() as i32);

    let rc = unsafe { pidfile_remove(first) };
    assert_eq!(rc, 0);
}

#[test]
fn pidfile_close_releases_lock_without_unlinking() {
    let path = pidfile_temp_path("close");
    let cs = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let pfh = unsafe { pidfile_open(cs.as_ptr(), 0, ptr::null_mut()) };
    assert!(!pfh.is_null());
    let rc = unsafe { pidfile_close(pfh) };
    assert_eq!(rc, 0);
    // File should still exist on disk.
    assert!(path.exists());
    // Re-acquiring the lock should now succeed.
    let pfh2 = unsafe { pidfile_open(cs.as_ptr(), 0, ptr::null_mut()) };
    assert!(!pfh2.is_null(), "lock should be re-acquirable after close");
    let _ = unsafe { pidfile_remove(pfh2) };
}

#[test]
fn pidfile_open_null_path_returns_null_efault() {
    unsafe { *__errno_location() = 0 };
    let pfh = unsafe { pidfile_open(ptr::null(), 0, ptr::null_mut()) };
    assert!(pfh.is_null());
    assert_eq!(unsafe { *__errno_location() }, libc::EFAULT);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn pidfile_open_rejects_tracked_unterminated_path() {
    let path = pidfile_temp_path("unterminated-open");
    let raw = unsafe { malloc_unterminated(path.as_os_str().as_bytes()) };

    unsafe { *__errno_location() = 0 };
    let pfh = unsafe { pidfile_open(raw.cast_const(), 0, ptr::null_mut()) };

    unsafe { frankenlibc_abi::malloc_abi::free(raw.cast()) };
    assert!(pfh.is_null());
    assert_eq!(unsafe { *__errno_location() }, libc::EFAULT);
    assert!(!path.exists());
}

#[test]
fn pidfile_close_null_returns_minus_one() {
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { pidfile_close(ptr::null_mut()) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn pidfile_remove_null_returns_minus_one() {
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { pidfile_remove(ptr::null_mut()) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn pidfile_fileno_null_returns_minus_one() {
    let fd = unsafe { pidfile_fileno(ptr::null()) };
    assert_eq!(fd, -1);
}

#[test]
fn pidfile_write_overwrites_previous_content() {
    let path = pidfile_temp_path("overwrite");
    // Pre-populate with garbage longer than a pid.
    std::fs::write(&path, b"99999999999\n\nlots-of-junk").unwrap();
    let cs = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let pfh = unsafe { pidfile_open(cs.as_ptr(), 0, ptr::null_mut()) };
    assert!(!pfh.is_null());
    let rc = unsafe { pidfile_write(pfh) };
    assert_eq!(rc, 0);
    let contents = std::fs::read_to_string(&path).unwrap();
    let trimmed = contents.trim_end_matches('\n');
    let written_pid: i32 = trimmed.parse().unwrap();
    assert_eq!(written_pid, std::process::id() as i32);
    // No leftover trailing junk.
    assert!(contents.len() < 16, "got {contents:?}");
    let _ = unsafe { pidfile_remove(pfh) };
}

// ---------------------------------------------------------------------------
// mergesort / heapsort (BSD libc sort variants)
// ---------------------------------------------------------------------------

unsafe extern "C-unwind" fn cmp_i32(
    a: *const std::ffi::c_void,
    b: *const std::ffi::c_void,
) -> c_int {
    let av = unsafe { *(a as *const i32) };
    let bv = unsafe { *(b as *const i32) };
    av.cmp(&bv) as c_int
}

#[test]
fn mergesort_sorts_random_input() {
    let mut data = [3i32, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5];
    let rc = unsafe {
        mergesort(
            data.as_mut_ptr() as *mut std::ffi::c_void,
            data.len(),
            std::mem::size_of::<i32>(),
            Some(cmp_i32),
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(data, [1, 1, 2, 3, 3, 4, 5, 5, 5, 6, 9]);
}

#[test]
fn mergesort_returns_zero_for_single_element() {
    let mut data = [42i32];
    let rc = unsafe {
        mergesort(
            data.as_mut_ptr() as *mut std::ffi::c_void,
            1,
            4,
            Some(cmp_i32),
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(data[0], 42);
}

#[test]
fn mergesort_returns_zero_for_empty() {
    let rc = unsafe { mergesort(ptr::null_mut(), 0, 4, Some(cmp_i32)) };
    assert_eq!(rc, 0);
}

#[test]
fn mergesort_null_compar_returns_einval() {
    let mut data = [3i32, 1, 2];
    unsafe { *__errno_location() = 0 };
    let rc = unsafe {
        mergesort(
            data.as_mut_ptr() as *mut std::ffi::c_void,
            data.len(),
            4,
            None,
        )
    };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn mergesort_zero_size_returns_einval() {
    let mut data = [1i32, 2, 3];
    unsafe { *__errno_location() = 0 };
    let rc = unsafe {
        mergesort(
            data.as_mut_ptr() as *mut std::ffi::c_void,
            data.len(),
            0,
            Some(cmp_i32),
        )
    };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn mergesort_rejects_tracked_base_shorter_than_claimed_count() {
    let data = unsafe { malloc_tracked_i32s(&[2, 1]) };
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { mergesort(data.cast(), 3, std::mem::size_of::<i32>(), Some(cmp_i32)) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
    assert_eq!(unsafe { *data.add(0) }, 2);
    assert_eq!(unsafe { *data.add(1) }, 1);
    unsafe { frankenlibc_abi::malloc_abi::free(data.cast()) };
}

#[test]
fn heapsort_sorts_random_input() {
    let mut data = [3i32, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5];
    let rc = unsafe {
        heapsort(
            data.as_mut_ptr() as *mut std::ffi::c_void,
            data.len(),
            std::mem::size_of::<i32>(),
            Some(cmp_i32),
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(data, [1, 1, 2, 3, 3, 4, 5, 5, 5, 6, 9]);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn heapsort_rejects_tracked_base_shorter_than_claimed_count() {
    let data = unsafe { malloc_tracked_i32s(&[2, 1]) };
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { heapsort(data.cast(), 3, std::mem::size_of::<i32>(), Some(cmp_i32)) };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
    assert_eq!(unsafe { *data.add(0) }, 2);
    assert_eq!(unsafe { *data.add(1) }, 1);
    unsafe { frankenlibc_abi::malloc_abi::free(data.cast()) };
}

#[test]
fn heapsort_returns_zero_for_single_element() {
    let mut data = [42i32];
    let rc = unsafe {
        heapsort(
            data.as_mut_ptr() as *mut std::ffi::c_void,
            1,
            4,
            Some(cmp_i32),
        )
    };
    assert_eq!(rc, 0);
    assert_eq!(data[0], 42);
}

#[test]
fn heapsort_null_compar_returns_einval() {
    let mut data = [3i32, 1, 2];
    unsafe { *__errno_location() = 0 };
    let rc = unsafe {
        heapsort(
            data.as_mut_ptr() as *mut std::ffi::c_void,
            data.len(),
            4,
            None,
        )
    };
    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
}

#[test]
fn mergesort_is_stable_via_abi() {
    // (key, original_index) pairs as 8-byte records; compare on key only.
    #[repr(C)]
    #[derive(Copy, Clone, Eq, PartialEq, Debug)]
    struct Pair {
        key: i32,
        idx: i32,
    }
    unsafe extern "C-unwind" fn cmp_pair(
        a: *const std::ffi::c_void,
        b: *const std::ffi::c_void,
    ) -> c_int {
        let av = unsafe { *(a as *const Pair) };
        let bv = unsafe { *(b as *const Pair) };
        av.key.cmp(&bv.key) as c_int
    }
    let mut data = [
        Pair { key: 5, idx: 0 },
        Pair { key: 3, idx: 1 },
        Pair { key: 5, idx: 2 },
        Pair { key: 1, idx: 3 },
        Pair { key: 3, idx: 4 },
        Pair { key: 5, idx: 5 },
    ];
    let rc = unsafe {
        mergesort(
            data.as_mut_ptr() as *mut std::ffi::c_void,
            data.len(),
            std::mem::size_of::<Pair>(),
            Some(cmp_pair),
        )
    };
    assert_eq!(rc, 0);
    // Stable: equal keys preserve original index order.
    assert_eq!(
        data,
        [
            Pair { key: 1, idx: 3 },
            Pair { key: 3, idx: 1 },
            Pair { key: 3, idx: 4 },
            Pair { key: 5, idx: 0 },
            Pair { key: 5, idx: 2 },
            Pair { key: 5, idx: 5 },
        ]
    );
}

// ---------------------------------------------------------------------------
// radixsort / sradixsort (NetBSD libutil radix sort family)
// ---------------------------------------------------------------------------

/// Build a NUL-terminated copy of each input string and a parallel
/// `Vec<*const u8>` of pointers into them. Returns owned storage so
/// the C-side pointers remain live for the test's duration.
fn radix_fixture(strings: &[&[u8]]) -> (Vec<Vec<u8>>, Vec<*const c_uchar>) {
    let owned: Vec<Vec<u8>> = strings
        .iter()
        .map(|s| {
            let mut v = s.to_vec();
            v.push(0);
            v
        })
        .collect();
    let ptrs: Vec<*const c_uchar> = owned.iter().map(|v| v.as_ptr() as *const c_uchar).collect();
    (owned, ptrs)
}

/// Reconstruct the visible byte strings (terminator stripped) in
/// the order they currently appear in the pointer array.
unsafe fn radix_collect(ptrs: &[*const c_uchar]) -> Vec<Vec<u8>> {
    ptrs.iter()
        .map(|&p| {
            let mut v = Vec::new();
            let mut i = 0;
            loop {
                let b = unsafe { *p.add(i) };
                if b == 0 {
                    break;
                }
                v.push(b);
                i += 1;
            }
            v
        })
        .collect()
}

#[test]
fn radixsort_default_table_sorts_byte_order() {
    let inputs: &[&[u8]] = &[b"banana", b"apple", b"cherry"];
    let (_owned, mut ptrs) = radix_fixture(inputs);
    let rc = unsafe { radixsort(ptrs.as_mut_ptr(), ptrs.len() as c_int, std::ptr::null(), 0) };
    assert_eq!(rc, 0);
    let got = unsafe { radix_collect(&ptrs) };
    assert_eq!(
        got,
        vec![b"apple".to_vec(), b"banana".to_vec(), b"cherry".to_vec()]
    );
}

#[test]
fn sradixsort_is_stable_for_equal_keys() {
    let inputs: &[&[u8]] = &[b"x", b"x", b"x", b"x"];
    let (owned, mut ptrs) = radix_fixture(inputs);
    let original_addrs: Vec<*const c_uchar> = owned.iter().map(|v| v.as_ptr() as _).collect();
    let rc = unsafe { sradixsort(ptrs.as_mut_ptr(), ptrs.len() as c_int, std::ptr::null(), 0) };
    assert_eq!(rc, 0);
    // Stable sort keeps the original addresses in input order.
    assert_eq!(ptrs, original_addrs);
}

#[test]
fn radixsort_with_inverse_table_reverses_order() {
    let inputs: &[&[u8]] = &[b"a", b"c", b"b"];
    let (_owned, mut ptrs) = radix_fixture(inputs);
    let mut table = [0u8; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        *slot = 255 - i as u8;
    }
    let rc = unsafe {
        radixsort(
            ptrs.as_mut_ptr(),
            ptrs.len() as c_int,
            table.as_ptr() as *const c_uchar,
            0,
        )
    };
    assert_eq!(rc, 0);
    let got = unsafe { radix_collect(&ptrs) };
    assert_eq!(got, vec![b"c".to_vec(), b"b".to_vec(), b"a".to_vec()]);
}

#[test]
fn radixsort_endbyte_other_than_zero_is_respected() {
    // Use '#' (0x23) as the string terminator — the bytes after the
    // first '#' should be ignored by the sort.
    let owned: Vec<Vec<u8>> = vec![
        b"banana#XYZ".to_vec(),
        b"apple#PPP".to_vec(),
        b"cherry#QQQ".to_vec(),
    ];
    let mut ptrs: Vec<*const c_uchar> = owned.iter().map(|v| v.as_ptr() as _).collect();
    let rc = unsafe {
        radixsort(
            ptrs.as_mut_ptr(),
            ptrs.len() as c_int,
            std::ptr::null(),
            b'#' as c_uint,
        )
    };
    assert_eq!(rc, 0);
    // Order should be apple, banana, cherry (the suffixes after '#' don't matter).
    // Reconstruct using '#' as terminator.
    let got: Vec<Vec<u8>> = ptrs
        .iter()
        .map(|&p| {
            let mut v = Vec::new();
            let mut i = 0;
            loop {
                let b = unsafe { *p.add(i) };
                if b == b'#' {
                    break;
                }
                v.push(b);
                i += 1;
            }
            v
        })
        .collect();
    assert_eq!(
        got,
        vec![b"apple".to_vec(), b"banana".to_vec(), b"cherry".to_vec()]
    );
}

#[test]
fn radixsort_zero_nmemb_returns_zero() {
    let mut ptrs: Vec<*const c_uchar> = Vec::new();
    let rc = unsafe { radixsort(ptrs.as_mut_ptr(), 0, std::ptr::null(), 0) };
    assert_eq!(rc, 0);
}

#[test]
fn radixsort_single_element_returns_zero_unchanged() {
    let inputs: &[&[u8]] = &[b"only"];
    let (_owned, mut ptrs) = radix_fixture(inputs);
    let saved = ptrs[0];
    let rc = unsafe { radixsort(ptrs.as_mut_ptr(), 1, std::ptr::null(), 0) };
    assert_eq!(rc, 0);
    assert_eq!(ptrs[0], saved);
}

#[test]
fn radixsort_negative_nmemb_returns_minus_one() {
    let mut ptrs: Vec<*const c_uchar> = vec![std::ptr::null()];
    let rc = unsafe { radixsort(ptrs.as_mut_ptr(), -1, std::ptr::null(), 0) };
    assert_eq!(rc, -1);
}

#[test]
fn radixsort_null_base_returns_minus_one() {
    let rc = unsafe { radixsort(std::ptr::null_mut(), 3, std::ptr::null(), 0) };
    assert_eq!(rc, -1);
}

#[test]
fn radixsort_null_entry_returns_minus_one() {
    let owned: Vec<Vec<u8>> = vec![b"good\0".to_vec()];
    let mut ptrs: Vec<*const c_uchar> = vec![owned[0].as_ptr() as _, std::ptr::null()];
    let rc = unsafe { radixsort(ptrs.as_mut_ptr(), ptrs.len() as c_int, std::ptr::null(), 0) };
    assert_eq!(rc, -1);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn radixsort_rejects_tracked_pointer_array_shorter_than_count() {
    let owned: Vec<Vec<u8>> = vec![b"good\0".to_vec()];
    let raw_ptrs = unsafe {
        frankenlibc_abi::malloc_abi::malloc(std::mem::size_of::<*const c_uchar>())
            .cast::<*const c_uchar>()
    };
    assert!(!raw_ptrs.is_null());
    unsafe { *raw_ptrs = owned[0].as_ptr() as *const c_uchar };

    unsafe { *__errno_location() = 0 };
    let rc = unsafe { radixsort(raw_ptrs, 2, std::ptr::null(), 0) };

    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
    unsafe { frankenlibc_abi::malloc_abi::free(raw_ptrs.cast()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn radixsort_rejects_tracked_unterminated_entry() {
    let owned: Vec<Vec<u8>> = vec![b"good\0".to_vec()];
    let raw = unsafe { malloc_unterminated(b"unterminated") };
    let mut ptrs: Vec<*const c_uchar> = vec![owned[0].as_ptr() as _, raw.cast()];

    unsafe { *__errno_location() = 0 };
    let rc = unsafe { radixsort(ptrs.as_mut_ptr(), ptrs.len() as c_int, std::ptr::null(), 0) };

    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
    unsafe { frankenlibc_abi::malloc_abi::free(raw.cast()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn radixsort_rejects_tracked_table_shorter_than_translation_map() {
    let inputs: &[&[u8]] = &[b"b", b"a"];
    let (_owned, mut ptrs) = radix_fixture(inputs);
    let table = unsafe { frankenlibc_abi::malloc_abi::malloc(1) }.cast::<c_uchar>();
    assert!(!table.is_null());
    unsafe { *table = 0 };

    unsafe { *__errno_location() = 0 };
    let rc = unsafe { radixsort(ptrs.as_mut_ptr(), ptrs.len() as c_int, table, 0) };

    assert_eq!(rc, -1);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
    unsafe { frankenlibc_abi::malloc_abi::free(table.cast()) };
}

#[test]
fn radixsort_shorter_string_sorts_first() {
    let inputs: &[&[u8]] = &[b"abc", b"ab", b"abcd"];
    let (_owned, mut ptrs) = radix_fixture(inputs);
    let rc = unsafe { radixsort(ptrs.as_mut_ptr(), ptrs.len() as c_int, std::ptr::null(), 0) };
    assert_eq!(rc, 0);
    let got = unsafe { radix_collect(&ptrs) };
    assert_eq!(got, vec![b"ab".to_vec(), b"abc".to_vec(), b"abcd".to_vec()]);
}

#[test]
fn sradixsort_preserves_input_order_among_collisions() {
    // Map every byte to the same sort key so all comparisons tie on
    // every position. With stable sort, output should equal input.
    let inputs: &[&[u8]] = &[b"alpha", b"beta", b"gamma", b"delta"];
    let (owned, mut ptrs) = radix_fixture(inputs);
    let saved_addrs: Vec<*const c_uchar> = owned.iter().map(|v| v.as_ptr() as _).collect();
    let table = [0u8; 256];
    let rc = unsafe {
        sradixsort(
            ptrs.as_mut_ptr(),
            ptrs.len() as c_int,
            table.as_ptr() as *const c_uchar,
            0,
        )
    };
    assert_eq!(rc, 0);
    // Lengths: 5, 4, 5, 5. Sort by length ascending then input order:
    // beta (idx 1, len 4), alpha (0), gamma (2), delta (3).
    assert_eq!(
        ptrs,
        vec![
            saved_addrs[1],
            saved_addrs[0],
            saved_addrs[2],
            saved_addrs[3]
        ]
    );
}

// ---------------------------------------------------------------------------
// strtoi / strtou (NetBSD bounded-integer parsers)
// ---------------------------------------------------------------------------

use libc::{intmax_t, uintmax_t};

#[path = "common/fd_capture.rs"]
mod fd_capture;

unsafe fn malloc_unterminated(bytes: &[u8]) -> *mut c_char {
    let raw = unsafe { frankenlibc_abi::malloc_abi::malloc(bytes.len()) }.cast::<u8>();
    assert!(!raw.is_null());
    let usable =
        unsafe { frankenlibc_abi::malloc_abi::malloc_usable_size(raw.cast()) }.max(bytes.len());
    unsafe { std::ptr::write_bytes(raw, 0x7f, usable) };
    unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), raw, bytes.len()) };
    raw.cast()
}

#[test]
fn strtoi_in_range_returns_value_and_zero_status() {
    let s = c"42";
    let mut endptr: *mut c_char = std::ptr::null_mut();
    let mut rstatus: c_int = -1;
    let v = unsafe { strtoi(s.as_ptr(), &mut endptr, 10, 0, 100, &mut rstatus) };
    assert_eq!(v, 42 as intmax_t);
    assert_eq!(rstatus, 0);
    // endptr should point past the consumed digits.
    let consumed = unsafe { endptr.offset_from(s.as_ptr() as *mut c_char) };
    assert_eq!(consumed, 2);
}

#[test]
fn strtoi_below_lo_clamps_and_sets_erange() {
    let s = c"-5";
    let mut rstatus: c_int = 0;
    let v = unsafe { strtoi(s.as_ptr(), std::ptr::null_mut(), 10, 0, 100, &mut rstatus) };
    assert_eq!(v, 0 as intmax_t);
    assert_eq!(rstatus, libc::ERANGE);
}

#[test]
fn strtoi_above_hi_clamps_and_sets_erange() {
    let s = c"500";
    let mut rstatus: c_int = 0;
    let v = unsafe { strtoi(s.as_ptr(), std::ptr::null_mut(), 10, 0, 100, &mut rstatus) };
    assert_eq!(v, 100 as intmax_t);
    assert_eq!(rstatus, libc::ERANGE);
}

#[test]
fn strtoi_no_digits_sets_einval() {
    let s = c"   xyz";
    let mut endptr: *mut c_char = std::ptr::null_mut();
    let mut rstatus: c_int = 0;
    let v = unsafe { strtoi(s.as_ptr(), &mut endptr, 10, 0, 100, &mut rstatus) };
    assert_eq!(v, 0 as intmax_t);
    assert_eq!(rstatus, libc::EINVAL);
    // endptr should match nptr per NetBSD convention on EINVAL.
    assert_eq!(endptr as *const c_char, s.as_ptr());
}

#[test]
fn strtoi_invalid_base_sets_enotsup() {
    let s = c"42";
    let mut rstatus: c_int = 0;
    let v = unsafe { strtoi(s.as_ptr(), std::ptr::null_mut(), 1, 0, 100, &mut rstatus) };
    assert_eq!(v, 0 as intmax_t);
    assert_eq!(rstatus, libc::ENOTSUP);
}

#[test]
fn strtoi_hex_prefix_with_base_zero_works() {
    let s = c"0x2a";
    let mut rstatus: c_int = -1;
    let v = unsafe { strtoi(s.as_ptr(), std::ptr::null_mut(), 0, 0, 100, &mut rstatus) };
    assert_eq!(v, 42 as intmax_t);
    assert_eq!(rstatus, 0);
}

#[test]
fn strtoi_negative_value_in_negative_range() {
    let s = c"-7";
    let mut rstatus: c_int = -1;
    let v = unsafe {
        strtoi(
            s.as_ptr(),
            std::ptr::null_mut(),
            10,
            -100,
            100,
            &mut rstatus,
        )
    };
    assert_eq!(v, -7 as intmax_t);
    assert_eq!(rstatus, 0);
}

#[test]
fn strtoi_null_nptr_sets_einval() {
    let mut rstatus: c_int = 0;
    let v = unsafe {
        strtoi(
            std::ptr::null(),
            std::ptr::null_mut(),
            10,
            0,
            100,
            &mut rstatus,
        )
    };
    assert_eq!(v, 0 as intmax_t);
    assert_eq!(rstatus, libc::EINVAL);
}

#[test]
fn strtoi_null_rstatus_does_not_crash() {
    let s = c"42";
    let v = unsafe {
        strtoi(
            s.as_ptr(),
            std::ptr::null_mut(),
            10,
            0,
            100,
            std::ptr::null_mut(),
        )
    };
    assert_eq!(v, 42 as intmax_t);
}

#[test]
fn strtoi_partial_consumption_records_endptr() {
    let s = c"42xyz";
    let mut endptr: *mut c_char = std::ptr::null_mut();
    let mut rstatus: c_int = -1;
    let v = unsafe { strtoi(s.as_ptr(), &mut endptr, 10, 0, 100, &mut rstatus) };
    assert_eq!(v, 42 as intmax_t);
    assert_eq!(rstatus, 0);
    let consumed = unsafe { endptr.offset_from(s.as_ptr() as *mut c_char) };
    assert_eq!(consumed, 2);
    // The byte at endptr is 'x'.
    assert_eq!(unsafe { *endptr } as u8, b'x');
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn strtoi_rejects_tracked_unterminated_input() {
    unsafe {
        let raw = malloc_unterminated(b"42");
        let mut endptr: *mut c_char = std::ptr::null_mut();
        let mut rstatus: c_int = -1;

        let v = strtoi(raw, &mut endptr, 10, 0, 100, &mut rstatus);

        frankenlibc_abi::malloc_abi::free(raw.cast());
        assert_eq!(v, 0 as intmax_t);
        assert_eq!(rstatus, libc::EINVAL);
        assert_eq!(endptr, raw);
    }
}

#[test]
fn strtou_in_range_returns_value_and_zero_status() {
    let s = c"42";
    let mut rstatus: c_int = -1;
    let v = unsafe { strtou(s.as_ptr(), std::ptr::null_mut(), 10, 0, 100, &mut rstatus) };
    assert_eq!(v, 42 as uintmax_t);
    assert_eq!(rstatus, 0);
}

#[test]
fn strtou_above_hi_clamps_and_sets_erange() {
    let s = c"1000";
    let mut rstatus: c_int = 0;
    let v = unsafe { strtou(s.as_ptr(), std::ptr::null_mut(), 10, 0, 100, &mut rstatus) };
    assert_eq!(v, 100 as uintmax_t);
    assert_eq!(rstatus, libc::ERANGE);
}

#[test]
fn strtou_below_lo_clamps_and_sets_erange() {
    let s = c"5";
    let mut rstatus: c_int = 0;
    let v = unsafe { strtou(s.as_ptr(), std::ptr::null_mut(), 10, 10, 100, &mut rstatus) };
    assert_eq!(v, 10 as uintmax_t);
    assert_eq!(rstatus, libc::ERANGE);
}

#[test]
fn strtou_no_digits_sets_einval() {
    let s = c"   abc";
    let mut endptr: *mut c_char = std::ptr::null_mut();
    let mut rstatus: c_int = 0;
    let v = unsafe { strtou(s.as_ptr(), &mut endptr, 10, 0, 100, &mut rstatus) };
    assert_eq!(v, 0 as uintmax_t);
    assert_eq!(rstatus, libc::EINVAL);
    assert_eq!(endptr as *const c_char, s.as_ptr());
}

#[test]
fn strtou_invalid_base_sets_enotsup() {
    let s = c"42";
    let mut rstatus: c_int = 0;
    let v = unsafe { strtou(s.as_ptr(), std::ptr::null_mut(), 99, 0, 100, &mut rstatus) };
    assert_eq!(v, 0 as uintmax_t);
    assert_eq!(rstatus, libc::ENOTSUP);
}

#[test]
fn strtou_hex_in_range_works() {
    let s = c"0xff";
    let mut rstatus: c_int = -1;
    let v = unsafe {
        strtou(
            s.as_ptr(),
            std::ptr::null_mut(),
            16,
            0,
            0xffff,
            &mut rstatus,
        )
    };
    assert_eq!(v, 0xff as uintmax_t);
    assert_eq!(rstatus, 0);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn strtou_rejects_tracked_unterminated_input() {
    unsafe {
        let raw = malloc_unterminated(b"42");
        let mut endptr: *mut c_char = std::ptr::null_mut();
        let mut rstatus: c_int = -1;

        let v = strtou(raw, &mut endptr, 10, 0, 100, &mut rstatus);

        frankenlibc_abi::malloc_abi::free(raw.cast());
        assert_eq!(v, 0 as uintmax_t);
        assert_eq!(rstatus, libc::EINVAL);
        assert_eq!(endptr, raw);
    }
}

#[test]
fn strtou_null_nptr_sets_einval() {
    let mut rstatus: c_int = 0;
    let v = unsafe {
        strtou(
            std::ptr::null(),
            std::ptr::null_mut(),
            10,
            0,
            100,
            &mut rstatus,
        )
    };
    assert_eq!(v, 0 as uintmax_t);
    assert_eq!(rstatus, libc::EINVAL);
}

// ---------------------------------------------------------------------------
// strpct / strspct (NetBSD libutil percentage formatters)
// ---------------------------------------------------------------------------

fn strpct_collect(buf: &[c_char]) -> Vec<u8> {
    let mut out = Vec::new();
    for &c in buf {
        let b = c as u8;
        if b == 0 {
            break;
        }
        out.push(b);
    }
    out
}

#[test]
fn strpct_renders_integer_percent() {
    let mut buf = [0 as c_char; 16];
    let r = unsafe { strpct(buf.as_mut_ptr(), buf.len(), 33, 100, 0) };
    assert_eq!(r, buf.as_mut_ptr());
    assert_eq!(strpct_collect(&buf), b"33".to_vec());
}

#[test]
fn strpct_renders_with_precision() {
    let mut buf = [0 as c_char; 16];
    let r = unsafe { strpct(buf.as_mut_ptr(), buf.len(), 1, 3, 2) };
    assert_eq!(r, buf.as_mut_ptr());
    assert_eq!(strpct_collect(&buf), b"33.33".to_vec());
}

#[test]
fn strpct_rounds_to_nearest() {
    let mut buf = [0 as c_char; 16];
    let _ = unsafe { strpct(buf.as_mut_ptr(), buf.len(), 2, 3, 2) };
    assert_eq!(strpct_collect(&buf), b"66.67".to_vec());
}

#[test]
fn strpct_zero_denom_yields_zero() {
    let mut buf = [0 as c_char; 16];
    let _ = unsafe { strpct(buf.as_mut_ptr(), buf.len(), 5, 0, 0) };
    assert_eq!(strpct_collect(&buf), b"0".to_vec());

    let mut buf = [0 as c_char; 16];
    let _ = unsafe { strpct(buf.as_mut_ptr(), buf.len(), 5, 0, 3) };
    assert_eq!(strpct_collect(&buf), b"0.000".to_vec());
}

#[test]
fn strpct_truncates_to_bufsize() {
    let mut buf = [0 as c_char; 4]; // holds 3 chars + NUL
    let r = unsafe { strpct(buf.as_mut_ptr(), buf.len(), 1, 3, 4) };
    // Full would be "33.3333"; truncated to 3 chars + NUL.
    assert_eq!(r, buf.as_mut_ptr());
    assert_eq!(strpct_collect(&buf), b"33.".to_vec());
    assert_eq!(buf[3] as u8, 0);
}

#[test]
fn strpct_null_buf_returns_null() {
    let r = unsafe { strpct(std::ptr::null_mut(), 16, 1, 3, 0) };
    assert!(r.is_null());
}

#[test]
fn strpct_zero_bufsize_returns_null() {
    let mut buf = [0 as c_char; 16];
    let r = unsafe { strpct(buf.as_mut_ptr(), 0, 1, 3, 0) };
    assert!(r.is_null());
}

#[test]
fn strspct_negative_when_denom_negative() {
    let mut buf = [0 as c_char; 16];
    let r = unsafe { strspct(buf.as_mut_ptr(), buf.len(), 1, -4, 0) };
    assert_eq!(r, buf.as_mut_ptr());
    assert_eq!(strpct_collect(&buf), b"-25".to_vec());
}

#[test]
fn strspct_negative_when_num_negative() {
    let mut buf = [0 as c_char; 16];
    let _ = unsafe { strspct(buf.as_mut_ptr(), buf.len(), -1, 4, 0) };
    assert_eq!(strpct_collect(&buf), b"-25".to_vec());
}

#[test]
fn strspct_double_negative_is_positive() {
    let mut buf = [0 as c_char; 16];
    let _ = unsafe { strspct(buf.as_mut_ptr(), buf.len(), -1, -4, 0) };
    assert_eq!(strpct_collect(&buf), b"25".to_vec());
}

#[test]
fn strspct_zero_does_not_carry_minus_sign() {
    let mut buf = [0 as c_char; 16];
    let _ = unsafe { strspct(buf.as_mut_ptr(), buf.len(), 0, -1, 0) };
    assert_eq!(strpct_collect(&buf), b"0".to_vec());

    let mut buf = [0 as c_char; 16];
    let _ = unsafe { strspct(buf.as_mut_ptr(), buf.len(), -0, 1, 2) };
    assert_eq!(strpct_collect(&buf), b"0.00".to_vec());
}

#[test]
fn strspct_negative_with_precision() {
    let mut buf = [0 as c_char; 16];
    let _ = unsafe { strspct(buf.as_mut_ptr(), buf.len(), -1, 100, 2) };
    assert_eq!(strpct_collect(&buf), b"-1.00".to_vec());
}

// ---------------------------------------------------------------------------
// getenv_r (NetBSD re-entrant getenv)
// ---------------------------------------------------------------------------

/// Serialize tests that touch the global env so concurrent test
/// runs don't observe each other's setenv mutations.
fn getenv_r_lock() -> std::sync::MutexGuard<'static, ()> {
    stdlib_env_lock()
}

#[test]
fn getenv_r_returns_zero_and_copies_value() {
    let _g = getenv_r_lock();
    let key = c"FRANKENLIBC_GETENV_R_TEST";
    let value = c"hello-from-getenv_r";
    unsafe { libc::setenv(key.as_ptr(), value.as_ptr(), 1) };

    let mut buf = [0 as c_char; 64];
    let r = unsafe { getenv_r(key.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    assert_eq!(r, 0);
    let got = unsafe { CStr::from_ptr(buf.as_ptr()) };
    assert_eq!(got, value);

    unsafe { libc::unsetenv(key.as_ptr()) };
}

#[test]
fn getenv_r_missing_variable_sets_enoent() {
    let _g = getenv_r_lock();
    let key = c"FRANKENLIBC_GETENV_R_MISSING_XYZZY";
    unsafe { libc::unsetenv(key.as_ptr()) };
    unsafe { *frankenlibc_abi::errno_abi::__errno_location() = 0 };
    let mut buf = [0 as c_char; 32];
    let r = unsafe { getenv_r(key.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    assert_eq!(r, -1);
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::ENOENT
    );
}

#[test]
fn getenv_r_undersized_buffer_sets_erange() {
    let _g = getenv_r_lock();
    let key = c"FRANKENLIBC_GETENV_R_BIG";
    let value = c"abcdefghijklmnopqrstuvwxyz"; // 26 bytes + NUL
    unsafe { libc::setenv(key.as_ptr(), value.as_ptr(), 1) };

    let mut buf = [0 as c_char; 8];
    unsafe { *frankenlibc_abi::errno_abi::__errno_location() = 0 };
    let r = unsafe { getenv_r(key.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    assert_eq!(r, -1);
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::ERANGE
    );

    unsafe { libc::unsetenv(key.as_ptr()) };
}

#[test]
fn getenv_r_exact_room_succeeds() {
    let _g = getenv_r_lock();
    let key = c"FRANKENLIBC_GETENV_R_EXACT";
    let value = c"five!"; // 5 bytes + NUL = 6
    unsafe { libc::setenv(key.as_ptr(), value.as_ptr(), 1) };

    let mut buf = [0 as c_char; 6];
    let r = unsafe { getenv_r(key.as_ptr(), buf.as_mut_ptr(), buf.len()) };
    assert_eq!(r, 0);
    assert_eq!(unsafe { CStr::from_ptr(buf.as_ptr()) }, value);

    unsafe { libc::unsetenv(key.as_ptr()) };
}

#[test]
fn getenv_r_null_name_sets_einval() {
    let mut buf = [0 as c_char; 16];
    unsafe { *frankenlibc_abi::errno_abi::__errno_location() = 0 };
    let r = unsafe { getenv_r(std::ptr::null(), buf.as_mut_ptr(), buf.len()) };
    assert_eq!(r, -1);
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::EINVAL
    );
}

#[test]
fn getenv_r_null_buf_sets_einval() {
    let key = c"PATH";
    unsafe { *frankenlibc_abi::errno_abi::__errno_location() = 0 };
    let r = unsafe { getenv_r(key.as_ptr(), std::ptr::null_mut(), 16) };
    assert_eq!(r, -1);
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::EINVAL
    );
}

#[test]
fn getenv_r_zero_buflen_with_set_value_returns_erange() {
    let _g = getenv_r_lock();
    let key = c"FRANKENLIBC_GETENV_R_ZEROBUF";
    let value = c"x";
    unsafe { libc::setenv(key.as_ptr(), value.as_ptr(), 1) };

    let mut buf = [0 as c_char; 4];
    unsafe { *frankenlibc_abi::errno_abi::__errno_location() = 0 };
    let r = unsafe { getenv_r(key.as_ptr(), buf.as_mut_ptr(), 0) };
    assert_eq!(r, -1);
    assert_eq!(
        unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
        libc::ERANGE
    );

    unsafe { libc::unsetenv(key.as_ptr()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn getenv_r_rejects_tracked_unterminated_value_from_putenv() {
    let _g = getenv_r_lock();
    let key = c"FRANKENLIBC_GETENV_R_UNTERMINATED";
    let assignment = b"FRANKENLIBC_GETENV_R_UNTERMINATED=value\0";

    unsafe {
        let raw = frankenlibc_abi::malloc_abi::malloc(assignment.len()).cast::<u8>();
        assert!(!raw.is_null());
        std::ptr::copy_nonoverlapping(assignment.as_ptr(), raw, assignment.len());
        assert_eq!(putenv(raw.cast()), 0);

        *raw.add(assignment.len() - 1) = b'X';
        *frankenlibc_abi::errno_abi::__errno_location() = 0;
        let mut buf = [0 as c_char; 32];
        let r = getenv_r(key.as_ptr(), buf.as_mut_ptr(), buf.len());
        assert_eq!(r, -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );

        *raw.add(assignment.len() - 1) = 0;
        assert_eq!(unsetenv(key.as_ptr()), 0);
        frankenlibc_abi::malloc_abi::free(raw.cast());
    }
}

// ---------------------------------------------------------------------------
// bsearch_r (NetBSD reentrant bsearch with thunk)
// ---------------------------------------------------------------------------

unsafe extern "C-unwind" fn bsearch_r_cmp_int(
    a: *const std::ffi::c_void,
    b: *const std::ffi::c_void,
    _thunk: *mut std::ffi::c_void,
) -> c_int {
    let av = unsafe { *(a as *const i32) };
    let bv = unsafe { *(b as *const i32) };
    av.cmp(&bv) as c_int
}

unsafe extern "C-unwind" fn bsearch_r_cmp_int_with_thunk(
    a: *const std::ffi::c_void,
    b: *const std::ffi::c_void,
    thunk: *mut std::ffi::c_void,
) -> c_int {
    let counter = thunk as *mut usize;
    unsafe {
        *counter += 1;
    }
    let av = unsafe { *(a as *const i32) };
    let bv = unsafe { *(b as *const i32) };
    av.cmp(&bv) as c_int
}

#[test]
fn bsearch_r_finds_existing_element() {
    let arr: [i32; 7] = [1, 3, 5, 7, 9, 11, 13];
    let key: i32 = 7;
    let p = unsafe {
        bsearch_r(
            (&key as *const i32).cast(),
            arr.as_ptr().cast(),
            arr.len(),
            std::mem::size_of::<i32>(),
            Some(bsearch_r_cmp_int),
            std::ptr::null_mut(),
        )
    };
    assert!(!p.is_null());
    assert_eq!(unsafe { *(p as *const i32) }, 7);
}

#[test]
fn bsearch_r_returns_null_for_missing() {
    let arr: [i32; 5] = [1, 3, 5, 7, 9];
    let key: i32 = 4;
    let p = unsafe {
        bsearch_r(
            (&key as *const i32).cast(),
            arr.as_ptr().cast(),
            arr.len(),
            std::mem::size_of::<i32>(),
            Some(bsearch_r_cmp_int),
            std::ptr::null_mut(),
        )
    };
    assert!(p.is_null());
}

#[test]
fn bsearch_r_finds_leftmost_and_rightmost() {
    let arr: [i32; 5] = [1, 3, 5, 7, 9];
    for needle in [1, 9] {
        let p = unsafe {
            bsearch_r(
                (&needle as *const i32).cast(),
                arr.as_ptr().cast(),
                arr.len(),
                std::mem::size_of::<i32>(),
                Some(bsearch_r_cmp_int),
                std::ptr::null_mut(),
            )
        };
        assert!(!p.is_null());
        assert_eq!(unsafe { *(p as *const i32) }, needle);
    }
}

#[test]
fn bsearch_r_passes_thunk_through_each_call() {
    let arr: [i32; 8] = [10, 20, 30, 40, 50, 60, 70, 80];
    let key: i32 = 50;
    let mut counter: usize = 0;
    let p = unsafe {
        bsearch_r(
            (&key as *const i32).cast(),
            arr.as_ptr().cast(),
            arr.len(),
            std::mem::size_of::<i32>(),
            Some(bsearch_r_cmp_int_with_thunk),
            (&mut counter as *mut usize).cast(),
        )
    };
    assert!(!p.is_null());
    assert_eq!(unsafe { *(p as *const i32) }, 50);
    // log2(8) = 3 — should take at most ~4 comparisons.
    assert!(counter > 0 && counter <= 4, "counter was {counter}");
}

#[test]
fn bsearch_r_null_inputs_return_null() {
    let key: i32 = 1;
    let arr: [i32; 1] = [1];
    assert!(
        unsafe {
            bsearch_r(
                std::ptr::null(),
                arr.as_ptr().cast(),
                1,
                4,
                Some(bsearch_r_cmp_int),
                std::ptr::null_mut(),
            )
        }
        .is_null()
    );
    assert!(
        unsafe {
            bsearch_r(
                (&key as *const i32).cast(),
                std::ptr::null(),
                1,
                4,
                Some(bsearch_r_cmp_int),
                std::ptr::null_mut(),
            )
        }
        .is_null()
    );
    assert!(
        unsafe {
            bsearch_r(
                (&key as *const i32).cast(),
                arr.as_ptr().cast(),
                1,
                4,
                None,
                std::ptr::null_mut(),
            )
        }
        .is_null()
    );
}

#[test]
fn bsearch_r_zero_size_or_count_returns_null() {
    let key: i32 = 1;
    let arr: [i32; 1] = [1];
    assert!(
        unsafe {
            bsearch_r(
                (&key as *const i32).cast(),
                arr.as_ptr().cast(),
                0,
                4,
                Some(bsearch_r_cmp_int),
                std::ptr::null_mut(),
            )
        }
        .is_null()
    );
    assert!(
        unsafe {
            bsearch_r(
                (&key as *const i32).cast(),
                arr.as_ptr().cast(),
                1,
                0,
                Some(bsearch_r_cmp_int),
                std::ptr::null_mut(),
            )
        }
        .is_null()
    );
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn bsearch_rejects_tracked_base_shorter_than_claimed_count() {
    let data = unsafe { malloc_tracked_i32s(&[1, 3]) };
    let key: i32 = 3;
    let result = unsafe {
        frankenlibc_abi::stdlib_abi::bsearch(
            (&key as *const i32).cast(),
            data.cast(),
            3,
            std::mem::size_of::<i32>(),
            Some(cmp_i32),
        )
    };
    assert!(result.is_null());
    unsafe { frankenlibc_abi::malloc_abi::free(data.cast()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn bsearch_rejects_tracked_key_shorter_than_width() {
    let arr: [i32; 3] = [1, 3, 5];
    let key = unsafe { frankenlibc_abi::malloc_abi::malloc(1) }.cast::<u8>();
    assert!(!key.is_null());
    unsafe { *key = 3 };

    let result = unsafe {
        frankenlibc_abi::stdlib_abi::bsearch(
            key.cast(),
            arr.as_ptr().cast(),
            arr.len(),
            std::mem::size_of::<i32>(),
            Some(cmp_i32),
        )
    };
    assert!(result.is_null());
    unsafe { frankenlibc_abi::malloc_abi::free(key.cast()) };
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn bsearch_r_rejects_tracked_base_shorter_than_claimed_count() {
    let data = unsafe { malloc_tracked_i32s(&[1, 3]) };
    let key: i32 = 3;
    let result = unsafe {
        bsearch_r(
            (&key as *const i32).cast(),
            data.cast(),
            3,
            std::mem::size_of::<i32>(),
            Some(bsearch_r_cmp_int),
            std::ptr::null_mut(),
        )
    };
    assert!(result.is_null());
    unsafe { frankenlibc_abi::malloc_abi::free(data.cast()) };
}

// ---------------------------------------------------------------------------
// Tests for reallocarr + pidfile_signal (bd-jt6vm)
// ---------------------------------------------------------------------------

#[test]
fn bd_jt6vm_reallocarr_allocates_and_returns_zero() {
    use frankenlibc_abi::stdlib_abi::reallocarr;
    let mut p: *mut std::ffi::c_void = std::ptr::null_mut();
    let rc = unsafe { reallocarr(&mut p, 8, 4) };
    assert_eq!(rc, 0);
    assert!(!p.is_null());
    let rc = unsafe { reallocarr(&mut p, 0, 4) };
    assert_eq!(rc, 0);
    assert!(p.is_null());
}

#[test]
fn bd_jt6vm_reallocarr_overflow_returns_eoverflow_without_modifying_ptr() {
    use frankenlibc_abi::stdlib_abi::reallocarr;
    let mut p: *mut std::ffi::c_void = std::ptr::null_mut();
    let rc = unsafe { reallocarr(&mut p, usize::MAX / 2, usize::MAX / 2) };
    assert_eq!(rc, libc::EOVERFLOW);
    assert!(p.is_null());
}

#[test]
fn bd_jt6vm_reallocarr_null_ptr_returns_einval() {
    use frankenlibc_abi::stdlib_abi::reallocarr;
    let rc = unsafe { reallocarr(std::ptr::null_mut(), 1, 4) };
    assert_eq!(rc, libc::EINVAL);
}

#[test]
fn bd_jt6vm_reallocarr_zero_size_frees_and_nulls_ptr() {
    use frankenlibc_abi::stdlib_abi::reallocarr;
    let mut p: *mut std::ffi::c_void = std::ptr::null_mut();
    assert_eq!(unsafe { reallocarr(&mut p, 4, 8) }, 0);
    assert!(!p.is_null());
    let rc = unsafe { reallocarr(&mut p, 1, 0) };
    assert_eq!(rc, 0);
    assert!(p.is_null());
}

#[test]
fn bd_jt6vm_pidfile_signal_missing_path_returns_enoent() {
    use std::ffi::CString;
    let path = CString::new("/no/such/pidfile_signal_test").unwrap();
    let mut other: libc::pid_t = -1;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { pidfile_signal(path.as_ptr(), 0, &mut other) };
    assert_eq!(rc, libc::ENOENT);
    assert_eq!(unsafe { *__errno_location() }, libc::ENOENT);
    assert_eq!(other, -1);
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn bd_jt6vm_pidfile_signal_rejects_tracked_unterminated_path() {
    let path = pidfile_temp_path("unterminated-signal");
    let raw = unsafe { malloc_unterminated(path.as_os_str().as_bytes()) };
    let mut other: libc::pid_t = -1;

    unsafe { *__errno_location() = 0 };
    let rc = unsafe { pidfile_signal(raw.cast_const(), 0, &mut other) };

    unsafe { frankenlibc_abi::malloc_abi::free(raw.cast()) };
    assert_eq!(rc, libc::EFAULT);
    assert_eq!(unsafe { *__errno_location() }, libc::EFAULT);
    assert_eq!(other, -1);
    assert!(!path.exists());
}

#[test]
fn bd_jt6vm_pidfile_signal_unlocked_pidfile_returns_enoent() {
    use std::ffi::CString;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "frankenlibc_pidfile_signal_unlocked_{}_{}.pid",
        std::process::id(),
        nonce
    ));
    std::fs::write(&path, std::process::id().to_string()).unwrap();
    let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
    let mut other: libc::pid_t = -1;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { pidfile_signal(cpath.as_ptr(), 0, &mut other) };
    assert_eq!(rc, libc::ENOENT);
    assert_eq!(other, -1);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn bd_jt6vm_pidfile_signal_self_with_signal_zero_succeeds() {
    use frankenlibc_abi::stdlib_abi::pidfile_signal;
    use std::ffi::CString;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "frankenlibc_pidfile_signal_{}_{}.pid",
        std::process::id(),
        nonce
    ));
    let file = std::fs::File::create(&path).unwrap();
    std::fs::write(&path, std::process::id().to_string()).unwrap();
    assert_eq!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
    let mut other: libc::pid_t = -1;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { pidfile_signal(cpath.as_ptr(), 0, &mut other) };
    assert_eq!(rc, 0, "pidfile_signal(self, 0) should succeed");
    assert_eq!(other, std::process::id() as libc::pid_t);
    drop(file);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn bd_jt6vm_pidfile_signal_locked_malformed_pid_returns_einval() {
    use frankenlibc_abi::stdlib_abi::pidfile_signal;
    use std::ffi::CString;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!(
        "frankenlibc_pidfile_signal_bad_{}_{}.pid",
        std::process::id(),
        nonce
    ));
    let file = std::fs::File::create(&path).unwrap();
    std::fs::write(&path, format!("{}\n", std::process::id())).unwrap();
    assert_eq!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
    let mut other: libc::pid_t = -1;
    unsafe { *__errno_location() = 0 };
    let rc = unsafe { pidfile_signal(cpath.as_ptr(), 0, &mut other) };
    assert_eq!(rc, libc::EINVAL);
    assert_eq!(unsafe { *__errno_location() }, libc::EINVAL);
    assert_eq!(other, -1);
    drop(file);
    let _ = std::fs::remove_file(&path);
}

// ---------------------------------------------------------------------------
// Restored host-differential arms (bd-cb59r9)
//
// These existed and were deleted by bd829b12f (2026-06-26 23:34:25, "stdlib/
// random: glibc-exact System V random types"), which cut 332 lines from this
// file while describing only random-generator work. A deleted test cannot fail,
// so nothing flagged it; six of the eleven casualties were later re-discovered
// and re-filed as fresh "missing coverage" beads. Recovered with
//   git diff bd829b12f..bd829b12f~1 -- crates/frankenlibc-abi/tests/stdlib_abi_test.rs
// rather than rewritten. Audit: bd-bldxfy.
//
// RETIRED, NOT RESTORED: getdomainname_null_pointer_matches_host_errno asserted
// that glibc's getdomainname(NULL, 1) returns -1/EFAULT. Re-measured on live
// glibc 2.42 before restoring it — the call SEGFAULTS (a C probe exits 139),
// which is what bd-crp0rw independently established. Its premise is refuted, so
// restoring it would crash this binary rather than test anything. It stays
// deleted deliberately.
// ---------------------------------------------------------------------------

#[test]
fn ctermid_matches_host_static_and_caller_buffers() {
    let host_static = unsafe { libc::ctermid(ptr::null_mut()) };
    let abi_static = unsafe { ctermid(ptr::null_mut()) };
    assert!(!host_static.is_null());
    assert!(!abi_static.is_null());
    let host_static_value = unsafe { CStr::from_ptr(host_static) };
    let abi_static_value = unsafe { CStr::from_ptr(abi_static) };
    assert_eq!(abi_static_value.to_bytes(), host_static_value.to_bytes());

    let mut host_buf = [0 as c_char; 32];
    let mut abi_buf = [0 as c_char; 32];
    let host_out = unsafe { libc::ctermid(host_buf.as_mut_ptr()) };
    let abi_out = unsafe { ctermid(abi_buf.as_mut_ptr()) };
    assert_eq!(host_out, host_buf.as_mut_ptr());
    assert_eq!(abi_out, abi_buf.as_mut_ptr());
    let host_buf_value = unsafe { CStr::from_ptr(host_buf.as_ptr()) };
    let abi_buf_value = unsafe { CStr::from_ptr(abi_buf.as_ptr()) };
    assert_eq!(abi_buf_value.to_bytes(), host_buf_value.to_bytes());
}

#[test]
fn pathconf_and_fpathconf_match_host_for_root_limits() {
    let root = c"/";
    for name in [libc::_PC_NAME_MAX, libc::_PC_PATH_MAX] {
        let host = unsafe { libc::pathconf(root.as_ptr(), name) };
        assert!(
            host > 0,
            "host pathconf(/, {name}) should expose a positive stable limit"
        );
        let abi = unsafe { pathconf(root.as_ptr(), name) };
        assert_eq!(abi, host, "pathconf(/, {name}) should match host libc");
    }

    let fd = unsafe { libc::open(root.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
    assert!(fd >= 0, "opening / as a directory should succeed");
    for name in [libc::_PC_NAME_MAX, libc::_PC_PATH_MAX] {
        let host = unsafe { libc::fpathconf(fd, name) };
        assert!(
            host > 0,
            "host fpathconf(/, {name}) should expose a positive stable limit"
        );
        let abi = unsafe { fpathconf(fd, name) };
        assert_eq!(abi, host, "fpathconf(/, {name}) should match host libc");
    }
    let _ = unsafe { libc::close(fd) };
}

/// `qgcvt`'s precision contract, against strings MEASURED on the running glibc.
///
/// This arm used to assert `qgcvt_x87` equalled
/// `frankenlibc_core::stdlib::ecvt::render_pct_g(value, ndigit.max(0).min(512))`
/// — fl's own f64 `%g` renderer. That is a SELF-COMPARISON: it pins whatever fl
/// does, and it pinned two things the incumbent does not do. Measured with a C
/// probe against glibc 2.42 (bd-4dipf6's sibling work, 296fa19e5):
///
/// ```text
///   qgcvt(pi, 21)         3.14159265358979323851
///   qgcvt(pi, 22)         3.14159265358979323851   <- CLAMPED at 21, not 512
///   qgcvt(pi, 512)        3.14159265358979323851
///   qgcvt(pi, INT_MAX)    3.14159265358979323851
///   qgcvt(pi, -2)         3.14159                  <- default 6, not precision 0
///   qgcvt(pi, 0)          3
/// ```
///
/// The old expectation also carried the f64 narrowing: `render_pct_g` cannot
/// produce a long double's digits, because it goes through an `f64`.
///
/// MEASURE THE VALUE THIS TEST ACTUALLY SUPPLIES. `x87(v)` widens an `f64`, so
/// the number under test is `(long double)3.141592653589793`, NOT the literal
/// `3.14159265358979323846...L`. Those are different numbers and their digits
/// diverge at the seventeenth place. I first wrote these expectations from a
/// probe of the long-double literal and the arm failed with
/// `left: "3.1415926535897931"  right: "3.1415926535897932"` — fl was right and
/// the expectation was measured on the wrong value. Re-probed with
/// `(long double)` casts of these exact `f64`s:
///
/// ```text
///   (ld)f64_pi     17  3.1415926535897931      21  3.141592653589793116
///   (ld)999999.5    6  1e+06                   17  999999.5
///   (ld)9.9999e-5   6  9.9999e-05              17  9.9999000000000003e-05
/// ```
///
/// So this now asserts the CONTRACT — the clamp, the negative-means-default rule,
/// and a handful of exact glibc strings — instead of fl against itself.
#[test]
#[allow(clippy::approx_constant)]
fn qgcvt_precision_contract_matches_measured_glibc() {
    let mut buf = [0 as libc::c_char; 640];
    let mut render = |value: f64, ndigit: libc::c_int| -> String {
        let encoded = x87(value);
        let result = unsafe { qgcvt_x87(ndigit, buf.as_mut_ptr(), encoded.as_ptr()) };
        unsafe { std::ffi::CStr::from_ptr(result) }
            .to_string_lossy()
            .into_owned()
    };

    // Exact strings read off the running glibc.
    let pi = 3.141592653589793_f64;
    assert_eq!(render(pi, 0), "3");
    assert_eq!(render(pi, 1), "3");
    assert_eq!(render(pi, 6), "3.14159");
    assert_eq!(render(pi, 17), "3.1415926535897931");
    assert_eq!(render(pi, 21), "3.141592653589793116");
    assert_eq!(render(999_999.5, 6), "1e+06");
    assert_eq!(render(999_999.5, 17), "999999.5");
    assert_eq!(render(9.9999e-5, 0), "0.0001");
    assert_eq!(render(9.9999e-5, 6), "9.9999e-05");
    assert_eq!(render(9.9999e-5, 17), "9.9999000000000003e-05");
    assert_eq!(render(0.0, 6), "0");
    assert_eq!(render(-0.0, 6), "-0");

    // NEGATIVE ndigit is "no precision" — glibc's %g default of 6 — NOT 0.
    // The old `ndigit.max(0)` collapsed these two and answered "3" for both.
    for value in [pi, 999_999.5, 9.9999e-5] {
        assert_eq!(
            render(value, -2),
            render(value, 6),
            "negative ndigit must render as the %g default of 6, not as 0"
        );
    }
    assert_ne!(
        render(pi, -2),
        render(pi, 0),
        "negative ndigit and 0 are different answers; collapsing them is the \
         defect this arm exists to catch"
    );

    // CLAMPED at the long double's decimal width. Everything at or above 21 is
    // the same string, so 512 and INT_MAX cannot widen it.
    for value in [pi, 9.9999e-5, 999_999.5, 0.0, -0.0] {
        let at21 = render(value, 21);
        for ndigit in [22, 512, libc::c_int::MAX] {
            assert_eq!(
                render(value, ndigit),
                at21,
                "qgcvt({value:?}, {ndigit}) must clamp to the 21-digit answer"
            );
        }
    }

    // Non-finite values render as words at every precision.
    for value in [f64::INFINITY, f64::NEG_INFINITY, f64::NAN, -f64::NAN] {
        let at6 = render(value, 6);
        assert!(
            at6.contains("inf") || at6.contains("nan"),
            "qgcvt({value:?}, 6) = {at6:?} should be a non-finite word"
        );
        assert_eq!(render(value, 512), at6, "non-finite must ignore precision");
    }
}

#[test]
fn sched_getcpu_rseq_matches_pinned_cpu_and_syscall() {
    // Verifies the rseq `cpu_id` fast path is CORRECT (not merely non-negative): pin this thread
    // to a single CPU from its own affinity set, yield, then sched_getcpu (rseq) must report
    // exactly that CPU and agree with the raw SYS_getcpu syscall.
    unsafe {
        let sz = std::mem::size_of::<libc::cpu_set_t>();
        let mut orig: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, sz, &mut orig) != 0 {
            return; // can't query affinity — skip
        }
        let mut target = -1i32;
        for c in 0..libc::CPU_SETSIZE {
            if libc::CPU_ISSET(c as usize, &orig) {
                target = c;
                break;
            }
        }
        if target < 0 {
            return;
        }
        let mut one: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(target as usize, &mut one);
        if libc::sched_setaffinity(0, sz, &one) != 0 {
            return; // couldn't pin (cpuset/permission) — skip
        }
        libc::sched_yield();
        let mut sys_cpu: u32 = u32::MAX;
        libc::syscall(
            libc::SYS_getcpu,
            &mut sys_cpu as *mut u32,
            std::ptr::null_mut::<u32>(),
            std::ptr::null_mut::<libc::c_void>(),
        );
        let fl_cpu = sched_getcpu();
        // Restore the original affinity before asserting.
        let _ = libc::sched_setaffinity(0, sz, &orig);

        assert_eq!(fl_cpu, target, "sched_getcpu must report the pinned CPU");
        assert_eq!(
            fl_cpu as u32, sys_cpu,
            "sched_getcpu (rseq) must equal the SYS_getcpu syscall on a pinned thread"
        );
    }
}

#[test]
fn wave35_random_r_never_touches_state_minus_one_and_preserves_type0_fields() {
    #[repr(C)]
    struct GlibcRandomData {
        fptr: *mut i32,
        rptr: *mut i32,
        state: *mut i32,
        rand_type: c_int,
        rand_deg: c_int,
        rand_sep: c_int,
        end_ptr: *mut i32,
    }
    unsafe {
        // Place `rd.state` at offset 0 of an RW page immediately following a
        // PROT_NONE guard page. `random_r` and `srandom_r` must NEVER access
        // `state[-1]` (matching glibc `__random_r` / `__srandom_r`).
        let page = libc::sysconf(libc::_SC_PAGESIZE) as usize;
        let map = libc::mmap(
            std::ptr::null_mut(),
            page * 2,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        assert_ne!(map, libc::MAP_FAILED);
        assert_eq!(libc::mprotect(map, page, libc::PROT_NONE), 0);
        let state_ptr = map.cast::<u8>().add(page).cast::<i32>();
        state_ptr.write(12345);

        let sentinel_f = 0x1111_0000usize as *mut i32;
        let sentinel_r = 0x2222_0000usize as *mut i32;
        let sentinel_e = 0x3333_0000usize as *mut i32;
        let mut rd = GlibcRandomData {
            fptr: sentinel_f,
            rptr: sentinel_r,
            state: state_ptr,
            rand_type: 0,
            rand_deg: 0,
            rand_sep: 0,
            end_ptr: sentinel_e,
        };
        let mut out = 0i32;
        assert_eq!(
            frankenlibc_abi::stdlib_abi::srandom_r(1, (&raw mut rd).cast()),
            0
        );
        assert_eq!(rd.fptr, sentinel_f);
        assert_eq!(rd.rptr, sentinel_r);
        assert_eq!(rd.end_ptr, sentinel_e);
        assert_eq!(
            frankenlibc_abi::stdlib_abi::random_r((&raw mut rd).cast(), &mut out),
            0
        );
        assert_eq!(out, 1_103_527_590);
        assert_eq!(rd.fptr, sentinel_f);
        assert_eq!(rd.rptr, sentinel_r);
        assert_eq!(rd.end_ptr, sentinel_e);

        // TYPE_3 (deg=31) at page start (no state[-1]): srandom_r + random_r must not SIGSEGV.
        let mut rd3 = GlibcRandomData {
            fptr: state_ptr.add(3),
            rptr: state_ptr,
            state: state_ptr,
            rand_type: 3,
            rand_deg: 31,
            rand_sep: 3,
            end_ptr: state_ptr.add(31),
        };
        assert_eq!(
            frankenlibc_abi::stdlib_abi::srandom_r(42, (&raw mut rd3).cast()),
            0
        );
        let mut out3 = -1i32;
        assert_eq!(
            frankenlibc_abi::stdlib_abi::random_r((&raw mut rd3).cast(), &mut out3),
            0
        );
        assert!(out3 >= 0);

        // TSM bounds check: undersized tracked heap allocation for TYPE_3 (needs 124B) -> EINVAL.
        let small = frankenlibc_abi::malloc_abi::malloc(16).cast::<i32>();
        assert!(!small.is_null());
        let mut rd_bad = GlibcRandomData {
            fptr: small.add(3),
            rptr: small,
            state: small,
            rand_type: 3,
            rand_deg: 31,
            rand_sep: 3,
            end_ptr: small.add(31),
        };
        *__errno_location() = 0;
        assert_eq!(
            frankenlibc_abi::stdlib_abi::random_r((&raw mut rd_bad).cast(), &mut out3),
            -1
        );
        assert_eq!(*__errno_location(), libc::EINVAL);
        frankenlibc_abi::malloc_abi::free(small.cast());

        // flush_old_generator safety: a malloc'd TYPE_3 state without a leading
        // encoding word must NOT write to state[-1] (heap metadata) during initstate_r.
        let exact = frankenlibc_abi::malloc_abi::malloc(31 * 4).cast::<i32>();
        assert!(!exact.is_null());
        let mut rd_exact = GlibcRandomData {
            fptr: exact.add(3),
            rptr: exact,
            state: exact,
            rand_type: 3,
            rand_deg: 31,
            rand_sep: 3,
            end_ptr: exact.add(31),
        };
        assert_eq!(
            frankenlibc_abi::stdlib_abi::srandom_r(7, (&raw mut rd_exact).cast()),
            0
        );
        let mut fresh_buf = [0 as libc::c_char; 128];
        assert_eq!(
            frankenlibc_abi::stdlib_abi::initstate_r(
                99,
                fresh_buf.as_mut_ptr(),
                fresh_buf.len(),
                (&raw mut rd_exact).cast(),
            ),
            0
        );
        frankenlibc_abi::malloc_abi::free(exact.cast());

        // flush_old_generator one-past-end guard: if `state` points one-past-end
        // of a tracked heap buffer (`known_remaining(state) == Some(0)`),
        // `state.sub(1)` lies INSIDE that heap buffer and MUST NOT be overwritten!
        let guard_alloc = frankenlibc_abi::malloc_abi::malloc(16).cast::<i32>();
        assert!(!guard_alloc.is_null());
        for i in 0..4 {
            guard_alloc.add(i).write(0x55aa_1234_u32 as i32);
        }
        let one_past = guard_alloc.add(4);
        let mut rd_one_past = GlibcRandomData {
            fptr: one_past,
            rptr: one_past,
            state: one_past,
            rand_type: 0,
            rand_deg: 0,
            rand_sep: 0,
            end_ptr: one_past,
        };
        let mut fresh_buf2 = [0 as libc::c_char; 128];
        assert_eq!(
            frankenlibc_abi::stdlib_abi::initstate_r(
                123,
                fresh_buf2.as_mut_ptr(),
                fresh_buf2.len(),
                (&raw mut rd_one_past).cast(),
            ),
            0
        );
        assert_eq!(
            guard_alloc.add(3).read(),
            0x55aa_1234_u32 as i32,
            "flush_old_generator must not clobber state[-1] when state is one-past-end"
        );
        frankenlibc_abi::malloc_abi::free(guard_alloc.cast());

        assert_eq!(libc::munmap(map, page * 2), 0);
    }
}

#[test]
fn wave38_setstate_r_invalid_statebuf_does_not_mutate_old_generator() {
    #[repr(C)]
    struct GlibcRandomData {
        fptr: *mut i32,
        rptr: *mut i32,
        state: *mut i32,
        rand_type: libc::c_int,
        rand_deg: libc::c_int,
        rand_sep: libc::c_int,
        end_ptr: *mut i32,
    }

    unsafe {
        let mut state_a = [0i32; 32];
        let mut rd = std::mem::zeroed::<GlibcRandomData>();
        assert_eq!(
            frankenlibc_abi::stdlib_abi::initstate_r(
                42,
                state_a.as_mut_ptr().cast(),
                state_a.len() * std::mem::size_of::<i32>(),
                (&raw mut rd).cast(),
            ),
            0
        );
        // Advance the generator so the live cursor differs from state_a[0].
        let mut out = 0i32;
        assert_eq!(
            frankenlibc_abi::stdlib_abi::random_r((&raw mut rd).cast(), &mut out),
            0
        );
        let before_header = state_a[0];

        // Pass an invalid statebuf (negative encoding -> rear < 0 -> EINVAL).
        let mut bad_state = [-1i32; 32];
        *frankenlibc_abi::errno_abi::__errno_location() = 0;
        let rc = frankenlibc_abi::stdlib_abi::setstate_r(
            bad_state.as_mut_ptr().cast(),
            (&raw mut rd).cast(),
        );
        assert_eq!(rc, -1);
        assert_eq!(
            *frankenlibc_abi::errno_abi::__errno_location(),
            libc::EINVAL
        );
        assert_eq!(
            state_a[0], before_header,
            "failed setstate_r must not flush/mutate the previously bound generator header"
        );
    }
}
