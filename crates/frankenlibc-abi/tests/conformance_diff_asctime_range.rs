//! Differential gate for asctime/ctime range + out-of-range handling vs glibc.
//!
//! Regressions covered here:
//!  1. The non-reentrant `asctime`/`ctime` wrongly returned NULL for years that
//!     overflow the 26-byte reentrant buffer (e.g. 10000). glibc's non-reentrant
//!     form uses a wider static buffer and succeeds, bounded only by `tm_year +
//!     1900` overflowing `int`. (`asctime_r`/`ctime_r` correctly still cap at 26
//!     and return NULL — also checked here.)
//!  2. An out-of-range `tm_wday`/`tm_mon` wrapped to a real name (rem_euclid)
//!     instead of glibc's literal `"???"`.
//!  3. NULL returns lost errno on formatting or local time conversion failure.
//!
//! fl is called via its Rust paths; glibc via dlsym on libc.so.6 (bypassing fl's
//! no_mangle interposition of the same symbols).
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use frankenlibc_abi::time_abi as fl;
use std::ffi::{CStr, c_char, c_int, c_void};

const RTLD_NOW: c_int = 2;
// glibc's ctime and asctime share a single static buffer.
static CALENDAR: std::sync::Mutex<()> = std::sync::Mutex::new(());

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}
type AscFn = extern "C" fn(*const libc::tm) -> *mut c_char;
type AscRFn = extern "C" fn(*const libc::tm, *mut c_char) -> *mut c_char;
type CtimeFn = extern "C" fn(*const i64) -> *mut c_char;
type CtimeRFn = extern "C" fn(*const i64, *mut c_char) -> *mut c_char;

fn sym(h: *mut c_void, name: &CStr) -> *mut c_void {
    // SAFETY: the live libc handle and NUL-terminated symbol come from these tests.
    let p = unsafe { dlsym(h, name.as_ptr()) };
    assert!(!p.is_null(), "missing libc symbol {name:?}");
    p
}

fn observe(
    seed: c_int,
    reentrant: bool,
    call: impl FnOnce(*mut c_char) -> *mut c_char,
) -> (c_int, Option<Vec<u8>>) {
    let mut buf = [0x55 as c_char; 28];
    let dst = buf.as_mut_ptr().wrapping_add(1);
    // SAFETY: this test thread owns its errno cell throughout the call.
    let slot = unsafe { libc::__errno_location() };
    // SAFETY: the slot remains live on this thread.
    unsafe { *slot = seed };
    let result = call(dst);
    // SAFETY: capture the same cell before assertions or allocation.
    let error = unsafe { *slot };
    if reentrant {
        assert_eq!((buf[0], buf[27]), (0x55, 0x55));
        if !result.is_null() {
            assert_eq!(result, dst);
            assert!(buf[1..27].contains(&0), "unterminated result");
        }
    }
    let text = if result.is_null() {
        None
    } else {
        // SAFETY: successful calls return the checked destination or a static
        // C string. CALENDAR prevents either test from overwriting the latter.
        Some(
            unsafe { CStr::from_ptr(result) }
                .to_bytes_with_nul()
                .to_vec(),
        )
    };
    (error, text)
}

fn mk(
    year: c_int,
    mon: c_int,
    mday: c_int,
    hour: c_int,
    min: c_int,
    sec: c_int,
    wday: c_int,
) -> libc::tm {
    // SAFETY: zero is valid for all integer fields and the zone pointer.
    let mut t: libc::tm = unsafe { core::mem::zeroed() };
    t.tm_year = year;
    t.tm_mon = mon;
    t.tm_mday = mday;
    t.tm_hour = hour;
    t.tm_min = min;
    t.tm_sec = sec;
    t.tm_wday = wday;
    t
}

#[test]
fn asctime_range_matches_glibc() {
    let _guard = CALENDAR.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: libc's soname is NUL-terminated and the handle stays open.
    let h = unsafe { dlopen(c"libc.so.6".as_ptr(), RTLD_NOW) };
    assert!(!h.is_null());
    // SAFETY: the types match the respective glibc declarations.
    let g_asctime: AscFn = unsafe { core::mem::transmute(sym(h, c"asctime")) };
    // SAFETY: asctime_r takes a tm and a writable 26-byte buffer.
    let g_asctime_r: AscRFn = unsafe { core::mem::transmute(sym(h, c"asctime_r")) };

    // SAFETY: both FrankenLibC entry points explicitly handle null input.
    // Exercise that extension without requiring it of the host.
    unsafe {
        assert_eq!(
            observe(7777, false, |_| fl::asctime(std::ptr::null())),
            (libc::EINVAL, None)
        );
        assert_eq!(
            observe(7777, true, |buf| fl::asctime_r(std::ptr::null(), buf)),
            (libc::EINVAL, None)
        );
    }

    // (tm_year offset from 1900 already applied by caller via raw field)
    let cases = [
        ("normal 2025", mk(125, 0, 2, 3, 4, 5, 3)),
        ("year 10000", mk(10000 - 1900, 0, 2, 3, 4, 5, 3)),
        ("year 100000", mk(100000 - 1900, 0, 2, 3, 4, 5, 3)),
        ("wday=8 out of range", mk(125, 0, 2, 3, 4, 5, 8)),
        ("mon=13 out of range", mk(125, 13, 2, 3, 4, 5, 3)),
        ("wday=-1", mk(125, 0, 2, 3, 4, 5, -1)),
        (
            "year overflow tm_year=INT_MAX",
            mk(c_int::MAX, 0, 2, 3, 4, 5, 3),
        ),
        (
            "year just-overflow",
            mk(c_int::MAX - 1900 + 1, 0, 2, 3, 4, 5, 3),
        ),
        (
            "year max non-overflow",
            mk(c_int::MAX - 1900, 0, 2, 3, 4, 5, 3),
        ),
    ];

    for (name, tm) in cases {
        for seed in [0, 7777] {
            // SAFETY: tm is initialized and observe provides 26 writable bytes.
            unsafe {
                assert_eq!(
                    observe(seed, false, |_| fl::asctime(&tm)),
                    observe(seed, false, |_| g_asctime(&tm)),
                    "asctime[{name}] seed={seed}"
                );
                assert_eq!(
                    observe(seed, true, |buf| fl::asctime_r(&tm, buf)),
                    observe(seed, true, |buf| g_asctime_r(&tm, buf)),
                    "asctime_r[{name}] seed={seed}"
                );
            }
        }
    }
}

#[test]
fn ctime_range_matches_glibc() {
    let _guard = CALENDAR.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: libc's soname is NUL-terminated and the handle stays open.
    let h = unsafe { dlopen(c"libc.so.6".as_ptr(), RTLD_NOW) };
    assert!(!h.is_null());
    // SAFETY: both signatures match glibc on Linux LP64.
    let g_ctime: CtimeFn = unsafe { core::mem::transmute(sym(h, c"ctime")) };
    // SAFETY: ctime_r takes a time_t pointer and a writable 26-byte buffer.
    let g_ctime_r: CtimeRFn = unsafe { core::mem::transmute(sym(h, c"ctime_r")) };
    // SAFETY: tzset takes no arguments. Initialize both zones before seeding
    // errno so a first-use timezone file lookup cannot affect the comparison.
    unsafe {
        let g_tzset: extern "C" fn() = core::mem::transmute(sym(h, c"tzset"));
        g_tzset();
        fl::tzset();
    }

    // Both implementations use the process zone. Include a date well past
    // the UTC boundary so the 26-byte limit is exercised west of UTC too.
    let epochs = [
        0,
        1_700_000_000,
        253_402_300_799, // 9999-12-31T23:59:59Z
        253_402_300_800, // 10000-01-01T00:00:00Z (year 10000 — was NULL in fl)
        253_402_473_600,
        i64::MAX / 4,
        i64::MAX,
        i64::MIN,
        -1,
    ];
    for e in epochs {
        for seed in [0, 7777] {
            // SAFETY: e is a live time_t and observe provides 26 writable bytes.
            unsafe {
                assert_eq!(
                    observe(seed, false, |_| fl::ctime(&e)),
                    observe(seed, false, |_| g_ctime(&e)),
                    "ctime[{e}] seed={seed}"
                );
                assert_eq!(
                    observe(seed, true, |buf| fl::ctime_r(&e, buf)),
                    observe(seed, true, |buf| g_ctime_r(&e, buf)),
                    "ctime_r[{e}] seed={seed}"
                );
            }
        }
    }
}
