//! Differential gate for normalizing calendar fields, with both conventional
//! POSIX time and the leap-counting scale used by TZif right/* zones.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use frankenlibc_abi::time_abi as fl;

unsafe extern "C" {
    fn tzset();
}

fn mk(year: i32, mon: i32, mday: i32, hour: i32, min: i32, sec: i32) -> libc::tm {
    let mut t: libc::tm = unsafe { std::mem::zeroed() };
    t.tm_year = year - 1900;
    t.tm_mon = mon;
    t.tm_mday = mday;
    t.tm_hour = hour;
    t.tm_min = min;
    t.tm_sec = sec;
    t.tm_isdst = 0;
    t
}

fn fields(t: &libc::tm) -> (i32, i32, i32, i32, i32, i32, i32, i32) {
    (
        t.tm_year, t.tm_mon, t.tm_mday, t.tm_hour, t.tm_min, t.tm_sec, t.tm_wday, t.tm_yday,
    )
}

#[test]
fn mktime_normalization_matches_glibc_utc() {
    unsafe {
        std::env::set_var("TZ", "UTC");
        tzset();
    }

    let cases: &[libc::tm] = &[
        mk(2024, 0, 1, 0, 0, 0),      // ordinary
        mk(2021, 2, 14, 9, 30, 15),   // ordinary
        mk(2024, 1, 29, 12, 0, 0),    // leap day
        mk(2023, 1, 29, 12, 0, 0),    // Feb 29 in a non-leap year -> Mar 1
        mk(2024, 12, 1, 0, 0, 0),     // month 12 -> next year Jan
        mk(2024, 13, 1, 0, 0, 0),     // month 13 -> Feb next year
        mk(2024, -1, 15, 0, 0, 0),    // month -1 -> previous Dec
        mk(2024, 0, 0, 0, 0, 0),      // mday 0 -> last day of prev month
        mk(2024, 0, 32, 0, 0, 0),     // mday 32 -> Feb 1
        mk(2024, 0, 1, 25, 0, 0),     // hour 25 -> next day 01:00
        mk(2024, 0, 1, -1, 0, 0),     // hour -1 -> prev day 23:00
        mk(2024, 0, 1, 0, 0, 60),     // sec 60 -> next minute
        mk(2024, 0, 1, 0, 0, 61),     // sec 61
        mk(2024, 0, 1, 0, 70, 0),     // min 70 -> +1h10m
        mk(2024, 0, 1, 0, -5, -5),    // negative min+sec borrow
        mk(1969, 11, 31, 23, 59, 59), // just before the epoch (negative result)
        mk(1970, 0, 1, 0, 0, 0),      // the epoch
        mk(2000, 0, 1, 0, 0, 0),      // y2k
        mk(2038, 0, 19, 3, 14, 8),    // past the 32-bit wrap
        mk(2024, 5, 100, 0, 0, 0),    // large mday carry
    ];

    let mut mism = Vec::new();
    for (i, c) in cases.iter().enumerate() {
        let mut tg = *c;
        let mut tf = *c;
        let eg = unsafe { libc::mktime(&mut tg) };
        let ef = unsafe { fl::mktime(&mut tf) };
        if eg != ef as libc::time_t || fields(&tg) != fields(&tf) {
            mism.push(format!(
                "case {i}: in y={} mon={} mday={} {}:{}:{}\n  glibc epoch={} fields={:?}\n  fl    epoch={} fields={:?}",
                c.tm_year + 1900, c.tm_mon, c.tm_mday, c.tm_hour, c.tm_min, c.tm_sec,
                eg, fields(&tg), ef, fields(&tf)
            ));
        }
    }
    assert!(
        mism.is_empty(),
        "mktime diverged from glibc (UTC):\n{}",
        mism.join("\n")
    );
    // Keep process-global TZ changes sequential within this test binary.
    leap_zone_matches_glibc();
}

fn leap_zone_matches_glibc() {
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd};

    // Build a TZif v1 with a +01:00 fixed offset, two inserted seconds
    // and one deleted second. No dependency on the optional right/* data.
    let mut bytes = b"TZif".to_vec();
    bytes.resize(20, 0);
    for value in [0_i32, 0, 3, 0, 1, 4, 3600] {
        bytes.extend(value.to_be_bytes());
    }
    bytes.extend(b"\0\0ZZZ\0");
    let leaps = [(78_796_800_i32, 1_i32), (94_694_401, 2), (126_230_401, 1)];
    for (instant, correction) in leaps {
        bytes.extend(instant.to_be_bytes());
        bytes.extend(correction.to_be_bytes());
    }
    let fd = unsafe { libc::memfd_create(c"tzif-leaps".as_ptr(), libc::MFD_CLOEXEC) };
    assert!(fd >= 0);
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    file.write_all(&bytes).unwrap();
    unsafe {
        std::env::set_var("TZ", format!("/proc/self/fd/{}", file.as_raw_fd()));
        tzset();
        fl::tzset();
    }
    for (transition, _) in leaps {
        for delta in [-86_400, -2, -1, 0, 1, 2, 86_400] {
            let t = i64::from(transition) + delta;
            for utc in [false, true] {
                let mut host = mk(1970, 0, 1, 0, 0, 0);
                let mut native = host;
                let (hp, np) = unsafe {
                    if utc {
                        (libc::gmtime_r(&t, &mut host), fl::gmtime_r(&t, &mut native))
                    } else {
                        (
                            libc::localtime_r(&t, &mut host),
                            fl::localtime_r(&t, &mut native),
                        )
                    }
                };
                assert!(!hp.is_null() && !np.is_null());
                if delta == 0 {
                    assert_eq!(host.tm_sec, if transition == 126_230_401 { 0 } else { 60 });
                }
                assert_eq!(native.tm_gmtoff, host.tm_gmtoff);
                assert_eq!(fields(&native), fields(&host), "instant={t} utc={utc}");
                for second in [host.tm_sec, -1, 0, 58, 59, 60, 61] {
                    let mut a = host;
                    let mut b = native;
                    a.tm_sec = second;
                    b.tm_sec = second;
                    let (expected, actual) = unsafe {
                        if utc {
                            (libc::timegm(&mut a), fl::timegm(&mut b))
                        } else {
                            (libc::mktime(&mut a), fl::mktime(&mut b))
                        }
                    };
                    assert_eq!(
                        (actual, fields(&b)),
                        (expected, fields(&a)),
                        "instant={t} utc={utc} sec={second}"
                    );
                    if second == host.tm_sec {
                        assert_eq!(actual, t);
                    }
                    if actual == -1 {
                        assert_eq!(
                            unsafe { *frankenlibc_abi::errno_abi::__errno_location() },
                            libc::EOVERFLOW
                        );
                    }
                }
            }
        }
    }
}
