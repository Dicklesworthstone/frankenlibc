#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::ffi::{CStr, c_char};
use std::process::Command;

#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;

type Parse = unsafe extern "C" fn(*const c_char, *const c_char, *mut libc::tm) -> *mut c_char;

fn parse(f: Parse, input: &CStr, fmt: &CStr) -> Option<(usize, [i32; 9], i64, Vec<u8>)> {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let end = unsafe { f(input.as_ptr(), fmt.as_ptr(), &mut tm) };
    if end.is_null() {
        return None;
    }
    let zone = if tm.tm_zone.is_null() {
        Vec::new()
    } else {
        unsafe { CStr::from_ptr(tm.tm_zone) }.to_bytes().to_vec()
    };
    Some((
        unsafe { end.offset_from(input.as_ptr()) } as usize,
        [
            tm.tm_year,
            tm.tm_mon,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec,
            tm.tm_wday,
            tm.tm_yday,
            tm.tm_isdst,
        ],
        tm.tm_gmtoff,
        zone,
    ))
}

#[test]
fn epoch_directive_uses_the_local_calendar() {
    const CHILD: &str = "FRANKENLIBC_STRPTIME_EPOCH_CHILD";
    if std::env::var_os(CHILD).is_none() {
        for zone in ["UTC0", "EST5EDT,M3.2.0/2,M11.1.0/2", "IST-5:30"] {
            let result = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "epoch_directive_uses_the_local_calendar"])
                .env(CHILD, "1")
                .env("TZ", zone)
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{zone}: {}",
                String::from_utf8_lossy(&result.stdout)
            );
        }
        return;
    }
    let candidate = frankenlibc_abi::time_abi::strptime;
    let host: Parse = unsafe { dlsym_oracle::host_fn(c"strptime", candidate as *const ()) };
    for (input, fmt) in [
        (c"0!", c"%s"),
        (c"1636264799", c"%s"),
        (c"1636264800", c"%s"),
        (c"00000042 tail", c"%s"),
        (c" 42!", c" %s"),
        (c" 42", c"%s"),
        (c"+42", c"%s"),
        (c"-1", c"%s"),
        (c"", c"%s"),
        (c"31556952000000000", c"%s"),
        (c"9223372036854775807", c"%s"),
        (c"18446744073709551616!", c"%s"),
    ] {
        assert_eq!(
            parse(candidate, input, fmt),
            parse(host, input, fmt),
            "{input:?}, {fmt:?}"
        );
    }
}
