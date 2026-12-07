#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};

use frankenlibc_abi::{glibc_internal_abi, locale_abi, time_abi};

#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;
use dlsym_oracle::host_fn;

type Handle = *mut c_void;
type New = unsafe extern "C" fn(c_int, *const c_char, Handle) -> Handle;
type Free = unsafe extern "C" fn(Handle);
type Parse = unsafe extern "C" fn(*const c_char, *const c_char, *mut c_void, Handle) -> *mut c_char;

fn run(
    input: &CStr,
    fmt: &CStr,
    parse: impl FnOnce(*mut libc::tm) -> *mut c_char,
) -> Option<(usize, [i32; 8])> {
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    tm.tm_mday = 1;
    tm.tm_year = 124;
    let end = parse(&mut tm);
    if end.is_null() {
        return None;
    }
    let used = unsafe { end.offset_from(input.as_ptr()) };
    assert!(
        used >= 0 && used as usize <= input.to_bytes().len(),
        "{input:?}, {fmt:?}"
    );
    Some((
        used as usize,
        [
            tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, tm.tm_wday,
            tm.tm_yday,
        ],
    ))
}

#[test]
fn localized_dates_use_selected_time_category() {
    let new: New = unsafe { host_fn(c"newlocale", locale_abi::newlocale as *const ()) };
    let free: Free = unsafe { host_fn(c"freelocale", locale_abi::freelocale as *const ()) };
    let parse: Parse =
        unsafe { host_fn(c"strptime_l", glibc_internal_abi::strptime_l as *const ()) };
    let host_c = unsafe { new(libc::LC_TIME_MASK, c"C".as_ptr(), std::ptr::null_mut()) };
    let fl_c =
        unsafe { locale_abi::newlocale(libc::LC_TIME_MASK, c"C".as_ptr(), std::ptr::null_mut()) };
    assert!(!host_c.is_null() && !fl_c.is_null());

    let groups: &[(&CStr, &[(&str, &str)])] = &[
        (
            c"de_DE.UTF-8",
            &[
                ("März 03 2024!", "%B %d %Y"),
                ("Di 05.03.2024", "%a %x"),
                ("31.12.2024!", "%x"),
                ("03/04/24!", "%x"),
                ("03:02:01 PM", "%r"),
                ("03 PM", "%I %p"),
                ("March Freitag", "%B %A"),
                ("März XYZ", "%B %A"),
            ],
        ),
        (
            c"fr_FR.UTF-8",
            &[
                ("Février!", "%h"),
                ("août", "%B"),
                ("dimanche 03 mars 2024 04:05:06", "%c"),
                ("dimanche 31/12/2024", "%A %x"),
                ("décembre", "%b"),
            ],
        ),
        (
            c"ru_RU.UTF-8",
            &[
                ("марта", "%B"),
                ("март", "%OB"),
                ("31 декабря 2024", "%d %B %Y"),
            ],
        ),
        (
            c"ja_JP.utf8",
            &[
                ("二十四/三/十七!", "%Oy/%Om/%Od"),
                ("午後 九:五十九:六十一", "%p %OI:%OM:%OS"),
                ("七8", "%Od"),
                ("三十二", "%Od"),
                (" 七", "%Od"),
                ("3/三", "%Om/%Od"),
                ("三/03", "%Om/%Od"),
                ("03/07", "%Om/%Od"),
                ("March 3", "%B %Om"),
                ("March 三", "%B %Om"),
            ],
        ),
        (
            c"fa_IR",
            &[
                ("۰۳/۱۷!", "%Om/%Od"),
                ("۰۰", "%Ow"),
                ("۵۹", "%OM"),
                ("۶۲", "%OS"),
            ],
        ),
        (
            c"zh_CN.UTF-8",
            &[
                ("十一月", "%B"),
                ("星期二", "%A"),
                ("下午 03时02分01秒!", "%r"),
                ("2024年12月31日", "%x"),
                ("下午 03", "%p %I"),
                ("下午 March", "%p %B"),
                ("PM 三月", "%p %B"),
                ("三月 PM March", "%B %p %B"),
                ("12/31/24", "%x"),
            ],
        ),
        (
            c"C",
            &[
                ("Tuesday 03/04/24", "%A %x"),
                ("11:22:33 PM", "%r"),
                ("2024-12-31!", "%F"),
            ],
        ),
    ];
    for &(name, cases) in groups {
        let host = unsafe { new(libc::LC_TIME_MASK, name.as_ptr(), std::ptr::null_mut()) };
        if host.is_null() {
            continue;
        } // This locale's data is optional on the host.
        let fl = unsafe {
            locale_abi::newlocale(libc::LC_TIME_MASK, name.as_ptr(), std::ptr::null_mut())
        };
        assert!(!fl.is_null(), "candidate locale {name:?}");
        let previous = unsafe { locale_abi::uselocale(fl) };
        for &(s, f) in cases {
            let input = CString::new(s).unwrap();
            let fmt = CString::new(f).unwrap();
            let oracle = |loc| {
                run(&input, &fmt, |tm| unsafe {
                    parse(input.as_ptr(), fmt.as_ptr(), tm.cast(), loc)
                })
            };
            let explicit = |loc| {
                run(&input, &fmt, |tm| unsafe {
                    glibc_internal_abi::strptime_l(input.as_ptr(), fmt.as_ptr(), tm.cast(), loc)
                })
            };
            let ambient = || {
                run(&input, &fmt, |tm| unsafe {
                    time_abi::strptime(input.as_ptr(), fmt.as_ptr(), tm)
                })
            };
            assert_eq!(
                explicit(fl_c),
                oracle(host_c),
                "{name:?} overridden by C, {s:?} {f:?}"
            );
            assert_eq!(ambient(), oracle(host), "{name:?}, {s:?} {f:?}");
            unsafe { locale_abi::uselocale(fl_c) };
            assert_eq!(explicit(fl), oracle(host), "explicit {name:?}, {s:?} {f:?}");
            assert_eq!(ambient(), oracle(host_c), "restored C, {s:?} {f:?}");
            unsafe { locale_abi::uselocale(fl) };
        }
        unsafe {
            locale_abi::uselocale(previous);
            locale_abi::freelocale(fl);
            free(host);
        }
    }
    unsafe {
        locale_abi::freelocale(fl_c);
        free(host_c);
    }
}
