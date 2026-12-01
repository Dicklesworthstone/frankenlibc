#![cfg(target_os = "linux")]
#![allow(unsafe_code)] // live host-glibc strxfrm_l/wcsxfrm_l oracle

//! Differential gate for the collation-transform _l variants strxfrm_l/
//! wcsxfrm_l (bd-4b4mpl) — previously uncovered. strxfrm_l transforms src into
//! dest (at most n units) for collation and returns the full transformed
//! length; in a "C" locale the transform is the identity copy. fl delegates to
//! strxfrm/wcsxfrm; it must match host glibc on the return length always, and
//! on the bytes written when the result fits (n > src len). When the return is
//! `>= n` the C standard leaves dest contents INDETERMINATE, so the buffer is not
//! compared in that case (only the length). No mocks.

use std::ffi::{CString, c_char, c_int, c_void};

use libc::wchar_t;

// Host arms are resolved with `dlsym`, not declared at link time: fl exports
// all four of these into this binary, so link-time references can bind to fl
// and leave both arms as fl — green while proving nothing (bd-v0388t;
// conformance_diff_catopen was doing exactly that in a plain debug build and
// hiding a live errno defect).
//
// The locale is part of the same problem: this gate built ONE locale_t from the
// link-time `newlocale` and passed it to BOTH implementations, so whichever did
// not create it received a foreign handle, and freed it through whichever
// freelocale the linker picked. Each arm now builds and frees its own.
type StrxfrmLFn = unsafe extern "C" fn(*mut c_char, *const c_char, usize, *mut c_void) -> usize;
type WcsxfrmLFn = unsafe extern "C" fn(*mut wchar_t, *const wchar_t, usize, *mut c_void) -> usize;
type NewlocaleFn = unsafe extern "C" fn(c_int, *const c_char, *mut c_void) -> *mut c_void;
type FreelocaleFn = unsafe extern "C" fn(*mut c_void);

fn host_symbol(name: &std::ffi::CStr, fl_addr: usize) -> *mut c_void {
    // SAFETY: libc.so.6 is the process host libc; flags request a local handle.
    let handle = unsafe { libc::dlopen(c"libc.so.6".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
    assert!(!handle.is_null(), "dlopen libc.so.6");
    // SAFETY: the handle came from dlopen; name is NUL-terminated.
    let raw = unsafe { libc::dlsym(handle, name.as_ptr()) };
    assert!(!raw.is_null(), "dlsym {name:?}");
    assert_ne!(
        raw as usize, fl_addr,
        "the resolved oracle IS fl's {name:?} — this gate would compare fl to itself"
    );
    raw
}

fn host_strxfrm_l() -> StrxfrmLFn {
    // SAFETY: resolved symbol has POSIX's documented strxfrm_l signature.
    unsafe {
        std::mem::transmute::<_, StrxfrmLFn>(host_symbol(
            c"strxfrm_l",
            frankenlibc_abi::unistd_abi::strxfrm_l as *const () as usize,
        ))
    }
}
fn host_wcsxfrm_l() -> WcsxfrmLFn {
    // SAFETY: resolved symbol has POSIX's documented wcsxfrm_l signature.
    unsafe {
        std::mem::transmute::<_, WcsxfrmLFn>(host_symbol(
            c"wcsxfrm_l",
            frankenlibc_abi::wchar_abi::wcsxfrm_l as *const () as usize,
        ))
    }
}
fn host_newlocale() -> NewlocaleFn {
    // SAFETY: resolved symbol has POSIX's documented newlocale signature.
    unsafe {
        std::mem::transmute::<_, NewlocaleFn>(host_symbol(
            c"newlocale",
            frankenlibc_abi::locale_abi::newlocale as *const () as usize,
        ))
    }
}
fn host_freelocale() -> FreelocaleFn {
    // SAFETY: paired with host_newlocale — freeing a glibc locale_t through fl's
    // freelocale would be a cross-implementation free, not a test.
    unsafe {
        std::mem::transmute::<_, FreelocaleFn>(host_symbol(
            c"freelocale",
            frankenlibc_abi::locale_abi::freelocale as *const () as usize,
        ))
    }
}

/// Build a C locale from each implementation. Returned as (host, fl).
fn c_locales() -> (*mut c_void, *mut c_void) {
    let cloc = CString::new("C").unwrap();
    let newlocale = host_newlocale();
    // SAFETY: LC_ALL_MASK with a valid name and no base locale.
    let host = unsafe { newlocale(libc::LC_ALL_MASK, cloc.as_ptr(), std::ptr::null_mut()) };
    assert!(!host.is_null(), "host newlocale(C) failed");
    // SAFETY: as above, against fl.
    let fl = unsafe {
        frankenlibc_abi::locale_abi::newlocale(
            libc::LC_ALL_MASK,
            cloc.as_ptr(),
            std::ptr::null_mut(),
        )
    };
    assert!(!fl.is_null(), "fl newlocale(C) failed");
    (host, fl)
}

const FILL: u8 = 0x7e;

#[test]
fn wide_keys_and_order_use_the_explicit_collation_category() {
    use frankenlibc_abi::{locale_abi, wchar_abi};
    type Compare = unsafe extern "C" fn(*const wchar_t, *const wchar_t, *mut c_void) -> c_int;
    let host_compare: Compare = unsafe {
        std::mem::transmute(host_symbol(
            c"wcscoll_l",
            wchar_abi::wcscoll_l as *const () as usize,
        ))
    };
    let host_xfrm = host_wcsxfrm_l();
    // Include Thai contraction ranges, Czech and Hungarian
    // contractions, combining marks, and a position count beyond one byte.
    let mut inputs: Vec<Vec<wchar_t>> = [
        "",
        "A",
        "a",
        "ä",
        "a\u{301}",
        "中",
        "ch",
        "h",
        "i",
        "cs",
        "ccs",
        "เอก",
        "เก",
        "เห",
        "l·",
        "-",
    ]
    .iter()
    .map(|s| s.chars().map(|c| c as wchar_t).chain([0]).collect())
    .collect();
    inputs.push(
        std::iter::repeat_n('中' as wchar_t, 255)
            .chain(['a' as wchar_t, 0])
            .collect(),
    );
    for name in [
        c"C",
        c"en_US.UTF-8",
        c"de_DE",
        c"cs_CZ.UTF-8",
        c"hu_HU.UTF-8",
        c"th_TH.UTF-8",
    ] {
        // Keep LC_CTYPE at C. Wide collation must not depend on its codeset.
        let host =
            unsafe { host_newlocale()(libc::LC_COLLATE_MASK, name.as_ptr(), std::ptr::null_mut()) };
        if host.is_null() {
            assert_ne!(name, c"C", "the baseline C locale must be available");
            eprintln!("GNU locale {name:?} is not installed");
            continue;
        }
        let owned = unsafe {
            locale_abi::newlocale(libc::LC_COLLATE_MASK, name.as_ptr(), std::ptr::null_mut())
        };
        assert!(!owned.is_null(), "native newlocale({name:?})");
        for a in &inputs {
            let required = unsafe { host_xfrm(std::ptr::null_mut(), a.as_ptr(), 0, host) };
            let size = required + 1;
            let mut expected = vec![-1; size + 1];
            let mut actual = expected.clone();
            unsafe {
                assert_eq!(
                    wchar_abi::wcsxfrm_l(std::ptr::null_mut(), a.as_ptr(), 0, owned),
                    required
                );
                assert_eq!(
                    host_xfrm(expected.as_mut_ptr(), a.as_ptr(), size, host),
                    required
                );
                assert_eq!(
                    wchar_abi::wcsxfrm_l(actual.as_mut_ptr(), a.as_ptr(), size, owned),
                    required
                );
            }
            assert_eq!(actual, expected, "{name:?}: key for {a:?}");
            for b in &inputs {
                let expected = unsafe { host_compare(a.as_ptr(), b.as_ptr(), host) };
                let actual = unsafe { wchar_abi::wcscoll_l(a.as_ptr(), b.as_ptr(), owned) };
                assert_eq!(
                    actual.signum(),
                    expected.signum(),
                    "{name:?}: order of {a:?}, {b:?}"
                );
            }
        }
        unsafe {
            host_freelocale()(host);
            locale_abi::freelocale(owned)
        };
    }
}

#[test]
fn narrow_position_distances_match_gnu_and_preserve_c_string_order() {
    use frankenlibc_abi::{locale_abi, unistd_abi};
    use std::ffi::CStr;

    let name = c"en_US.UTF-8";
    let host =
        unsafe { host_newlocale()(libc::LC_COLLATE_MASK, name.as_ptr(), std::ptr::null_mut()) };
    if host.is_null() {
        eprintln!("GNU locale {name:?} is not installed");
        return;
    }
    let owned = unsafe {
        locale_abi::newlocale(libc::LC_COLLATE_MASK, name.as_ptr(), std::ptr::null_mut())
    };
    assert!(!owned.is_null());
    let host_xfrm = host_strxfrm_l();

    // '中' carries no weight on the final, positional level of en_US.
    for skipped in [126, 127, 254, 255, 256, 2047] {
        let prefix = "中".repeat(skipped);
        let inputs = ["a", "a-"].map(|suffix| CString::new(format!("{prefix}{suffix}")).unwrap());
        let keys = inputs.each_ref().map(|input| {
            let expected_len = unsafe { host_xfrm(std::ptr::null_mut(), input.as_ptr(), 0, host) };
            let size = expected_len + 1;
            let mut expected = vec![FILL; size];
            let mut actual = vec![FILL; size];
            unsafe {
                assert_eq!(
                    unistd_abi::strxfrm_l(std::ptr::null_mut(), input.as_ptr(), 0, owned),
                    expected_len
                );
                assert_eq!(
                    host_xfrm(expected.as_mut_ptr().cast(), input.as_ptr(), size, host),
                    expected_len
                );
                assert_eq!(
                    unistd_abi::strxfrm_l(actual.as_mut_ptr().cast(), input.as_ptr(), size, owned),
                    expected_len
                );
            }
            assert_eq!(actual, expected, "{skipped} ignorables");
            CStr::from_bytes_with_nul(&actual).expect("exactly one trailing NUL");
            actual
        });
        let order = unsafe { unistd_abi::strcoll_l(inputs[0].as_ptr(), inputs[1].as_ptr(), owned) };
        assert!(order < 0);
        assert!(keys[0] < keys[1]);
    }
    unsafe {
        host_freelocale()(host);
        locale_abi::freelocale(owned);
    }
}

#[test]
fn strxfrm_l_matches_glibc() {
    let strxfrm_l = host_strxfrm_l();
    let freelocale = host_freelocale();
    let (loc, fl_loc) = c_locales();

    for s in ["abc", "hello world", "", "Z", "a longer collation string"] {
        let src = CString::new(s).unwrap();
        for n in [0usize, 1, 3, s.len(), s.len() + 1, 64] {
            let mut gd = vec![FILL; 80];
            let mut fd = vec![FILL; 80];
            let g = unsafe { strxfrm_l(gd.as_mut_ptr() as *mut c_char, src.as_ptr(), n, loc) };
            let f = unsafe {
                frankenlibc_abi::unistd_abi::strxfrm_l(
                    fd.as_mut_ptr() as *mut c_char,
                    src.as_ptr(),
                    n,
                    fl_loc,
                )
            };
            assert_eq!(f, g, "strxfrm_l({s:?}, n={n}) return");
            // Buffer is determinate exactly when the transform plus its NUL fit,
            // i.e. when the RETURN is < n (C17 7.24.4.5p3: if the return is >= n,
            // the contents of dest are indeterminate). Gate on the measured return
            // rather than on `n > s.len()`: those coincide only because this gate
            // runs in the "C" locale, where the transform is the identity copy and
            // the return happens to equal the source length. Keying on the return
            // is the standard's own condition and stays correct if this gate is
            // ever pointed at a locale whose transform expands or contracts.
            // bd-8omwj4.
            if g < n {
                assert_eq!(fd, gd, "strxfrm_l({s:?}, n={n}) buffer");
            }
        }
    }
    unsafe { freelocale(loc) };
    unsafe { frankenlibc_abi::locale_abi::freelocale(fl_loc) };
}

#[test]
fn wcsxfrm_l_matches_glibc() {
    let wcsxfrm_l = host_wcsxfrm_l();
    let freelocale = host_freelocale();
    let (loc, fl_loc) = c_locales();

    for s in ["abc", "wide str", ""] {
        let src: Vec<wchar_t> = s
            .chars()
            .map(|c| c as wchar_t)
            .chain(std::iter::once(0))
            .collect();
        for n in [0usize, 1, 3, s.len() + 1, 32] {
            let mut gd = vec![0x7e7e_i32 as wchar_t; 40];
            let mut fd = vec![0x7e7e_i32 as wchar_t; 40];
            let g = unsafe { wcsxfrm_l(gd.as_mut_ptr(), src.as_ptr(), n, loc) };
            let f = unsafe {
                frankenlibc_abi::wchar_abi::wcsxfrm_l(fd.as_mut_ptr(), src.as_ptr(), n, fl_loc)
            };
            assert_eq!(f, g, "wcsxfrm_l({s:?}, n={n}) return");
            // Same determinacy rule as strxfrm_l above, keyed on the measured
            // return rather than a character count (bd-8omwj4). For the wide form
            // the proxy was doubly indirect: `s.chars().count()` is the number of
            // scalar values in the Rust source string, not the wide-transform
            // length the standard actually compares against n.
            if g < n {
                assert_eq!(fd, gd, "wcsxfrm_l({s:?}, n={n}) buffer");
            }
        }
    }
    unsafe { freelocale(loc) };
    unsafe { frankenlibc_abi::locale_abi::freelocale(fl_loc) };
}
