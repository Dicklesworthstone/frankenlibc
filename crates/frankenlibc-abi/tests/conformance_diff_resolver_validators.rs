#![cfg(target_os = "linux")]
#![allow(unsafe_code)]
//! Live host-glibc differential coverage for DNS label predicates.
//!
//! These predicates are consumed before resolver queries are assembled, so
//! boundary labels must follow the host contract exactly rather than merely
//! accepting the common alphanumeric cases.

use frankenlibc_abi::glibc_internal_abi as fl;
use std::ffi::CString;
use std::os::raw::{c_char, c_int};

unsafe extern "C" {
    fn res_dnok(name: *const c_char) -> c_int;
    fn res_hnok(name: *const c_char) -> c_int;
    fn res_mailok(name: *const c_char) -> c_int;
    fn res_ownok(name: *const c_char) -> c_int;
    fn ns_name_pton(name: *const c_char, dst: *mut u8, size: usize) -> c_int;
}

fn assert_predicates_match_host(raw: &[u8]) {
    let name = CString::new(raw).unwrap();
    type Predicate = unsafe extern "C" fn(*const c_char) -> c_int;
    let predicates: [(&str, Predicate, Predicate, Predicate); 4] = [
        ("res_hnok", res_hnok, fl::res_hnok, fl::__res_hnok),
        ("res_dnok", res_dnok, fl::res_dnok, fl::__res_dnok),
        ("res_mailok", res_mailok, fl::res_mailok, fl::__res_mailok),
        ("res_ownok", res_ownok, fl::res_ownok, fl::__res_ownok),
    ];
    for (symbol, host_fn, candidate_fn, alias_fn) in predicates {
        // SAFETY: each predicate receives the same live C string. Each errno
        // pointer belongs to this thread and is reset before its provider call.
        let (host, candidate, alias) = unsafe {
            *libc::__errno_location() = libc::E2BIG;
            let host = (host_fn(name.as_ptr()), *libc::__errno_location());
            *frankenlibc_abi::errno_abi::__errno_location() = libc::E2BIG;
            let candidate = (
                candidate_fn(name.as_ptr()),
                *frankenlibc_abi::errno_abi::__errno_location(),
            );
            *frankenlibc_abi::errno_abi::__errno_location() = libc::E2BIG;
            let alias = (
                alias_fn(name.as_ptr()),
                *frankenlibc_abi::errno_abi::__errno_location(),
            );
            (host, candidate, alias)
        };
        assert_eq!(candidate, host, "{symbol}({raw:?}) return/errno");
        assert_eq!(alias, host, "__{symbol}({raw:?}) return/errno");
    }
}

#[test]
fn resolver_label_boundaries_match_glibc() {
    for raw in [
        "",
        "-bad.example",
        "bad-.example",
        "example.com.",
        "two..dots",
        "_service._tcp.example",
    ] {
        let name = CString::new(raw).unwrap();
        let fl_hnok = unsafe { fl::res_hnok(name.as_ptr()) };
        let host_hnok = unsafe { res_hnok(name.as_ptr()) };
        let fl_dnok = unsafe { fl::res_dnok(name.as_ptr()) };
        let host_dnok = unsafe { res_dnok(name.as_ptr()) };
        assert_eq!(fl_hnok, host_hnok, "res_hnok({raw:?})");
        assert_eq!(fl_dnok, host_dnok, "res_dnok({raw:?})");
    }
}

#[test]
fn resolver_mail_and_owner_predicates_match_glibc() {
    for raw in [
        "",
        "mailbox.example",
        "mailbox+tag.example",
        "mailbox@domain.example",
        ".mailbox.example",
        "mailbox..example",
        "mailbox.example.",
        "bad name",
    ] {
        let name = CString::new(raw).unwrap();
        assert_eq!(
            unsafe { fl::res_mailok(name.as_ptr()) },
            unsafe { res_mailok(name.as_ptr()) },
            "res_mailok({raw:?})"
        );
    }

    for raw in ["", "_srv.example", "example.com.", "two..dots", "bad name"] {
        let name = CString::new(raw).unwrap();
        assert_eq!(
            unsafe { fl::res_ownok(name.as_ptr()) },
            unsafe { res_ownok(name.as_ptr()) },
            "res_ownok({raw:?})"
        );
    }
}

#[test]
fn resolver_escaped_labels_root_mailboxes_and_wildcards_match_glibc() {
    for raw in [
        b"".as_slice(),
        b".",
        b"..",
        b"a..",
        b"host",
        b"host.",
        b"-lead.test",
        b"a.-lead.test",
        b"mail._host",
        b"mail.-host",
        b"*",
        b"*.",
        b"*._tcp.test",
        b"*.*.test",
        b"prefix*.test",
        br"\*._tcp.test",
        br"\042._tcp.test",
        br"a\.b.test",
        br"a\.b",
        br"a\000b.test",
        br"\045lead.test",
        br"*.\045host.test",
        br"a.\045b",
        br"a\ b.test",
        br"a\\b.test",
        br"a\999b.test",
        br"a\1.test",
        br"a\12.test",
        br"a\12x.test",
        b"abc\\",
    ] {
        assert_predicates_match_host(raw);
    }
}

#[test]
fn resolver_literal_and_decimal_label_octets_match_glibc() {
    for byte in 1u8..=u8::MAX {
        for (prefix, suffix) in [
            (b"".as_slice(), b"a.test".as_slice()),
            (b"a".as_slice(), b"b.test".as_slice()),
            (b"mail.".as_slice(), b"a.test".as_slice()),
            (b"*.".as_slice(), b"a.test".as_slice()),
        ] {
            let mut raw = prefix.to_vec();
            raw.push(byte);
            raw.extend_from_slice(suffix);
            assert_predicates_match_host(&raw);
        }
    }
    for value in 0..=999 {
        for prefix in ["", "mail.", "*."] {
            let raw = format!("{prefix}\\{value:03}a.test");
            assert_predicates_match_host(raw.as_bytes());
        }
    }
}

#[test]
fn resolver_limits_count_decoded_labels_and_wire_bytes() {
    for lengths in [
        vec![63, 63, 63, 61],
        vec![63, 63, 63, 62],
        vec![63, 63, 63, 63],
        vec![63, 1],
        vec![64, 1],
        vec![1; 127],
        vec![1; 128],
    ] {
        for escaped in [false, true] {
            let name = lengths
                .iter()
                .map(|len| if escaped { "\\097" } else { "a" }.repeat(*len))
                .collect::<Vec<_>>()
                .join(".");
            assert_predicates_match_host(name.as_bytes());
            assert_predicates_match_host(format!("{name}.").as_bytes());
        }
    }
}

#[test]
fn resolver_name_parser_rejects_malformed_numeric_escapes_like_glibc() {
    let mut names: Vec<Vec<u8>> = [
        b"".as_slice(),
        b".",
        b"a",
        b"a.",
        b"a b.test",
        br"a\.",
        br"a\..",
        br"a\1",
        br"a\12",
        br"a\1x3.test",
        br"a\12x.test",
        br"a\256.test",
        br"a\999.test",
        br"a\000.test",
        br"a\255.test",
        br"a\097.test",
        br"a\1234.test",
        b"a..",
        b"a.b..",
        b"abc\\",
    ]
    .into_iter()
    .map(Vec::from)
    .collect();
    for lengths in [
        vec![63],
        vec![64],
        vec![63, 63, 63, 61],
        vec![63, 63, 63, 62],
    ] {
        names.push(
            lengths
                .into_iter()
                .map(|len| "a".repeat(len))
                .collect::<Vec<_>>()
                .join(".")
                .into_bytes(),
        );
    }
    for raw in names {
        let name = CString::new(raw.clone()).unwrap();
        for capacity in [0, 1, 2, 5, 254, 255, 256] {
            let mut host = [0xa5u8; 256];
            let mut candidate = [0xa5u8; 256];
            let mut alias = [0xa5u8; 256];
            // SAFETY: all three buffers contain at least capacity bytes and
            // the input is a live C string. Seed each provider's own errno.
            let (host_result, candidate_result, alias_result) = unsafe {
                *libc::__errno_location() = libc::E2BIG;
                let host_result = (
                    ns_name_pton(name.as_ptr(), host.as_mut_ptr(), capacity),
                    *libc::__errno_location(),
                );
                *frankenlibc_abi::errno_abi::__errno_location() = libc::E2BIG;
                let candidate_result = (
                    fl::ns_name_pton(name.as_ptr(), candidate.as_mut_ptr().cast(), capacity),
                    *frankenlibc_abi::errno_abi::__errno_location(),
                );
                *frankenlibc_abi::errno_abi::__errno_location() = libc::E2BIG;
                let alias_result = (
                    fl::__ns_name_pton(name.as_ptr(), alias.as_mut_ptr(), capacity),
                    *frankenlibc_abi::errno_abi::__errno_location(),
                );
                (host_result, candidate_result, alias_result)
            };
            assert_eq!(
                candidate_result, host_result,
                "ns_name_pton({raw:?}, {capacity})"
            );
            assert_eq!(
                alias_result, host_result,
                "__ns_name_pton({raw:?}, {capacity})"
            );
            assert!(candidate[capacity..].iter().all(|byte| *byte == 0xa5));
            assert!(alias[capacity..].iter().all(|byte| *byte == 0xa5));
            // Partial output before a rejected name is not a success
            // contract. Successful output includes untouched buffer bytes.
            if host_result.0 >= 0 {
                assert_eq!(candidate, host, "wire encoding for {raw:?}");
                assert_eq!(alias, host, "alias wire encoding for {raw:?}");
            }
        }
    }
}

#[test]
fn resolver_predicates_keep_null_rejection_at_the_abi_boundary() {
    // This is FrankenLibC's existing invalid-input policy, not a GNU oracle
    // call: passing null to the host predicates is outside their contract.
    unsafe {
        assert_eq!(fl::res_hnok(std::ptr::null()), 0);
        assert_eq!(fl::res_dnok(std::ptr::null()), 0);
        assert_eq!(fl::res_mailok(std::ptr::null()), 0);
        assert_eq!(fl::res_ownok(std::ptr::null()), 0);
    }
}
