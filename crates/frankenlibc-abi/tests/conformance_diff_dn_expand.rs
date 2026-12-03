//! Differential gate: dn_expand must match glibc, including compression
//! pointers and the bytes-consumed return value.
//!
//! dn_expand reads a (possibly compressed) wire-format name from a DNS message
//! and renders the dotted text, returning the number of bytes consumed from
//! the *original* position (NOT following pointers for the count). fl
//! implements the full RFC1035 pointer-following reader; this pins it against
//! the live host glibc (via dlsym) over uncompressed, pointer-compressed, and
//! root cases.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use frankenlibc_abi::unistd_abi as flu;
use std::ffi::{c_char, c_int, c_void};

const RTLD_NOW: c_int = 2;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}
type DnExpandFn = extern "C" fn(*const u8, *const u8, *const u8, *mut c_char, c_int) -> c_int;

fn cstr_text(buf: &[u8]) -> Vec<u8> {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    buf[..end].to_vec()
}

#[test]
fn dn_expand_matches_glibc() {
    let g: DnExpandFn = unsafe {
        let lib = dlopen(c"libc.so.6".as_ptr(), RTLD_NOW);
        assert!(!lib.is_null(), "dlopen libc.so.6 failed");
        let s = dlsym(lib, c"dn_expand".as_ptr());
        assert!(!s.is_null(), "dlsym dn_expand failed");
        std::mem::transmute::<*mut c_void, DnExpandFn>(s)
    };

    // (message bytes, offset of the name to expand within the message)
    let www_example_com: Vec<u8> = vec![
        3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0,
    ];

    // A message with a compression pointer: "mail" + ptr->offset 0 (the
    // www.example.com name above lives at offset 0 of this message).
    let mut compressed = www_example_com.clone();
    let ptr_to_0 = compressed.len(); // offset where the second name starts
    compressed.extend_from_slice(&[4, b'm', b'a', b'i', b'l', 0xC0, 0x00]);

    // Pointer that jumps to the "example.com" suffix (offset 4) of the first name.
    let mut suffix = www_example_com.clone();
    let ptr_to_4 = suffix.len();
    suffix.extend_from_slice(&[2, b'n', b's', 0xC0, 0x04]);

    let root: Vec<u8> = vec![0];

    let cases: &[(&[u8], usize, &str)] = &[
        (&www_example_com, 0, "uncompressed www.example.com"),
        (&compressed, ptr_to_0, "pointer to full name"),
        (&suffix, ptr_to_4, "pointer to example.com suffix"),
        (&root, 0, "root"),
    ];

    let mut mismatches = Vec::new();
    for &(msg, off, label) in cases {
        let eom = unsafe { msg.as_ptr().add(msg.len()) };
        let comp = unsafe { msg.as_ptr().add(off) };

        let mut gt = [0u8; 1024];
        let grc = g(
            msg.as_ptr(),
            eom,
            comp,
            gt.as_mut_ptr() as *mut c_char,
            gt.len() as c_int,
        );

        let mut ft = [0u8; 1024];
        let frc = unsafe {
            flu::dn_expand(
                msg.as_ptr(),
                eom,
                comp,
                ft.as_mut_ptr() as *mut c_char,
                ft.len() as c_int,
            )
        };

        if grc != frc {
            mismatches.push(format!("{label}: rc glibc={grc} fl={frc}"));
        }
        if grc >= 0 && frc >= 0 {
            let gs = cstr_text(&gt);
            let fs = cstr_text(&ft);
            if gs != fs {
                mismatches.push(format!(
                    "{label}: text glibc={:?} fl={:?}",
                    String::from_utf8_lossy(&gs),
                    String::from_utf8_lossy(&fs)
                ));
            }
        }
    }

    assert!(
        mismatches.is_empty(),
        "dn_expand diverged from glibc:\n{}",
        mismatches.join("\n")
    );
}

type ErrnoFn = unsafe extern "C" fn() -> *mut c_int;

fn gnu_expand_and_errno() -> (DnExpandFn, ErrnoFn) {
    // SAFETY: both symbols use the declared GNU C signatures and libc remains
    // loaded for the entire process.
    unsafe {
        let library = dlopen(c"libc.so.6".as_ptr(), RTLD_NOW);
        assert!(!library.is_null());
        let expand = dlsym(library, c"dn_expand".as_ptr());
        let errno = dlsym(library, c"__errno_location".as_ptr());
        assert!(!expand.is_null() && !errno.is_null());
        assert_ne!(expand as *const (), flu::dn_expand as *const ());
        assert_ne!(
            errno as *const (),
            frankenlibc_abi::errno_abi::__errno_location as *const ()
        );
        (
            std::mem::transmute::<*mut c_void, DnExpandFn>(expand),
            std::mem::transmute::<*mut c_void, ErrnoFn>(errno),
        )
    }
}

fn compare_expansion(message: &[u8], offset: usize, capacity: usize) {
    let (gnu, gnu_errno) = gnu_expand_and_errno();
    let mut expected = vec![0xa5u8; capacity + 8];
    let mut actual = expected.clone();
    // SAFETY: source offset is within the message and both destinations have
    // capacity writable bytes plus an untouched guard region.
    let (end, source) = unsafe {
        (
            message.as_ptr().add(message.len()),
            message.as_ptr().add(offset),
        )
    };
    unsafe { *gnu_errno() = libc::EDOM };
    let expected_rc = gnu(
        message.as_ptr(),
        end,
        source,
        expected.as_mut_ptr().cast(),
        capacity as c_int,
    );
    let expected_errno = unsafe { *gnu_errno() };
    unsafe { frankenlibc_abi::errno_abi::set_abi_errno(libc::EDOM) };
    let actual_rc = unsafe {
        flu::dn_expand(
            message.as_ptr(),
            end,
            source,
            actual.as_mut_ptr().cast(),
            capacity as c_int,
        )
    };
    let actual_errno = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };
    assert_eq!(
        (actual_rc, actual_errno),
        (expected_rc, expected_errno),
        "message={message:02x?}, offset={offset}, capacity={capacity}"
    );
    assert!(
        actual[capacity..].iter().all(|byte| *byte == 0xa5),
        "output exceeded capacity"
    );
    if expected_rc >= 0 {
        assert_eq!(
            cstr_text(&actual[..capacity]),
            cstr_text(&expected[..capacity]),
            "message={message:02x?}, offset={offset}, capacity={capacity}"
        );
    }
}

#[test]
fn dn_expand_all_label_octets_and_compressed_suffixes_match_gnu() {
    for byte in 0..=u8::MAX {
        let message = [1, byte, 0, 1, b'x', 0xc0, 0];
        for offset in [0, 3] {
            for capacity in 0..=9 {
                compare_expansion(&message, offset, capacity);
            }
        }
    }
    for capacity in 0..=3 {
        compare_expansion(&[0], 0, capacity);
    }
}

#[test]
fn dn_expand_malformed_names_and_long_pointer_chains_match_gnu() {
    let malformed: &[&[u8]] = &[
        &[1],
        &[2, b'a', 0],
        &[0x40, 0],
        &[0x80, 0],
        &[0xc0],
        &[0xc0, 0],
        &[0xc0, 2, 0xc0, 0],
        &[0xc0, 0xff],
    ];
    for message in malformed {
        compare_expansion(message, 0, 1025);
    }

    let mut chain = vec![1, b'a', 0];
    let mut offset = 0usize;
    for _ in 0..256 {
        let next = chain.len();
        chain.extend_from_slice(&[0xc0 | ((offset >> 8) as u8), offset as u8]);
        offset = next;
    }
    compare_expansion(&chain, offset, 16);

    for last_label in [61usize, 62, 63] {
        let mut message = Vec::new();
        for length in [63usize, 63, 63, last_label] {
            message.push(length as u8);
            message.extend(std::iter::repeat_n(b'a', length));
        }
        message.push(0);
        compare_expansion(&message, 0, 1025);
    }
}
