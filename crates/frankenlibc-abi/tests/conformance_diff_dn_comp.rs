//! Differential gate: dn_comp must match glibc byte-for-byte, including RFC
//! 1035 compression-pointer emission via dnptrs suffix matching.
//!
//! Both fl and glibc dn_comp build the same DNS message when fed the same name
//! sequence through a shared dnptrs array, so this drives each independently
//! (glibc via dlsym) and compares the produced message bytes plus every
//! per-call return value. Sequences exercise full-name reuse, shared suffixes,
//! distinct names (no compression), case-insensitive matching, and the root.
#![cfg(target_os = "linux")]
#![allow(unsafe_code)]

use frankenlibc_abi::unistd_abi as flu;
use std::ffi::{CString, c_char, c_int, c_void};

const RTLD_NOW: c_int = 2;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flag: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}
type DnCompFn =
    unsafe extern "C" fn(*const c_char, *mut u8, c_int, *mut *mut u8, *mut *mut u8) -> c_int;

/// Build a message by packing `names` in sequence through one dnptrs array.
/// Returns (message bytes written, per-call return values).
fn build(dn_comp: DnCompFn, names: &[&str]) -> (Vec<u8>, Vec<c_int>) {
    // Fixed, non-reallocating buffer so dnptrs entries stay valid.
    let mut msg = vec![0u8; 8192];
    let base = msg.as_mut_ptr();
    const NPTR: usize = 64;
    let mut dnptrs = [std::ptr::null_mut::<u8>(); NPTR];
    dnptrs[0] = base; // message origin
    dnptrs[1] = std::ptr::null_mut(); // end-of-list marker
    let lastdnptr = unsafe { dnptrs.as_mut_ptr().add(NPTR) };

    let mut off = 0usize;
    let mut rets = Vec::new();
    for name in names {
        let cn = CString::new(*name).unwrap();
        let dst = unsafe { base.add(off) };
        let avail = (msg.len() - off) as c_int;
        let r = unsafe { dn_comp(cn.as_ptr(), dst, avail, dnptrs.as_mut_ptr(), lastdnptr) };
        rets.push(r);
        if r > 0 {
            off += r as usize;
        } else {
            break;
        }
    }
    (msg[..off].to_vec(), rets)
}

type NsCompressFn =
    unsafe extern "C" fn(*const c_char, *mut u8, usize, *mut *const u8, *mut *const u8) -> c_int;

/// Same as `build`, but drives ns_name_compress (presentation src, size_t
/// dstsiz, const-element dnptrs array).
fn build_compress(f: NsCompressFn, names: &[&str]) -> (Vec<u8>, Vec<c_int>) {
    let mut msg = vec![0u8; 8192];
    let base = msg.as_mut_ptr();
    const NPTR: usize = 64;
    let mut dnptrs = [std::ptr::null::<u8>(); NPTR];
    dnptrs[0] = base; // origin
    dnptrs[1] = std::ptr::null();
    let lastdnptr = unsafe { dnptrs.as_mut_ptr().add(NPTR) };

    let mut off = 0usize;
    let mut rets = Vec::new();
    for name in names {
        let cn = CString::new(*name).unwrap();
        let dst = unsafe { base.add(off) };
        let avail = msg.len() - off;
        let r = unsafe { f(cn.as_ptr(), dst, avail, dnptrs.as_mut_ptr(), lastdnptr) };
        rets.push(r);
        if r > 0 {
            off += r as usize;
        } else {
            break;
        }
    }
    (msg[..off].to_vec(), rets)
}

#[test]
fn ns_name_compress_matches_glibc() {
    let g: NsCompressFn = unsafe {
        let lib = dlopen(c"libc.so.6".as_ptr(), RTLD_NOW);
        assert!(!lib.is_null(), "dlopen libc.so.6 failed");
        let s = dlsym(lib, c"ns_name_compress".as_ptr());
        assert!(!s.is_null(), "dlsym ns_name_compress failed");
        std::mem::transmute::<*mut c_void, NsCompressFn>(s)
    };
    // fl's ns_name_compress has ABI-identical (c_void-typed) parameters.
    let f: NsCompressFn = unsafe {
        std::mem::transmute::<_, NsCompressFn>(
            frankenlibc_abi::glibc_internal_abi::ns_name_compress
                as unsafe extern "C" fn(
                    *const c_char,
                    *mut c_void,
                    usize,
                    *mut *const c_void,
                    *mut *const c_void,
                ) -> c_int,
        )
    };

    let seqs: &[&[&str]] = &[
        &["www.example.com", "mail.example.com", "example.com"],
        &["a.b.c", "x.b.c", "b.c"],
        &["one.com", "two.org", "three.net"],
        &["Example.COM", "x.example.com"],
    ];
    let mut mismatches = Vec::new();
    for (i, seq) in seqs.iter().enumerate() {
        let (gm, gr) = build_compress(g, seq);
        let (fm, fr) = build_compress(f, seq);
        if gr != fr || gm != fm {
            mismatches.push(format!(
                "seq#{i} {seq:?}: rets g={gr:?} f={fr:?}\n g={gm:02x?}\n f={fm:02x?}"
            ));
        }
    }
    assert!(
        mismatches.is_empty(),
        "ns_name_compress diverged:\n{}",
        mismatches.join("\n")
    );
}

#[test]
fn dn_comp_matches_glibc() {
    let g: DnCompFn = unsafe {
        let lib = dlopen(c"libc.so.6".as_ptr(), RTLD_NOW);
        assert!(!lib.is_null(), "dlopen libc.so.6 failed");
        let s = dlsym(lib, c"dn_comp".as_ptr());
        assert!(!s.is_null(), "dlsym dn_comp failed");
        std::mem::transmute::<*mut c_void, DnCompFn>(s)
    };

    let sequences: &[&[&str]] = &[
        &["www.example.com", "mail.example.com", "ftp.example.com"],
        &["example.com", "example.com"],
        &["a.b.c", "x.b.c", "b.c", "c"],
        &["a.com", "b.org", "c.net"],
        &["WWW.Example.COM", "mail.example.com"],
        &["one.two.three.four", "two.three.four", "three.four", "four"],
        &[
            "host.sub.domain.example.org",
            "other.example.org",
            "example.org",
        ],
        &["."],
        &["a", "a.", "a"],
        &["x.y", "z.x.y", "y"],
        &["alpha.beta", "beta", "gamma.beta", "delta.gamma.beta"],
    ];

    let mut mismatches = Vec::new();
    for (i, seq) in sequences.iter().enumerate() {
        let (gmsg, grets) = build(g, seq);
        let (fmsg, frets) = build(flu::dn_comp, seq);
        if grets != frets {
            mismatches.push(format!(
                "seq#{i} {seq:?}: rets glibc={grets:?} fl={frets:?}"
            ));
        }
        if gmsg != fmsg {
            mismatches.push(format!(
                "seq#{i} {seq:?}: message bytes differ\n  glibc={gmsg:02x?}\n  fl   ={fmsg:02x?}"
            ));
        }
    }

    // Deterministic pseudo-random fuzz: random sequences of names assembled
    // from a tiny label pool so suffixes collide constantly (the regime where
    // compression actually fires). Seeded LCG keeps it reproducible.
    let pool = [
        "a", "b", "c", "example", "com", "net", "www", "mail", "x", "y",
    ];
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as usize
    };
    for round in 0..400 {
        let nnames = 1 + next() % 5;
        let mut names: Vec<String> = Vec::new();
        for _ in 0..nnames {
            let nlabels = 1 + next() % 4;
            let mut parts: Vec<&str> = Vec::new();
            for _ in 0..nlabels {
                parts.push(pool[next() % pool.len()]);
            }
            let mut s = parts.join(".");
            if next() % 4 == 0 {
                s.push('.'); // sometimes fully qualified
            }
            names.push(s);
        }
        let refs: Vec<&str> = names.iter().map(|s| s.as_str()).collect();
        let (gmsg, grets) = build(g, &refs);
        let (fmsg, frets) = build(flu::dn_comp, &refs);
        if grets != frets || gmsg != fmsg {
            mismatches.push(format!(
                "fuzz#{round} {refs:?}: rets g={grets:?} f={frets:?}\n  g={gmsg:02x?}\n  f={fmsg:02x?}"
            ));
        }
    }

    assert!(
        mismatches.is_empty(),
        "dn_comp diverged from glibc ({} cases):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

type ErrnoFn = unsafe extern "C" fn() -> *mut c_int;

fn gnu_comp_and_errno() -> (DnCompFn, ErrnoFn) {
    // SAFETY: the declared signatures match the live GNU resolver and errno
    // providers, whose library handle is retained for the process lifetime.
    unsafe {
        let library = dlopen(c"libc.so.6".as_ptr(), RTLD_NOW);
        assert!(!library.is_null());
        let comp = dlsym(library, c"dn_comp".as_ptr());
        let errno = dlsym(library, c"__errno_location".as_ptr());
        assert!(!comp.is_null() && !errno.is_null());
        assert_ne!(comp as *const (), flu::dn_comp as *const ());
        assert_ne!(
            errno as *const (),
            frankenlibc_abi::errno_abi::__errno_location as *const ()
        );
        (
            std::mem::transmute::<*mut c_void, DnCompFn>(comp),
            std::mem::transmute::<*mut c_void, ErrnoFn>(errno),
        )
    }
}

#[test]
fn dn_comp_escaped_binary_labels_and_suffix_reuse_match_gnu() {
    let (gnu, _) = gnu_comp_and_errno();
    let fixed: &[&[&str]] = &[
        &[r"a\.b.example", r"x.a\.b.example", r"a\046b.example"],
        &[r"a\\b.example", r"x.a\\b.example", r"a\092b.example"],
        &[r"nul\000label.example", r"x.nul\000label.example"],
        &[r"tail\.", r"tail\046", r"x.tail\."],
        &[
            r"\032\034\040\041\059\064\036.example",
            r"x.\032\034\040\041\059\064\036.example",
        ],
    ];
    for names in fixed {
        assert_eq!(build(flu::dn_comp, names), build(gnu, names), "{names:?}");
    }
    for byte in 0..=u8::MAX {
        let name = format!(r"label\{byte:03}.example");
        let prefixed = format!("x.{name}");
        let names = [name.as_str(), prefixed.as_str(), name.as_str()];
        assert_eq!(build(flu::dn_comp, &names), build(gnu, &names), "{byte}");
    }
}

#[test]
fn dn_comp_rejects_invalid_names_without_publishing_dictionary_entries() {
    let (gnu, gnu_errno) = gnu_comp_and_errno();
    let mut names = vec![
        "".to_owned(),
        ".".to_owned(),
        r"a\.".to_owned(),
        r"a\".to_owned(),
        r"a\1".to_owned(),
        r"a\12x".to_owned(),
        r"a\256".to_owned(),
        "a..b".to_owned(),
        ".a".to_owned(),
        "a".repeat(64),
    ];
    for last_label in [61usize, 62, 63] {
        names.push(
            [63usize, 63, 63, last_label]
                .map(|length| "a".repeat(length))
                .join("."),
        );
    }
    for name in names {
        let input = CString::new(name.as_str()).unwrap();
        for capacity in [0usize, 1, 2, 3, 64, 255, 256, 512] {
            let mut expected = [0xa5u8; 520];
            let mut actual = expected;
            let mut expected_dictionary = [std::ptr::null_mut::<u8>(); 8];
            let mut actual_dictionary = expected_dictionary;
            expected_dictionary[0] = expected.as_mut_ptr();
            actual_dictionary[0] = actual.as_mut_ptr();
            unsafe { *gnu_errno() = libc::EDOM };
            // SAFETY: input is terminated, both buffers have capacity bytes,
            // and both compression dictionaries are terminated and bounded.
            let expected_rc = unsafe {
                gnu(
                    input.as_ptr(),
                    expected.as_mut_ptr(),
                    capacity as c_int,
                    expected_dictionary.as_mut_ptr(),
                    expected_dictionary.as_mut_ptr().add(8),
                )
            };
            let expected_errno = unsafe { *gnu_errno() };
            unsafe { frankenlibc_abi::errno_abi::set_abi_errno(libc::EDOM) };
            let actual_rc = unsafe {
                flu::dn_comp(
                    input.as_ptr(),
                    actual.as_mut_ptr(),
                    capacity as c_int,
                    actual_dictionary.as_mut_ptr(),
                    actual_dictionary.as_mut_ptr().add(8),
                )
            };
            let actual_errno = unsafe { *frankenlibc_abi::errno_abi::__errno_location() };
            assert_eq!(
                (actual_rc, actual_errno),
                (expected_rc, expected_errno),
                "{name:?}, capacity={capacity}"
            );
            assert!(actual[capacity..].iter().all(|byte| *byte == 0xa5));
            if expected_rc >= 0 {
                assert_eq!(
                    actual[..actual_rc as usize],
                    expected[..expected_rc as usize],
                    "{name:?}, capacity={capacity}"
                );
            } else {
                assert!(
                    actual_dictionary[1..]
                        .iter()
                        .all(|pointer| pointer.is_null()),
                    "failed packing published a dictionary entry: {name:?}"
                );
            }
        }
    }
}

#[test]
fn dn_comp_bounds_a_tracked_destination_before_packing() {
    use frankenlibc_abi::{errno_abi, malloc_abi};

    malloc_abi::signal_runtime_ready_for_tests();
    // SAFETY: the tracked allocation is initialized in full; only its last
    // byte is offered as a destination, with an intentionally overstated size.
    unsafe {
        let allocation = malloc_abi::malloc(32).cast::<u8>();
        assert!(!allocation.is_null());
        assert_eq!(
            malloc_abi::known_remaining_for_tests(allocation as usize),
            Some(32)
        );
        allocation.write_bytes(0xa5, 32);
        errno_abi::set_abi_errno(0);
        let result = flu::dn_comp(
            c"label.example".as_ptr(),
            allocation.add(31),
            512,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );
        let error = *errno_abi::__errno_location();
        let prefix_intact = std::slice::from_raw_parts(allocation, 31)
            .iter()
            .all(|byte| *byte == 0xa5);
        malloc_abi::free(allocation.cast());
        assert_eq!((result, error), (-1, libc::EMSGSIZE));
        assert!(prefix_intact);
    }
}
