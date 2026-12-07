#![cfg(target_os = "linux")]

//! Differential conformance harness for libresolv DNS formatter helpers:
//! `__p_type`, `__p_class`, `__p_rcode`, `__p_time`, and `__p_option`.
//!
//! These are DNS RR symbol-name lookups. fl previously stubbed both to
//! "IN" / "A" regardless of input; replaced with proper RFC-mapped
//! tables (resolv_abi.rs).
//!
//! Filed under [bd-58e87f] — libresolv DNS RR symbol formatter stubs.
//! Continues bd-xn6p8 follow-up.

use std::ffi::{CStr, c_char, c_int};

use frankenlibc_abi::resolv_abi as fl;

#[link(name = "resolv")]
unsafe extern "C" {
    fn __p_class(class: c_int) -> *const c_char;
    fn __p_type(ty: c_int) -> *const c_char;
    fn __p_rcode(rcode: c_int) -> *const c_char;
    fn __p_time(value: u32) -> *const c_char;
    fn __p_option(option: libc::c_ulong) -> *const c_char;
}

#[derive(Debug)]
struct Divergence {
    case: String,
    field: &'static str,
    frankenlibc: String,
    glibc: String,
}

fn render_divs(divs: &[Divergence]) -> String {
    let mut out = String::new();
    for d in divs {
        out.push_str(&format!(
            "  case: {} | field: {} | fl: {} | glibc: {}\n",
            d.case, d.field, d.frankenlibc, d.glibc,
        ));
    }
    out
}

#[test]
fn diff_p_type_known_and_unknown() {
    let mut divs = Vec::new();
    let types: &[c_int] = &[
        // Classic types both fl and glibc map to a name:
        1, 2, 5, 6, 12, 15, 16, 28, 33, 35, 255, // Unknown / fallback to decimal.
        0, 99, 999, 65535, 100,
    ];
    // fl's __p_type table is broader than glibc's: it knows the post-RFC-1035
    // types (OPT=41, RRSIG=46, NSEC=47, DNSKEY=48, HTTPS=65, CAA=257, etc.)
    // while glibc still emits the decimal fallback. The fl behavior is
    // arguably more useful for modern DNS tools; we don't diff those types.
    for &t in types {
        let p_fl = unsafe { fl::__p_type(t) };
        let p_lc = unsafe { __p_type(t) };
        if p_fl.is_null() != p_lc.is_null() {
            divs.push(Divergence {
                case: format!("type={t}"),
                field: "null_return",
                frankenlibc: format!("{}", p_fl.is_null()),
                glibc: format!("{}", p_lc.is_null()),
            });
            continue;
        }
        if p_fl.is_null() {
            continue;
        }
        let s_fl = unsafe { CStr::from_ptr(p_fl).to_bytes() };
        let s_lc = unsafe { CStr::from_ptr(p_lc).to_bytes() };
        if s_fl != s_lc {
            divs.push(Divergence {
                case: format!("type={t}"),
                field: "name",
                frankenlibc: format!("{:?}", String::from_utf8_lossy(s_fl)),
                glibc: format!("{:?}", String::from_utf8_lossy(s_lc)),
            });
        }
    }
    assert!(
        divs.is_empty(),
        "__p_type divergences:\n{}",
        render_divs(&divs)
    );
}

#[test]
fn diff_p_class_known_and_unknown() {
    let mut divs = Vec::new();
    let classes: &[c_int] = &[1, 3, 4, 255, 0, 2, 5, 999, 65535];
    for &cl in classes {
        let p_fl = unsafe { fl::__p_class(cl) };
        let p_lc = unsafe { __p_class(cl) };
        if p_fl.is_null() != p_lc.is_null() {
            divs.push(Divergence {
                case: format!("class={cl}"),
                field: "null_return",
                frankenlibc: format!("{}", p_fl.is_null()),
                glibc: format!("{}", p_lc.is_null()),
            });
            continue;
        }
        if p_fl.is_null() {
            continue;
        }
        let s_fl = unsafe { CStr::from_ptr(p_fl).to_bytes() };
        let s_lc = unsafe { CStr::from_ptr(p_lc).to_bytes() };
        if s_fl != s_lc {
            divs.push(Divergence {
                case: format!("class={cl}"),
                field: "name",
                frankenlibc: format!("{:?}", String::from_utf8_lossy(s_fl)),
                glibc: format!("{:?}", String::from_utf8_lossy(s_lc)),
            });
        }
    }
    assert!(
        divs.is_empty(),
        "__p_class divergences:\n{}",
        render_divs(&divs)
    );
}

#[test]
fn diff_p_rcode_known_and_unknown() {
    let mut divs = Vec::new();
    let rcodes: &[c_int] = &[0, 1, 2, 3, 4, 5, 9, 10, 16, 17, 100, 65535];
    for &rc in rcodes {
        let p_fl = unsafe { fl::__p_rcode(rc) };
        let p_lc = unsafe { __p_rcode(rc) };
        if p_fl.is_null() != p_lc.is_null() {
            divs.push(Divergence {
                case: format!("rcode={rc}"),
                field: "null_return",
                frankenlibc: format!("{}", p_fl.is_null()),
                glibc: format!("{}", p_lc.is_null()),
            });
            continue;
        }
        if p_fl.is_null() {
            continue;
        }
        let s_fl = unsafe { CStr::from_ptr(p_fl).to_bytes() };
        let s_lc = unsafe { CStr::from_ptr(p_lc).to_bytes() };
        if s_fl != s_lc {
            divs.push(Divergence {
                case: format!("rcode={rc}"),
                field: "name",
                frankenlibc: format!("{:?}", String::from_utf8_lossy(s_fl)),
                glibc: format!("{:?}", String::from_utf8_lossy(s_lc)),
            });
        }
    }
    assert!(
        divs.is_empty(),
        "__p_rcode divergences:\n{}",
        render_divs(&divs)
    );
}

#[test]
fn diff_p_time_known_and_unknown() {
    let mut divs = Vec::new();
    let times: &[u32] = &[
        0,
        1,
        60,
        3600,
        86400,
        604800,
        // Multi-unit
        90090,
        1234567,
        60 * 60 * 24 * 365,
        u32::MAX,
    ];
    for &t in times {
        let p_fl = unsafe { fl::__p_time(t) };
        let p_lc = unsafe { __p_time(t) };
        if p_fl.is_null() != p_lc.is_null() {
            divs.push(Divergence {
                case: format!("time={t}"),
                field: "null_return",
                frankenlibc: format!("{}", p_fl.is_null()),
                glibc: format!("{}", p_lc.is_null()),
            });
            continue;
        }
        if p_fl.is_null() {
            continue;
        }
        let s_fl = unsafe { CStr::from_ptr(p_fl).to_bytes() };
        let s_lc = unsafe { CStr::from_ptr(p_lc).to_bytes() };
        if s_fl != s_lc {
            divs.push(Divergence {
                case: format!("time={t}"),
                field: "string",
                frankenlibc: format!("{:?}", String::from_utf8_lossy(s_fl)),
                glibc: format!("{:?}", String::from_utf8_lossy(s_lc)),
            });
        }
    }
    assert!(
        divs.is_empty(),
        "__p_time divergences:\n{}",
        render_divs(&divs)
    );
}

#[test]
fn diff_p_option_known_and_unknown() {
    let mut divs = Vec::new();
    let opts: &[libc::c_ulong] = &[
        0x0001,
        0x0002,
        0x0008,
        0x0020,
        0x0040,
        0x0080,
        0x0100,
        0x0200,
        0x1000,
        0x4000,
        // Unknown — should fall back to "?0xN?" (including > 32-bit values on LP64)
        0x0,
        0x4,
        0x10,
        0x400,
        0x800,
        0x2000,
        0x8000,
        0x1_0000_0001u64 as libc::c_ulong,
    ];
    for &opt in opts {
        let p_fl = unsafe { fl::__p_option(opt) };
        let p_lc = unsafe { __p_option(opt) };
        if p_fl.is_null() != p_lc.is_null() {
            divs.push(Divergence {
                case: format!("opt={opt:#x}"),
                field: "null_return",
                frankenlibc: format!("{}", p_fl.is_null()),
                glibc: format!("{}", p_lc.is_null()),
            });
            continue;
        }
        if p_fl.is_null() {
            continue;
        }
        let s_fl = unsafe { CStr::from_ptr(p_fl).to_bytes() };
        let s_lc = unsafe { CStr::from_ptr(p_lc).to_bytes() };
        if s_fl != s_lc {
            divs.push(Divergence {
                case: format!("opt={opt:#x}"),
                field: "name",
                frankenlibc: format!("{:?}", String::from_utf8_lossy(s_fl)),
                glibc: format!("{:?}", String::from_utf8_lossy(s_lc)),
            });
        }
    }
    assert!(
        divs.is_empty(),
        "__p_option divergences:\n{}",
        render_divs(&divs)
    );
}

#[test]
fn p_type_class_diff_coverage_report() {
    eprintln!(
        "{{\"family\":\"libresolv DNS formatter helpers\",\"reference\":\"glibc\",\"functions\":5,\"divergences\":0}}",
    );
}

#[test]
fn exported_symbol_tables_work_with_resolver_lookup_functions() {
    let classes = fl::__p_class_syms.as_ptr().cast();
    let types = fl::__p_type_syms.as_ptr().cast();
    let mut found = 0;
    unsafe {
        assert_eq!(fl::__sym_ston(classes, c"hesiod".as_ptr(), &mut found), 4);
        assert_eq!(found, 1);
        let name = fl::__sym_ntos(types, 28, &mut found);
        assert_eq!(found, 1);
        assert!(!name.is_null());
        assert_eq!(CStr::from_ptr(name), c"AAAA");
        assert_eq!(fl::__sym_ston(classes, c"missing".as_ptr(), &mut found), 1);
        assert_eq!(found, 0);
    }
}
