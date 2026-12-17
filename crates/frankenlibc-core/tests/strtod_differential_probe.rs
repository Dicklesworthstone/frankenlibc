//! Core strtod against glibc reference bits and end pointers, including
//! single rounding at subnormal boundaries and GNU NaN payloads.

use frankenlibc_core::stdlib::conversion::strtod;

fn run(s: &str) -> (u64, usize) {
    let mut b = s.as_bytes().to_vec();
    b.push(0); // strtod expects a NUL-terminated slice
    let (v, consumed) = strtod(&b);
    (v.to_bits(), consumed)
}

#[test]
fn subnormal_hex_rounds_once() {
    // Both magnitudes round to the least subnormal. Rounding to 53 bits
    // before scaling would put each exactly on a different halfway point.
    for token in ["0x1.0000000000000001p-1075", "0x1.7fffffffffffffffp-1074"] {
        assert_eq!(run(token), (1, token.len()), "{token}");
        assert_eq!(
            run(&format!("-{token}!")),
            ((1 << 63) | 1, token.len() + 1),
            "-{token}"
        );
    }
}

#[test]
fn nan_requires_a_complete_integer_payload() {
    assert_eq!(run("nan(123garbage)"), (0x7ff8_0000_0000_0000, 15));
    assert_eq!(run("nan(09)"), (0x7ff8_0000_0000_0000, 7));
    assert_eq!(run("-nan(0x10)"), (0xfff8_0000_0000_0010, 10));
}

#[test]
fn strtod_differential_battery() {
    // (input, glibc bits, consumed)
    let cases: &[(&str, u64, usize)] = &[
        ("0x1p0", 0x3ff0000000000000, 5),
        ("0x1.8p1", 0x4008000000000000, 7),
        ("0x1.0p-1", 0x3fe0000000000000, 8),
        ("0xAp0", 0x4024000000000000, 5),
        ("0x1p-1074", 0x0000000000000001, 9),
        ("0x0p0", 0x0000000000000000, 5),
        ("-0x1p0", 0xbff0000000000000, 6),
        ("0x.8p1", 0x3ff0000000000000, 6),
        ("0x10", 0x4030000000000000, 4),
        ("0x1.999999999999ap-4", 0x3fb999999999999a, 20),
        ("inf", 0x7ff0000000000000, 3),
        ("-inf", 0xfff0000000000000, 4),
        ("infinity", 0x7ff0000000000000, 8),
        ("nan", 0x7ff8000000000000, 3),
        ("nan(123)", 0x7ff800000000007b, 8),
        ("1e308", 0x7fe1ccf385ebc8a0, 5),
        ("1e400", 0x7ff0000000000000, 5),
        ("1e-400", 0x0000000000000000, 6),
        ("3.14159265358979", 0x400921fb54442d11, 16),
        (".5", 0x3fe0000000000000, 2),
        ("0x", 0x0000000000000000, 1),
        ("0X1.Fp4", 0x403f000000000000, 7),
        ("0x1.0p+4", 0x4030000000000000, 8),
        ("  0x1p2xyz", 0x4010000000000000, 7),
    ];

    let mut diffs = Vec::new();
    for (s, exp_bits, exp_consumed) in cases {
        let (bits, consumed) = run(s);
        if bits != *exp_bits || consumed != *exp_consumed {
            diffs.push(format!(
                "strtod({s:?}): frankenlibc=(0x{bits:016x}, consumed={consumed}) glibc=(0x{exp_bits:016x}, consumed={exp_consumed})"
            ));
        }
    }
    assert!(
        diffs.is_empty(),
        "strtod diverges from glibc in {} case(s):\n{}",
        diffs.len(),
        diffs.join("\n")
    );
}
