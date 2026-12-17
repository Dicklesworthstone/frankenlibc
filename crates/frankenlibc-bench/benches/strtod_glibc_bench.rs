//! RELIABLE in-process A/B: frankenlibc CORE `strtod` vs REAL in-process glibc
//! `strtod`. This bench links NO fl ABI symbols, so the `extern "C" fn strtod`
//! resolves to the host glibc (ifunc-resolved in-process) and
//! `frankenlibc_core::stdlib::conversion::strtod_impl` is callable directly —
//! a trustworthy head-to-head (unlike abi-bench, which would shadow glibc).
//!
//! Normal decimal inputs use Rust's `parse::<f64>()`. Hexadecimal and
//! subnormal inputs exercise the shared exact binary conversion engine.
//! The binary128 sweep exercises decimal scaling over the full exponent
//! range and checks each result and end pointer before collecting timings.
//!
//! Run: `cargo bench -p frankenlibc-bench --bench strtod_glibc_bench`

#![cfg_attr(all(target_os = "linux", target_env = "gnu"), feature(f128))]

use std::ffi::c_char;
use std::hint::black_box;

use criterion::{Criterion, criterion_group, criterion_main};

unsafe extern "C" {
    fn strtod(nptr: *const c_char, endptr: *mut *mut c_char) -> f64;
}

/// Both parsers see the same input, NUL-terminated for glibc.
const CASES: &[(&str, &[u8])] = &[
    ("pi_15digit", b"3.14159265358979\0"),
    ("short_2digit", b"3.5\0"),
    ("integer_7digit", b"1000000\0"),
    ("many_digit_exp", b"123456789.123456789e-10\0"),
    ("max_double", b"1.7976931348623157e308\0"),
    ("long_frac_19", b"0.1234567890123456789\0"),
    ("hex_subnormal", b"0x1.0000000000000001p-1075\0"),
    ("decimal_subnormal", b"5e-324\0"),
    ("decimal_prefix", b"  -1.25e+3,2.50,3.75,4.0\0"),
];

fn bench(c: &mut Criterion) {
    // Verify bit-exact parity vs host glibc for every case before benching.
    for (name, s) in CASES {
        let (fl, consumed, _) = frankenlibc_core::stdlib::conversion::strtod_impl(s);
        let mut end = std::ptr::null_mut();
        // SAFETY: Each input is NUL-terminated and end is a writable pointer slot.
        let gl = unsafe { strtod(s.as_ptr().cast::<c_char>(), &mut end) };
        assert_eq!(s.as_ptr().wrapping_add(consumed), end.cast_const().cast());
        assert_eq!(
            fl.to_bits(),
            gl.to_bits(),
            "strtod bit mismatch on {name}: fl={fl} gl={gl}"
        );
    }

    for (name, s) in CASES {
        let mut g = c.benchmark_group(format!("strtod_{name}"));
        g.bench_function("frankenlibc_core", |b| {
            b.iter(|| {
                black_box(frankenlibc_core::stdlib::conversion::strtod_impl(
                    black_box(s),
                ))
            })
        });
        g.bench_function("host_glibc_inprocess", |b| {
            b.iter(|| {
                // SAFETY: Each input is NUL-terminated and endptr may be null.
                black_box(unsafe {
                    strtod(black_box(s.as_ptr().cast::<c_char>()), std::ptr::null_mut())
                })
            })
        });
        g.finish();
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    bench_binary128(c);
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn bench_binary128(c: &mut Criterion) {
    use frankenlibc_core::float128::{BinaryFormat, RoundingMode, parse_binary_c};
    use std::ffi::CString;

    unsafe extern "C" {
        fn strtof128(input: *const c_char, end: *mut *mut c_char) -> f128;
    }

    let inputs: Vec<_> = (-4966..=4932)
        .step_by(37)
        .chain([-4965, -4932, -4931, 0, 4931, 4932])
        .map(|exp| {
            CString::new(format!("-1.23456789012345678901234567890123456789e{exp},")).unwrap()
        })
        .collect();
    let parse = |s: &CString| {
        parse_binary_c(
            s.as_bytes_with_nul(),
            BinaryFormat::Binary128,
            RoundingMode::Nearest,
        )
    };
    let host = |s: &CString| {
        let mut end = std::ptr::null_mut();
        // SAFETY: CString supplies the terminator and end is writable.
        let value = unsafe { strtof128(s.as_ptr(), &mut end) };
        (value.to_bits(), end)
    };
    for s in &inputs {
        let parsed = parse(s);
        let (bits, end) = host(s);
        assert_eq!(parsed.bits, bits, "{s:?}");
        assert_eq!(s.as_ptr().wrapping_add(parsed.consumed), end.cast_const());
    }

    let mut group = c.benchmark_group("strtof128_decimal_exponents");
    group.throughput(criterion::Throughput::Elements(inputs.len() as u64));
    group.bench_function("frankenlibc_core", |b| {
        b.iter(|| {
            for input in &inputs {
                black_box(parse(black_box(input)));
            }
        })
    });
    group.bench_function("host_glibc_inprocess", |b| {
        b.iter(|| {
            for input in &inputs {
                black_box(host(black_box(input)));
            }
        })
    });
    group.finish();
}

criterion_group!(benches, bench);
criterion_main!(benches);
