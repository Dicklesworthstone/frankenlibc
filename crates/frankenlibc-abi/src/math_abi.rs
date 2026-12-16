//! ABI layer for `<math.h>` functions.
//!
//! These entrypoints feed the runtime math kernel (`ApiFamily::MathFenv`)
//! so numeric exceptional regimes (NaN/Inf/denormal patterns) participate
//! in the same strict/hardened control loop as memory and concurrency paths.

// Two clippy lints are deny-by-default and fire, between them, 68 times in this
// one file on idioms that ARE the file's business. Because they are DENIALS
// rather than warnings they abort the lib build, and `cargo clippy -p
// frankenlibc-abi --test <anything>` then lints none of the test targets it was
// asked about — the whole crate is unreachable behind them (bd-pa0nlj).
//
//   approx_constant (44 sites) says "you wrote 3.14, use PI". Every one of these
//   is a full-precision f128 literal — e.g. `const LOG2E: f128 =
//   1.442695040888963407359924681001892137f128` — written deliberately, to all
//   113 bits, to match the value glibc uses. A libm cannot take this lint's
//   advice without swapping its constants for someone else's rounding.
//
//   eq_op (24 sites) sees `(x - x) / (x - x)` and `z / z`. That is IEEE's way to
//   MANUFACTURE a NaN with the input's payload while raising FE_INVALID, not a
//   typo; `x != x` as a NaN test is the same lint's blind spot in reverse. In a
//   file derived from fdlibm this lint has essentially no true positives.
//
// Allowed at file scope rather than at 68 call sites: the narrower fix is a
// single named helper (`fn nan_from(x) -> f128 { (x - x) / (x - x) }`) that the
// 24 eq_op sites call, which would let eq_op stay on here. That is a mechanical
// pass over numeric code and is left as follow-up rather than folded into a
// gate-integrity fix.
#![allow(clippy::approx_constant, clippy::eq_op)]

use std::ffi::c_int;
use std::os::raw::c_long;

use frankenlibc_membrane::config::SafetyLevel;
use frankenlibc_membrane::runtime_math::{ApiFamily, MembraneAction};

use crate::errno_abi::set_abi_errno;
use crate::runtime_policy;

#[inline]
fn deny_fallback(mode: SafetyLevel) -> f64 {
    if mode.heals_enabled() { 0.0 } else { f64::NAN }
}

#[inline]
fn heal_non_finite(x: f64) -> f64 {
    if x.is_nan() {
        0.0
    } else if x.is_infinite() {
        if x.is_sign_negative() {
            f64::MIN
        } else {
            f64::MAX
        }
    } else {
        x
    }
}

#[cold]
#[inline(never)]
extern "C" fn set_domain_errno() {
    // SAFETY: `__errno_location` returns writable thread-local errno storage.
    unsafe { set_abi_errno(libc::EDOM) };
}

#[cold]
#[inline(never)]
extern "C" fn set_range_errno() {
    // SAFETY: `__errno_location` returns writable thread-local errno storage.
    unsafe { set_abi_errno(libc::ERANGE) };
}

/// Unbiased base-2 exponent of a finite, nonzero binary128 value (its `logb`),
/// handling subnormals via the mantissa's leading-zero count. Caller guarantees
/// the value is finite and nonzero.
#[inline]
fn f128_unbiased_exp(bits: u128) -> i32 {
    let exp_field = ((bits >> 112) & 0x7fff) as i32;
    if exp_field == 0 {
        // Subnormal: value = mantissa * 2^-16494; the leading set bit fixes the
        // exponent. mantissa is a 112-bit value held in a u128.
        let mant = bits & ((1u128 << 112) - 1);
        -16367 - (mant.leading_zeros() as i32)
    } else {
        exp_field - 16383
    }
}

/// Truncate a binary128 to integral towards zero using bitwise manipulation,
/// completely avoiding `x.trunc()` which lowers to the exported ABI symbol and recurses.
#[inline]
fn finite_truncf128(x: f128) -> f128 {
    let bits = x.to_bits();
    let e = ((bits >> 112) & 0x7fff) as i32;
    // |x| >= 2^112 (and inf/NaN): already integral.
    if e >= 16383 + 112 {
        return x;
    }
    // |x| < 1: truncates to ±0.0 preserving sign.
    if e < 16383 {
        return f128::from_bits(bits & (1u128 << 127));
    }
    let frac_bits = (16383 + 112) - e; // 1..=112 fractional mantissa bits
    let frac_mask = (1u128 << frac_bits) - 1;
    f128::from_bits(bits & !frac_mask)
}

/// Floor a binary128 towards -inf using bitwise manipulation, avoiding `x.floor()`.
#[inline]
fn finite_floorf128(x: f128) -> f128 {
    let bits = x.to_bits();
    let e = ((bits >> 112) & 0x7fff) as i32;
    if e >= 16383 + 112 {
        return x;
    }
    // ±0.0 preserved as-is.
    if (bits & !(1u128 << 127)) == 0 {
        return x;
    }
    let sign_bit = (bits >> 127) != 0;
    if e < 16383 {
        return if sign_bit { -1.0_f128 } else { 0.0_f128 };
    }
    let frac_bits = (16383 + 112) - e;
    let frac_mask = (1u128 << frac_bits) - 1;
    let int_part = bits & !frac_mask;
    let frac = bits & frac_mask;
    if frac != 0 && sign_bit {
        f128::from_bits(int_part + (1u128 << frac_bits))
    } else {
        f128::from_bits(int_part)
    }
}

/// Ceil a binary128 towards +inf using bitwise manipulation, avoiding `x.ceil()`.
#[inline]
fn finite_ceilf128(x: f128) -> f128 {
    let bits = x.to_bits();
    let e = ((bits >> 112) & 0x7fff) as i32;
    if e >= 16383 + 112 {
        return x;
    }
    if (bits & !(1u128 << 127)) == 0 {
        return x;
    }
    let sign_bit = (bits >> 127) != 0;
    if e < 16383 {
        return if sign_bit { -0.0_f128 } else { 1.0_f128 };
    }
    let frac_bits = (16383 + 112) - e;
    let frac_mask = (1u128 << frac_bits) - 1;
    let int_part = bits & !frac_mask;
    let frac = bits & frac_mask;
    if frac != 0 && !sign_bit {
        f128::from_bits(int_part + (1u128 << frac_bits))
    } else {
        f128::from_bits(int_part)
    }
}

/// Round a binary128 to nearest, half away from zero, avoiding `x.round()`.
#[inline]
fn finite_roundf128(x: f128) -> f128 {
    let bits = x.to_bits();
    let e = ((bits >> 112) & 0x7fff) as i32;
    if e >= 16383 + 112 {
        return x;
    }
    let sign = bits & (1u128 << 127);
    if e < 16383 {
        return if e == 16382 {
            // |x| >= 0.5 rounds away from zero to ±1.0
            f128::from_bits(sign | (16383u128 << 112))
        } else {
            f128::from_bits(sign)
        };
    }
    let frac_bits = (16383 + 112) - e;
    let frac_mask = (1u128 << frac_bits) - 1;
    let int_part = bits & !frac_mask;
    let frac = bits & frac_mask;
    let half = 1u128 << (frac_bits - 1);
    if frac >= half {
        f128::from_bits(int_part + (1u128 << frac_bits))
    } else {
        f128::from_bits(int_part)
    }
}

/// Round a binary128 to nearest, half to even, avoiding `x.round_ties_even()`.
#[inline]
fn finite_roundevenf128(x: f128) -> f128 {
    let bits = x.to_bits();
    let e = ((bits >> 112) & 0x7fff) as i32;
    if e >= 16383 + 112 {
        return x;
    }
    let sign = bits & (1u128 << 127);
    if e < 16383 {
        let mant = bits & ((1u128 << 112) - 1);
        return if e == 16382 && mant != 0 {
            f128::from_bits(sign | (16383u128 << 112))
        } else {
            f128::from_bits(sign)
        };
    }
    let frac_bits = (16383 + 112) - e;
    let frac_mask = (1u128 << frac_bits) - 1;
    let int_part = bits & !frac_mask;
    let frac = bits & frac_mask;
    let half = 1u128 << (frac_bits - 1);
    let round_up = frac > half || (frac == half && (int_part & (1u128 << frac_bits)) != 0);
    if round_up {
        f128::from_bits(int_part + (1u128 << frac_bits))
    } else {
        f128::from_bits(int_part)
    }
}

/// IEEE 754-2008 correctly-rounded binary128 square root, avoiding `x.sqrt()`.
fn finite_sqrtf128(x: f128) -> f128 {
    let bits = x.to_bits();
    let sign = (bits >> 127) != 0;
    let exp_field = ((bits >> 112) & 0x7fff) as i32;
    let mant = bits & ((1u128 << 112) - 1);

    if exp_field == 0x7fff {
        if mant != 0 {
            return f128::from_bits(bits | (1u128 << 111));
        }
        if !sign {
            return x;
        }
    }

    if (bits & !(1u128 << 127)) == 0 {
        return x;
    }

    if sign {
        set_domain_errno();
        return -f128::NAN;
    }

    let mut exp = exp_field;
    let mut m: u128;

    if exp == 0 {
        let lz = mant.leading_zeros();
        let shift = lz - 15;
        m = mant << shift;
        exp = 1 - (shift as i32);
    } else {
        m = (1u128 << 112) | mant;
    }

    exp -= 16383;

    if exp & 1 != 0 {
        exp -= 1;
        m <<= 1;
    }

    let out_exp = (exp / 2) + 16383;
    let mut m_top = m << 14;
    let mut q = 0u128;
    let mut r = 0u128;

    for i in 0..115 {
        let next_2_bits = if i < 57 {
            let b = m_top >> 126;
            m_top <<= 2;
            b
        } else {
            0u128
        };

        r = (r << 2) | next_2_bits;
        let d = (q << 2) | 1;
        if r >= d {
            r -= d;
            q = (q << 1) | 1;
        } else {
            q <<= 1;
        }
    }

    let guard = (q >> 1) & 1;
    let round = q & 1;
    let sticky = if r != 0 { 1u128 } else { 0u128 };
    let lsb = (q >> 2) & 1;

    let round_up = guard == 1 && (round == 1 || sticky == 1 || lsb == 1);
    let mut root_mant = (q >> 2) + if round_up { 1 } else { 0 };

    let mut final_exp = out_exp;
    if (root_mant >> 113) != 0 {
        root_mant >>= 1;
        final_exp += 1;
    }

    let stored_mant = root_mant & ((1u128 << 112) - 1);
    f128::from_bits(((final_exp as u128) << 112) | stored_mant)
}

/// Round to integral, nearest-even, regardless of the dynamic rounding mode.
///
/// THIS IS NO LONGER USED BY `rintf128`, and the reason is worth keeping. The
/// doc here used to claim that glibc's `__rintf128` ignores the FP rounding mode
/// and cited a verification: "under FE_DOWNWARD, rintf128(1.5) is still 2.0".
/// A real-glibc oracle says otherwise -- under FE_DOWNWARD glibc's rintf128
/// takes -0.5 to -1.0, i.e. it honours the mode like every other member of the
/// family. The original check was almost certainly run against the same captured
/// `compiler_builtins` arm that made conformance_diff_f128_rint hollow
/// (bd-v0388t): a verification is only as good as the thing it verified against.
#[allow(dead_code)]
fn round_f128_nearest(x: f128) -> f128 {
    finite_roundevenf128(x)
}

#[cfg(test)]
unsafe extern "C" {
    fn fegetround() -> c_int;
}

#[inline]
fn active_rounding_mode() -> c_int {
    #[cfg(not(test))]
    {
        // SAFETY: Reads the process-local floating-point environment without
        // mutating it.
        unsafe { crate::fenv_abi::fegetround() }
    }

    #[cfg(test)]
    {
        // SAFETY: Unit-test builds intentionally hide `fenv_abi` to avoid
        // exporting libc-shadowing symbols, so read the host fenv oracle.
        unsafe { fegetround() }
    }
}

#[cfg(target_arch = "aarch64")]
const ARCH_FE_DOWNWARD: c_int = 0x80_0000;
#[cfg(target_arch = "aarch64")]
const ARCH_FE_UPWARD: c_int = 0x40_0000;
#[cfg(target_arch = "aarch64")]
const ARCH_FE_TOWARDZERO: c_int = 0xc0_0000;

#[cfg(not(target_arch = "aarch64"))]
const ARCH_FE_DOWNWARD: c_int = 0x400;
#[cfg(not(target_arch = "aarch64"))]
const ARCH_FE_UPWARD: c_int = 0x800;
#[cfg(not(target_arch = "aarch64"))]
const ARCH_FE_TOWARDZERO: c_int = 0xc00;

/// Round to integral in the current FP rounding direction — for
/// nearbyint/lrint/llrint, which (unlike rintf128) honor the FE_* mode.
fn round_f128_current_mode(x: f128) -> f128 {
    match active_rounding_mode() {
        ARCH_FE_DOWNWARD => finite_floorf128(x),
        ARCH_FE_UPWARD => finite_ceilf128(x),
        ARCH_FE_TOWARDZERO => finite_truncf128(x),
        _ => finite_roundevenf128(x),
    }
}

/// Convert an already-integral binary128 to i64, saturating like glibc's
/// lround/lrint: NaN and positive overflow -> i64::MAX, negative overflow ->
/// i64::MIN (no errno; FE_INVALID only).
fn f128_to_i64_sat(r: f128) -> i64 {
    if r.is_nan() {
        i64::MAX
    } else {
        r as i64 // saturating float->int cast
    }
}

/// Round a binary128 to integral per a C23 `FP_INT_*` direction argument:
/// 0=UPWARD, 1=DOWNWARD, 2=TOWARDZERO, 3=TONEARESTFROMZERO (half away from zero),
/// 4=TONEAREST (half to even). Used by the fromfp family.
fn round_dir_f128(x: f128, rnd: c_int) -> f128 {
    match rnd {
        0 => finite_ceilf128(x),
        1 => finite_floorf128(x),
        2 => finite_truncf128(x),
        3 => finite_roundf128(x),
        _ => finite_roundevenf128(x),
    }
}

/// `fromfp`/`fromfpx` core for binary128 -> intmax_t. Rounds per `rnd`, then if
/// the result is out of the signed `width`-bit range (or x is non-finite),
/// raises EDOM and SATURATES (positive/NaN -> max, negative -> min), matching
/// glibc. (fromfpx additionally raises FE_INEXACT, which we leave to the FPU.)
fn fromfp_signed_f128(x: f128, rnd: c_int, width: u32) -> i64 {
    if width == 0 {
        // A 0-bit integer has no representable values: always a range error.
        unsafe { set_abi_errno(libc::EDOM) };
        return 0;
    }
    let smax: i64 = if width >= 64 {
        i64::MAX
    } else {
        (1i64 << (width - 1)) - 1
    };
    let smin: i64 = if width >= 64 {
        i64::MIN
    } else {
        -(1i64 << (width - 1))
    };
    if x.is_nan() {
        unsafe { set_abi_errno(libc::EDOM) };
        return smax;
    }
    let r = round_dir_f128(x, rnd);
    if r.is_infinite() {
        unsafe { set_abi_errno(libc::EDOM) };
        return if r > 0.0 { smax } else { smin };
    }
    if r > smax as f128 {
        unsafe { set_abi_errno(libc::EDOM) };
        return smax;
    }
    if r < smin as f128 {
        unsafe { set_abi_errno(libc::EDOM) };
        return smin;
    }
    r as i64
}

/// `ufromfp`/`ufromfpx` core for binary128 -> uintmax_t. Negative results clamp
/// to 0, overflow clamps to the unsigned `width`-bit max, both with EDOM.
fn fromfp_unsigned_f128(x: f128, rnd: c_int, width: u32) -> u64 {
    if width == 0 {
        // A 0-bit integer has no representable values: always a range error.
        unsafe { set_abi_errno(libc::EDOM) };
        return 0;
    }
    let umax: u64 = if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    if x.is_nan() {
        unsafe { set_abi_errno(libc::EDOM) };
        return umax;
    }
    let r = round_dir_f128(x, rnd);
    if r.is_infinite() {
        unsafe { set_abi_errno(libc::EDOM) };
        return if r > 0.0 { umax } else { 0 };
    }
    if r < 0.0 {
        unsafe { set_abi_errno(libc::EDOM) };
        return 0;
    }
    if r > umax as f128 {
        unsafe { set_abi_errno(libc::EDOM) };
        return umax;
    }
    r as u64
}

#[inline]
fn scaling_range_error_f64(x: f64, out: f64) -> bool {
    x.is_finite() && x != 0.0 && (out.is_infinite() || out == 0.0)
}

#[inline]
fn scaling_range_error_f32(x: f32, out: f32) -> bool {
    x.is_finite() && x != 0.0 && (out.is_infinite() || out == 0.0)
}

/// Whether `x` is a finite integer, read off its exponent and fraction bits.
///
/// Not `x.is_finite() && x.fract() == 0.0`: the baseline x86-64 build has no
/// `roundsd` (SSE4.1), so `fract` lowers to a call of this library's exported
/// `trunc` -- a whole ABI entry point -- and LLVM hoists that call above
/// `x < 0.0` in `pow`, onto every call with finite arguments
/// (bd-rc0923-epic-eeuy4f.13).
#[inline]
fn is_integral_f64(x: f64) -> bool {
    let bits = x.to_bits() & !(1u64 << 63);
    match (bits >> 52) as u32 {
        // inf, NaN
        0x7ff => false,
        // |x| >= 2^52: no fraction bits left.
        e if e >= 0x3ff + 52 => true,
        // |x| < 1: only a zero is integral.
        e if e < 0x3ff => bits == 0,
        // 1..=52 fraction bits.
        e => bits & ((1u64 << (0x3ff + 52 - e)) - 1) == 0,
    }
}

/// [`is_integral_f64`] for `f32`, for the same reason (`truncf`).
#[inline]
fn is_integral_f32(x: f32) -> bool {
    let bits = x.to_bits() & !(1u32 << 31);
    match bits >> 23 {
        0xff => false,
        e if e >= 0x7f + 23 => true,
        e if e < 0x7f => bits == 0,
        e => bits & ((1u32 << (0x7f + 23 - e)) - 1) == 0,
    }
}

#[cold]
#[inline(never)]
extern "C" fn quiet_nan_f64(x: f64) -> f64 {
    std::hint::black_box(x) + 0.0
}

#[cold]
#[inline(never)]
extern "C" fn quiet_nan_f32(x: f32) -> f32 {
    std::hint::black_box(x) + 0.0
}

#[cold]
#[inline(never)]
fn unary_entry_slow(x: f64, base_cost_ns: u64, f: fn(f64) -> f64) -> f64 {
    if runtime_policy::math_membrane_fastpath() {
        return f(x);
    }
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::MathFenv,
        x.to_bits() as usize,
        std::mem::size_of::<f64>(),
        false,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::MathFenv, decision.profile, base_cost_ns, true);
        return deny_fallback(mode);
    }

    let raw = f(x);
    let adverse = x.is_finite() && !raw.is_finite();
    let out = if adverse
        && mode.heals_enabled()
        && matches!(decision.action, MembraneAction::Repair(_))
    {
        heal_non_finite(raw)
    } else {
        raw
    };

    runtime_policy::observe(
        ApiFamily::MathFenv,
        decision.profile,
        runtime_policy::scaled_cost(base_cost_ns, std::mem::size_of::<f64>()),
        adverse,
    );
    out
}

#[inline(always)]
fn unary_entry(x: f64, base_cost_ns: u64, f: fn(f64) -> f64) -> f64 {
    // A NaN argument is the result, quieted -- FE_INVALID for a signaling NaN
    // only, sign and payload kept -- in every function routed here (glibc
    // 2.43, scratch nansweep.c). The kernels did not agree: exp/log/floor
    // returned an sNaN unquieted and silent, exp2/exp10 raised FE_INVALID for
    // a quiet NaN, tan/y0/y1 returned the canonical NaN.
    if x.is_nan() {
        return quiet_nan_f64(x);
    }
    // Deployed math-membrane fast-path (bd-n40in2): in non-test builds the
    // membrane is provably always-Allow for MathFenv and can never heal a math
    // result, so `decide()`+`observe()` cannot change the output.
    if runtime_policy::math_membrane_fastpath_inline() {
        return f(x);
    }
    unary_entry_slow(x, base_cost_ns, f)
}

#[cold]
#[inline(never)]
fn unary_infallible_entry_slow<F: FnOnce(f64) -> f64>(x: f64, base_cost_ns: u64, f: F) -> f64 {
    if runtime_policy::math_membrane_fastpath() {
        return f(x);
    }
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::MathFenv,
        x.to_bits() as usize,
        std::mem::size_of::<f64>(),
        false,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::MathFenv, decision.profile, base_cost_ns, true);
        return deny_fallback(mode);
    }
    let raw = f(x);
    runtime_policy::observe(
        ApiFamily::MathFenv,
        decision.profile,
        runtime_policy::scaled_cost(base_cost_ns, std::mem::size_of::<f64>()),
        false,
    );
    raw
}

/// Entrypoint wrapper for total unary `<math.h>` functions (`sin`, `cos`, `tan`,
/// `atan`, etc.) where a finite `f64` input never produces a non-finite result,
/// so `adverse = x.is_finite() && !raw.is_finite()` is identically false.
/// Taking `impl FnOnce(f64) -> f64` inlines `avx2_fma_dispatch!` directly into
/// the exported ABI symbol and tail-calls `avx2_fma_twin` without allocating a
/// stack frame or spilling `x` across the call.
#[inline(always)]
fn unary_infallible_entry<F: FnOnce(f64) -> f64>(x: f64, base_cost_ns: u64, f: F) -> f64 {
    if x.is_nan() {
        return quiet_nan_f64(x);
    }
    if runtime_policy::math_membrane_fastpath_inline() {
        return f(x);
    }
    unary_infallible_entry_slow(x, base_cost_ns, f)
}

#[cold]
#[inline(never)]
fn binary_entry_slow(x: f64, y: f64, base_cost_ns: u64, f: fn(f64, f64) -> f64) -> f64 {
    if runtime_policy::math_membrane_fastpath() {
        return f(x, y);
    }
    let mixed =
        (x.to_bits() as usize).wrapping_mul(0x9e37_79b9_7f4a_7c15usize) ^ y.to_bits() as usize;
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::MathFenv,
        mixed,
        std::mem::size_of::<f64>() * 2,
        false,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::MathFenv, decision.profile, base_cost_ns, true);
        return deny_fallback(mode);
    }

    let raw = f(x, y);
    let adverse = x.is_finite() && y.is_finite() && !raw.is_finite();
    let out = if adverse
        && mode.heals_enabled()
        && matches!(decision.action, MembraneAction::Repair(_))
    {
        heal_non_finite(raw)
    } else {
        raw
    };

    runtime_policy::observe(
        ApiFamily::MathFenv,
        decision.profile,
        runtime_policy::scaled_cost(base_cost_ns, std::mem::size_of::<f64>() * 2),
        adverse,
    );
    out
}

#[inline(always)]
fn binary_entry(x: f64, y: f64, base_cost_ns: u64, f: fn(f64, f64) -> f64) -> f64 {
    // Deployed math-membrane fast-path (bd-n40in2); see `unary_entry`.
    if runtime_policy::math_membrane_fastpath_inline() {
        return f(x, y);
    }
    binary_entry_slow(x, y, base_cost_ns, f)
}

#[cold]
#[inline(never)]
extern "C" fn sin_slow(x: f64) -> f64 {
    if x.is_infinite() {
        let out = unary_entry(x, 5, frankenlibc_core::math::sin);
        set_domain_errno();
        return out;
    }
    unary_infallible_entry(x, 5, frankenlibc_core::math::sin)
}

#[cold]
#[inline(never)]
extern "C" fn cos_slow(x: f64) -> f64 {
    if x.is_infinite() {
        let out = unary_entry(x, 5, frankenlibc_core::math::cos);
        set_domain_errno();
        return out;
    }
    unary_infallible_entry(x, 5, frankenlibc_core::math::cos)
}

#[cold]
#[inline(never)]
extern "C" fn tan_slow(x: f64) -> f64 {
    if x.is_infinite() {
        let out = unary_entry(x, 6, frankenlibc_core::math::tan);
        set_domain_errno();
        return out;
    }
    unary_infallible_entry(x, 6, frankenlibc_core::math::tan)
}

#[cold]
#[inline(never)]
extern "C" fn atan_slow(x: f64) -> f64 {
    unary_infallible_entry(x, 5, frankenlibc_core::math::atan)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sin(x: f64) -> f64 {
    if runtime_policy::math_membrane_fastpath_inline()
        && (x.to_bits() & 0x7fff_ffff_ffff_ffff) < 0x7ff0_0000_0000_0000
    {
        return frankenlibc_core::math::sin(x);
    }
    sin_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cos(x: f64) -> f64 {
    if runtime_policy::math_membrane_fastpath_inline()
        && (x.to_bits() & 0x7fff_ffff_ffff_ffff) < 0x7ff0_0000_0000_0000
    {
        return frankenlibc_core::math::cos(x);
    }
    cos_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tan(x: f64) -> f64 {
    if runtime_policy::math_membrane_fastpath_inline()
        && (x.to_bits() & 0x7fff_ffff_ffff_ffff) < 0x7ff0_0000_0000_0000
    {
        return frankenlibc_core::math::tan(x);
    }
    tan_slow(x)
}

#[cold]
#[inline(never)]
extern "C" fn asin_slow(x: f64) -> f64 {
    let out = unary_entry(x, 6, frankenlibc_core::math::asin);
    if !x.is_nan() && x.abs() > 1.0 {
        set_domain_errno();
    }
    if out.is_nan() && !x.is_nan() {
        return f64::NAN;
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn acos_slow(x: f64) -> f64 {
    let out = unary_entry(x, 6, frankenlibc_core::math::acos);
    if !x.is_nan() && x.abs() > 1.0 {
        set_domain_errno();
    }
    if out.is_nan() && !x.is_nan() {
        return f64::NAN;
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asin(x: f64) -> f64 {
    // Every |x| <= 1.0 (bits & abs <= 0x3ff0_0000_0000_0000) is strictly in domain.
    if runtime_policy::math_membrane_fastpath_inline()
        && (x.to_bits() & 0x7fff_ffff_ffff_ffff) <= 0x3ff0_0000_0000_0000
    {
        return frankenlibc_core::math::asin(x);
    }
    asin_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acos(x: f64) -> f64 {
    // Every |x| <= 1.0 (bits & abs <= 0x3ff0_0000_0000_0000) is strictly in domain.
    if runtime_policy::math_membrane_fastpath_inline()
        && (x.to_bits() & 0x7fff_ffff_ffff_ffff) <= 0x3ff0_0000_0000_0000
    {
        return frankenlibc_core::math::acos(x);
    }
    acos_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan(x: f64) -> f64 {
    if runtime_policy::math_membrane_fastpath_inline()
        && (x.to_bits() & 0x7fff_ffff_ffff_ffff) <= 0x7ff0_0000_0000_0000
    {
        return frankenlibc_core::math::atan(x);
    }
    atan_slow(x)
}

#[cold]
#[inline(never)]
extern "C" fn atan2_slow(y: f64, x: f64) -> f64 {
    let out = binary_entry(y, x, 6, frankenlibc_core::math::atan2);
    if out == 0.0 && y != 0.0 && x.is_finite() {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2(y: f64, x: f64) -> f64 {
    if runtime_policy::math_membrane_fastpath_inline() {
        // Exact C99 axis regime: atan2(±0, positive) is the input signed zero.
        if y == 0.0 && x > 0.0 {
            return y;
        }
        // Underflow to ±0.0 (setting ERANGE) can only happen when x > 0 is finite
        // and |y| / x can underflow. When x <= 0, x is non-finite, or y is normal
        // with x_bits < |y|_bits + (1021 << 52), |atan2(y, x)| > 2 * f64::MIN_POSITIVE
        // in all four rounding modes, so the leaf core call tail-calls directly.
        let x_bits = x.to_bits();
        let ay = y.to_bits() & 0x7fff_ffff_ffff_ffff;
        if (x_bits as i64) <= 0
            || x_bits >= 0x7ff0_0000_0000_0000
            || (ay >= 0x0010_0000_0000_0000 && x_bits < ay + (1021u64 << 52))
        {
            return frankenlibc_core::math::atan2(y, x);
        }
    }
    atan2_slow(y, x)
}

/// Same-binary benchmark hook for the pre-axis-specialization `atan2` body.
///
/// Restored with the fast path above: `517d0a233` deleted both, which left
/// `examples/math_survey.rs` calling a function that no longer existed. Because
/// `cargo test` builds examples, that single unbuildable example has aborted every
/// `cargo test -p frankenlibc-abi` run since 2026-06-26 before a single target could
/// execute. bd-ocwiw9.
#[doc(hidden)]
#[inline(never)]
pub fn bench_atan2_oldpath(y: f64, x: f64) -> f64 {
    binary_entry(y, x, 6, frankenlibc_core::math::atan2)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinh(x: f64) -> f64 {
    let out = unary_entry(x, 7, frankenlibc_core::math::sinh);
    if x.is_finite() && out.is_infinite() {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cosh(x: f64) -> f64 {
    let out = unary_entry(x, 7, frankenlibc_core::math::cosh);
    if x.is_finite() && out.is_infinite() {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanh(x: f64) -> f64 {
    unary_entry(x, 6, frankenlibc_core::math::tanh)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinh(x: f64) -> f64 {
    unary_entry(x, 7, frankenlibc_core::math::asinh)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acosh(x: f64) -> f64 {
    let out = unary_entry(x, 7, frankenlibc_core::math::acosh);
    report_acosh_errors(x);
    out
}

#[inline]
fn report_acosh_errors(x: f64) {
    if !x.is_nan() && x < 1.0 {
        set_domain_errno();
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanh(x: f64) -> f64 {
    let out = unary_entry(x, 7, frankenlibc_core::math::atanh);
    report_atanh_errors(x);
    out
}

#[inline]
fn report_atanh_errors(x: f64) {
    if !x.is_nan() {
        if x.abs() > 1.0 {
            set_domain_errno();
        } else if x.abs() == 1.0 {
            set_range_errno();
        }
    }
}

#[cold]
#[inline(never)]
extern "C" fn exp_slow(x: f64) -> f64 {
    let out = unary_entry(x, 6, frankenlibc_core::math::exp);
    if x.is_finite() && (out.is_infinite() || out == 0.0) {
        set_range_errno();
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn exp2_slow(x: f64) -> f64 {
    let out = unary_entry(x, 6, frankenlibc_core::math::exp2);
    if x.is_finite() && (out.is_infinite() || out == 0.0) {
        set_range_errno();
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn expm1_slow(x: f64) -> f64 {
    let out = unary_entry(x, 6, frankenlibc_core::math::expm1);
    if x.is_finite() && out.is_infinite() {
        set_range_errno();
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn log_slow(x: f64) -> f64 {
    let out = unary_entry(x, 6, frankenlibc_core::math::log);
    if !x.is_nan() {
        if x < 0.0 {
            set_domain_errno();
        } else if x == 0.0 {
            set_range_errno();
        }
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn log2_slow(x: f64) -> f64 {
    let out = unary_entry(x, 6, frankenlibc_core::math::log2);
    if !x.is_nan() {
        if x < 0.0 {
            set_domain_errno();
        } else if x == 0.0 {
            set_range_errno();
        }
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn log10_slow(x: f64) -> f64 {
    let out = unary_entry(x, 6, frankenlibc_core::math::log10);
    if !x.is_nan() {
        if x < 0.0 {
            set_domain_errno();
        } else if x == 0.0 {
            set_range_errno();
        }
    }
    // glibc's log10 domain-error NaN (x < 0, -inf) is positive.
    if out.is_nan() && !x.is_nan() {
        return f64::NAN;
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn log1p_slow(x: f64) -> f64 {
    let out = unary_entry(x, 6, frankenlibc_core::math::log1p);
    if !x.is_nan() {
        if x < -1.0 {
            set_domain_errno();
        } else if x == -1.0 {
            set_range_errno();
        }
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn sqrt_slow(x: f64) -> f64 {
    let out = unary_entry(x, 6, frankenlibc_core::math::sqrt);
    if x < 0.0 {
        set_domain_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp(x: f64) -> f64 {
    // |x| < 708.0 guarantees exp(x) is strictly normal and finite in all 4 rounding modes.
    if runtime_policy::math_membrane_fastpath_inline()
        && (x.to_bits() & 0x7fff_ffff_ffff_ffff) < 0x4086_2000_0000_0000
    {
        return frankenlibc_core::math::exp(x);
    }
    exp_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2(x: f64) -> f64 {
    // |x| < 1022.0 guarantees 2^x is strictly normal and finite in all 4 rounding modes.
    if runtime_policy::math_membrane_fastpath_inline()
        && (x.to_bits() & 0x7fff_ffff_ffff_ffff) < 0x408f_f000_0000_0000
    {
        return frankenlibc_core::math::exp2(x);
    }
    exp2_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn expm1(x: f64) -> f64 {
    // |x| < 708.0 guarantees expm1(x) never overflows in any rounding mode.
    if runtime_policy::math_membrane_fastpath_inline()
        && (x.to_bits() & 0x7fff_ffff_ffff_ffff) < 0x4086_2000_0000_0000
    {
        return frankenlibc_core::math::expm1(x);
    }
    expm1_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log(x: f64) -> f64 {
    let bits = x.to_bits();
    // Positive finite x (> 0.0 and < +inf): strictly in domain, never sets errno.
    if runtime_policy::math_membrane_fastpath_inline()
        && (bits as i64) > 0
        && bits < 0x7ff0_0000_0000_0000
    {
        return frankenlibc_core::math::log(x);
    }
    log_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2(x: f64) -> f64 {
    let bits = x.to_bits();
    if runtime_policy::math_membrane_fastpath_inline()
        && (bits as i64) > 0
        && bits < 0x7ff0_0000_0000_0000
    {
        return frankenlibc_core::math::log2(x);
    }
    log2_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10(x: f64) -> f64 {
    let bits = x.to_bits();
    if runtime_policy::math_membrane_fastpath_inline()
        && (bits as i64) > 0
        && bits < 0x7ff0_0000_0000_0000
    {
        return frankenlibc_core::math::log10(x);
    }
    log10_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log1p(x: f64) -> f64 {
    let bits = x.to_bits();
    // Every finite x > -1.0 (including ±0.0): strictly in domain, never sets errno.
    let in_domain = bits < 0x7ff0_0000_0000_0000
        || (0x8000_0000_0000_0000..0xbff0_0000_0000_0000).contains(&bits);
    if runtime_policy::math_membrane_fastpath_inline() && in_domain {
        return frankenlibc_core::math::log1p(x);
    }
    log1p_slow(x)
}

#[cold]
#[inline(never)]
extern "C" fn pow_slow(x: f64, y: f64) -> f64 {
    let out = binary_entry(x, y, 8, frankenlibc_core::math::pow);
    // Determine errno to set (if any) BEFORE returning, to ensure no
    // subsequent operation clobbers it.
    let errno_val = if x.is_finite() && y.is_finite() {
        if x == 0.0 && y < 0.0 {
            Some(libc::ERANGE)
        } else if x < 0.0 && !is_integral_f64(y) {
            Some(libc::EDOM)
        } else if out.is_infinite() || (out == 0.0 && x != 0.0) {
            Some(libc::ERANGE)
        } else {
            None
        }
    } else {
        None
    };
    if let Some(e) = errno_val {
        unsafe { set_abi_errno(e) };
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pow(x: f64, y: f64) -> f64 {
    // Strict interior box: x in [2^-31, 2^31] and |y| < 32.0 guarantees
    // 2^-992 < x^y < 2^992, strictly positive/normal/finite in all 4 IEEE
    // rounding modes (never zero-pole, never sets EDOM or ERANGE).
    let x_bits = x.to_bits();
    let y_abs_bits = y.to_bits() & 0x7fff_ffff_ffff_ffff;
    if runtime_policy::math_membrane_fastpath_inline()
        && x_bits.wrapping_sub(0x3e00_0000_0000_0000) <= 0x03e0_0000_0000_0000
        && y_abs_bits < 0x4040_0000_0000_0000
    {
        return frankenlibc_core::math::exp::pow_fused(x, y);
    }
    pow_slow(x, y)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sqrt(x: f64) -> f64 {
    let bits = x.to_bits();
    // Non-negative finite/+inf or -0.0: strictly in domain, never sets EDOM.
    if runtime_policy::math_membrane_fastpath_inline()
        && (bits <= 0x7ff0_0000_0000_0000 || bits == 0x8000_0000_0000_0000)
    {
        return frankenlibc_core::math::sqrt(x);
    }
    sqrt_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cbrt(x: f64) -> f64 {
    unary_entry(x, 6, frankenlibc_core::math::cbrt)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn hypot(x: f64, y: f64) -> f64 {
    let out = binary_entry(x, y, 7, frankenlibc_core::math::hypot);
    if x.is_finite() && y.is_finite() && out.is_infinite() {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn copysign(x: f64, y: f64) -> f64 {
    binary_entry(x, y, 4, frankenlibc_core::math::copysign)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fabs(x: f64) -> f64 {
    // A sign-bit clear, as in glibc: a NaN keeps its payload and stays
    // signaling, and no exception is raised.
    f64::from_bits(x.to_bits() & !(1 << 63))
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ceil(x: f64) -> f64 {
    unary_entry(x, 4, frankenlibc_core::math::ceil)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn floor(x: f64) -> f64 {
    unary_entry(x, 4, frankenlibc_core::math::floor)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn round(x: f64) -> f64 {
    unary_entry(x, 4, frankenlibc_core::math::round)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn trunc(x: f64) -> f64 {
    unary_entry(x, 4, frankenlibc_core::math::trunc)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rint(x: f64) -> f64 {
    unary_entry(x, 4, frankenlibc_core::math::rint)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmod(x: f64, y: f64) -> f64 {
    let had_inexact = exact_op_inexact_guard();
    let out = binary_entry(x, y, 6, frankenlibc_core::math::fmod);
    exact_op_clear_inexact(had_inexact);
    if remainder_family_domain_error(x, y) {
        set_domain_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remainder(x: f64, y: f64) -> f64 {
    let had_inexact = exact_op_inexact_guard();
    let out = binary_entry(x, y, 6, frankenlibc_core::math::remainder);
    exact_op_clear_inexact(had_inexact);
    if remainder_family_domain_error(x, y) {
        set_domain_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erf(x: f64) -> f64 {
    unary_entry(x, 9, frankenlibc_core::math::erf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tgamma(x: f64) -> f64 {
    let out = unary_entry(x, 11, frankenlibc_core::math::tgamma);
    if x.is_finite() {
        if x < 0.0 && is_integral_f64(x) {
            set_domain_errno();
        } else if x == 0.0 || out.is_infinite() || out == 0.0 {
            set_range_errno();
        }
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgamma(x: f64) -> f64 {
    // Compute via reentrant version to get sign, then update global signgam.
    let (val, sign) = frankenlibc_core::math::lgamma_r(x);
    unsafe {
        signgam = sign;
        __signgam = sign;
    }
    // Run through unary_entry for membrane accounting. lgamma computes
    // the same value as lgamma_r; the sign is a side-channel.
    let out = if !x.is_nan() && runtime_policy::math_membrane_fastpath() {
        val
    } else {
        unary_entry(x, 10, frankenlibc_core::math::lgamma)
    };
    if x.is_finite() && (x == 0.0 || (x < 0.0 && is_integral_f64(x)) || out.is_infinite()) {
        set_range_errno();
    }
    out
}

/// Reentrant lgamma: returns lgamma(x) and writes sign to `*signgamp`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgamma_r(x: f64, signgamp: *mut c_int) -> f64 {
    let (val, sign) = frankenlibc_core::math::lgamma_r(x);
    if !signgamp.is_null() {
        // SAFETY: caller guarantees `signgamp` points to valid writable `int`.
        unsafe { *signgamp = sign };
    }
    if x.is_finite() && (x == 0.0 || (x < 0.0 && is_integral_f64(x)) || val.is_infinite()) {
        set_range_errno();
    }
    val
}

// ---------------------------------------------------------------------------
// Complementary error function
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erfc(x: f64) -> f64 {
    unary_entry(x, 9, frankenlibc_core::math::erfc)
}

// ---------------------------------------------------------------------------
// Rounding / conversion
// ---------------------------------------------------------------------------

/// Run `f` and restore FE_INEXACT to whatever it was beforehand.
///
/// `nearbyint`/`nearbyintf` are defined as `rint` WITHOUT the inexact
/// exception (IEEE 754 roundToIntegralExact vs …Nearest). The underlying
/// rounding must still honour the current rounding mode, so it cannot be
/// replaced by a fixed-tie bit-manipulation form the way `round` is
/// (bd-i5cj3w) — under FE_DOWNWARD the host gives nearbyint(1.5) = 1.0, which
/// a ties-to-even form gets wrong. Instead do what glibc's hardware `roundsd`
/// does with its suppress-precision-exception bit: round normally, then put
/// the flag back.
///
/// Only the inexact bit is restored; any other exception the call legitimately
/// raises is left alone.
///
/// Gated `#[cfg(not(test))]` because `lib.rs` gates `fenv_abi` the same way, so
/// the module does not exist during `cargo test --lib`. The `#[cfg(test)]`
/// twin below is a pass-through: the flag behaviour cannot be observed there
/// anyway (no fenv module to read), and it IS observed by the integration gate
/// `conformance_diff_nearbyint_flags`, which links the real library. The
/// suppression is not optional in the shipped artifact. bd-epponw.
#[cfg(not(test))]
#[inline]
fn suppress_inexact<T>(f: impl FnOnce() -> T) -> T {
    #[cfg(target_arch = "aarch64")]
    const FE_INEXACT: u32 = 0x10;
    #[cfg(not(target_arch = "aarch64"))]
    const FE_INEXACT: u32 = 0x20;
    // SAFETY: plain reads/writes of this thread's MXCSR (x86_64) or FPSR (aarch64).
    let before = unsafe { crate::fenv_abi::read_mxcsr() };
    let out = f();
    let after = unsafe { crate::fenv_abi::read_mxcsr() };
    let restored = (after & !FE_INEXACT) | (before & FE_INEXACT);
    if restored != after {
        unsafe { crate::fenv_abi::write_mxcsr(restored) };
    }
    out
}

/// See the `cfg(not(test))` twin: `fenv_abi` is absent during `cargo test
/// --lib`, so there is no MXCSR to save or restore here.
#[cfg(test)]
#[inline]
fn suppress_inexact<T>(f: impl FnOnce() -> T) -> T {
    f()
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nearbyint(x: f64) -> f64 {
    suppress_inexact(|| unary_entry(x, 3, frankenlibc_core::math::nearbyint))
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lrint(x: f64) -> i64 {
    frankenlibc_core::math::lrint(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llrint(x: f64) -> i64 {
    frankenlibc_core::math::llrint(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lround(x: f64) -> i64 {
    frankenlibc_core::math::lround(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llround(x: f64) -> i64 {
    frankenlibc_core::math::llround(x)
}

// ---------------------------------------------------------------------------
// Float decomposition
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ldexp(x: f64, exp: c_int) -> f64 {
    let out = frankenlibc_core::math::ldexp(x, exp);
    if scaling_range_error_f64(x, out) {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn frexp(x: f64, exp: *mut c_int) -> f64 {
    let (mantissa, e) = frankenlibc_core::math::frexp(x);
    if !exp.is_null() {
        unsafe { *exp = e };
    }
    mantissa
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn modf(x: f64, iptr: *mut f64) -> f64 {
    let (frac, int_part) = frankenlibc_core::math::modf(x);
    if !iptr.is_null() {
        unsafe { *iptr = int_part };
    }
    frac
}

// ---------------------------------------------------------------------------
// Min / max / dim / fma
// ---------------------------------------------------------------------------

/// How a min/max function treats NaN arguments (glibc 2.43, measured with
/// scratch fmaxnan.c). In every family an operation on a signaling NaN is
/// `x + y`: the sNaN quieted, FE_INVALID raised.
#[derive(Clone, Copy)]
enum MinMaxNan {
    /// fmax/fmin/fmaxmag/fminmag: a quiet NaN yields the other operand
    /// silently; a signaling NaN poisons the result.
    Number,
    /// fmaximum_num/fminimum_num: any NaN yields the other operand (FE_INVALID
    /// for a signaling one); two NaNs give `x + y`.
    NumberAlways,
    /// fmaximum/fminimum: any NaN propagates.
    Propagate,
}

#[inline]
fn is_snan_f64(x: f64) -> bool {
    x.is_nan() && x.to_bits() & (1 << 51) == 0
}

#[inline]
fn is_snan_f32(x: f32) -> bool {
    x.is_nan() && x.to_bits() & (1 << 22) == 0
}

/// The result when `x` or `y` is a NaN, else `None`. Short-circuiting here
/// also keeps the comparisons below from raising a spurious FE_INVALID for a
/// quiet NaN (fmax(NaN, 1) did).
#[inline]
fn min_max_nan_f64(x: f64, y: f64, rule: MinMaxNan) -> Option<f64> {
    if !x.is_nan() && !y.is_nan() {
        return None;
    }
    let poison = || std::hint::black_box(x) + std::hint::black_box(y);
    let (xs, ys) = (is_snan_f64(x), is_snan_f64(y));
    Some(match rule {
        MinMaxNan::Propagate => poison(),
        MinMaxNan::Number if xs || ys => poison(),
        MinMaxNan::Number | MinMaxNan::NumberAlways if !(x.is_nan() && y.is_nan()) => {
            if xs || ys {
                let _ = poison();
            }
            if x.is_nan() { y } else { x }
        }
        _ => poison(),
    })
}

/// [`min_max_nan_f64`] for `f32`.
#[inline]
fn min_max_nan_f32(x: f32, y: f32, rule: MinMaxNan) -> Option<f32> {
    if !x.is_nan() && !y.is_nan() {
        return None;
    }
    let poison = || std::hint::black_box(x) + std::hint::black_box(y);
    let (xs, ys) = (is_snan_f32(x), is_snan_f32(y));
    Some(match rule {
        MinMaxNan::Propagate => poison(),
        MinMaxNan::Number if xs || ys => poison(),
        MinMaxNan::Number | MinMaxNan::NumberAlways if !(x.is_nan() && y.is_nan()) => {
            if xs || ys {
                let _ = poison();
            }
            if x.is_nan() { y } else { x }
        }
        _ => poison(),
    })
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmin(x: f64, y: f64) -> f64 {
    if let Some(r) = min_max_nan_f64(x, y, MinMaxNan::Number) {
        return r;
    }
    frankenlibc_core::math::fmin(x, y)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmax(x: f64, y: f64) -> f64 {
    if let Some(r) = min_max_nan_f64(x, y, MinMaxNan::Number) {
        return r;
    }
    // glibc's fmax lowers to the hardware MAXSD instruction, which on a signed-
    // zero tie (both operands ±0) returns the SECOND operand. libm's fmax
    // returns the first, so fmax(-0,+0) gave -0 where glibc gives +0. Mirror
    // the MAXSD tie-break. Measured live on this host:
    //   fmax(-0,+0) -> 0x0000000000000000, fmax(+0,-0) -> 0x8000000000000000.
    // (fmin needs no such branch: libm::fmin already returns the second.)
    // Shipped as f8ee68c6e, silently deleted by 517d0a233, restored (bd-aykfv1).
    // Pinned by conformance_diff_exact_unary_flags.
    if x == 0.0 && y == 0.0 {
        return y;
    }
    frankenlibc_core::math::fmax(x, y)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fdim(x: f64, y: f64) -> f64 {
    let out = frankenlibc_core::math::fdim(x, y);
    // x - y can overflow from two finite operands (fdim(1e308, -1e308)); glibc
    // reports ERANGE. An infinite OPERAND is not an overflow, so both must be
    // finite for this to be a range error.
    if out.is_infinite() && x.is_finite() && y.is_finite() {
        set_range_errno();
    }
    out
}

/// Hardware fused multiply-add. IEEE fma is exactly rounded, so the
/// instruction and the software `frankenlibc_core::math::fma` agree bit for
/// bit; only the cost differs.
///
/// A build for baseline x86-64 lowers every `mul_add` in core math to a call
/// of this exported `fma`, which then ran the software algorithm: sin 3x and
/// pow 1.8x slower than the x86-64-v3 build (bd-rc0923-epic-eeuy4f.13).
/// Returns `None` when the CPU lacks FMA.
#[inline(always)]
fn hardware_fma(x: f64, y: f64, z: f64) -> Option<f64> {
    #[cfg(target_arch = "x86_64")]
    {
        #[target_feature(enable = "fma")]
        fn fused(x: f64, y: f64, z: f64) -> f64 {
            x.mul_add(y, z)
        }
        if std::is_x86_feature_detected!("fma") {
            // SAFETY: the CPU supports FMA, checked just above.
            return Some(unsafe { fused(x, y, z) });
        }
    }
    let _ = (x, y, z);
    None
}

/// `hardware_fma` for `f32`.
#[inline(always)]
fn hardware_fmaf(x: f32, y: f32, z: f32) -> Option<f32> {
    #[cfg(target_arch = "x86_64")]
    {
        #[target_feature(enable = "fma")]
        fn fused(x: f32, y: f32, z: f32) -> f32 {
            x.mul_add(y, z)
        }
        if std::is_x86_feature_detected!("fma") {
            // SAFETY: the CPU supports FMA, checked just above.
            return Some(unsafe { fused(x, y, z) });
        }
    }
    let _ = (x, y, z);
    None
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fma(x: f64, y: f64, z: f64) -> f64 {
    // Strict mode fast path: skip runtime policy overhead entirely.
    if runtime_policy::strict_passthrough_active() {
        return hardware_fma(x, y, z).unwrap_or_else(|| frankenlibc_core::math::fma(x, y, z));
    }

    // `fma` predates the deployed math-membrane fast path used by the unary
    // and binary wrappers, so hardened calls were still paying for a decision,
    // explainability snapshot, and observation even though deployed MathFenv
    // decisions are always Allow and can never repair the result. Preserve the
    // full path for the only case it can observe: finite inputs overflowing to
    // a non-finite result.
    if runtime_policy::math_membrane_fastpath() {
        let raw = hardware_fma(x, y, z).unwrap_or_else(|| frankenlibc_core::math::fma(x, y, z));
        if !(x.is_finite() && y.is_finite() && z.is_finite() && !raw.is_finite()) {
            return raw;
        }
    }

    let mixed = (x.to_bits() as usize).wrapping_mul(0x9e37_79b9_7f4a_7c15usize)
        ^ y.to_bits() as usize
        ^ z.to_bits() as usize;
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::MathFenv,
        mixed,
        std::mem::size_of::<f64>() * 3,
        false,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::MathFenv, decision.profile, 5, true);
        return deny_fallback(mode);
    }

    let raw = frankenlibc_core::math::fma(x, y, z);
    let adverse = x.is_finite() && y.is_finite() && z.is_finite() && !raw.is_finite();
    let out = if adverse
        && mode.heals_enabled()
        && matches!(decision.action, MembraneAction::Repair(_))
    {
        heal_non_finite(raw)
    } else {
        raw
    };

    runtime_policy::observe(
        ApiFamily::MathFenv,
        decision.profile,
        runtime_policy::scaled_cost(5, std::mem::size_of::<f64>() * 3),
        adverse,
    );
    out
}

// ---------------------------------------------------------------------------
// Scaling / exponent extraction
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalbn(x: f64, n: c_int) -> f64 {
    let out = frankenlibc_core::math::scalbn(x, n);
    if scaling_range_error_f64(x, out) {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalbln(x: f64, n: i64) -> f64 {
    let out = frankenlibc_core::math::scalbln(x, n);
    if scaling_range_error_f64(x, out) {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextafter(x: f64, y: f64) -> f64 {
    let out = frankenlibc_core::math::nextafter(x, y);
    nextafter_range_errno(x, out, f64::MIN_POSITIVE);
    out
}

/// C99 `nexttoward`: next representable f64 toward a long-double direction.
/// Non-x86_64 builds use the Rust test-time f64 direction approximation.
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nexttoward(x: f64, y: f64) -> f64 {
    let out = frankenlibc_core::math::nexttoward(x, y);
    nextafter_range_errno(x, out, f64::MIN_POSITIVE);
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ilogb(x: f64) -> c_int {
    frankenlibc_core::math::ilogb(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logb(x: f64) -> f64 {
    // NO errno. logb(0) = -inf is a pole, but glibc reports it through
    // FE_DIVBYZERO alone and leaves errno untouched — C99 logb has no SVID
    // errno wrapper. The flag itself is raised in core, so dropping the errno
    // here does not weaken the pole signal.
    if x.is_nan() {
        // Quieted, FE_INVALID only for a signaling NaN (glibc).
        return std::hint::black_box(x) + 0.0;
    }
    frankenlibc_core::math::logb(x)
}

// ---------------------------------------------------------------------------
// remquo — remainder with quotient
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remquo(x: f64, y: f64, quo: *mut c_int) -> f64 {
    let had_inexact = exact_op_inexact_guard();
    let (rem, q) = frankenlibc_core::math::remquo(x, y);
    exact_op_clear_inexact(had_inexact);
    if !quo.is_null() {
        // SAFETY: caller guarantees `quo` points to valid writable `int`.
        unsafe { *quo = q };
    }
    // NO errno, deliberately. Unlike fmod/remainder (SVID functions carrying an
    // errno wrapper), C99 remquo has no wrapper in glibc: it sets errno on no
    // input whatsoever and reports domain cases through FE_INVALID alone.
    rem
}

// ---------------------------------------------------------------------------
// sincos — simultaneous sin + cos
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sincos(x: f64, sin_out: *mut f64, cos_out: *mut f64) {
    let (s, c) = frankenlibc_core::math::sincos(x);
    if x.is_infinite() {
        set_domain_errno();
    }
    if !sin_out.is_null() {
        // SAFETY: caller guarantees `sin_out` points to valid writable `double`.
        unsafe { *sin_out = s };
    }
    if !cos_out.is_null() {
        // SAFETY: caller guarantees `cos_out` points to valid writable `double`.
        unsafe { *cos_out = c };
    }
}

// ---------------------------------------------------------------------------
// nan — generate quiet NaN
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nan(tagp: *const std::ffi::c_char) -> f64 {
    let tag: &[u8] = if tagp.is_null() {
        b""
    } else {
        // SAFETY: per the C contract `tagp` is a valid NUL-terminated string.
        unsafe { std::ffi::CStr::from_ptr(tagp) }.to_bytes()
    };
    frankenlibc_core::math::nan(tag)
}

// ---------------------------------------------------------------------------
// Bessel functions
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j0(x: f64) -> f64 {
    unary_entry(x, 12, frankenlibc_core::math::j0)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j1(x: f64) -> f64 {
    unary_entry(x, 12, frankenlibc_core::math::j1)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn jn(n: c_int, x: f64) -> f64 {
    let mixed = (n as usize).wrapping_mul(0x9e37_79b9_7f4a_7c15usize) ^ x.to_bits() as usize;
    let (_mode, decision) = runtime_policy::decide(
        ApiFamily::MathFenv,
        mixed,
        std::mem::size_of::<f64>(),
        false,
        false,
        0,
    );
    let raw = frankenlibc_core::math::jn(n, x);
    runtime_policy::observe(
        ApiFamily::MathFenv,
        decision.profile,
        runtime_policy::scaled_cost(15, std::mem::size_of::<f64>()),
        false,
    );
    raw
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y0(x: f64) -> f64 {
    let out = unary_entry(x, 12, frankenlibc_core::math::y0);
    // y0(x) for x <= 0 is domain error
    bessel_y_errno(x);
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y1(x: f64) -> f64 {
    let out = unary_entry(x, 12, frankenlibc_core::math::y1);
    bessel_y_errno(x);
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn yn(n: c_int, x: f64) -> f64 {
    let mixed = (n as usize).wrapping_mul(0x9e37_79b9_7f4a_7c15usize) ^ x.to_bits() as usize;
    let (_mode, decision) = runtime_policy::decide(
        ApiFamily::MathFenv,
        mixed,
        std::mem::size_of::<f64>(),
        false,
        false,
        0,
    );
    let raw = frankenlibc_core::math::yn(n, x);
    bessel_y_errno(x);
    runtime_policy::observe(
        ApiFamily::MathFenv,
        decision.profile,
        runtime_policy::scaled_cost(15, std::mem::size_of::<f64>()),
        false,
    );
    raw
}

// ---------------------------------------------------------------------------
// BSD/GNU compatibility functions
// ---------------------------------------------------------------------------

/// BSD `finite()` — returns non-zero if x is finite.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn finite(x: f64) -> c_int {
    frankenlibc_core::math::finite(x) as c_int
}

/// BSD `drem()` — alias for `remainder()`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn drem(x: f64, y: f64) -> f64 {
    let had_inexact = exact_op_inexact_guard();
    let out = binary_entry(x, y, 6, frankenlibc_core::math::drem);
    exact_op_clear_inexact(had_inexact);
    if remainder_family_domain_error(x, y) {
        set_domain_errno();
    }
    out
}

/// BSD `gamma()` — alias for `lgamma()`. Like `lgamma`, it sets the global
/// `signgam` to the sign of Γ(x); leaving signgam stale breaks the classic
/// `r = gamma(x); if (signgam < 0) r = -r;` recovery pattern.
///
/// Shipped as bfe2405f6, silently deleted by 517d0a233 (the −6914-line
/// 2026-06-26 commit), restored here; conformance_diff_gamma_signgam is the
/// gate that stayed red for the whole interval (bd-aykfv1).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn gamma(x: f64) -> f64 {
    // GNU gamma is an alias, including errno, exceptions and signgam.
    // SAFETY: the scalar alias has the same argument and result contract.
    unsafe { lgamma(x) }
}

/// Extract significand scaled to [1, 2).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn significand(x: f64) -> f64 {
    let out = frankenlibc_core::math::significand(x);
    // glibc significand(x) = scalbn(x, -ilogb(x)); ilogb(0/inf/NaN) sets EDOM
    // and raises FE_INVALID. fl's core leaves errno and the flag unset, so
    // mirror glibc on the cold path for the three special-input classes.
    if x == 0.0 || !x.is_finite() {
        set_domain_errno();
        pi_fn_raise_invalid_f64();
    }
    if x.is_nan() {
        return quiet_nan_f64(x);
    }
    out
}

/// GNU `exp10()` — base-10 exponential.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10(x: f64) -> f64 {
    let out = unary_entry(x, 7, frankenlibc_core::math::exp10);
    if x.is_finite() && (out.is_infinite() || out == 0.0) {
        set_range_errno();
    }
    out
}

/// `pow10` is a GNU extension alias for `exp10`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pow10(x: f64) -> f64 {
    unsafe { exp10(x) }
}

// ===========================================================================
// Single-precision (f32) functions
// ===========================================================================

#[cold]
#[inline(never)]
fn unary_entry_f32_slow<F: FnOnce(f32) -> f32>(x: f32, base_cost_ns: u64, f: F) -> f32 {
    if runtime_policy::math_membrane_fastpath() {
        return f(x);
    }
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::MathFenv,
        x.to_bits() as usize,
        std::mem::size_of::<f32>(),
        false,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::MathFenv, decision.profile, base_cost_ns, true);
        return if mode.heals_enabled() { 0.0 } else { f32::NAN };
    }

    let raw = f(x);
    let adverse = x.is_finite() && !raw.is_finite();
    let out = if adverse
        && mode.heals_enabled()
        && matches!(decision.action, MembraneAction::Repair(_))
    {
        if raw.is_nan() {
            0.0
        } else if raw.is_sign_negative() {
            f32::MIN
        } else {
            f32::MAX
        }
    } else {
        raw
    };

    runtime_policy::observe(
        ApiFamily::MathFenv,
        decision.profile,
        runtime_policy::scaled_cost(base_cost_ns, std::mem::size_of::<f32>()),
        adverse,
    );
    out
}

#[inline(always)]
fn unary_entry_f32<F: FnOnce(f32) -> f32>(x: f32, base_cost_ns: u64, f: F) -> f32 {
    // NaN in, quieted NaN out; see `unary_entry`.
    if x.is_nan() {
        return quiet_nan_f32(x);
    }
    // Deployed math-membrane fast-path (bd-n40in2); see `unary_entry`.
    if runtime_policy::math_membrane_fastpath_inline() {
        return f(x);
    }
    unary_entry_f32_slow(x, base_cost_ns, f)
}

#[cold]
#[inline(never)]
fn binary_entry_f32_slow(x: f32, y: f32, base_cost_ns: u64, f: fn(f32, f32) -> f32) -> f32 {
    if runtime_policy::math_membrane_fastpath() {
        return f(x, y);
    }
    let mixed =
        (x.to_bits() as usize).wrapping_mul(0x9e37_79b9_7f4a_7c15usize) ^ y.to_bits() as usize;
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::MathFenv,
        mixed,
        std::mem::size_of::<f32>() * 2,
        false,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::MathFenv, decision.profile, base_cost_ns, true);
        return if mode.heals_enabled() { 0.0 } else { f32::NAN };
    }

    let raw = f(x, y);
    let adverse = x.is_finite() && y.is_finite() && !raw.is_finite();
    let out = if adverse
        && mode.heals_enabled()
        && matches!(decision.action, MembraneAction::Repair(_))
    {
        if raw.is_nan() {
            0.0
        } else if raw.is_sign_negative() {
            f32::MIN
        } else {
            f32::MAX
        }
    } else {
        raw
    };

    runtime_policy::observe(
        ApiFamily::MathFenv,
        decision.profile,
        runtime_policy::scaled_cost(base_cost_ns, std::mem::size_of::<f32>() * 2),
        adverse,
    );
    out
}

#[inline(always)]
fn binary_entry_f32(x: f32, y: f32, base_cost_ns: u64, f: fn(f32, f32) -> f32) -> f32 {
    // Deployed math-membrane fast-path (bd-n40in2); see `unary_entry`.
    if runtime_policy::math_membrane_fastpath_inline() {
        return f(x, y);
    }
    binary_entry_f32_slow(x, y, base_cost_ns, f)
}

// --- Trigonometric f32 ---

#[cold]
#[inline(never)]
extern "C" fn sinf_slow(x: f32) -> f32 {
    if x.is_infinite() {
        let out = unary_entry_f32(x, 5, frankenlibc_core::math::sinf);
        set_domain_errno();
        return out;
    }
    unary_entry_f32(x, 5, frankenlibc_core::math::sinf)
}

#[cold]
#[inline(never)]
extern "C" fn cosf_slow(x: f32) -> f32 {
    if x.is_infinite() {
        let out = unary_entry_f32(x, 5, frankenlibc_core::math::cosf);
        set_domain_errno();
        return out;
    }
    unary_entry_f32(x, 5, frankenlibc_core::math::cosf)
}

#[cold]
#[inline(never)]
extern "C" fn tanf_slow(x: f32) -> f32 {
    if x.is_infinite() {
        let out = unary_entry_f32(x, 5, frankenlibc_core::math::tanf);
        set_domain_errno();
        return out;
    }
    unary_entry_f32(x, 5, frankenlibc_core::math::tanf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinf(x: f32) -> f32 {
    if runtime_policy::math_membrane_fastpath_inline() && (x.to_bits() & 0x7fff_ffff) < 0x7f80_0000
    {
        return frankenlibc_core::math::sinf(x);
    }
    sinf_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cosf(x: f32) -> f32 {
    if runtime_policy::math_membrane_fastpath_inline() && (x.to_bits() & 0x7fff_ffff) < 0x7f80_0000
    {
        return frankenlibc_core::math::cosf(x);
    }
    cosf_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanf(x: f32) -> f32 {
    if runtime_policy::math_membrane_fastpath_inline() && (x.to_bits() & 0x7fff_ffff) < 0x7f80_0000
    {
        return frankenlibc_core::math::tanf(x);
    }
    tanf_slow(x)
}

#[cold]
#[inline(never)]
extern "C" fn asinf_slow(x: f32) -> f32 {
    let out = unary_entry_f32(x, 5, frankenlibc_core::math::asinf);
    if !x.is_nan() && !(-1.0..=1.0).contains(&x) {
        set_domain_errno();
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn acosf_slow(x: f32) -> f32 {
    let out = unary_entry_f32(x, 5, frankenlibc_core::math::acosf);
    if !x.is_nan() && !(-1.0..=1.0).contains(&x) {
        set_domain_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinf(x: f32) -> f32 {
    if runtime_policy::math_membrane_fastpath_inline() && (x.to_bits() & 0x7fff_ffff) <= 0x3f80_0000
    {
        return frankenlibc_core::math::asinf(x);
    }
    asinf_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acosf(x: f32) -> f32 {
    if runtime_policy::math_membrane_fastpath_inline() && (x.to_bits() & 0x7fff_ffff) <= 0x3f80_0000
    {
        return frankenlibc_core::math::acosf(x);
    }
    acosf_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanf(x: f32) -> f32 {
    unary_entry_f32(x, 5, frankenlibc_core::math::atanf)
}

#[cold]
#[inline(never)]
extern "C" fn atan2f_slow(y: f32, x: f32) -> f32 {
    let out = binary_entry_f32(y, x, 6, frankenlibc_core::math::atan2f);
    if out == 0.0 && y != 0.0 && x.is_finite() {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2f(y: f32, x: f32) -> f32 {
    if runtime_policy::math_membrane_fastpath_inline() {
        if y == 0.0 && x > 0.0 {
            return y;
        }
        let x_bits = x.to_bits();
        let ay = y.to_bits() & 0x7fff_ffff;
        if (x_bits as i32) <= 0
            || x_bits >= 0x7f80_0000
            || (ay >= 0x0080_0000 && x_bits < ay + (125u32 << 23))
        {
            return frankenlibc_core::math::atan2f(y, x);
        }
    }
    atan2f_slow(y, x)
}

// --- Exponential / logarithmic f32 ---

#[cold]
#[inline(never)]
extern "C" fn expf_slow(x: f32) -> f32 {
    let out = unary_entry_f32(x, 6, frankenlibc_core::math::expf);
    if x.is_finite() && (out.is_infinite() || out == 0.0) {
        set_range_errno();
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn logf_slow(x: f32) -> f32 {
    let out = unary_entry_f32(x, 6, frankenlibc_core::math::logf);
    if !x.is_nan() {
        if x < 0.0 {
            set_domain_errno();
        } else if x == 0.0 {
            set_range_errno();
        }
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn log2f_slow(x: f32) -> f32 {
    let out = unary_entry_f32(x, 6, frankenlibc_core::math::log2f);
    if !x.is_nan() {
        if x < 0.0 {
            set_domain_errno();
        } else if x == 0.0 {
            set_range_errno();
        }
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn log10f_slow(x: f32) -> f32 {
    let out = unary_entry_f32(x, 6, frankenlibc_core::math::log10f);
    if !x.is_nan() {
        if x < 0.0 {
            set_domain_errno();
        } else if x == 0.0 {
            set_range_errno();
        }
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn sqrtf_slow(x: f32) -> f32 {
    let out = unary_entry_f32(x, 3, frankenlibc_core::math::sqrtf);
    if x < 0.0 {
        set_domain_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn expf(x: f32) -> f32 {
    // |x| < 87.0 guarantees expf(x) is strictly normal and finite in all 4 rounding modes.
    if runtime_policy::math_membrane_fastpath_inline() && (x.to_bits() & 0x7fff_ffff) < 0x42ae_0000
    {
        return frankenlibc_core::math::expf(x);
    }
    expf_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logf(x: f32) -> f32 {
    let bits = x.to_bits();
    if runtime_policy::math_membrane_fastpath_inline() && (bits as i32) > 0 && bits < 0x7f80_0000 {
        return frankenlibc_core::math::logf(x);
    }
    logf_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2f(x: f32) -> f32 {
    let bits = x.to_bits();
    if runtime_policy::math_membrane_fastpath_inline() && (bits as i32) > 0 && bits < 0x7f80_0000 {
        return frankenlibc_core::math::log2f(x);
    }
    log2f_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10f(x: f32) -> f32 {
    let bits = x.to_bits();
    if runtime_policy::math_membrane_fastpath_inline() && (bits as i32) > 0 && bits < 0x7f80_0000 {
        return frankenlibc_core::math::log10f(x);
    }
    log10f_slow(x)
}

#[cold]
#[inline(never)]
extern "C" fn powf_slow(x: f32, y: f32) -> f32 {
    let out = binary_entry_f32(x, y, 7, frankenlibc_core::math::powf);
    if x.is_finite() && y.is_finite() {
        if x < 0.0 && !is_integral_f32(y) {
            set_domain_errno();
        } else if out.is_infinite()
            || (x == 0.0 && y < 0.0)
            || frankenlibc_core::math::powf_underflow_erange(x, y)
        {
            set_range_errno();
        }
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn powf(x: f32, y: f32) -> f32 {
    // Strict interior box: x in [2^-15, 2^15] and |y| < 8.0 guarantees
    // 2^-120 < x^y < 2^120, strictly positive/normal/finite in all 4 IEEE
    // rounding modes (never sets EDOM or ERANGE).
    let x_bits = x.to_bits();
    let y_abs_bits = y.to_bits() & 0x7fff_ffff;
    if runtime_policy::math_membrane_fastpath_inline()
        && x_bits.wrapping_sub(0x3800_0000) <= 0x0f00_0000
        && y_abs_bits < 0x4100_0000
    {
        return frankenlibc_core::math::float32::powf_normal_interior(x, y);
    }
    powf_slow(x, y)
}

// --- Float utilities f32 ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sqrtf(x: f32) -> f32 {
    let bits = x.to_bits();
    if runtime_policy::math_membrane_fastpath_inline()
        && (bits <= 0x7f80_0000 || bits == 0x8000_0000)
    {
        return frankenlibc_core::math::sqrtf(x);
    }
    sqrtf_slow(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fabsf(x: f32) -> f32 {
    // A sign-bit clear; see `fabs`.
    f32::from_bits(x.to_bits() & !(1 << 31))
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ceilf(x: f32) -> f32 {
    unary_entry_f32(x, 3, frankenlibc_core::math::ceilf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn floorf(x: f32) -> f32 {
    unary_entry_f32(x, 3, frankenlibc_core::math::floorf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn roundf(x: f32) -> f32 {
    unary_entry_f32(x, 3, frankenlibc_core::math::roundf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn truncf(x: f32) -> f32 {
    unary_entry_f32(x, 3, frankenlibc_core::math::truncf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmodf(x: f32, y: f32) -> f32 {
    let had_inexact = exact_op_inexact_guard();
    let out = binary_entry_f32(x, y, 6, frankenlibc_core::math::fmodf);
    exact_op_clear_inexact(had_inexact);
    if remainder_family_domain_error_f32(x, y) {
        set_domain_errno();
    }
    out
}

// --- Hyperbolic f32 ---

#[cold]
#[inline(never)]
extern "C" fn sinhf_slow(x: f32) -> f32 {
    let out = unary_entry_f32(x, 5, frankenlibc_core::math::sinhf);
    let ax = x.to_bits() & 0x7fff_ffff;
    if (0x42b2_d4fd..0x7f80_0000).contains(&ax) && (out.is_infinite() || out.abs() == f32::MAX) {
        set_range_errno();
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn coshf_slow(x: f32) -> f32 {
    let out = unary_entry_f32(x, 5, frankenlibc_core::math::coshf);
    let ax = x.to_bits() & 0x7fff_ffff;
    if (0x42b2_d4fd..0x7f80_0000).contains(&ax) && (out.is_infinite() || out.abs() == f32::MAX) {
        set_range_errno();
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn tanhf_slow(x: f32) -> f32 {
    unary_entry_f32(x, 5, frankenlibc_core::math::tanhf)
}

#[cold]
#[inline(never)]
extern "C" fn sinhf_overflow_or_special_abi(x: f32) -> f32 {
    let out = frankenlibc_core::math::float32::sinhf_overflow_or_special(x);
    let ax = x.to_bits() & 0x7fff_ffff;
    if (0x42b2_d4fd..0x7f80_0000).contains(&ax) {
        set_range_errno();
    }
    out
}

#[cold]
#[inline(never)]
extern "C" fn coshf_overflow_or_special_abi(x: f32) -> f32 {
    let out = frankenlibc_core::math::float32::coshf_overflow_or_special(x);
    let ax = x.to_bits() & 0x7fff_ffff;
    if (0x42b2_d4fd..0x7f80_0000).contains(&ax) {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinhf(x: f32) -> f32 {
    if !runtime_policy::math_membrane_fastpath_inline() {
        return sinhf_slow(x);
    }
    // Every finite |x| < 0x42b2_d4fd has |sinh(x)| < f32::MAX in all 4 rounding modes.
    if (x.to_bits() & 0x7fff_ffff) >= 0x42b2_d4fd {
        return sinhf_overflow_or_special_abi(x);
    }
    frankenlibc_core::math::sinhf(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn coshf(x: f32) -> f32 {
    if !runtime_policy::math_membrane_fastpath_inline() {
        return coshf_slow(x);
    }
    // Every finite |x| < 0x42b2_d4fd has cosh(x) < f32::MAX in all 4 rounding modes.
    if (x.to_bits() & 0x7fff_ffff) >= 0x42b2_d4fd {
        return coshf_overflow_or_special_abi(x);
    }
    frankenlibc_core::math::coshf(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanhf(x: f32) -> f32 {
    if !runtime_policy::math_membrane_fastpath_inline() {
        return tanhf_slow(x);
    }
    frankenlibc_core::math::tanhf(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinhf(x: f32) -> f32 {
    unary_entry_f32(x, 5, frankenlibc_core::math::asinhf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acoshf(x: f32) -> f32 {
    let out = unary_entry_f32(x, 5, frankenlibc_core::math::acoshf);
    if !x.is_nan() && x < 1.0 {
        set_domain_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanhf(x: f32) -> f32 {
    let out = unary_entry_f32(x, 5, frankenlibc_core::math::atanhf);
    if !x.is_nan() {
        if !(-1.0..=1.0).contains(&x) {
            set_domain_errno();
        } else if x == 1.0 || x == -1.0 {
            set_range_errno();
        }
    }
    // glibc's f32 domain-error NaN is the x86 default NaN, sign set.
    if out.is_nan() && !x.is_nan() {
        return f32::from_bits(0xffc0_0000);
    }
    out
}

// --- Exponential / logarithmic f32 (extended) ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2f(x: f32) -> f32 {
    let out = unary_entry_f32(x, 6, frankenlibc_core::math::exp2f);
    if x.is_finite() && (out.is_infinite() || out == 0.0) {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn expm1f(x: f32) -> f32 {
    let out = unary_entry_f32(x, 6, frankenlibc_core::math::expm1f);
    if x.is_finite() && out.is_infinite() {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log1pf(x: f32) -> f32 {
    let out = unary_entry_f32(x, 6, frankenlibc_core::math::log1pf);
    if !x.is_nan() {
        if x < -1.0 {
            set_domain_errno();
        } else if x == -1.0 {
            set_range_errno();
        }
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logbf(x: f32) -> f32 {
    // NO errno — see logb.
    unary_entry_f32(x, 4, frankenlibc_core::math::logbf)
}

// --- Special functions f32 ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erff(x: f32) -> f32 {
    unary_entry_f32(x, 8, frankenlibc_core::math::erff)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erfcf(x: f32) -> f32 {
    unary_entry_f32(x, 8, frankenlibc_core::math::erfcf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tgammaf(x: f32) -> f32 {
    let out = unary_entry_f32(x, 10, frankenlibc_core::math::tgammaf);
    if x.is_finite() {
        if x < 0.0 && is_integral_f32(x) {
            set_domain_errno(); // negative integer: domain error
        } else if x == 0.0 || out.is_infinite() || out == 0.0 {
            set_range_errno(); // zero or overflow/underflow: range error
        }
    }
    // glibc's f32 domain-error NaN is the x86 default NaN, sign set.
    if out.is_nan() && !x.is_nan() {
        return f32::from_bits(0xffc0_0000);
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf(x: f32) -> f32 {
    // A NaN is returned quieted with signgam 1, FE_INVALID only for a
    // signaling one (glibc); lgammaf_r's arithmetic raised it for quiet NaNs.
    if x.is_nan() {
        unsafe {
            signgam = 1;
            __signgam = 1;
        }
        return std::hint::black_box(x) + 0.0;
    }
    // Compute via reentrant version to get sign, then update global signgam.
    let (val, sign) = frankenlibc_core::math::lgammaf_r(x);
    unsafe {
        signgam = sign;
        __signgam = sign;
    }
    let out = unary_entry_f32(x, 10, |_| val);
    if x.is_finite() && ((x <= 0.0 && is_integral_f32(x)) || out.is_infinite()) {
        set_range_errno();
    }
    out
}

/// Reentrant lgammaf: returns lgammaf(x) and writes sign to `*signgamp`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf_r(x: f32, signgamp: *mut c_int) -> f32 {
    let (val, sign) = frankenlibc_core::math::lgammaf_r(x);
    if !signgamp.is_null() {
        // SAFETY: caller guarantees `signgamp` points to valid writable `int`.
        unsafe { *signgamp = sign };
    }
    // Non-positive integers are poles (ERANGE), not domain errors (EDOM).
    if x.is_finite() && ((x <= 0.0 && is_integral_f32(x)) || val.is_infinite()) {
        set_range_errno();
    }
    val
}

// --- Float utilities f32 (extended) ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cbrtf(x: f32) -> f32 {
    unary_entry_f32(x, 4, frankenlibc_core::math::cbrtf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn hypotf(x: f32, y: f32) -> f32 {
    let out = binary_entry_f32(x, y, 5, frankenlibc_core::math::hypotf);
    if x.is_finite() && y.is_finite() && out.is_infinite() {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn copysignf(x: f32, y: f32) -> f32 {
    binary_entry_f32(x, y, 2, frankenlibc_core::math::copysignf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fdimf(x: f32, y: f32) -> f32 {
    binary_entry_f32(x, y, 3, frankenlibc_core::math::fdimf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaxf(x: f32, y: f32) -> f32 {
    if let Some(r) = min_max_nan_f32(x, y, MinMaxNan::Number) {
        return r;
    }
    // glibc fmaxf lowers to MAXSS: a signed-zero tie returns the SECOND operand
    // (see fmax). libm's fmaxf returns the first.
    if x == 0.0 && y == 0.0 {
        return y;
    }
    binary_entry_f32(x, y, 2, frankenlibc_core::math::fmaxf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminf(x: f32, y: f32) -> f32 {
    if let Some(r) = min_max_nan_f32(x, y, MinMaxNan::Number) {
        return r;
    }
    binary_entry_f32(x, y, 2, frankenlibc_core::math::fminf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaf(x: f32, y: f32, z: f32) -> f32 {
    // Strict mode fast path, as `fma`: fmaf sets no errno.
    if runtime_policy::strict_passthrough_active() {
        return hardware_fmaf(x, y, z).unwrap_or_else(|| frankenlibc_core::math::fmaf(x, y, z));
    }
    // Deployed MathFenv is always-Allow; keep adverse finite-to-non-finite
    // results on the full observation path, matching the f64 entry point and
    // the existing unary/binary wrappers.
    if runtime_policy::math_membrane_fastpath() {
        let raw = hardware_fmaf(x, y, z).unwrap_or_else(|| frankenlibc_core::math::fmaf(x, y, z));
        if !(x.is_finite() && y.is_finite() && z.is_finite() && !raw.is_finite()) {
            return raw;
        }
    }
    // fma is ternary — use the binary path with manual third arg folding.
    let mixed = (x.to_bits() as usize).wrapping_mul(0x9e37_79b9_7f4a_7c15usize)
        ^ y.to_bits() as usize
        ^ z.to_bits() as usize;
    let (mode, decision) = runtime_policy::decide(
        ApiFamily::MathFenv,
        mixed,
        std::mem::size_of::<f32>() * 3,
        false,
        false,
        0,
    );
    if matches!(decision.action, MembraneAction::Deny) {
        runtime_policy::observe(ApiFamily::MathFenv, decision.profile, 5, true);
        return if mode.heals_enabled() { 0.0 } else { f32::NAN };
    }

    let raw = frankenlibc_core::math::fmaf(x, y, z);
    let adverse = x.is_finite() && y.is_finite() && z.is_finite() && !raw.is_finite();
    let out = if adverse
        && mode.heals_enabled()
        && matches!(decision.action, MembraneAction::Repair(_))
    {
        if raw.is_nan() {
            0.0
        } else if raw.is_sign_negative() {
            f32::MIN
        } else {
            f32::MAX
        }
    } else {
        raw
    };

    runtime_policy::observe(
        ApiFamily::MathFenv,
        decision.profile,
        runtime_policy::scaled_cost(5, std::mem::size_of::<f32>() * 3),
        adverse,
    );
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remainderf(x: f32, y: f32) -> f32 {
    let had_inexact = exact_op_inexact_guard();
    let out = binary_entry_f32(x, y, 5, frankenlibc_core::math::remainderf);
    exact_op_clear_inexact(had_inexact);
    if remainder_family_domain_error_f32(x, y) {
        set_domain_errno();
    }
    out
}

// --- Rounding / integer conversion f32 ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rintf(x: f32) -> f32 {
    unary_entry_f32(x, 3, frankenlibc_core::math::rintf)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nearbyintf(x: f32) -> f32 {
    suppress_inexact(|| unary_entry_f32(x, 3, frankenlibc_core::math::nearbyintf))
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lrintf(x: f32) -> c_long {
    frankenlibc_core::math::lrintf(x) as c_long
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llrintf(x: f32) -> i64 {
    frankenlibc_core::math::llrintf(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lroundf(x: f32) -> c_long {
    frankenlibc_core::math::lroundf(x) as c_long
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llroundf(x: f32) -> i64 {
    frankenlibc_core::math::llroundf(x)
}

// --- Float decomposition f32 ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn frexpf(x: f32, exp: *mut c_int) -> f32 {
    let (mantissa, e) = frankenlibc_core::math::frexpf(x);
    if !exp.is_null() {
        unsafe { *exp = e };
    }
    mantissa
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ldexpf(x: f32, exp: c_int) -> f32 {
    let out = frankenlibc_core::math::ldexpf(x, exp);
    if scaling_range_error_f32(x, out) {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn modff(x: f32, iptr: *mut f32) -> f32 {
    let (frac, int_part) = frankenlibc_core::math::modff(x);
    if !iptr.is_null() {
        unsafe { *iptr = int_part };
    }
    frac
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ilogbf(x: f32) -> c_int {
    frankenlibc_core::math::ilogbf(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalbnf(x: f32, n: c_int) -> f32 {
    let out = frankenlibc_core::math::scalbnf(x, n);
    if scaling_range_error_f32(x, out) {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalblnf(x: f32, n: c_long) -> f32 {
    let out = frankenlibc_core::math::scalblnf(x, n);
    if scaling_range_error_f32(x, out) {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextafterf(x: f32, y: f32) -> f32 {
    let out = binary_entry_f32(x, y, 3, frankenlibc_core::math::nextafterf);
    // f32 result, so the underflow threshold is f32's smallest normal.
    nextafter_range_errno(x.into(), out.into(), f32::MIN_POSITIVE.into());
    out
}

/// C99 `nexttowardf`: next representable f32 toward a long-double direction.
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nexttowardf(x: f32, y: f64) -> f32 {
    let out = frankenlibc_core::math::nexttowardf(x, y);
    nextafter_range_errno(x.into(), out.into(), f32::MIN_POSITIVE.into());
    out
}

// Kept ONLY for test builds. A `.global` inside global_asm! does not reach a
// cdylib's .dynsym -- the symbol is localised -- which is why nexttoward,
// nexttowardf and nexttowardl were missing from the export surface entirely
// (bd-6xstqa). The exporting definitions are the naked fns in
// `long_double_entry` below; the two are mutually exclusive by cfg so the symbol
// is never defined twice.
//
// Test builds keep the asm form deliberately: under `naked` + `no_mangle` these
// symbols would become GLOBAL in a test binary and could shadow glibc's, which
// is exactly what the differential oracles resolve through dlopen. Localised asm
// symbols cannot do that.
#[cfg(all(target_arch = "x86_64", test))]
core::arch::global_asm!(
    ".global nexttoward",
    ".type nexttoward, @function",
    "nexttoward:",
    "  lea rdi, [rsp + 8]",
    "  jmp __frankenlibc_nexttoward_x86_64",
    ".size nexttoward, .-nexttoward",
    ".global nexttowardf",
    ".type nexttowardf, @function",
    "nexttowardf:",
    "  lea rdi, [rsp + 8]",
    "  jmp __frankenlibc_nexttowardf_x86_64",
    ".size nexttowardf, .-nexttowardf",
    ".global nexttowardl",
    ".type nexttowardl, @function",
    "nexttowardl:",
    "  sub rsp, 24",
    "  lea rdi, [rsp + 32]",
    "  lea rsi, [rsp + 48]",
    "  mov rdx, rsp",
    "  call __frankenlibc_nexttowardl_x86_64",
    "  fld tbyte ptr [rsp]",
    "  add rsp, 24",
    "  ret",
    ".size nexttowardl, .-nexttowardl",
);

/// The exported C entry points for the `nexttoward*` family.
///
/// They live in their own module because plain `pub unsafe extern "C" fn
/// nexttoward` items already exist in this file and are called from tests as
/// `math_abi::nexttoward(..)`; the C symbol names come from `#[unsafe(no_mangle)]`
/// while the Rust paths stay distinct.
///
/// Each body is byte-identical to the `global_asm!` trampoline it replaces. The
/// change is only in HOW the symbol is declared: a naked fn with `no_mangle` is
/// exported by attribute, which is the mechanism that demonstrably reaches
/// `.dynsym` (x86_64 `setjmp` in `setjmp_abi.rs` uses it), whereas an asm
/// `.global` is localised.
///
/// The declared Rust signatures are placeholders: `long double` has no Rust
/// type, and a naked function generates no prologue, so the signature affects
/// only the symbol, never argument placement. Placement is entirely the asm's,
/// and it is unchanged.
#[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
pub(crate) mod long_double_entry {
    use std::ffi::c_void;

    /// `double nexttoward(double x, long double y)` — x in xmm0, y in the stack
    /// slot at rsp+8, whose ADDRESS is what the helper takes in rdi.
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn nexttoward(_x: f64, _y: *const c_void) -> f64 {
        std::arch::naked_asm!("lea rdi, [rsp + 8]", "jmp __frankenlibc_nexttoward_x86_64",);
    }

    /// `float nexttowardf(float x, long double y)`.
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn nexttowardf(_x: f32, _y: *const c_void) -> f32 {
        std::arch::naked_asm!("lea rdi, [rsp + 8]", "jmp __frankenlibc_nexttowardf_x86_64",);
    }

    /// `long double nexttowardl(long double x, long double y)` — both arguments
    /// in stack slots (rsp+8 and rsp+24 as the callee sees them), result
    /// returned in st(0), which is why this one calls rather than tail-jumps and
    /// reloads the result with `fld`.
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn nexttowardl(_x: *const c_void, _y: *const c_void) -> f64 {
        std::arch::naked_asm!(
            "sub rsp, 24",
            "lea rdi, [rsp + 32]",
            "lea rsi, [rsp + 48]",
            "mov rdx, rsp",
            "call __frankenlibc_nexttowardl_x86_64",
            "fld tbyte ptr [rsp]",
            "add rsp, 24",
            "ret",
        );
    }
}

#[cfg(all(target_arch = "x86_64", any(not(debug_assertions), test)))]
unsafe fn read_x87_long_double_arg(slot: *const u8) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    // SAFETY: x86_64 SysV passes `long double` arguments in 16-byte stack
    // slots. The assembly shims pass the address of that caller-provided slot.
    unsafe { std::ptr::copy_nonoverlapping(slot, bytes.as_mut_ptr(), bytes.len()) };
    bytes
}

#[cfg(all(target_arch = "x86_64", any(not(debug_assertions), test)))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __frankenlibc_nexttoward_x86_64(x: f64, y: *const u8) -> f64 {
    // SAFETY: `y` points at the x86_64 SysV stack slot for the `long double`
    // direction argument.
    let y = unsafe { read_x87_long_double_arg(y) };
    frankenlibc_core::math::nexttoward_long_double_bits(x, y)
}

#[cfg(all(target_arch = "x86_64", any(not(debug_assertions), test)))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __frankenlibc_nexttowardf_x86_64(x: f32, y: *const u8) -> f32 {
    // SAFETY: `y` points at the x86_64 SysV stack slot for the `long double`
    // direction argument.
    let y = unsafe { read_x87_long_double_arg(y) };
    frankenlibc_core::math::nexttowardf_long_double_bits(x, y)
}

#[cfg(all(target_arch = "x86_64", any(not(debug_assertions), test)))]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __frankenlibc_nexttowardl_x86_64(
    x: *const u8,
    y: *const u8,
    out: *mut u8,
) {
    // SAFETY: `x` and `y` point at x86_64 SysV stack slots for `long double`
    // arguments. `out` points at the assembly wrapper's 16-byte return slot.
    let x = unsafe { read_x87_long_double_arg(x) };
    let y = unsafe { read_x87_long_double_arg(y) };
    let result = frankenlibc_core::math::nexttowardl_long_double_bits(x, y);
    // SAFETY: `out` points to a 16-byte writable stack slot owned by the
    // assembly wrapper.
    unsafe { std::ptr::copy_nonoverlapping(result.as_ptr(), out, result.len()) };
}

/// The x86_64 entry points of the `long double` (`l`) and `_Float64x`
/// (`f64x`) math families.
///
/// On x86_64 both types are the x87 80-bit extended format: an argument is
/// passed in a 16-byte stack slot and the result is returned in ST(0). These
/// symbols used to be plain Rust `f64` functions, so a C caller's argument
/// was read from XMM0 (whatever was there) and nothing was pushed for the
/// result -- the caller's `fstp` then popped an EMPTY x87 stack, which leaves
/// the stack-fault state behind and turns every later `long double`
/// operation into NaN. gawk's persistent heap (`floorl` sizing its free
/// lists) crashed on it; any program using `long double` math got garbage.
///
/// Each symbol is a naked shim that hands the helper the ADDRESSES of its
/// argument slots (and of a 16-byte result slot it reserves) and `fld`s the
/// result. The helpers widen to binary128 exactly, compute with fl's `f128`
/// implementation, and round the result to 80 bits (nearest-even): within
/// one rounding of the 64-bit-mantissa result, where the f64 wrappers had 53.
/// Release, non-test builds only, like `long_double_entry`.
#[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
pub(crate) mod x87_math_entry {
    #[cfg(target_os = "linux")]
    use crate::math_abi::bind_integer_versions;
    #[cfg(target_os = "linux")]
    crate::math_abi::fromfp_x87!(bind_integer_versions);

    use frankenlibc_core::float128::{
        binary128_to_x87, binary128_to_x87_rounded, x87_to_binary128,
    };
    use std::ffi::{c_char, c_int, c_long, c_void};

    /// The `long double` in an argument (or caller-owned) slot, widened exactly.
    #[inline]
    unsafe fn ld(slot: *const u8) -> f128 {
        let mut bytes = [0u8; 10];
        // SAFETY: the shims pass the address of a caller-provided slot (or a
        // caller's `long double *`), which holds at least the 10 x87 bytes.
        unsafe { std::ptr::copy_nonoverlapping(slot, bytes.as_mut_ptr(), 10) };
        f128::from_bits(x87_to_binary128(&bytes))
    }

    /// Round `value` to x87 and store its 10 bytes at `out`.
    #[inline]
    unsafe fn st(out: *mut u8, value: f128) {
        let bytes = binary128_to_x87(value.to_bits());
        // SAFETY: `out` is the shim's 16-byte result slot or a caller's
        // `long double *`.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, 10) };
    }

    /// Round `value` to x87 honoring the active IEEE-754 rounding mode and
    /// raising exact `FE_INVALID`/`FE_OVERFLOW`/`FE_UNDERFLOW`/`FE_INEXACT`
    /// exceptions + `ERANGE` (only on overflow to ±Inf or underflow to ±0.0).
    #[inline]
    unsafe fn st_narrow(out: *mut u8, value: f128) {
        let rm = match super::active_rounding_mode() {
            super::ARCH_FE_DOWNWARD => 1,
            super::ARCH_FE_UPWARD => 2,
            super::ARCH_FE_TOWARDZERO => 3,
            _ => 0,
        };
        let (bytes, inexact, overflow, underflow, invalid) =
            binary128_to_x87_rounded(value.to_bits(), rm);
        if invalid {
            super::raise_invalid_fp();
        } else if overflow {
            super::set_range_errno();
            super::raise_overflow_fp();
        } else if underflow {
            let is_zero = bytes[..8] == [0u8; 8] && (bytes[8] == 0 && (bytes[9] & 0x7f) == 0);
            if is_zero && value != 0.0f128 {
                super::set_range_errno();
            }
            super::raise_underflow_fp();
        } else if inexact {
            let _ = core::hint::black_box(
                core::hint::black_box(1.0_f64) + core::hint::black_box(1e-30_f64),
            );
        }
        // SAFETY: `out` is the shim's 16-byte result slot.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, 10) };
    }

    /// Check whether rounding a finite `f128` result to 80-bit x87 crosses the
    /// x87 overflow boundary (`±Inf`) or underflow boundary (subnormal / `±0.0L`)
    /// and raise the matching `ERANGE` / `FE_OVERFLOW` / `FE_UNDERFLOW`.
    #[inline]
    unsafe fn x87_check_narrow_range(v: f128, check_underflow: bool) -> f128 {
        if v.is_finite() {
            let bytes = binary128_to_x87(v.to_bits());
            let exp = u16::from_le_bytes([bytes[8], bytes[9]]) & 0x7fff;
            let sig = u64::from_le_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
            if exp == 0x7fff && sig == (1u64 << 63) {
                super::set_range_errno();
                super::raise_overflow_fp();
            } else if check_underflow && v != 0.0f128 && exp == 0 {
                if sig == 0 {
                    super::set_range_errno();
                }
                super::raise_underflow_fp();
            }
        }
        v
    }

    unsafe extern "C" fn h_tgamma(a: *const u8, out: *mut u8) {
        // SAFETY: argument and result slots come from the `tgammal`/`tgammaf64x` shim.
        // Narrow with `st_narrow` so active rounding modes (`FE_DOWNWARD`/`FE_TOWARDZERO`)
        // map `f128::MAX` overflow results to `LDBL_MAX` rather than `+Inf`, and
        // finite `f128` results above `LDBL_MAX` or subnormal in x87 raise exact flags.
        unsafe {
            let x = ld(a);
            let v = super::tgammaf128(x);
            st_narrow(out, v);
        }
    }

    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn tgammal(_x: *const c_void) -> f64 {
        std::arch::naked_asm!(
            "sub rsp, 24",
            "lea rdi, [rsp + 32]",
            "mov rsi, rsp",
            "call {h}",
            "fld tbyte ptr [rsp]",
            "add rsp, 24",
            "ret",
            h = sym h_tgamma,
        );
    }

    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn tgammaf64x(_x: *const c_void) -> f64 {
        std::arch::naked_asm!(
            "sub rsp, 24",
            "lea rdi, [rsp + 32]",
            "mov rsi, rsp",
            "call {h}",
            "fld tbyte ptr [rsp]",
            "add rsp, 24",
            "ret",
            h = sym h_tgamma,
        );
    }

    #[inline]
    unsafe fn y1_x87(x: f128) -> f128 {
        let v = unsafe { super::y1f128(x) };
        if x > 0.0f128 && x.is_finite() {
            unsafe { x87_check_narrow_range(v, false) }
        } else {
            v
        }
    }

    #[inline]
    unsafe fn yn_x87(n: c_int, x: f128) -> f128 {
        let v = unsafe { super::ynf128(n, x) };
        if x > 0.0f128 && x.is_finite() {
            unsafe { x87_check_narrow_range(v, false) }
        } else {
            v
        }
    }

    #[inline]
    unsafe fn j1_x87(x: f128) -> f128 {
        if x.is_infinite() && x.is_sign_negative() {
            // glibc ldbl-96 `j1l(-Inf)` returns `-0.0L` (unlike `j1f128(-Inf) = +0.0Q`).
            return -0.0f128;
        }
        let v = unsafe { super::j1f128(x) };
        if x != 0.0f128 && x.is_finite() {
            let bytes = binary128_to_x87(v.to_bits());
            let is_subnormal_or_zero = bytes[8] == 0 && (bytes[9] & 0x7f) == 0;
            if is_subnormal_or_zero {
                if bytes[..8] == [0u8; 8] {
                    super::set_range_errno();
                }
                super::raise_underflow_fp();
            }
        }
        v
    }

    #[inline]
    unsafe fn jn_x87(n: c_int, x: f128) -> f128 {
        if !x.is_nan() && n.unsigned_abs() == 1 {
            return unsafe { j1_x87(if n < 0 { -x } else { x }) };
        }
        let v = unsafe { super::jnf128(n, x) };
        if x != 0.0f128 && x.is_finite() {
            let bytes = binary128_to_x87(v.to_bits());
            let is_subnormal_or_zero = bytes[8] == 0 && (bytes[9] & 0x7f) == 0;
            if is_subnormal_or_zero {
                if bytes[..8] == [0u8; 8] {
                    super::set_range_errno();
                }
                super::raise_underflow_fp();
            }
        }
        v
    }

    /// `long double f(long double)` for each listed (l, f64x) pair.
    macro_rules! unary {
        ($($l:ident $x:ident $helper:ident = |$a:ident| $body:expr;)*) => {$(
            unsafe extern "C" fn $helper(a: *const u8, out: *mut u8) {
                // SAFETY: argument and result slots from the shim.
                unsafe {
                    let $a = ld(a);
                    st(out, $body)
                }
            }
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $l(_x: *const c_void) -> f64 {
                std::arch::naked_asm!(
                    "sub rsp, 24", "lea rdi, [rsp + 32]", "mov rsi, rsp", "call {h}",
                    "fld tbyte ptr [rsp]", "add rsp, 24", "ret", h = sym $helper,
                );
            }
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $x(_x: *const c_void) -> f64 {
                std::arch::naked_asm!(
                    "sub rsp, 24", "lea rdi, [rsp + 32]", "mov rsi, rsp", "call {h}",
                    "fld tbyte ptr [rsp]", "add rsp, 24", "ret", h = sym $helper,
                );
            }
        )*};
    }

    /// `long double f(long double)` exported under one name only.
    macro_rules! unary_one {
        ($($l:ident $helper:ident = |$a:ident| $body:expr;)*) => {$(
            unsafe extern "C" fn $helper(a: *const u8, out: *mut u8) {
                // SAFETY: argument and result slots from the shim.
                unsafe {
                    let $a = ld(a);
                    st(out, $body)
                }
            }
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $l(_x: *const c_void) -> f64 {
                std::arch::naked_asm!(
                    "sub rsp, 24", "lea rdi, [rsp + 32]", "mov rsi, rsp", "call {h}",
                    "fld tbyte ptr [rsp]", "add rsp, 24", "ret", h = sym $helper,
                );
            }
        )*};
    }

    /// `long double f(long double, long double)`: slots at rsp+8 and rsp+24.
    macro_rules! binary {
        ($($name:ident $helper:ident = |$a:ident, $b:ident| $body:expr;)*) => {$(
            unsafe extern "C" fn $helper(a: *const u8, b: *const u8, out: *mut u8) {
                // SAFETY: argument and result slots from the shim.
                unsafe {
                    let ($a, $b) = (ld(a), ld(b));
                    st(out, $body)
                }
            }
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_x: *const c_void) -> f64 {
                std::arch::naked_asm!(
                    "sub rsp, 24", "lea rdi, [rsp + 32]", "lea rsi, [rsp + 48]", "mov rdx, rsp",
                    "call {h}", "fld tbyte ptr [rsp]", "add rsp, 24", "ret", h = sym $helper,
                );
            }
        )*};
    }

    /// `long double f(long double, long double, long double)`.
    macro_rules! ternary {
        ($($name:ident $helper:ident = |$a:ident, $b:ident, $c:ident| $body:expr;)*) => {$(
            unsafe extern "C" fn $helper(a: *const u8, b: *const u8, c: *const u8, out: *mut u8) {
                // SAFETY: argument and result slots from the shim.
                unsafe {
                    let ($a, $b, $c) = (ld(a), ld(b), ld(c));
                    st(out, $body)
                }
            }
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_x: *const c_void) -> f64 {
                std::arch::naked_asm!(
                    "sub rsp, 24", "lea rdi, [rsp + 32]", "lea rsi, [rsp + 48]",
                    "lea rdx, [rsp + 64]", "mov rcx, rsp", "call {h}",
                    "fld tbyte ptr [rsp]", "add rsp, 24", "ret", h = sym $helper,
                );
            }
        )*};
    }

    /// `long double f(long double, T)` with T an integer or pointer in rdi
    /// (also `f(int, long double)`, e.g. `jnl`: the same registers). The
    /// integer moves to rsi so rdi can carry the slot address.
    macro_rules! with_reg {
        ($($name:ident $helper:ident($t:ty) = |$a:ident, $n:ident| $body:expr;)*) => {$(
            unsafe extern "C" fn $helper(a: *const u8, $n: $t, out: *mut u8) {
                // SAFETY: argument and result slots from the shim; `$n` is the
                // caller's register argument.
                unsafe {
                    let $a = ld(a);
                    st(out, $body)
                }
            }
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_x: *const c_void) -> f64 {
                std::arch::naked_asm!(
                    "sub rsp, 24", "mov rsi, rdi", "lea rdi, [rsp + 32]", "mov rdx, rsp",
                    "call {h}", "fld tbyte ptr [rsp]", "add rsp, 24", "ret", h = sym $helper,
                );
            }
        )*};
    }

    /// `R f(long double)` with an integer result in rax: a tail call.
    macro_rules! to_int {
        ($($name:ident $helper:ident -> $r:ty = |$a:ident| $body:expr;)*) => {$(
            unsafe extern "C" fn $helper(a: *const u8) -> $r {
                // SAFETY: argument slot from the shim.
                let $a = unsafe { ld(a) };
                $body
            }
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_x: *const c_void) -> $r {
                std::arch::naked_asm!("lea rdi, [rsp + 8]", "jmp {h}", h = sym $helper);
            }
        )*};
    }

    /// `R f(long double, long double)` with the result in rax or xmm0.
    macro_rules! two_to {
        ($($name:ident $helper:ident -> $r:ty = |$a:ident, $b:ident| $body:expr;)*) => {$(
            unsafe extern "C" fn $helper(a: *const u8, b: *const u8) -> $r {
                // SAFETY: argument slots from the shim.
                let ($a, $b) = unsafe { (ld(a), ld(b)) };
                $body
            }
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_x: *const c_void) -> $r {
                std::arch::naked_asm!(
                    "lea rdi, [rsp + 8]", "lea rsi, [rsp + 24]", "jmp {h}", h = sym $helper,
                );
            }
        )*};
    }

    /// `R f(long double, long double, long double)` with the result in xmm0.
    macro_rules! three_to {
        ($($name:ident $helper:ident -> $r:ty = |$a:ident, $b:ident, $c:ident| $body:expr;)*) => {$(
            unsafe extern "C" fn $helper(a: *const u8, b: *const u8, c: *const u8) -> $r {
                // SAFETY: argument slots from the shim.
                let ($a, $b, $c) = unsafe { (ld(a), ld(b), ld(c)) };
                $body
            }
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_x: *const c_void) -> $r {
                std::arch::naked_asm!(
                    "lea rdi, [rsp + 8]", "lea rsi, [rsp + 24]", "lea rdx, [rsp + 40]",
                    "jmp {h}", h = sym $helper,
                );
            }
        )*};
    }

    /// `intmax_t f(long double, int rnd, unsigned width)`: the two integers
    /// shift one register right to make room for the slot address.
    macro_rules! fromfp {
        ($($name:ident $helper:ident -> $r:ty = $f:path;)*) => {$(
            unsafe extern "C" fn $helper(a: *const u8, rnd: c_int, width: u32) -> $r {
                // SAFETY: argument slot from the shim; plain f128 call.
                unsafe { $f(ld(a), rnd, width) }
            }
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_x: *const c_void) -> $r {
                std::arch::naked_asm!(
                    "mov edx, esi", "mov esi, edi", "lea rdi, [rsp + 8]", "jmp {h}",
                    h = sym $helper,
                );
            }
        )*};
    }

    use super::{
        acosf128, acoshf128, acospif128, asinf128, asinhf128, asinpif128, atan2f128, atan2pif128,
        atanf128, atanhf128, atanpif128, cbrtf128, ceilf128, compoundnf128, copysignf128, cosf128,
        coshf128, cospif128, erfcf128, erff128, exp2f128, exp2m1f128, exp10f128, exp10m1f128,
        expf128, expm1f128, f32addf128, f32divf128, f32fmaf128, f32mulf128, f32sqrtf128,
        f32subf128, f32xaddf128, f32xdivf128, f32xfmaf128, f32xmulf128, f32xsqrtf128, f32xsubf128,
        f64addf128, f64divf128, f64fmaf128, f64mulf128, f64sqrtf128, f64subf128, fabsf128,
        fdimf128, floorf128, fmaf128, fmaxf128, fmaximum_mag_numf128, fmaximum_magf128,
        fmaximum_numf128, fmaximumf128, fmaxmagf128, fminf128, fminimum_mag_numf128,
        fminimum_magf128, fminimum_numf128, fminimumf128, fminmagf128, fmodf128, frexpf128,
        hypotf128, ilogbf128, j0f128, ldexpf128, lgammaf128, lgammaf128_r, llogbf128, llrintf128,
        llroundf128, log1pf128, log2f128, log2p1f128, log10f128, log10p1f128, logbf128, logf128,
        logp1f128, lrintf128, lroundf128, modff128, nanf128, nearbyintf128, powf128, pownf128,
        powrf128, remainderf128, remquof128, rintf128, rootnf128, roundevenf128, roundf128,
        rsqrtf128, scalblnf128, scalbnf128, sincosf128, sinf128, sinhf128, sinpif128, sqrtf128,
        tanf128, tanhf128, tanpif128, truncf128, y0f128,
    };
    // The binary128 integer entry can live in another object. Resolve it
    // through the version-pinned Rust facade, including for ThinLTO builds.
    use crate::math_abi::{fromfpf128, fromfpxf128, ufromfpf128, ufromfpxf128};

    unary! {
        acosl acosf64x h_acos = |x| acosf128(x);
        acoshl acoshf64x h_acosh = |x| acoshf128(x);
        acospil acospif64x h_acospi = |x| acospif128(x);
        asinl asinf64x h_asin = |x| asinf128(x);
        asinhl asinhf64x h_asinh = |x| asinhf128(x);
        asinpil asinpif64x h_asinpi = |x| asinpif128(x);
        atanl atanf64x h_atan = |x| atanf128(x);
        atanhl atanhf64x h_atanh = |x| atanhf128(x);
        atanpil atanpif64x h_atanpi = |x| atanpif128(x);
        cbrtl cbrtf64x h_cbrt = |x| cbrtf128(x);
        ceill ceilf64x h_ceil = |x| ceilf128(x);
        cosl cosf64x h_cos = |x| cosf128(x);
        coshl coshf64x h_cosh = |x| coshf128(x);
        cospil cospif64x h_cospi = |x| cospif128(x);
        erfl erff64x h_erf = |x| erff128(x);
        erfcl erfcf64x h_erfc = |x| erfcf128(x);
        expl expf64x h_exp = |x| expf128(x);
        exp10l exp10f64x h_exp10 = |x| exp10f128(x);
        exp10m1l exp10m1f64x h_exp10m1 = |x| exp10m1f128(x);
        exp2l exp2f64x h_exp2 = |x| exp2f128(x);
        exp2m1l exp2m1f64x h_exp2m1 = |x| exp2m1f128(x);
        expm1l expm1f64x h_expm1 = |x| expm1f128(x);
        fabsl fabsf64x h_fabs = |x| fabsf128(x);
        floorl floorf64x h_floor = |x| floorf128(x);
        j0l j0f64x h_j0 = |x| j0f128(x);
        j1l j1f64x h_j1 = |x| j1_x87(x);
        lgammal lgammaf64x h_lgamma = |x| lgammaf128(x);
        log10l log10f64x h_log10 = |x| log10f128(x);
        log10p1l log10p1f64x h_log10p1 = |x| log10p1f128(x);
        log1pl log1pf64x h_log1p = |x| log1pf128(x);
        log2l log2f64x h_log2 = |x| log2f128(x);
        log2p1l log2p1f64x h_log2p1 = |x| log2p1f128(x);
        logbl logbf64x h_logb = |x| logbf128(x);
        logl logf64x h_log = |x| logf128(x);
        logp1l logp1f64x h_logp1 = |x| logp1f128(x);
        nearbyintl nearbyintf64x h_nearbyint = |x| nearbyintf128(x);
        rintl rintf64x h_rint = |x| rintf128(x);
        roundl roundf64x h_round = |x| roundf128(x);
        roundevenl roundevenf64x h_roundeven = |x| roundevenf128(x);
        rsqrtl rsqrtf64x h_rsqrt = |x| rsqrtf128(x);
        sinl sinf64x h_sin = |x| sinf128(x);
        sinhl sinhf64x h_sinh = |x| sinhf128(x);
        sinpil sinpif64x h_sinpi = |x| sinpif128(x);
        sqrtl sqrtf64x h_sqrt = |x| sqrt_x87(x);
        tanl tanf64x h_tan = |x| tanf128(x);
        tanhl tanhf64x h_tanh = |x| tanhf128(x);
        tanpil tanpif64x h_tanpi = |x| tanpif128(x);
        truncl truncf64x h_trunc = |x| truncf128(x);
        y0l y0f64x h_y0 = |x| y0f128(x);
        y1l y1f64x h_y1 = |x| y1_x87(x);
        nextupl nextupf64x h_nextup = |x| x87_step(x, f128::INFINITY);
        nextdownl nextdownf64x h_nextdown = |x| x87_step(x, f128::NEG_INFINITY);
    }

    unary_one! {
        pow10l h_pow10 = |x| exp10f128(x);
        gammal h_gamma = |x| lgammaf128(x);
        significandl h_significand = |x| significand(x);
        // GLIBC_2.15 x87 finite entries raise the usual floating-point
        // exceptions but leave errno alone, including at the atanh poles.
        __acosl_finite h_acos_finite = |x| {
            super::report_inverse_trig_f128_errors(x, false);
            super::acos_f128(x)
        };
        __acoshl_finite h_acosh_finite = |x| super::acoshl_f128(x);
        __asinl_finite h_asin_finite = |x| {
            super::report_inverse_trig_f128_errors(x, false);
            super::asin_f128(x)
        };
        __atanhl_finite h_atanh_finite = |x| super::atanhl_f128(x);
        __coshl_finite h_cosh_finite = |x| coshf128(x);
        __expl_finite h_exp_finite = |x| expf128(x);
        __exp2l_finite h_exp2_finite = |x| exp2f128(x);
        __exp10l_finite h_exp10_finite = |x| exp10f128(x);
        __logl_finite h_log_finite = |x| logf128(x);
        __log2l_finite h_log2_finite = |x| log2f128(x);
        __log10l_finite h_log10_finite = |x| log10f128(x);
        __sinhl_finite h_sinh_finite = |x| sinhf128(x);
        __sqrtl_finite h_sqrt_finite = |x| sqrt_x87(x);
        __j0l_finite h_j0_finite = |x| j0f128(x);
        __j1l_finite h_j1_finite = |x| j1_x87(x);
        __y0l_finite h_y0_finite = |x| y0f128(x);
        __y1l_finite h_y1_finite = |x| y1_x87(x);
    }

    binary! {
        atan2l h_atan2 = |y, x| atan2f128(y, x);
        atan2f64x h_atan2_x = |y, x| atan2f128(y, x);
        atan2pil h_atan2pi = |y, x| atan2pif128(y, x);
        atan2pif64x h_atan2pi_x = |y, x| atan2pif128(y, x);
        copysignl h_copysign = |x, y| copysignf128(x, y);
        copysignf64x h_copysign_x = |x, y| copysignf128(x, y);
        fdiml h_fdim = |x, y| fdimf128(x, y);
        fdimf64x h_fdim_x = |x, y| fdimf128(x, y);
        fmaxl h_fmax = |x, y| fmaxf128(x, y);
        fmaxf64x h_fmax_x = |x, y| fmaxf128(x, y);
        fminl h_fmin = |x, y| fminf128(x, y);
        fminf64x h_fmin_x = |x, y| fminf128(x, y);
        fmaximuml h_fmaximum = |x, y| fmaximumf128(x, y);
        fmaximumf64x h_fmaximum_x = |x, y| fmaximumf128(x, y);
        fmaximum_numl h_fmaximum_num = |x, y| fmaximum_numf128(x, y);
        fmaximum_numf64x h_fmaximum_num_x = |x, y| fmaximum_numf128(x, y);
        fmaximum_magl h_fmaximum_mag = |x, y| fmaximum_magf128(x, y);
        fmaximum_magf64x h_fmaximum_mag_x = |x, y| fmaximum_magf128(x, y);
        fmaximum_mag_numl h_fmaximum_mag_num = |x, y| fmaximum_mag_numf128(x, y);
        fmaximum_mag_numf64x h_fmaximum_mag_num_x = |x, y| fmaximum_mag_numf128(x, y);
        fminimuml h_fminimum = |x, y| fminimumf128(x, y);
        fminimumf64x h_fminimum_x = |x, y| fminimumf128(x, y);
        fminimum_numl h_fminimum_num = |x, y| fminimum_numf128(x, y);
        fminimum_numf64x h_fminimum_num_x = |x, y| fminimum_numf128(x, y);
        fminimum_magl h_fminimum_mag = |x, y| fminimum_magf128(x, y);
        fminimum_magf64x h_fminimum_mag_x = |x, y| fminimum_magf128(x, y);
        fminimum_mag_numl h_fminimum_mag_num = |x, y| fminimum_mag_numf128(x, y);
        fminimum_mag_numf64x h_fminimum_mag_num_x = |x, y| fminimum_mag_numf128(x, y);
        fmaxmagl h_fmaxmag = |x, y| fmaxmagf128(x, y);
        fmaxmagf64x h_fmaxmag_x = |x, y| fmaxmagf128(x, y);
        fminmagl h_fminmag = |x, y| fminmagf128(x, y);
        fminmagf64x h_fminmag_x = |x, y| fminmagf128(x, y);
        fmodl h_fmod = |x, y| fmodf128(x, y);
        fmodf64x h_fmod_x = |x, y| fmodf128(x, y);
        hypotl h_hypot = |x, y| hypotf128(x, y);
        hypotf64x h_hypot_x = |x, y| hypotf128(x, y);
        powl h_pow = |x, y| powf128(x, y);
        powf64x h_pow_x = |x, y| powf128(x, y);
        powrl h_powr = |x, y| powrf128(x, y);
        powrf64x h_powr_x = |x, y| powrf128(x, y);
        remainderl h_remainder = |x, y| remainderf128(x, y);
        remainderf64x h_remainder_x = |x, y| remainderf128(x, y);
        dreml h_drem = |x, y| remainderf128(x, y);
        nextafterl h_nextafter = |x, y| x87_step(x, y);
        nextafterf64x h_nextafter_x = |x, y| x87_step(x, y);
        scalbl h_scalb = |x, y| scalb(x, y);
        __atan2l_finite h_atan2_finite = |y, x| atan2f128(y, x);
        __fmodl_finite h_fmod_finite = |x, y| fmodf128(x, y);
        __hypotl_finite h_hypot_finite = |x, y| hypotf128(x, y);
        __powl_finite h_pow_finite = |x, y| powf128(x, y);
        __remainderl_finite h_remainder_finite = |x, y| remainderf128(x, y);
        __scalbl_finite h_scalb_finite = |x, y| scalb(x, y);
    }

    ternary! {
        fmal h_fma = |x, y, z| fmaf128(x, y, z);
        fmaf64x h_fma_x = |x, y, z| fmaf128(x, y, z);
    }

    with_reg! {
        ldexpl h_ldexp(c_int) = |x, n| ldexpf128(x, n);
        ldexpf64x h_ldexp_x(c_int) = |x, n| ldexpf128(x, n);
        scalbnl h_scalbn(c_int) = |x, n| scalbnf128(x, n);
        scalbnf64x h_scalbn_x(c_int) = |x, n| scalbnf128(x, n);
        scalblnl h_scalbln(c_long) = |x, n| scalblnf128(x, n);
        scalblnf64x h_scalbln_x(c_long) = |x, n| scalblnf128(x, n);
        pownl h_pown(i64) = |x, n| pownf128(x, n);
        pownf64x h_pown_x(i64) = |x, n| pownf128(x, n);
        rootnl h_rootn(i64) = |x, n| rootnf128(x, n);
        rootnf64x h_rootn_x(i64) = |x, n| rootnf128(x, n);
        compoundnl h_compoundn(i64) = |x, n| compoundnf128(x, n);
        compoundnf64x h_compoundn_x(i64) = |x, n| compoundnf128(x, n);
        frexpl h_frexp(*mut c_int) = |x, e| frexpf128(x, e);
        frexpf64x h_frexp_x(*mut c_int) = |x, e| frexpf128(x, e);
        lgammal_r h_lgamma_r(*mut c_int) = |x, s| lgammaf128_r(x, s);
        lgammaf64x_r h_lgamma_r_x(*mut c_int) = |x, s| lgammaf128_r(x, s);
        jnl h_jn(c_int) = |x, n| jn_x87(n, x);
        jnf64x h_jn_x(c_int) = |x, n| jn_x87(n, x);
        ynl h_yn(c_int) = |x, n| yn_x87(n, x);
        ynf64x h_yn_x(c_int) = |x, n| yn_x87(n, x);
        __jnl_finite h_jn_finite(c_int) = |x, n| jn_x87(n, x);
        __ynl_finite h_yn_finite(c_int) = |x, n| yn_x87(n, x);
        __lgammal_r_finite h_lgamma_r_finite(*mut c_int) = |x, s| lgammaf128_r(x, s);
        __gammal_r_finite h_gamma_r_finite(*mut c_int) = |x, s| {
            super::gammaf128_r_finite_impl(x, s, f128::from_bits((16_383u128 - 65) << 112))
        };
        modfl h_modf(*mut u8) = |x, ip| modf_into(x, ip);
        modff64x h_modf_x(*mut u8) = |x, ip| modf_into(x, ip);
    }

    // C23 narrowing from `_Float128` (in XMM0..XMM2) to `_Float64x` (x87 ST(0)):
    // round-to-odd in binary128 guarantees single rounding when `st_narrow` narrows to 64-bit x87.
    unsafe extern "C" fn h_f64xsqrtf128(x: f128, out: *mut u8) {
        unsafe { st_narrow(out, super::nsqrt_ro_f128(x)) }
    }
    unsafe extern "C" fn h_f64xaddf128(x: f128, y: f128, out: *mut u8) {
        unsafe { st_narrow(out, super::nadd_ro_f128(x, y)) }
    }
    unsafe extern "C" fn h_f64xsubf128(x: f128, y: f128, out: *mut u8) {
        unsafe { st_narrow(out, super::nsub_ro_f128(x, y)) }
    }
    unsafe extern "C" fn h_f64xmulf128(x: f128, y: f128, out: *mut u8) {
        unsafe { st_narrow(out, super::nmul_ro_f128(x, y)) }
    }
    unsafe extern "C" fn h_f64xdivf128(x: f128, y: f128, out: *mut u8) {
        unsafe { st_narrow(out, super::ndiv_ro_f128(x, y)) }
    }
    unsafe extern "C" fn h_f64xfmaf128(x: f128, y: f128, z: f128, out: *mut u8) {
        unsafe { st_narrow(out, super::nfma_ro_f128(x, y, z)) }
    }
    macro_rules! f128_to_x87 {
        ($($name:ident = $helper:ident;)*) => {$(
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_x: *const c_void) -> f64 {
                std::arch::naked_asm!(
                    "sub rsp, 24", "mov rdi, rsp", "call {h}",
                    "fld tbyte ptr [rsp]", "add rsp, 24", "ret", h = sym $helper,
                );
            }
        )*};
    }
    f128_to_x87! {
        f64xsqrtf128 = h_f64xsqrtf128;
        f64xaddf128 = h_f64xaddf128;
        f64xsubf128 = h_f64xsubf128;
        f64xmulf128 = h_f64xmulf128;
        f64xdivf128 = h_f64xdivf128;
        f64xfmaf128 = h_f64xfmaf128;
    }

    to_int! {
        ilogbl h_ilogb -> c_int = |x| unsafe { ilogbf128(x) };
        ilogbf64x h_ilogb_x -> c_int = |x| unsafe { ilogbf128(x) };
        llogbl h_llogb -> c_long = |x| unsafe { llogbf128(x) };
        llogbf64x h_llogb_x -> c_long = |x| unsafe { llogbf128(x) };
        lrintl h_lrint -> c_long = |x| unsafe { lrintf128(x) };
        lrintf64x h_lrint_x -> c_long = |x| unsafe { lrintf128(x) };
        llrintl h_llrint -> i64 = |x| unsafe { llrintf128(x) };
        llrintf64x h_llrint_x -> i64 = |x| unsafe { llrintf128(x) };
        lroundl h_lround -> c_long = |x| unsafe { lroundf128(x) };
        lroundf64x h_lround_x -> c_long = |x| unsafe { lroundf128(x) };
        llroundl h_llround -> i64 = |x| unsafe { llroundf128(x) };
        llroundf64x h_llround_x -> i64 = |x| unsafe { llroundf128(x) };
        isnanl h_isnan -> c_int = |x| c_int::from(x.is_nan());
        __isnanl h_isnan_ -> c_int = |x| c_int::from(x.is_nan());
        isinfl h_isinf -> c_int = |x| if x.is_infinite() { if x < 0.0 { -1 } else { 1 } } else { 0 };
        __isinfl h_isinf_ -> c_int = |x| if x.is_infinite() { if x < 0.0 { -1 } else { 1 } } else { 0 };
        finitel h_finite -> c_int = |x| c_int::from(x.is_finite());
        __finitel h_finite_ -> c_int = |x| c_int::from(x.is_finite());
        __signbitl h_signbit -> c_int = |x| c_int::from(x.is_sign_negative());
        __fpclassifyl h_fpclassify -> c_int = |x| fpclassify(x);
        __issignalingl h_issignaling -> c_int = |x| c_int::from(x.is_nan() && x.to_bits() & (1u128 << 111) == 0);
    }

    two_to! {
        __iseqsigl h_iseqsig -> c_int = |x, y| unsafe { super::__iseqsigf128(x, y) };
        f32addf64x h_f32add -> f32 = |x, y| unsafe { f32addf128(x, y) };
        faddl h_fadd -> f32 = |x, y| unsafe { f32addf128(x, y) };
        f32subf64x h_f32sub -> f32 = |x, y| unsafe { f32subf128(x, y) };
        fsubl h_fsub -> f32 = |x, y| unsafe { f32subf128(x, y) };
        f32mulf64x h_f32mul -> f32 = |x, y| unsafe { f32mulf128(x, y) };
        fmull h_fmul -> f32 = |x, y| unsafe { f32mulf128(x, y) };
        f32divf64x h_f32div -> f32 = |x, y| unsafe { f32divf128(x, y) };
        fdivl h_fdiv -> f32 = |x, y| unsafe { f32divf128(x, y) };
        f64addf64x h_f64add -> f64 = |x, y| unsafe { f64addf128(x, y) };
        daddl h_dadd -> f64 = |x, y| unsafe { f64addf128(x, y) };
        f32xaddf64x h_f32xadd -> f64 = |x, y| unsafe { f32xaddf128(x, y) };
        f64subf64x h_f64sub -> f64 = |x, y| unsafe { f64subf128(x, y) };
        dsubl h_dsub -> f64 = |x, y| unsafe { f64subf128(x, y) };
        f32xsubf64x h_f32xsub -> f64 = |x, y| unsafe { f32xsubf128(x, y) };
        f64mulf64x h_f64mul -> f64 = |x, y| unsafe { f64mulf128(x, y) };
        dmull h_dmul -> f64 = |x, y| unsafe { f64mulf128(x, y) };
        f32xmulf64x h_f32xmul -> f64 = |x, y| unsafe { f32xmulf128(x, y) };
        f64divf64x h_f64div -> f64 = |x, y| unsafe { f64divf128(x, y) };
        ddivl h_ddiv -> f64 = |x, y| unsafe { f64divf128(x, y) };
        f32xdivf64x h_f32xdiv -> f64 = |x, y| unsafe { f32xdivf128(x, y) };
    }

    to_int! {
        f32sqrtf64x h_f32sqrt -> f32 = |x| unsafe { f32sqrtf128(x) };
        fsqrtl h_fsqrt -> f32 = |x| unsafe { f32sqrtf128(x) };
        f64sqrtf64x h_f64sqrt -> f64 = |x| unsafe { f64sqrtf128(x) };
        dsqrtl h_dsqrt -> f64 = |x| unsafe { f64sqrtf128(x) };
        f32xsqrtf64x h_f32xsqrt -> f64 = |x| unsafe { f32xsqrtf128(x) };
    }

    three_to! {
        f32fmaf64x h_f32fma -> f32 = |x, y, z| unsafe { f32fmaf128(x, y, z) };
        ffmal h_ffma -> f32 = |x, y, z| unsafe { f32fmaf128(x, y, z) };
        f64fmaf64x h_f64fma -> f64 = |x, y, z| unsafe { f64fmaf128(x, y, z) };
        dfmal h_dfma -> f64 = |x, y, z| unsafe { f64fmaf128(x, y, z) };
        f32xfmaf64x h_f32xfma -> f64 = |x, y, z| unsafe { f32xfmaf128(x, y, z) };
    }

    fromfp! {
        fromfpl h_fromfp -> i64 = fromfpf128;
        fromfpf64x h_fromfp_x -> i64 = fromfpf128;
        ufromfpl h_ufromfp -> u64 = ufromfpf128;
        ufromfpf64x h_ufromfp_x -> u64 = ufromfpf128;
        fromfpxl h_fromfpx -> i64 = fromfpxf128;
        fromfpxf64x h_fromfpx_x -> i64 = fromfpxf128;
        ufromfpxl h_ufromfpx -> u64 = ufromfpxf128;
        ufromfpxf64x h_ufromfpx_x -> u64 = ufromfpxf128;
    }

    /// `remquol(x, y, int *quo)`: quo arrives in rdi.
    unsafe extern "C" fn h_remquo(a: *const u8, b: *const u8, quo: *mut c_int, out: *mut u8) {
        // SAFETY: slots from the shim; `quo` is the caller's pointer.
        unsafe { st(out, remquof128(ld(a), ld(b), quo)) }
    }
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn remquol(_x: *const c_void) -> f64 {
        std::arch::naked_asm!(
            "sub rsp, 24", "mov rdx, rdi", "lea rdi, [rsp + 32]", "lea rsi, [rsp + 48]",
            "mov rcx, rsp", "call {h}", "fld tbyte ptr [rsp]", "add rsp, 24", "ret",
            h = sym h_remquo,
        );
    }
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn remquof64x(_x: *const c_void) -> f64 {
        std::arch::naked_asm!(
            "sub rsp, 24", "mov rdx, rdi", "lea rdi, [rsp + 32]", "lea rsi, [rsp + 48]",
            "mov rcx, rsp", "call {h}", "fld tbyte ptr [rsp]", "add rsp, 24", "ret",
            h = sym h_remquo,
        );
    }

    /// `void sincosl(x, long double *s, long double *c)`: the two pointers
    /// arrive in rdi/rsi and shift right by one.
    unsafe extern "C" fn h_sincos(a: *const u8, s: *mut u8, c: *mut u8) {
        let (mut sv, mut cv) = (0.0f128, 0.0f128);
        // SAFETY: argument slot from the shim; out-pointers are the caller's.
        unsafe {
            sincosf128(ld(a), &mut sv, &mut cv);
            if !s.is_null() {
                st(s, sv);
            }
            if !c.is_null() {
                st(c, cv);
            }
        }
    }
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn sincosl(_x: *const c_void) {
        std::arch::naked_asm!(
            "mov rdx, rsi", "mov rsi, rdi", "lea rdi, [rsp + 8]", "jmp {h}", h = sym h_sincos,
        );
    }
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn sincosf64x(_x: *const c_void) {
        std::arch::naked_asm!(
            "mov rdx, rsi", "mov rsi, rdi", "lea rdi, [rsp + 8]", "jmp {h}", h = sym h_sincos,
        );
    }

    /// `long double nanl(const char *)` / `getpayloadl(const long double *)`:
    /// a pointer in rdi stays there; the result slot goes in rsi.
    // NaN payloads live in the LOW bits of the significand in both formats,
    // so they do not survive the widen/narrow round trip (which aligns the
    // HIGH bits); the payload functions work on the x87 bits directly.
    const X87_PAYLOAD_MASK: u64 = (1u64 << 62) - 1;

    /// An x87 NaN with `payload` (quiet unless `signaling`).
    unsafe fn st_nan(out: *mut u8, payload: u64, signaling: bool) {
        let quiet = if signaling { 0 } else { 1u64 << 62 };
        let mut b = [0u8; 10];
        b[..8]
            .copy_from_slice(&((1u64 << 63) | quiet | (payload & X87_PAYLOAD_MASK)).to_le_bytes());
        b[8..].copy_from_slice(&0x7fffu16.to_le_bytes());
        // SAFETY: `out` holds 10 writable bytes.
        unsafe { std::ptr::copy_nonoverlapping(b.as_ptr(), out, 10) };
    }

    unsafe extern "C" fn h_nan(tag: *const c_char, out: *mut u8) {
        // nanf128 parses the tag into the low fraction bits.
        // SAFETY: `tag` is the caller's string; `out` the shim's slot.
        unsafe {
            let payload = nanf128(tag).to_bits() as u64;
            st_nan(out, payload, false)
        }
    }
    unsafe extern "C" fn h_getpayload(x: *const u8, out: *mut u8) {
        let mut b = [0u8; 10];
        // SAFETY: `x` is the caller's `long double *`; `out` the shim's slot.
        unsafe {
            std::ptr::copy_nonoverlapping(x, b.as_mut_ptr(), 10);
            let sig = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
            let exp = u16::from_le_bytes([b[8], b[9]]) & 0x7fff;
            let is_nan = exp == 0x7fff && sig & ((1u64 << 63) - 1) != 0;
            st(
                out,
                if is_nan {
                    (sig & X87_PAYLOAD_MASK) as f128
                } else {
                    -1.0
                },
            )
        }
    }
    macro_rules! ptr_in {
        ($($name:ident = $helper:ident;)*) => {$(
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_p: *const c_void) -> f64 {
                std::arch::naked_asm!(
                    "sub rsp, 24", "mov rsi, rsp", "call {h}", "fld tbyte ptr [rsp]",
                    "add rsp, 24", "ret", h = sym $helper,
                );
            }
        )*};
    }
    ptr_in! {
        nanl = h_nan;
        nanf64x = h_nan;
        getpayloadl = h_getpayload;
        getpayloadf64x = h_getpayload;
    }

    /// `int setpayload[sig]l(long double *res, long double pl)`: res in rdi
    /// stays, the payload's slot address goes in rsi.
    /// setpayload[sig]l: an integral payload in [0, 2^62) ([1, 2^62) for a
    /// signaling NaN) yields that NaN and 0; anything else +0 and 1.
    unsafe fn set_payload(res: *mut u8, pl: *const u8, signaling: bool) -> c_int {
        // SAFETY: `pl` is the argument slot.
        let p = unsafe { ld(pl) };
        // SAFETY: plain f128 call.
        let integral = unsafe { truncf128(p) } == p;
        let limit = (1u64 << 62) as f128;
        let ok = p.is_finite() && integral && p >= if signaling { 1.0 } else { 0.0 } && p < limit;
        if !res.is_null() {
            // SAFETY: `res` is the caller's out-pointer.
            unsafe {
                if ok {
                    st_nan(res, p as u64, signaling);
                } else {
                    st(res, 0.0);
                }
            }
        }
        c_int::from(!ok)
    }
    unsafe extern "C" fn h_setpayload(res: *mut u8, pl: *const u8) -> c_int {
        // SAFETY: forwarded from the shim.
        unsafe { set_payload(res, pl, false) }
    }
    unsafe extern "C" fn h_setpayloadsig(res: *mut u8, pl: *const u8) -> c_int {
        // SAFETY: forwarded from the shim.
        unsafe { set_payload(res, pl, true) }
    }
    macro_rules! ptr_and_ld {
        ($($name:ident = $helper:ident;)*) => {$(
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_p: *const c_void) -> c_int {
                std::arch::naked_asm!("lea rsi, [rsp + 8]", "jmp {h}", h = sym $helper);
            }
        )*};
    }
    ptr_and_ld! {
        setpayloadl = h_setpayload;
        setpayloadf64x = h_setpayload;
        setpayloadsigl = h_setpayloadsig;
        setpayloadsigf64x = h_setpayloadsig;
    }

    // Pointer-only interfaces need no shim, just the right pointee format.
    macro_rules! ptr_pair {
        ($($name:ident = $f:path;)*) => {$(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $name(x: *const u8, y: *const u8) -> c_int {
                // SAFETY: the caller passes two `long double *`.
                unsafe {
                    let (a, b) = (ld(x), ld(y));
                    $f(&a, &b)
                }
            }
        )*};
    }
    ptr_pair! {
        totalorderl = super::totalorderf128;
        totalorderf64x = super::totalorderf128;
        totalordermagl = super::totalordermagf128;
        totalordermagf64x = super::totalordermagf128;
    }
    macro_rules! canonicalize {
        ($($name:ident;)*) => {$(
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $name(cx: *mut u8, x: *const u8) -> c_int {
                // SAFETY: the caller passes two `long double *`.
                unsafe {
                    if !x87_canonical(x) {
                        return 1;
                    }
                    let mut out = 0.0f128;
                    let rc = super::canonicalizef128(&mut out, &ld(x));
                    if rc == 0 && !cx.is_null() {
                        st(cx, out);
                    }
                    rc
                }
            }
        )*};
    }
    canonicalize! {
        canonicalizel;
        canonicalizef64x;
    }

    // `long double _Complex`: an argument is 32 bytes in memory (real, then
    // imaginary, each a 16-byte slot); a complex result returns real in ST(0)
    // and imaginary in ST(1).
    use super::{
        CFloat128Complex, cabsf128, cacosf128, cacoshf128, cargf128, casinf128, casinhf128,
        catanf128, catanhf128, ccosf128, ccoshf128, cexpf128, clog10f128, clogf128, conjf128,
        cpowf128, cprojf128, csinf128, csinhf128, csqrtf128, ctanf128, ctanhf128,
    };

    #[inline]
    unsafe fn ldc(slot: *const u8) -> CFloat128Complex {
        // SAFETY: a 32-byte complex argument slot.
        unsafe {
            CFloat128Complex {
                re: ld(slot),
                im: ld(slot.add(16)),
            }
        }
    }

    #[inline]
    unsafe fn stc(out: *mut u8, z: CFloat128Complex) {
        // SAFETY: the shim's 32-byte result area.
        unsafe {
            st(out, z.re);
            st(out.add(16), z.im);
        }
    }

    /// `long double _Complex f(long double _Complex)` for (l, f64x) pairs.
    macro_rules! complex_unary {
        ($($l:ident $x:ident $helper:ident = $f:path;)*) => {$(
            unsafe extern "C" fn $helper(z: *const u8, out: *mut u8) {
                // SAFETY: argument and result areas from the shim.
                unsafe { stc(out, $f(ldc(z))) }
            }
            complex_unary!(@shim $l $helper);
            complex_unary!(@shim $x $helper);
        )*};
        (@shim $name:ident $helper:ident) => {
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_z: *const c_void) -> f64 {
                std::arch::naked_asm!(
                    "sub rsp, 40", "lea rdi, [rsp + 48]", "mov rsi, rsp", "call {h}",
                    "fld tbyte ptr [rsp + 16]", "fld tbyte ptr [rsp]", "add rsp, 40", "ret",
                    h = sym $helper,
                );
            }
        };
    }

    /// `long double f(long double _Complex)`: the complex argument starts at
    /// the same slot a real one would, so the shape is the unary one.
    macro_rules! real_shim {
        ($($name:ident = $helper:ident;)*) => {$(
            #[unsafe(no_mangle)]
            #[unsafe(naked)]
            pub unsafe extern "C" fn $name(_z: *const c_void) -> f64 {
                std::arch::naked_asm!(
                    "sub rsp, 24", "lea rdi, [rsp + 32]", "mov rsi, rsp", "call {h}",
                    "fld tbyte ptr [rsp]", "add rsp, 24", "ret", h = sym $helper,
                );
            }
        )*};
    }

    complex_unary! {
        conjl conjf64x h_conj = conjf128;
        cprojl cprojf64x h_cproj = cprojf128;
        cexpl cexpf64x h_cexp = cexpf128;
        clogl clogf64x h_clog = clogf128;
        clog10l clog10f64x h_clog10 = clog10f128;
        csqrtl csqrtf64x h_csqrt = csqrtf128;
        csinl csinf64x h_csin = csinf128;
        ccosl ccosf64x h_ccos = ccosf128;
        ctanl ctanf64x h_ctan = ctanf128;
        csinhl csinhf64x h_csinh = csinhf128;
        ccoshl ccoshf64x h_ccosh = ccoshf128;
        ctanhl ctanhf64x h_ctanh = ctanhf128;
        casinl casinf64x h_casin = casinf128;
        cacosl cacosf64x h_cacos = cacosf128;
        catanl catanf64x h_catan = catanf128;
        casinhl casinhf64x h_casinh = casinhf128;
        cacoshl cacoshf64x h_cacosh = cacoshf128;
        catanhl catanhf64x h_catanh = catanhf128;
    }

    unsafe extern "C" fn h_cabs(z: *const u8, out: *mut u8) {
        // SAFETY: argument and result slots from the shim.
        unsafe { st(out, cabsf128(ldc(z))) }
    }
    unsafe extern "C" fn h_carg(z: *const u8, out: *mut u8) {
        // SAFETY: argument and result slots from the shim.
        unsafe { st(out, cargf128(ldc(z))) }
    }
    unsafe extern "C" fn h_creal(z: *const u8, out: *mut u8) {
        // SAFETY: argument and result slots from the shim.
        unsafe { st(out, ldc(z).re) }
    }
    unsafe extern "C" fn h_cimag(z: *const u8, out: *mut u8) {
        // SAFETY: argument and result slots from the shim.
        unsafe { st(out, ldc(z).im) }
    }
    real_shim! {
        cabsl = h_cabs;
        cabsf64x = h_cabs;
        cargl = h_carg;
        cargf64x = h_carg;
        creall = h_creal;
        crealf64x = h_creal;
        cimagl = h_cimag;
        cimagf64x = h_cimag;
    }

    /// `cpowl(z, w)`: two 32-byte complex arguments.
    unsafe extern "C" fn h_cpow(z: *const u8, w: *const u8, out: *mut u8) {
        // SAFETY: argument and result areas from the shim.
        unsafe { stc(out, cpowf128(ldc(z), ldc(w))) }
    }
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn cpowl(_z: *const c_void) -> f64 {
        std::arch::naked_asm!(
            "sub rsp, 40", "lea rdi, [rsp + 48]", "lea rsi, [rsp + 80]", "mov rdx, rsp",
            "call {h}", "fld tbyte ptr [rsp + 16]", "fld tbyte ptr [rsp]", "add rsp, 40", "ret",
            h = sym h_cpow,
        );
    }
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn cpowf64x(_z: *const c_void) -> f64 {
        std::arch::naked_asm!(
            "sub rsp, 40", "lea rdi, [rsp + 48]", "lea rsi, [rsp + 80]", "mov rdx, rsp",
            "call {h}", "fld tbyte ptr [rsp + 16]", "fld tbyte ptr [rsp]", "add rsp, 40", "ret",
            h = sym h_cpow,
        );
    }

    /// `int strfroml(char *s, size_t n, const char *fmt, long double v)`: the
    /// three register arguments stay; the value's slot address joins them.
    /// Formats the exact x87 value (the old export read a double from XMM0).
    unsafe extern "C" fn h_strfrom(
        s: *mut c_char,
        n: usize,
        fmt: *const c_char,
        v: *const u8,
    ) -> c_int {
        let mut bytes = [0u8; 10];
        // SAFETY: `v` is the argument slot; `fmt` and `s` are the caller's.
        unsafe { std::ptr::copy_nonoverlapping(v, bytes.as_mut_ptr(), 10) };
        let spec = unsafe { crate::glibc_internal_abi::parse_f128_fmt(fmt) };
        let body = frankenlibc_core::float128::format_x87(&bytes, &spec);
        if n > 0 && !s.is_null() {
            let mut effective_n = n;
            if !crate::runtime_policy::strict_passthrough_active()
                && crate::runtime_policy::mode().heals_enabled()
                && let Some(rem) = crate::string_abi::known_remaining_for_write(s as usize, n)
                && rem < effective_n
            {
                frankenlibc_membrane::heal::global_healing_policy().record(
                    "stdlib",
                    "strfroml",
                    &frankenlibc_membrane::heal::HealingAction::ClampSize {
                        requested: effective_n,
                        clamped: rem,
                    },
                    frankenlibc_membrane::heal::RepairLogContext::new(0, Some(s as usize)),
                );
                effective_n = rem;
            }
            if effective_n > 0 {
                let w = body.len().min(effective_n - 1);
                // SAFETY: `effective_n` is bounded by both `n` and any tracked allocation.
                unsafe {
                    std::ptr::copy_nonoverlapping(body.as_ptr(), s.cast::<u8>(), w);
                    *s.add(w) = 0;
                }
            }
        }
        body.len() as c_int
    }
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn strfroml(_s: *mut c_char) -> c_int {
        std::arch::naked_asm!("lea rcx, [rsp + 8]", "jmp {h}", h = sym h_strfrom);
    }
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn strfromf64x(_s: *mut c_char) -> c_int {
        std::arch::naked_asm!("lea rcx, [rsp + 8]", "jmp {h}", h = sym h_strfrom);
    }

    /// `__iscanonicall`: an x87 encoding with a nonzero exponent must have its
    /// explicit integer bit set (unnormals, pseudo-infinities and pseudo-NaNs
    /// do not); exponent-zero encodings are accepted, as glibc does.
    unsafe extern "C" fn h_iscanonical(a: *const u8) -> c_int {
        // SAFETY: argument slot from the shim.
        c_int::from(unsafe { x87_canonical(a) })
    }
    #[unsafe(no_mangle)]
    #[unsafe(naked)]
    pub unsafe extern "C" fn __iscanonicall(_x: *const c_void) -> c_int {
        std::arch::naked_asm!("lea rdi, [rsp + 8]", "jmp {h}", h = sym h_iscanonical);
    }

    unsafe fn x87_canonical(a: *const u8) -> bool {
        let mut b = [0u8; 10];
        // SAFETY: 10 readable bytes at a `long double` address.
        unsafe { std::ptr::copy_nonoverlapping(a, b.as_mut_ptr(), 10) };
        let exp = u16::from_le_bytes([b[8], b[9]]) & 0x7fff;
        exp == 0 || b[7] & 0x80 != 0
    }

    /// One x87 ulp from `x` toward `y` (nextafterl, nextupl, nextdownl),
    /// stepped on the 80-bit encoding -- a binary128 ulp is 2^-49 of it.
    fn x87_step(x: f128, y: f128) -> f128 {
        let mut xs = [0u8; 16];
        let mut ys = [0u8; 16];
        xs[..10].copy_from_slice(&binary128_to_x87(x.to_bits()));
        ys[..10].copy_from_slice(&binary128_to_x87(y.to_bits()));
        let r = frankenlibc_core::math::nexttowardl_long_double_bits(xs, ys);
        let mut r10 = [0u8; 10];
        r10.copy_from_slice(&r[..10]);
        f128::from_bits(x87_to_binary128(&r10))
    }

    /// Correctly rounded 80-bit square root. The binary128 root is correctly
    /// rounded to 113 bits, but rounding THAT to 64 bits again goes wrong
    /// when it lands exactly on an x87 rounding midpoint (sqrtl of
    /// 0x1.fffffffffffffffep+63 came out as 2^32). There, the sign of
    /// fma(r, r, -x) -- one rounding, so its sign is exact -- says which side
    /// of the midpoint the true root is on; step one binary128 ulp that way.
    fn sqrt_x87(x: f128) -> f128 {
        // SAFETY: plain f128 calls.
        unsafe {
            let r = sqrtf128(x);
            let bits = r.to_bits();
            if !r.is_finite() || r == 0.0 || bits & ((1u128 << 49) - 1) != 1u128 << 48 {
                return r;
            }
            let residual = fmaf128(r, r, -x);
            if residual > 0.0 {
                f128::from_bits(bits - 1)
            } else if residual < 0.0 {
                f128::from_bits(bits + 1)
            } else {
                r
            }
        }
    }

    unsafe fn modf_into(x: f128, ip: *mut u8) -> f128 {
        let mut i = 0.0f128;
        // SAFETY: plain f128 call; `ip` is the caller's `long double *`.
        unsafe {
            let frac = modff128(x, &mut i);
            if !ip.is_null() {
                st(ip, i);
            }
            frac
        }
    }

    fn fpclassify(x: f128) -> c_int {
        // SAFETY: plain f128 call. binary128 and x87 share their exponent
        // range, so the subnormal/normal boundary is the same in both.
        unsafe { crate::glibc_internal_abi::__fpclassifyf128(x) }
    }

    /// glibc's `significand(x)`: `scalb(x, -ilogb(x))`, the mantissa in [1, 2).
    fn significand(x: f128) -> f128 {
        if x == 0.0 || !x.is_finite() {
            return x;
        }
        // SAFETY: plain f128 calls.
        unsafe { scalbnf128(x, -ilogbf128(x)) }
    }

    /// glibc's `scalb(x, y)`: y must be integral (else NaN); infinite y
    /// scales to infinity or zero.
    fn scalb(x: f128, y: f128) -> f128 {
        if x.is_nan() || y.is_nan() {
            return x * y;
        }
        if y.is_infinite() {
            return if y > 0.0 { x * y } else { x / -y };
        }
        // SAFETY: plain f128 calls.
        unsafe {
            if rintf128(y) != y {
                return (y - y) / (y - y);
            }
            let n = if y > 65536.0 {
                65536
            } else if y < -65536.0 {
                -65536
            } else {
                y as i32
            };
            scalbnf128(x, n)
        }
    }
}

// ---------------------------------------------------------------------------
// New f32 batch: remquof, sincosf, nanf, exp10f, Bessel f32
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remquof(x: f32, y: f32, quo: *mut c_int) -> f32 {
    let had_inexact = exact_op_inexact_guard();
    let (rem, q) = frankenlibc_core::math::remquof(x, y);
    exact_op_clear_inexact(had_inexact);
    if !quo.is_null() {
        // SAFETY: caller guarantees `quo` points to valid writable `int`.
        unsafe { *quo = q };
    }
    // NO errno — see remquo.
    rem
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sincosf(x: f32, sin_out: *mut f32, cos_out: *mut f32) {
    let (s, c) = frankenlibc_core::math::sincosf(x);
    if x.is_infinite() {
        set_domain_errno();
    }
    if !sin_out.is_null() {
        // SAFETY: caller guarantees `sin_out` points to valid writable `float`.
        unsafe { *sin_out = s };
    }
    if !cos_out.is_null() {
        // SAFETY: caller guarantees `cos_out` points to valid writable `float`.
        unsafe { *cos_out = c };
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nanf(tagp: *const std::ffi::c_char) -> f32 {
    let tag: &[u8] = if tagp.is_null() {
        b""
    } else {
        // SAFETY: per the C contract `tagp` is a valid NUL-terminated string.
        unsafe { std::ffi::CStr::from_ptr(tagp) }.to_bytes()
    };
    frankenlibc_core::math::nanf(tag)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10f(x: f32) -> f32 {
    let out = unary_entry_f32(x, 7, frankenlibc_core::math::exp10f);
    // glibc reports ERANGE once the exact 10^x falls below the least
    // subnormal 2^-149 (x < log10(2^-149)), even when it rounds up to 2^-149.
    if x.is_finite() && (out.is_infinite() || out == 0.0 || x < f32::from_bits(0xc233_69f4)) {
        set_range_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j0f(x: f32) -> f32 {
    unary_entry_f32(x, 12, frankenlibc_core::math::j0f)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j1f(x: f32) -> f32 {
    unary_entry_f32(x, 12, frankenlibc_core::math::j1f)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn jnf(n: c_int, x: f32) -> f32 {
    let mixed = (n as usize).wrapping_mul(0x9e37_79b9_7f4a_7c15usize) ^ x.to_bits() as usize;
    let (_mode, decision) = runtime_policy::decide(
        ApiFamily::MathFenv,
        mixed,
        std::mem::size_of::<f32>(),
        false,
        false,
        0,
    );
    let raw = frankenlibc_core::math::jnf(n, x);
    runtime_policy::observe(
        ApiFamily::MathFenv,
        decision.profile,
        runtime_policy::scaled_cost(15, std::mem::size_of::<f32>()),
        false,
    );
    raw
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y0f(x: f32) -> f32 {
    let out = unary_entry_f32(x, 12, frankenlibc_core::math::y0f);
    bessel_y_errno(x.into());
    // glibc's f32 domain-error NaN is the x86 default NaN, sign set.
    if out.is_nan() && !x.is_nan() {
        return f32::from_bits(0xffc0_0000);
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y1f(x: f32) -> f32 {
    let out = unary_entry_f32(x, 12, frankenlibc_core::math::y1f);
    bessel_y_errno(x.into());
    // glibc's f32 domain-error NaN is the x86 default NaN, sign set.
    if out.is_nan() && !x.is_nan() {
        return f32::from_bits(0xffc0_0000);
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ynf(n: c_int, x: f32) -> f32 {
    let mixed = (n as usize).wrapping_mul(0x9e37_79b9_7f4a_7c15usize) ^ x.to_bits() as usize;
    let (_mode, decision) = runtime_policy::decide(
        ApiFamily::MathFenv,
        mixed,
        std::mem::size_of::<f32>(),
        false,
        false,
        0,
    );
    let raw = frankenlibc_core::math::ynf(n, x);
    bessel_y_errno(x.into());
    runtime_policy::observe(
        ApiFamily::MathFenv,
        decision.profile,
        runtime_policy::scaled_cost(15, std::mem::size_of::<f32>()),
        false,
    );
    raw
}

// ---------------------------------------------------------------------------
// BSD/compat f32 variants: finitef, dremf, gammaf, significandf
// ---------------------------------------------------------------------------

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn finitef(x: f32) -> c_int {
    frankenlibc_core::math::finitef(x)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn dremf(x: f32, y: f32) -> f32 {
    let had_inexact = exact_op_inexact_guard();
    let out = binary_entry_f32(x, y, 4, frankenlibc_core::math::dremf);
    exact_op_clear_inexact(had_inexact);
    // dremf is remainderf under its SVID name and owes the same EDOM; it was
    // setting errno on no input at all.
    if remainder_family_domain_error_f32(x, y) {
        set_domain_errno();
    }
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn gammaf(x: f32) -> f32 {
    // Share lgammaf's numerical kernel, NaN handling and overflow contract.
    // SAFETY: the scalar alias has the same argument and result contract.
    unsafe { lgammaf(x) }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn significandf(x: f32) -> f32 {
    let out = unary_entry_f32(x, 3, frankenlibc_core::math::significandf);
    // ilogbf(0/inf/NaN) sets EDOM and raises FE_INVALID inside glibc's
    // significandf; mirror both. glibc's f32 path additionally raises
    // FE_INEXACT on ±inf (the scalbnf scale of an infinite operand), unlike
    // the f64 significand path. That asymmetry is real and must be preserved.
    if x == 0.0 || !x.is_finite() {
        set_domain_errno();
        pi_fn_raise_invalid_f32();
        if x.is_infinite() {
            raise_inexact_f64();
        }
    }
    out
}

/// `pow10f` is a GNU extension alias for `exp10f`.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pow10f(x: f32) -> f32 {
    unsafe { exp10f(x) }
}

// ---------------------------------------------------------------------------
// glibc internal classification functions (__fpclassify, __signbit, etc.)
// These are used by glibc's <math.h> macro infrastructure.
// ---------------------------------------------------------------------------

/// glibc `__fpclassify`: classify f64 (FP_NAN=0, FP_INFINITE=1, FP_ZERO=2, FP_SUBNORMAL=3, FP_NORMAL=4).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fpclassify(x: f64) -> c_int {
    frankenlibc_core::math::fpclassify(x)
}

/// glibc `__fpclassifyf`: classify f32.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __fpclassifyf(x: f32) -> c_int {
    frankenlibc_core::math::fpclassifyf(x)
}

/// glibc `__signbit`: return non-zero if sign bit set (f64).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __signbit(x: f64) -> c_int {
    frankenlibc_core::math::signbit(x)
}

/// glibc `__signbitf`: return non-zero if sign bit set (f32).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __signbitf(x: f32) -> c_int {
    frankenlibc_core::math::signbitf(x)
}

/// glibc `__isinf`: +1 for +Inf, -1 for -Inf, 0 otherwise (f64).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __isinf(x: f64) -> c_int {
    frankenlibc_core::math::isinf(x)
}

/// glibc `__isinff`: +1 for +Inf, -1 for -Inf, 0 otherwise (f32).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __isinff(x: f32) -> c_int {
    frankenlibc_core::math::isinff(x)
}

/// glibc `__isnan`: non-zero if NaN (f64).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __isnan(x: f64) -> c_int {
    frankenlibc_core::math::isnan(x)
}

/// glibc `__isnanf`: non-zero if NaN (f32).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __isnanf(x: f32) -> c_int {
    frankenlibc_core::math::isnanf(x)
}

/// glibc `__finite`: non-zero if neither infinite nor NaN (f64).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __finite(x: f64) -> c_int {
    frankenlibc_core::math::finite(x)
}

/// glibc `__finitef`: non-zero if neither infinite nor NaN (f32).
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __finitef(x: f32) -> c_int {
    frankenlibc_core::math::finitef(x)
}

// =========================================================================
// C99 <complex.h> functions
// =========================================================================
//
// The C ABI represents `double complex` as `{ double, double }` and
// `float complex` as `{ float, float }`.  On x86-64, complex return values
// are passed in SSE registers (xmm0 for real, xmm1 for imaginary).
//
// We use `#[repr(C)]` structs that match the glibc ABI exactly.

/// ABI-compatible `double complex`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CDoubleComplex {
    pub re: f64,
    pub im: f64,
}

/// ABI-compatible `_Complex _Float128` (verified to match the C ABI: a 32-byte
/// repr(C) struct of two f128 passes/returns identically to glibc's type).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CFloat128Complex {
    pub re: f128,
    pub im: f128,
}

/// ABI-compatible `float complex`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CFloatComplex {
    pub re: f32,
    pub im: f32,
}

/// ABI-compatible `long double complex` (approximated as f64 on x86-64 with
/// Rust, since Rust lacks native f128/f80 support).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CLongDoubleComplex {
    pub re: f64,
    pub im: f64,
}

// --- Internal complex arithmetic helpers ---

#[inline]
fn c_mul(a: (f64, f64), b: (f64, f64)) -> (f64, f64) {
    (a.0 * b.0 - a.1 * b.1, a.0 * b.1 + a.1 * b.0)
}

// Only used by the trig self-consistency tests now that catan/catanh use the
// closed-form c_atanh.
#[cfg(test)]
#[inline]
fn c_div(a: (f64, f64), b: (f64, f64)) -> (f64, f64) {
    let denom = b.0 * b.0 + b.1 * b.1;
    if denom == 0.0 {
        (f64::NAN, f64::NAN)
    } else {
        (
            (a.0 * b.0 + a.1 * b.1) / denom,
            (a.1 * b.0 - a.0 * b.1) / denom,
        )
    }
}

/// Real threshold past which `exp` overflows; above it the complex exp /
/// hyperbolic functions scale through `e^x = (e^(x/2))^2` so a finite result
/// with a small trig factor is not lost to a spurious infinity. glibc's
/// `s_cexp`/`s_csinh` use the same `(DBL_MAX_EXP - 1) * ln 2 ~ 709` cutoff.
const CL_OVF_T: f64 = 709.0;

/// `(e^|x|/2 * cos y, e^|x|/2 * sin y)` for `|x|` past the overflow threshold,
/// where `sinh(|x|) == cosh(|x|) == e^|x|/2` to full f64 precision. The split
/// `e^|x| = h*h` (`h = e^(|x|/2)`, well in range) keeps the trig-scaled result
/// finite when it should be; only `e^|x|/2 - t_float` style single-step scaling
/// would lose precision (see bd-2g7oyh.241). Caller applies the odd-fn sign.
#[inline]
fn cl_half_exp_scaled(arx: f64, ix: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    let h = math::exp(arx * 0.5);
    let hh = h * 0.5;
    ((math::cos(ix) * hh) * h, (math::sin(ix) * hh) * h)
}

/// glibc-faithful complex `cexp`. The naive `e^x*cos y + i e^x*sin y` gives
/// `inf*0 = NaN` whenever `e^x` overflows while a trig factor is exactly zero
/// (notably `y == 0`); this adds the C99 Annex G special values.
#[inline]
fn c_exp(re: f64, im: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    if re.is_finite() {
        if im.is_finite() {
            if im == 0.0 {
                // cexp(x + i*0) = e^x + i*0 (imag keeps the sign of iy; e^x > 0,
                // sin(±0) = ±0, so the product would be inf*0 = NaN for large x).
                return (math::exp(re), im);
            }
            if re > CL_OVF_T {
                // e^re overflows; split e^re = h*h (h = e^(re/2)) so a finite
                // result with a small trig factor survives.
                let h = math::exp(re * 0.5);
                return ((math::cos(im) * h) * h, (math::sin(im) * h) * h);
            }
            let r = math::exp(re);
            return (r * math::cos(im), r * math::sin(im));
        }
        // im is inf or NaN, re finite: cexp(x + i*(inf|NaN)) = NaN + i*NaN.
        return (f64::NAN, f64::NAN);
    }
    if re.is_infinite() {
        if re < 0.0 {
            // e^-inf = +0; 0 * (cos y + i sin y).
            if im == 0.0 {
                return (0.0, im);
            }
            if im.is_finite() {
                return (
                    f64::copysign(0.0, math::cos(im)),
                    f64::copysign(0.0, math::sin(im)),
                );
            }
            // cexp(-inf + i*(inf|NaN)) = +0 +- i*0 (imag keeps the sign of iy).
            return (0.0, f64::copysign(0.0, im));
        }
        // e^+inf = +inf.
        if im == 0.0 {
            return (re, im);
        }
        if im.is_finite() {
            return (
                f64::copysign(f64::INFINITY, math::cos(im)),
                f64::copysign(f64::INFINITY, math::sin(im)),
            );
        }
        // cexp(+inf + i*(inf|NaN)) = +inf + i*NaN.
        return (f64::INFINITY, f64::NAN);
    }
    // re is NaN.
    (f64::NAN, if im == 0.0 { im } else { f64::NAN })
}

/// Knuth's error-free transform: returns `(s, e)` with `s = fl(a + b)` and
/// `a + b = s + e` exactly (no overflow). Used to accumulate `re^2 + im^2 - 1`
/// without losing the small residual to cancellation.
#[inline]
fn two_sum(a: f64, b: f64) -> (f64, f64) {
    let s = a + b;
    let bp = s - a;
    let ap = s - bp;
    let e = (a - ap) + (b - bp);
    (s, e)
}

#[inline]
fn c_log(re: f64, im: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    let im_out = math::atan2(im, re);
    // Real part = 0.5*ln(re^2 + im^2). `ln(hypot(re,im))` loses almost all
    // precision when |z| ~ 1 (the log is near zero, so forming hypot then
    // taking its log cancels catastrophically). Mirror glibc's log1p-based
    // clog: take the larger magnitude `ax`, and when it is near 1 evaluate
    //   0.5 * log1p((ax-1)*(ax+1) + ay^2)
    // which builds re^2 + im^2 - 1 with no subtractive cancellation; otherwise
    //   ln(ax) + 0.5 * log1p((ay/ax)^2)
    // where ln(ax) is safely bounded away from zero. Infinities keep the old
    // hypot semantics (|z| = inf -> real part +inf).
    let mut ax = math::fabs(re);
    let mut ay = math::fabs(im);
    if ax < ay {
        core::mem::swap(&mut ax, &mut ay);
    }
    let re_out = if re.is_infinite() || im.is_infinite() {
        f64::INFINITY
    } else if ax == 0.0 {
        f64::NEG_INFINITY
    } else if (0.5..=2.0).contains(&ax) {
        // |z| may be ~1, where ln collapses to near zero. Form re^2 + im^2 - 1
        // to near-correct rounding so the residual survives even when the two
        // squares nearly cancel against 1 (z near the unit circle at ~45deg,
        // where ax^2 and ay^2 cancel and ax^2 - 1 is no longer exact). Each
        // `mul_add` recovers the exact rounding error of a square, and the
        // dominant terms {ax^2, ay^2, -1} are accumulated with error-free
        // Knuth 2Sum so only log1p's own rounding remains.
        let rr = ax * ax;
        let rr_err =
            hardware_fma(ax, ax, -rr).unwrap_or_else(|| frankenlibc_core::math::fma(ax, ax, -rr));
        let ii = ay * ay;
        let ii_err =
            hardware_fma(ay, ay, -ii).unwrap_or_else(|| frankenlibc_core::math::fma(ay, ay, -ii));
        // 2Sum(rr, -1), then 2Sum(., ii); fold residuals into the low word.
        let (p, e1) = two_sum(rr, -1.0);
        let (d_hi, e2) = two_sum(p, ii);
        let d = d_hi + (e1 + e2 + rr_err + ii_err);
        0.5 * math::log1p(d)
    } else {
        let t = ay / ax;
        math::log(ax) + 0.5 * math::log1p(t * t)
    };
    (re_out, im_out)
}

#[inline]
fn c_sqrt(re: f64, im: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    // glibc-faithful csqrt (C99 Annex G): exact special values first, then the
    // cancellation-avoiding general formula. The imaginary sign is carried by
    // `copysign(.., im)` so the negative-real-axis branch cut respects signed
    // zero (a bare `im >= 0.0` would mis-route `im == -0.0` to the +root).
    if re.is_nan() || im.is_nan() || re.is_infinite() || im.is_infinite() {
        // csqrt(x +- i*inf) = +inf +- i*inf for ANY x (including NaN).
        if im.is_infinite() {
            return (f64::INFINITY, im);
        }
        if re.is_infinite() {
            if re < 0.0 {
                // csqrt(-inf + i*y) = (+0, copysign(inf, y)) for finite y, and
                // csqrt(-inf + i*NaN) = NaN +- i*inf (Annex G: imag is +-inf).
                let r = if im.is_nan() { f64::NAN } else { 0.0 };
                return (r, f64::copysign(f64::INFINITY, im));
            }
            // csqrt(+inf + i*y) = (+inf, copysign(0, y)); +inf + i*NaN => +inf + i*NaN.
            let i = if im.is_nan() {
                f64::NAN
            } else {
                f64::copysign(0.0, im)
            };
            return (re, i);
        }
        // Exactly one operand is NaN (neither infinite).
        return (f64::NAN, f64::NAN);
    }
    // Finite operands.
    if im == 0.0 {
        if re < 0.0 {
            return (0.0, f64::copysign(math::sqrt(-re), im));
        }
        // `fabs` forces +0 for a -0 real input (sqrt(-0.0) would keep the sign).
        return (math::fabs(math::sqrt(re)), f64::copysign(0.0, im));
    }
    if re == 0.0 {
        let ai = math::fabs(im);
        // Taking the square root first keeps the smallest subnormal from
        // disappearing when ai/2 rounds to zero. Both scalings are exact.
        let r = if ai < 2.0 * f64::MIN_POSITIVE {
            0.5 * math::sqrt(2.0 * ai)
        } else {
            math::sqrt(0.5 * ai)
        };
        return (r, f64::copysign(r, im));
    }

    // sqrt(4*z) = 2*sqrt(z). Scale by an even power of two so neither
    // hypot(re, im) nor hypot(re, im) + |re| overflows, and so subnormal
    // components do not lose their significant bits before the square root.
    // The larger root component is at most sqrt(2*MAX), hence remains finite
    // for every finite input even when the unscaled hypot does not.
    let ar = math::fabs(re);
    let ai = math::fabs(im);
    let (xr, xi, rescale) = if ar.max(ai) > f64::MAX / 4.0 {
        // A component this small cannot affect the dominant root. Avoid
        // raising a spurious underflow merely to construct the scaled input;
        // the original im is retained below for the smaller root component.
        let shrink = |v: f64| {
            if math::fabs(v) < 4.0 * f64::MIN_POSITIVE {
                f64::copysign(0.0, v)
            } else {
                0.25 * v
            }
        };
        (shrink(re), shrink(im), 2.0)
    } else if ar.max(ai) < 2.0 * f64::MIN_POSITIVE {
        // 2^54 normalizes even the least subnormal; its square root is 2^27.
        (
            re * 18_014_398_509_481_984.0,
            im * 18_014_398_509_481_984.0,
            1.0 / 134_217_728.0,
        )
    } else {
        (re, im, 1.0)
    };
    let d = math::hypot(xr, xi);
    let dominant = math::sqrt(0.5 * (d + math::fabs(xr))) * rescale;
    // Use the ORIGINAL imaginary component and a single division. Recovering
    // this component from a scaled im, or halving the quotient afterwards,
    // can lose a representable subnormal through intermediate rounding.
    let other = im / (2.0 * dominant);
    if re > 0.0 {
        (dominant, other)
    } else {
        (math::fabs(other), f64::copysign(dominant, im))
    }
}

/// glibc-faithful complex `ctanh` (used directly and, via the `-i*tanh(iz)`
/// identity, by `ctan`). The naive `csinh/ccosh` then `c_div` forms `inf/inf`
/// for large real parts and yields NaN; this uses the cancellation- and
/// overflow-stable identity
///   tanh(x+iy) = (sinh x cosh x + i sin y cos y) / (sinh^2 x + cos^2 y)
/// whose denominator scales with the numerator, plus the C99 Annex G special
/// values.
#[inline]
fn c_tanh(rx: f64, ix: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    if !rx.is_finite() || !ix.is_finite() {
        if rx.is_infinite() {
            // tanh(+-inf + iy): real -> +-1; imag -> +-0 (sign from sin*cos of a
            // finite y with |y|>1, else from y itself).
            let re = f64::copysign(1.0, rx);
            let im = if ix.is_finite() && math::fabs(ix) > 1.0 {
                f64::copysign(0.0, math::sin(ix) * math::cos(ix))
            } else {
                f64::copysign(0.0, ix)
            };
            return (re, im);
        }
        // rx is NaN here (not infinite). tanh(NaN + i0) = NaN + i0; otherwise
        // (rx==0 ? 0 : NaN) + iNaN.
        if ix == 0.0 {
            return (rx, ix);
        }
        let re = if rx == 0.0 { rx } else { f64::NAN };
        return (re, f64::NAN);
    }
    // Finite operands. For |x| past the overflow threshold sinh/cosh would
    // overflow, but tanh has already saturated: real = +-1, imag -> +-0.
    const T: f64 = 354.0; // floor((DBL_MAX_EXP-1)*ln2/2)
    let sinix = math::sin(ix);
    let cosix = math::cos(ix);
    if math::fabs(rx) > T {
        let re = f64::copysign(1.0, rx);
        let im = 4.0 * sinix * cosix * math::exp(-2.0 * math::fabs(rx));
        return (re, im);
    }
    let sinhrx = math::sinh(rx);
    let coshrx = math::cosh(rx);
    let den = sinhrx * sinhrx + cosix * cosix;
    (sinhrx * coshrx / den, sinix * cosix / den)
}

/// glibc-faithful complex `catanh` (and, via `catan(z) = -i*atanh(iz)`, the base
/// for the inverse-tangent variant). The naive `0.5*clog((1+z)/(1-z))` mishandles
/// the branch cuts (sign of the real/imag part along `(-inf,-1]` and `[1,inf)`)
/// and leaves rounding noise where the result is exactly real or imaginary. This
/// uses the cancellation-free closed form
///   Re = 0.25 * log1p(4x / ((1-x)^2 + y^2))
///   Im = 0.5  * atan2(2y, (1-x)(1+x) - y^2)
/// whose `log1p`/`atan2` carry the correct branch-cut signs, plus the large-|z|
/// limit `atanh(z) ~ 1/z + i*sign(y)*pi/2` and the C99 Annex G special values.
#[inline]
fn c_atanh(x: f64, y: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    use std::f64::consts::{FRAC_PI_2, FRAC_PI_4, LN_2};

    if x.is_nan() || y.is_nan() || x.is_infinite() || y.is_infinite() {
        if y.is_infinite() {
            // atanh(x +- i*inf) = copysign(0, x) +- i*pi/2 (any x incl nan/inf).
            return (f64::copysign(0.0, x), f64::copysign(FRAC_PI_2, y));
        }
        if x.is_infinite() {
            // atanh(+-inf + iy) = copysign(0, x) + i*(NaN or copysign(pi/2, y)).
            let im = if y.is_nan() {
                f64::NAN
            } else {
                f64::copysign(FRAC_PI_2, y)
            };
            return (f64::copysign(0.0, x), im);
        }
        // Exactly one of x, y is NaN (no infinities).
        if x.is_nan() {
            return (f64::NAN, f64::NAN);
        }
        // y is NaN, x finite: atanh(+-0 + iNaN) = +-0 + iNaN, else NaN + iNaN.
        return (if x == 0.0 { x } else { f64::NAN }, f64::NAN);
    }
    if x == 0.0 && y == 0.0 {
        // atanh(+-0 +- i0) = z.
        return (x, y);
    }
    // Large |z|: atanh(z) -> 1/z, so Re -> x/(x^2+y^2) (formed without overflow)
    // and Im -> sign(y)*pi/2.
    // Below 2^510, both squared components and their sum remain below 2^1021.
    // At or above it, the omitted O(1/z^3) term and angular correction are far
    // below binary64 precision. The exact power-of-two boundary also prevents
    // an intermediate overflow from raising FE_OVERFLOW on a finite result.
    const LARGE: f64 = 3.351_951_982_485_649_3e153; // 2^510
    let (ax, ay) = (math::fabs(x), math::fabs(y));
    if ax >= LARGE || ay >= LARGE {
        let re = if ax >= ay {
            let r = ay / ax;
            (1.0 / ax) / (1.0 + r * r)
        } else {
            let r = ax / ay;
            (r / ay) / (1.0 + r * r)
        };
        return (f64::copysign(re, x), f64::copysign(FRAC_PI_2, y));
    }
    // At either pole, a nonzero tiny imaginary offset still gives a FINITE
    // real part: |Re| = (log(hypot(2, y)) - log(|y|)) / 2. Squaring y first
    // can underflow, or make 4/y^2 overflow, incorrectly turning that nearby
    // value into the pole itself. Below 2^-510, hypot(2, y) rounds to 2 and
    // the angular correction to pi/4 is far below one ULP. Outside this
    // branch y^2 >= 4*MIN_POSITIVE, keeping the quotient representable. Only
    // x == +/-1 needs it: adjacent binary64 x values are at least 2^-53 away.
    // Leave y == +/-0 on the exact-pole path so its signed zero is retained.
    const SMALL_POLE_OFFSET: f64 = 1.0 / LARGE; // 2^-510
    if ax == 1.0 && ay != 0.0 && ay < SMALL_POLE_OFFSET {
        let re = 0.5 * (LN_2 - math::log(ay));
        return (f64::copysign(re, x), f64::copysign(FRAC_PI_4, y));
    }
    // Re = 0.25*log(((1+x)^2+y^2)/((1-x)^2+y^2)). `log1p(4x/den)` is accurate
    // everywhere except near the z=-1 branch point, where `4x/den -> -1` (the
    // numerator `(1+x)^2+y^2` collapses). There — and only there — switch to
    // `log(num) - log(den)`, whose two magnitudes are well separated (no
    // cancellation); elsewhere that difference would itself cancel (e.g. large
    // |y|, where num ~ den), so log1p is kept.
    let den = (1.0 - x) * (1.0 - x) + y * y;
    let num = (1.0 + x) * (1.0 + x) + y * y;
    let re = if num < 0.5 * den {
        0.25 * (math::log(num) - math::log(den))
    } else {
        0.25 * math::log1p(4.0 * x / den)
    };
    let im = 0.5 * math::atan2(2.0 * y, (1.0 - x) * (1.0 + x) - y * y);
    (re, im)
}

/// Range reductions shared by the first-quadrant inverse sine/cosine kernels.
/// `complement` selects acos's angle without subtracting it from pi/2, which
/// would erase a small real result near the positive-real branch cut.
#[inline]
fn hft_range_edges(x: f64, y: f64, complement: bool) -> Option<(f64, f64)> {
    use frankenlibc_core::math;
    use std::f64::consts::{FRAC_PI_2, LN_2};

    const LARGE: f64 = 3.273_390_607_896_142e150; // 2^500
    const SMALL: f64 = 3.054_936_363_499_605e-151; // 2^-500
    if x.max(y) > LARGE {
        // asin(z) = arg(y + ix) + i*log(2*|z|) + O(1/|z|^2).
        // The discarded relative correction is below 2^-1000 here. c_log
        // forms log(|z|) without an overflowing hypot or squared magnitude.
        let angle = if complement {
            math::atan2(y, x)
        } else {
            math::atan2(x, y)
        };
        return Some((angle, c_log(x, y).0 + LN_2));
    }
    if y < SMALL {
        // Away from x == 1, the nearest binary64 x is at least 2^-53 from
        // the branch point. The first-order imaginary displacement therefore
        // suffices here; forming y*y instead would destroy tiny results.
        if x < 1.0 {
            let angle = if complement {
                math::acos(x)
            } else {
                math::asin(x)
            };
            return Some((angle, y / math::sqrt((1.0 - x) * (1.0 + x))));
        }
        if x == 1.0 {
            // acos(1+iy) = sqrt(y)*(1-i) + O(y^(3/2)). The corresponding
            // correction to asin's pi/2 angle is too small to represent.
            let root = math::sqrt(y);
            return Some((if complement { root } else { FRAC_PI_2 }, root));
        }
        let angle = if complement {
            y / math::sqrt((x - 1.0) * (x + 1.0))
        } else {
            FRAC_PI_2
        };
        return Some((angle, math::acosh(x)));
    }
    None
}

/// Hull-Fairgrieve-Tang principal-branch complex arcsine for `x, y >= 0` finite.
/// Returns `(Re, Im)` of `asin(x + iy)` with both >= 0; callers apply the
/// odd-function signs (`Re` odd in x, `Im` odd in y). This is the algorithm glibc
/// and Boost use to keep a few ULP across the `[1,inf)` / `(-inf,-1]` cuts where
/// the naive `-i*clog(iz + csqrt(1-z^2))` flips signs and loses precision.
#[inline]
fn hft_asin(x: f64, y: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    if let Some(result) = hft_range_edges(x, y, false) {
        return result;
    }
    const A_CROSSOVER: f64 = 1.5;
    const B_CROSSOVER: f64 = 0.6417;
    let xp1 = x + 1.0;
    let xm1 = x - 1.0;
    let r = math::hypot(xp1, y); // |z + 1|
    let s = math::hypot(xm1, y); // |z - 1|
    let a = 0.5 * (r + s); // >= 1
    let b = x / a; // = sin(Re), |b| <= 1

    let re = if b <= B_CROSSOVER {
        math::asin(b)
    } else {
        let apx = a + x;
        if x <= 1.0 {
            math::atan(x / math::sqrt(0.5 * apx * (y * y / (r + xp1) + (s - xm1))))
        } else {
            math::atan(x / (y * math::sqrt(0.5 * (apx / (r + xp1) + apx / (s + xm1)))))
        }
    };

    let im = if a <= A_CROSSOVER {
        // Im = log1p(am1 + sqrt(am1*(a+1))) with am1 = a - 1 formed accurately.
        let am1 = if x < 1.0 {
            0.5 * (y * y / (r + xp1) + y * y / (s + (1.0 - x)))
        } else {
            0.5 * (y * y / (r + xp1) + (s + xm1))
        };
        math::log1p(am1 + math::sqrt(am1 * (a + 1.0)))
    } else {
        // = log(a + sqrt(a^2 - 1)); acosh avoids overflow of a^2 for large |z|.
        math::acosh(a)
    };

    (re, im)
}

/// glibc-faithful complex `casinh` (and the base for `casin`, `cacos`, `cacosh`
/// via the standard identities). Finite values use the HFT arcsine; the inf/nan
/// corners are the C99 Annex G special values.
#[inline]
fn c_asinh(x: f64, y: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    use std::f64::consts::{FRAC_PI_2, FRAC_PI_4};

    if !x.is_finite() || !y.is_finite() {
        if x.is_nan() {
            if y == 0.0 {
                return (f64::NAN, y); // asinh(NaN + i0) = NaN + i0
            }
            if y.is_infinite() {
                return (f64::copysign(f64::INFINITY, x), f64::NAN); // (+-inf, NaN)
            }
            return (f64::NAN, f64::NAN);
        }
        if x.is_infinite() {
            if y.is_nan() {
                return (x, f64::NAN); // asinh(+-inf + iNaN) = +-inf + iNaN
            }
            if y.is_infinite() {
                return (x, f64::copysign(FRAC_PI_4, y)); // (+-inf, +-pi/4)
            }
            return (x, f64::copysign(0.0, y)); // asinh(+-inf + iy) = +-inf + i0
        }
        // x finite, y is inf or NaN.
        if y.is_infinite() {
            return (f64::copysign(f64::INFINITY, x), f64::copysign(FRAC_PI_2, y));
        }
        // y is NaN, x finite: host glibc returns (NaN, NaN) for all x (incl +-0).
        return (f64::NAN, f64::NAN);
    }
    // Finite. asinh(z) = -i*asin(iz); with the HFT arcsine of (|y|, |x|) this is
    // (copysign(Im, x), copysign(Re, y)).
    let (hr, hi) = hft_asin(math::fabs(y), math::fabs(x));
    (f64::copysign(hi, x), f64::copysign(hr, y))
}

/// Hull-Fairgrieve-Tang principal-branch complex arccosine for `x, y >= 0`
/// finite. Returns `(Re in [0, pi/2], Im >= 0)`. Same intermediates as
/// `hft_asin`, but the real part is `acos(b)` / `atan(D/x)` — computed directly
/// so `cacos` near `z = 1` keeps its tiny real part instead of losing it to the
/// `pi/2 - asin` cancellation.
#[inline]
fn hft_acos(x: f64, y: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    if let Some(result) = hft_range_edges(x, y, true) {
        return result;
    }
    const A_CROSSOVER: f64 = 1.5;
    const B_CROSSOVER: f64 = 0.6417;
    let xp1 = x + 1.0;
    let xm1 = x - 1.0;
    let r = math::hypot(xp1, y);
    let s = math::hypot(xm1, y);
    let a = 0.5 * (r + s);
    let b = x / a;

    let re = if b <= B_CROSSOVER {
        math::acos(b)
    } else {
        let apx = a + x;
        if x <= 1.0 {
            math::atan(math::sqrt(0.5 * apx * (y * y / (r + xp1) + (s - xm1))) / x)
        } else {
            math::atan(y * math::sqrt(0.5 * (apx / (r + xp1) + apx / (s + xm1))) / x)
        }
    };

    let im = if a <= A_CROSSOVER {
        let am1 = if x < 1.0 {
            0.5 * (y * y / (r + xp1) + y * y / (s + (1.0 - x)))
        } else {
            0.5 * (y * y / (r + xp1) + (s + xm1))
        };
        math::log1p(am1 + math::sqrt(am1 * (a + 1.0)))
    } else {
        math::acosh(a)
    };

    (re, im)
}

/// glibc-faithful complex `cacos` (and the base for `cacosh`). Finite values use
/// the HFT arccosine; non-finite inputs have no cancellation, so they fall back
/// to `pi/2 - casin`. `Re in [0, pi]` (reflected for negative real part), and
/// `Im` has the opposite sign to `y`.
#[inline]
fn c_acos(x: f64, y: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    use std::f64::consts::{FRAC_PI_2, PI};
    if !x.is_finite() || !y.is_finite() {
        let (p, q) = c_asinh(-y, x); // casin(z) = (q, -p)
        return (FRAC_PI_2 - q, p);
    }
    let (hr, hi) = hft_acos(math::fabs(x), math::fabs(y));
    let re = if x.is_sign_negative() { PI - hr } else { hr };
    (re, f64::copysign(hi, -y))
}

/// glibc-faithful complex `csinh` (and, via `csin(z) = -i*csinh(iz)`, the base
/// for the trig variant). The naive `sinh(x)cos(y) + i cosh(x)sin(y)` yields
/// `inf*0 = NaN` whenever a hyperbolic factor overflows while a trig factor is
/// exactly zero (notably `y == 0`); this adds the C99 Annex G special values.
#[inline]
fn c_sinh(rx: f64, ix: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    if rx.is_finite() {
        if ix.is_finite() {
            if ix == 0.0 {
                // csinh(x + i*0) = sinh(x) + i*0 (imag keeps the sign of iy).
                return (math::sinh(rx), ix);
            }
            let arx = math::fabs(rx);
            if arx > CL_OVF_T {
                // sinh(|x|) == cosh(|x|) == e^|x|/2 here; sinh is odd in x.
                let (rc, rs) = cl_half_exp_scaled(arx, ix);
                let re = if rx.is_sign_negative() { -rc } else { rc };
                return (re, rs);
            }
            return (
                math::sinh(rx) * math::cos(ix),
                math::cosh(rx) * math::sin(ix),
            );
        }
        // ix is inf or NaN, rx finite.
        if rx == 0.0 {
            // csinh(+-0 + i*(inf|NaN)) = +-0 + i*NaN.
            return (rx, f64::NAN);
        }
        return (f64::NAN, f64::NAN);
    }
    if rx.is_infinite() {
        if ix == 0.0 {
            // csinh(+-inf + i*0) = +-inf + i*0.
            return (rx, ix);
        }
        if ix.is_finite() {
            // csinh(+-inf + iy): real = sinh(rx)cos y (sign = sign(rx)^sign cos),
            // imag = cosh(rx)sin y (cosh>0, so sign = sign sin).
            let re = f64::copysign(f64::INFINITY, math::cos(ix) * f64::copysign(1.0, rx));
            let im = f64::copysign(f64::INFINITY, math::sin(ix));
            return (re, im);
        }
        // csinh(+-inf + i*(inf|NaN)) = inf + i*NaN (glibc fixes the sign +inf).
        return (f64::INFINITY, f64::NAN);
    }
    // rx is NaN.
    (f64::NAN, if ix == 0.0 { ix } else { f64::NAN })
}

/// glibc-faithful complex `ccosh` (base for `ccos(z) = ccosh(iz)`). Same
/// `inf*0 = NaN` hazard as `csinh`; cosh is even in x and sinh is odd, so the
/// imaginary zero at `y == 0` carries `sign(x) ^ sign(iy)`.
#[inline]
fn c_cosh(rx: f64, ix: f64) -> (f64, f64) {
    use frankenlibc_core::math;
    if rx.is_finite() {
        if ix.is_finite() {
            if ix == 0.0 {
                // ccosh(x + i*0) = cosh(x) + i*(sinh(x)*0); zero sign is
                // sign(x) ^ sign(iy).
                let neg = rx.is_sign_negative() ^ ix.is_sign_negative();
                return (math::cosh(rx), if neg { -0.0 } else { 0.0 });
            }
            let arx = math::fabs(rx);
            if arx > CL_OVF_T {
                // cosh(|x|) == sinh(|x|) == e^|x|/2 here; sinh (imag) is odd in x.
                let (rc, rs) = cl_half_exp_scaled(arx, ix);
                let im = if rx.is_sign_negative() { -rs } else { rs };
                return (rc, im);
            }
            return (
                math::cosh(rx) * math::cos(ix),
                math::sinh(rx) * math::sin(ix),
            );
        }
        // ix is inf or NaN, rx finite.
        if rx == 0.0 {
            // ccosh(+-0 + i*(inf|NaN)) = NaN + i*0 (glibc fixes the sign +0).
            return (f64::NAN, 0.0);
        }
        return (f64::NAN, f64::NAN);
    }
    if rx.is_infinite() {
        if ix == 0.0 {
            // ccosh(+-inf + i*0) = +inf + i*0 with sign(x) ^ sign(iy).
            let neg = rx.is_sign_negative() ^ ix.is_sign_negative();
            return (f64::INFINITY, if neg { -0.0 } else { 0.0 });
        }
        if ix.is_finite() {
            // ccosh(+-inf + iy) = +inf*cos y + i*+-inf*sin y.
            let re = f64::copysign(f64::INFINITY, math::cos(ix));
            let im = f64::copysign(f64::INFINITY, math::sin(ix) * f64::copysign(1.0, rx));
            return (re, im);
        }
        // ccosh(+-inf + i*(inf|NaN)) = +inf + i*NaN.
        return (f64::INFINITY, f64::NAN);
    }
    // rx is NaN.
    (
        f64::NAN,
        if ix == 0.0 {
            f64::copysign(0.0, ix)
        } else {
            f64::NAN
        },
    )
}

// --- creal / cimag / conj / carg / cabs ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn creal(z: CDoubleComplex) -> f64 {
    z.re
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn crealf(z: CFloatComplex) -> f32 {
    z.re
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn creall(z: CLongDoubleComplex) -> f64 {
    z.re
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cimag(z: CDoubleComplex) -> f64 {
    z.im
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cimagf(z: CFloatComplex) -> f32 {
    z.im
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cimagl(z: CLongDoubleComplex) -> f64 {
    z.im
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn conj(z: CDoubleComplex) -> CDoubleComplex {
    CDoubleComplex {
        re: z.re,
        im: -z.im,
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn conjf(z: CFloatComplex) -> CFloatComplex {
    CFloatComplex {
        re: z.re,
        im: -z.im,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn conjl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    CLongDoubleComplex {
        re: z.re,
        im: -z.im,
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn carg(z: CDoubleComplex) -> f64 {
    frankenlibc_core::math::atan2(z.im, z.re)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cargf(z: CFloatComplex) -> f32 {
    frankenlibc_core::math::atan2f(z.im, z.re)
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cargl(z: CLongDoubleComplex) -> f64 {
    frankenlibc_core::math::atan2(z.im, z.re)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cabs(z: CDoubleComplex) -> f64 {
    frankenlibc_core::math::hypot(z.re, z.im)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cabsf(z: CFloatComplex) -> f32 {
    frankenlibc_core::math::hypotf(z.re, z.im)
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cabsl(z: CLongDoubleComplex) -> f64 {
    frankenlibc_core::math::hypot(z.re, z.im)
}

// --- cproj (projection onto Riemann sphere) ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cproj(z: CDoubleComplex) -> CDoubleComplex {
    if z.re.is_infinite() || z.im.is_infinite() {
        CDoubleComplex {
            re: f64::INFINITY,
            im: f64::copysign(0.0, z.im),
        }
    } else {
        z
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cprojf(z: CFloatComplex) -> CFloatComplex {
    if z.re.is_infinite() || z.im.is_infinite() {
        CFloatComplex {
            re: f32::INFINITY,
            im: f32::copysign(0.0, z.im),
        }
    } else {
        z
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cprojl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    if z.re.is_infinite() || z.im.is_infinite() {
        CLongDoubleComplex {
            re: f64::INFINITY,
            im: f64::copysign(0.0, z.im),
        }
    } else {
        z
    }
}

// --- cexp / clog / csqrt ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cexp(z: CDoubleComplex) -> CDoubleComplex {
    let (re, im) = c_exp(z.re, z.im);
    CDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cexpf(z: CFloatComplex) -> CFloatComplex {
    let (re, im) = c_exp(z.re as f64, z.im as f64);
    CFloatComplex {
        re: re as f32,
        im: im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cexpl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let (re, im) = c_exp(z.re, z.im);
    CLongDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clog(z: CDoubleComplex) -> CDoubleComplex {
    let (re, im) = c_log(z.re, z.im);
    CDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clogf(z: CFloatComplex) -> CFloatComplex {
    let (re, im) = c_log(z.re as f64, z.im as f64);
    CFloatComplex {
        re: re as f32,
        im: im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn clogl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let (re, im) = c_log(z.re, z.im);
    CLongDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csqrt(z: CDoubleComplex) -> CDoubleComplex {
    let (re, im) = c_sqrt(z.re, z.im);
    CDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csqrtf(z: CFloatComplex) -> CFloatComplex {
    let (re, im) = c_sqrt(z.re as f64, z.im as f64);
    CFloatComplex {
        re: re as f32,
        im: im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn csqrtl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let (re, im) = c_sqrt(z.re, z.im);
    CLongDoubleComplex { re, im }
}

// --- cpow ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cpow(base: CDoubleComplex, exp: CDoubleComplex) -> CDoubleComplex {
    // z^w = exp(w * log(z))
    let lz = c_log(base.re, base.im);
    let wl = c_mul((exp.re, exp.im), lz);
    let (re, im) = c_exp(wl.0, wl.1);
    CDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cpowf(base: CFloatComplex, exp: CFloatComplex) -> CFloatComplex {
    let lz = c_log(base.re as f64, base.im as f64);
    let wl = c_mul((exp.re as f64, exp.im as f64), lz);
    let (re, im) = c_exp(wl.0, wl.1);
    CFloatComplex {
        re: re as f32,
        im: im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cpowl(
    base: CLongDoubleComplex,
    exp: CLongDoubleComplex,
) -> CLongDoubleComplex {
    let lz = c_log(base.re, base.im);
    let wl = c_mul((exp.re, exp.im), lz);
    let (re, im) = c_exp(wl.0, wl.1);
    CLongDoubleComplex { re, im }
}

// --- Trigonometric: csin, ccos, ctan ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csin(z: CDoubleComplex) -> CDoubleComplex {
    // sin(z) = -i*sinh(iz); iz = (-im, re), sinh gives (p, q) and
    // -i*(p + qi) = (q, -p). Inherits c_sinh's Annex G special values and the
    // overflow scaling for large |Im z| (= large real arg of sinh).
    let (p, q) = c_sinh(-z.im, z.re);
    CDoubleComplex { re: q, im: -p }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csinf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        csin(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn csinl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { csin(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccos(z: CDoubleComplex) -> CDoubleComplex {
    // cos(z) = cosh(iz); iz = (-im, re). Inherits c_cosh's Annex G special
    // values and overflow scaling for large |Im z|.
    let (re, im) = c_cosh(-z.im, z.re);
    CDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccosf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        ccos(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ccosl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { ccos(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctan(z: CDoubleComplex) -> CDoubleComplex {
    // tan(z) = -i * tanh(iz); with iz = (-im, re), tanh gives (p, q) and
    // -i*(p + qi) = (q, -p). This inherits ctanh's overflow-stable formula and
    // Annex G special-value handling along the imaginary axis.
    let (p, q) = c_tanh(-z.im, z.re);
    CDoubleComplex { re: q, im: -p }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctanf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        ctan(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ctanl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { ctan(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

// --- Hyperbolic: csinh, ccosh, ctanh ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csinh(z: CDoubleComplex) -> CDoubleComplex {
    let (re, im) = c_sinh(z.re, z.im);
    CDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csinhf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        csinh(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn csinhl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { csinh(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccosh(z: CDoubleComplex) -> CDoubleComplex {
    let (re, im) = c_cosh(z.re, z.im);
    CDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccoshf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        ccosh(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ccoshl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { ccosh(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctanh(z: CDoubleComplex) -> CDoubleComplex {
    let (re, im) = c_tanh(z.re, z.im);
    CDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctanhf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        ctanh(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ctanhl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { ctanh(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

// --- Inverse trig: casin, cacos, catan ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casin(z: CDoubleComplex) -> CDoubleComplex {
    // asin(z) = -i*asinh(iz); iz = (-im, re), asinh gives (p, q) and
    // -i*(p + qi) = (q, -p). Inherits c_asinh's branch cuts and special values.
    let (p, q) = c_asinh(-z.im, z.re);
    CDoubleComplex { re: q, im: -p }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casinf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        casin(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn casinl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { casin(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacos(z: CDoubleComplex) -> CDoubleComplex {
    let (re, im) = c_acos(z.re, z.im);
    CDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacosf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        cacos(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cacosl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { cacos(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catan(z: CDoubleComplex) -> CDoubleComplex {
    // atan(z) = -i*atanh(iz); iz = (-im, re), atanh gives (p, q) and
    // -i*(p + qi) = (q, -p). Inherits c_atanh's branch cuts and special values.
    let (p, q) = c_atanh(-z.im, z.re);
    CDoubleComplex { re: q, im: -p }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catanf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        catan(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn catanl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { catan(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

// --- Inverse hyperbolic: casinh, cacosh, catanh ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casinh(z: CDoubleComplex) -> CDoubleComplex {
    let (re, im) = c_asinh(z.re, z.im);
    CDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casinhf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        casinh(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn casinhl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { casinh(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacosh(z: CDoubleComplex) -> CDoubleComplex {
    // acosh(z) = +-i*acos(z), with the sign chosen so Re(acosh) >= 0. With
    // acos(z) = (rc, ic): if Im(acos) is negative take i*acos = (-ic, rc), else
    // -i*acos = (ic, -rc); either way Re = |ic| >= 0. Use the sign bit (not
    // `ic <= 0`) so the +-0 imaginary axis routes to the correct branch.
    let c = unsafe { cacos(z) };
    if c.im.is_sign_negative() || c.im.is_nan() {
        CDoubleComplex {
            re: -c.im,
            im: c.re,
        }
    } else {
        CDoubleComplex {
            re: c.im,
            im: -c.re,
        }
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacoshf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        cacosh(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cacoshl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { cacosh(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catanh(z: CDoubleComplex) -> CDoubleComplex {
    let (re, im) = c_atanh(z.re, z.im);
    CDoubleComplex { re, im }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catanhf(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe {
        catanh(CDoubleComplex {
            re: z.re as f64,
            im: z.im as f64,
        })
    };
    CFloatComplex {
        re: r.re as f32,
        im: r.im as f32,
    }
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn catanhl(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { catanh(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}

// =========================================================================
// C23 IEEE 754-2019 fmaximum / fminimum family
// =========================================================================
//
// IEEE 754-2019 min/max operations with strict NaN and signed-zero semantics.
// Width aliases: f32/f=f32, f64/(none)/f32x=f64, l/f64x/f128=f64 (Rust lacks f80/f128).

// --- Core implementations (f64) ---

/// IEEE 754-2019: NaN if either NaN; -0 < +0.
#[inline]
fn fmaximum_impl(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    // -0 < +0
    if x == 0.0 && y == 0.0 {
        if x.is_sign_negative() && !y.is_sign_negative() {
            return y;
        }
        return x;
    }
    if x > y { x } else { y }
}

/// IEEE 754-2019: non-NaN wins; -0 < +0.
#[inline]
fn fmaximum_num_impl(x: f64, y: f64) -> f64 {
    if x.is_nan() && y.is_nan() {
        return f64::NAN;
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    if x == 0.0 && y == 0.0 {
        if x.is_sign_negative() && !y.is_sign_negative() {
            return y;
        }
        return x;
    }
    if x > y { x } else { y }
}

/// IEEE 754-2019: compare |x| vs |y|; NaN if either NaN.
#[inline]
fn fmaximum_mag_impl(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    let ax = x.abs();
    let ay = y.abs();
    if ax > ay {
        x
    } else if ay > ax {
        y
    } else {
        fmaximum_impl(x, y)
    }
}

/// IEEE 754-2019: compare |x| vs |y|; non-NaN wins.
#[inline]
fn fmaximum_mag_num_impl(x: f64, y: f64) -> f64 {
    if x.is_nan() && y.is_nan() {
        return f64::NAN;
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let ax = x.abs();
    let ay = y.abs();
    if ax > ay {
        x
    } else if ay > ax {
        y
    } else {
        fmaximum_num_impl(x, y)
    }
}

/// IEEE 754-2019: NaN if either NaN; -0 < +0.
#[inline]
fn fminimum_impl(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    if x == 0.0 && y == 0.0 {
        if !x.is_sign_negative() && y.is_sign_negative() {
            return y;
        }
        return x;
    }
    if x < y { x } else { y }
}

/// IEEE 754-2019: non-NaN wins; -0 < +0.
#[inline]
fn fminimum_num_impl(x: f64, y: f64) -> f64 {
    if x.is_nan() && y.is_nan() {
        return f64::NAN;
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    if x == 0.0 && y == 0.0 {
        if !x.is_sign_negative() && y.is_sign_negative() {
            return y;
        }
        return x;
    }
    if x < y { x } else { y }
}

/// IEEE 754-2019: compare |x| vs |y|; NaN if either NaN.
#[inline]
fn fminimum_mag_impl(x: f64, y: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    let ax = x.abs();
    let ay = y.abs();
    if ax < ay {
        x
    } else if ay < ax {
        y
    } else {
        fminimum_impl(x, y)
    }
}

/// IEEE 754-2019: compare |x| vs |y|; non-NaN wins.
#[inline]
fn fminimum_mag_num_impl(x: f64, y: f64) -> f64 {
    if x.is_nan() && y.is_nan() {
        return f64::NAN;
    }
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let ax = x.abs();
    let ay = y.abs();
    if ax < ay {
        x
    } else if ay < ax {
        y
    } else {
        fminimum_num_impl(x, y)
    }
}

// --- f32 core implementations ---

#[inline]
fn fmaximum_implf(x: f32, y: f32) -> f32 {
    fmaximum_impl(x as f64, y as f64) as f32
}
#[inline]
fn fmaximum_num_implf(x: f32, y: f32) -> f32 {
    fmaximum_num_impl(x as f64, y as f64) as f32
}
#[inline]
fn fmaximum_mag_implf(x: f32, y: f32) -> f32 {
    fmaximum_mag_impl(x as f64, y as f64) as f32
}
#[inline]
fn fmaximum_mag_num_implf(x: f32, y: f32) -> f32 {
    fmaximum_mag_num_impl(x as f64, y as f64) as f32
}
#[inline]
fn fminimum_implf(x: f32, y: f32) -> f32 {
    fminimum_impl(x as f64, y as f64) as f32
}
#[inline]
fn fminimum_num_implf(x: f32, y: f32) -> f32 {
    fminimum_num_impl(x as f64, y as f64) as f32
}
#[inline]
fn fminimum_mag_implf(x: f32, y: f32) -> f32 {
    fminimum_mag_impl(x as f64, y as f64) as f32
}
#[inline]
fn fminimum_mag_num_implf(x: f32, y: f32) -> f32 {
    fminimum_mag_num_impl(x as f64, y as f64) as f32
}

// --- fmaximum exports ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum(x: f64, y: f64) -> f64 {
    if let Some(r) = min_max_nan_f64(x, y, MinMaxNan::Propagate) {
        return r;
    }
    fmaximum_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximumf(x: f32, y: f32) -> f32 {
    if let Some(r) = min_max_nan_f32(x, y, MinMaxNan::Propagate) {
        return r;
    }
    fmaximum_implf(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaximuml(x: f64, y: f64) -> f64 {
    fmaximum_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximumf32(x: f32, y: f32) -> f32 {
    fmaximum_implf(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximumf32x(x: f64, y: f64) -> f64 {
    fmaximum_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximumf64(x: f64, y: f64) -> f64 {
    fmaximum_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaximumf64x(x: f64, y: f64) -> f64 {
    fmaximum_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximumf128(x: f128, y: f128) -> f128 {
    // C23 fmaximum = IEEE-754-2019 maximum: NaN-propagating, +0 > -0.
    x.maximum(y)
}

// --- fmaximum_num exports ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_num(x: f64, y: f64) -> f64 {
    if let Some(r) = min_max_nan_f64(x, y, MinMaxNan::NumberAlways) {
        return r;
    }
    fmaximum_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_numf(x: f32, y: f32) -> f32 {
    if let Some(r) = min_max_nan_f32(x, y, MinMaxNan::NumberAlways) {
        return r;
    }
    fmaximum_num_implf(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaximum_numl(x: f64, y: f64) -> f64 {
    fmaximum_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_numf32(x: f32, y: f32) -> f32 {
    fmaximum_num_implf(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_numf32x(x: f64, y: f64) -> f64 {
    fmaximum_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_numf64(x: f64, y: f64) -> f64 {
    fmaximum_num_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaximum_numf64x(x: f64, y: f64) -> f64 {
    fmaximum_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_numf128(x: f128, y: f128) -> f128 {
    // C23 fmaximum_num: like fmaximum but a NaN operand is ignored.
    if x.is_nan() {
        y
    } else if y.is_nan() {
        x
    } else {
        x.maximum(y)
    }
}

// --- fmaximum_mag exports ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_mag(x: f64, y: f64) -> f64 {
    fmaximum_mag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_magf(x: f32, y: f32) -> f32 {
    fmaximum_mag_implf(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaximum_magl(x: f64, y: f64) -> f64 {
    fmaximum_mag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_magf32(x: f32, y: f32) -> f32 {
    fmaximum_mag_implf(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_magf32x(x: f64, y: f64) -> f64 {
    fmaximum_mag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_magf64(x: f64, y: f64) -> f64 {
    fmaximum_mag_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaximum_magf64x(x: f64, y: f64) -> f64 {
    fmaximum_mag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_magf128(x: f128, y: f128) -> f128 {
    // Greater magnitude; NaN propagates; equal magnitude defers to fmaximum.
    if x.is_nan() || y.is_nan() {
        return x.maximum(y);
    }
    let (ax, ay) = (x.abs(), y.abs());
    if ax > ay {
        x
    } else if ay > ax {
        y
    } else {
        x.maximum(y)
    }
}

// --- fmaximum_mag_num exports ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_mag_num(x: f64, y: f64) -> f64 {
    fmaximum_mag_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_mag_numf(x: f32, y: f32) -> f32 {
    fmaximum_mag_num_implf(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaximum_mag_numl(x: f64, y: f64) -> f64 {
    fmaximum_mag_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_mag_numf32(x: f32, y: f32) -> f32 {
    fmaximum_mag_num_implf(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_mag_numf32x(x: f64, y: f64) -> f64 {
    fmaximum_mag_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_mag_numf64(x: f64, y: f64) -> f64 {
    fmaximum_mag_num_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaximum_mag_numf64x(x: f64, y: f64) -> f64 {
    fmaximum_mag_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaximum_mag_numf128(x: f128, y: f128) -> f128 {
    // Greater magnitude, NaN ignored; equal magnitude defers to fmaximum_num.
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let (ax, ay) = (x.abs(), y.abs());
    if ax > ay {
        x
    } else if ay > ax {
        y
    } else {
        x.maximum(y)
    }
}

// --- fminimum exports ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum(x: f64, y: f64) -> f64 {
    if let Some(r) = min_max_nan_f64(x, y, MinMaxNan::Propagate) {
        return r;
    }
    fminimum_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimumf(x: f32, y: f32) -> f32 {
    if let Some(r) = min_max_nan_f32(x, y, MinMaxNan::Propagate) {
        return r;
    }
    fminimum_implf(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminimuml(x: f64, y: f64) -> f64 {
    fminimum_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimumf32(x: f32, y: f32) -> f32 {
    fminimum_implf(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimumf32x(x: f64, y: f64) -> f64 {
    fminimum_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimumf64(x: f64, y: f64) -> f64 {
    fminimum_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminimumf64x(x: f64, y: f64) -> f64 {
    fminimum_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimumf128(x: f128, y: f128) -> f128 {
    // C23 fminimum = IEEE-754-2019 minimum: NaN-propagating, -0 < +0.
    x.minimum(y)
}

// --- fminimum_num exports ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_num(x: f64, y: f64) -> f64 {
    if let Some(r) = min_max_nan_f64(x, y, MinMaxNan::NumberAlways) {
        return r;
    }
    fminimum_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_numf(x: f32, y: f32) -> f32 {
    if let Some(r) = min_max_nan_f32(x, y, MinMaxNan::NumberAlways) {
        return r;
    }
    fminimum_num_implf(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminimum_numl(x: f64, y: f64) -> f64 {
    fminimum_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_numf32(x: f32, y: f32) -> f32 {
    fminimum_num_implf(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_numf32x(x: f64, y: f64) -> f64 {
    fminimum_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_numf64(x: f64, y: f64) -> f64 {
    fminimum_num_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminimum_numf64x(x: f64, y: f64) -> f64 {
    fminimum_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_numf128(x: f128, y: f128) -> f128 {
    // C23 fminimum_num: like fminimum but a NaN operand is ignored.
    if x.is_nan() {
        y
    } else if y.is_nan() {
        x
    } else {
        x.minimum(y)
    }
}

// --- fminimum_mag exports ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_mag(x: f64, y: f64) -> f64 {
    fminimum_mag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_magf(x: f32, y: f32) -> f32 {
    fminimum_mag_implf(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminimum_magl(x: f64, y: f64) -> f64 {
    fminimum_mag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_magf32(x: f32, y: f32) -> f32 {
    fminimum_mag_implf(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_magf32x(x: f64, y: f64) -> f64 {
    fminimum_mag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_magf64(x: f64, y: f64) -> f64 {
    fminimum_mag_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminimum_magf64x(x: f64, y: f64) -> f64 {
    fminimum_mag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_magf128(x: f128, y: f128) -> f128 {
    // Lesser magnitude; NaN propagates; equal magnitude defers to fminimum.
    if x.is_nan() || y.is_nan() {
        return x.minimum(y);
    }
    let (ax, ay) = (x.abs(), y.abs());
    if ax < ay {
        x
    } else if ay < ax {
        y
    } else {
        x.minimum(y)
    }
}

// --- fminimum_mag_num exports ---

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_mag_num(x: f64, y: f64) -> f64 {
    fminimum_mag_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_mag_numf(x: f32, y: f32) -> f32 {
    fminimum_mag_num_implf(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminimum_mag_numl(x: f64, y: f64) -> f64 {
    fminimum_mag_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_mag_numf32(x: f32, y: f32) -> f32 {
    fminimum_mag_num_implf(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_mag_numf32x(x: f64, y: f64) -> f64 {
    fminimum_mag_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_mag_numf64(x: f64, y: f64) -> f64 {
    fminimum_mag_num_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminimum_mag_numf64x(x: f64, y: f64) -> f64 {
    fminimum_mag_num_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminimum_mag_numf128(x: f128, y: f128) -> f128 {
    // Lesser magnitude, NaN ignored; equal magnitude defers to fminimum_num.
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    let (ax, ay) = (x.abs(), y.abs());
    if ax < ay {
        x
    } else if ay < ax {
        y
    } else {
        x.minimum(y)
    }
}

// =========================================================================
// C23 new math functions
// =========================================================================

// --- C23 Pi-trig functions ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acospi(x: f64) -> f64 {
    let r = unsafe { acos(x) };
    // Unlike acos's, glibc's acospi domain-error NaN (|x| > 1, +-inf) is the
    // x86 default NaN, sign set.
    if r.is_nan() && !x.is_nan() {
        return f64::from_bits(0xfff8_0000_0000_0000);
    }
    r / std::f64::consts::PI
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acospif(x: f32) -> f32 {
    // glibc's acospif computes in double precision and rounds once:
    // round_to_f32(acos((double)x) / pi). Doing the f32 division directly
    // (acosf(x) / pi_f32) loses 1-2 ULP vs glibc; routing through the f64
    // acospi is byte-exact (verified 0 ULP over a 20k-point sweep).
    unsafe { acospi(x as f64) as f32 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn acospil(x: f64) -> f64 {
    unsafe { acospi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acospif32(x: f32) -> f32 {
    unsafe { acospif(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acospif32x(x: f64) -> f64 {
    unsafe { acospi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acospif64(x: f64) -> f64 {
    unsafe { acospi(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn acospif64x(x: f64) -> f64 {
    unsafe { acospi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acospif128(x: f128) -> f128 {
    // glibc s_acospi_template: acos(x)/pi, EDOM if |x|>1, clamp to [.,1].
    const PI: f128 = 3.141592653589793238462643383279502884f128;
    if x.abs() > 1.0 {
        set_domain_errno();
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
    }
    let ret = acos_f128(x) / PI;
    if ret > 1.0 { 1.0 } else { ret }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinpi(x: f64) -> f64 {
    let r = unsafe { asin(x) };
    // Unlike asin's, glibc's asinpi domain-error NaN (|x| > 1, +-inf) is the
    // x86 default NaN, sign set.
    if r.is_nan() && !x.is_nan() {
        return f64::from_bits(0xfff8_0000_0000_0000);
    }
    r / std::f64::consts::PI
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinpif(x: f32) -> f32 {
    // Compute in double + round once, matching glibc (byte-exact); the direct
    // f32 form asinf(x)/pi_f32 loses up to 2 ULP.
    unsafe { asinpi(x as f64) as f32 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn asinpil(x: f64) -> f64 {
    unsafe { asinpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinpif32(x: f32) -> f32 {
    unsafe { asinpif(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinpif32x(x: f64) -> f64 {
    unsafe { asinpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinpif64(x: f64) -> f64 {
    unsafe { asinpi(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn asinpif64x(x: f64) -> f64 {
    unsafe { asinpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinpif128(x: f128) -> f128 {
    // glibc s_asinpi_template: EDOM if |x|>1, else asin(x)/pi, clamp to ±0.5.
    const PI: f128 = 3.141592653589793238462643383279502884f128;
    if x.is_nan() {
        return (x - x) / (x - x); // propagate input NaN
    }
    if x.abs() > 1.0 {
        set_domain_errno();
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
    }
    let ret = asin_f128(x) / PI;
    if x != 0.0 && ret == 0.0 {
        set_range_errno();
    }
    if ret.abs() > 0.5 {
        (0.5f128).copysign(ret)
    } else {
        ret
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanpi(x: f64) -> f64 {
    let r = unsafe { atan(x) };
    r / std::f64::consts::PI
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanpif(x: f32) -> f32 {
    // Compute in double + round once, matching glibc (byte-exact); the direct
    // f32 form atanf(x)/pi_f32 loses up to 2 ULP.
    unsafe { atanpi(x as f64) as f32 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn atanpil(x: f64) -> f64 {
    unsafe { atanpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanpif32(x: f32) -> f32 {
    unsafe { atanpif(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanpif32x(x: f64) -> f64 {
    unsafe { atanpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanpif64(x: f64) -> f64 {
    unsafe { atanpi(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn atanpif64x(x: f64) -> f64 {
    unsafe { atanpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanpif128(x: f128) -> f128 {
    // glibc s_atanpi_template: atan(x)/pi, ERANGE on nonzero→0 underflow, ±0.5 clamp.
    const PI: f128 = 3.141592653589793238462643383279502884f128;
    let ret = atan_f128(x) / PI;
    if x != 0.0 && ret == 0.0 {
        set_range_errno();
    }
    if ret.abs() > 0.5 {
        (0.5f128).copysign(ret)
    } else {
        ret
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2pi(x: f64, y: f64) -> f64 {
    let r = unsafe { atan2(x, y) };
    r / std::f64::consts::PI
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2pif(x: f32, y: f32) -> f32 {
    // Compute in double + round once, matching glibc (byte-exact); the direct
    // f32 form atan2f(x,y)/pi_f32 loses up to 2 ULP.
    unsafe { atan2pi(x as f64, y as f64) as f32 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn atan2pil(x: f64, y: f64) -> f64 {
    unsafe { atan2pi(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2pif32(x: f32, y: f32) -> f32 {
    unsafe { atan2pif(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2pif32x(x: f64, y: f64) -> f64 {
    unsafe { atan2pi(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2pif64(x: f64, y: f64) -> f64 {
    unsafe { atan2pi(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn atan2pif64x(x: f64, y: f64) -> f64 {
    unsafe { atan2pi(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2pif128(y: f128, x: f128) -> f128 {
    // glibc s_atan2pi_template: atan2(y,x)/pi, ERANGE underflow, ±1 clamp.
    const PI: f128 = 3.141592653589793238462643383279502884f128;
    let ret = atan2_f128(y, x) / PI;
    if ret == 0.0 && y != 0.0 && x.is_finite() {
        set_range_errno();
    }
    if ret.abs() > 1.0 {
        (1.0f128).copysign(ret)
    } else {
        ret
    }
}
/// Re-raise FE_INVALID on the cold pi-function domain path (x = ±inf).
#[inline]
fn pi_fn_raise_invalid_f64() {
    let _ = core::hint::black_box(core::hint::black_box(0.0_f64) / core::hint::black_box(0.0_f64));
}
#[inline]
fn pi_fn_raise_invalid_f32() {
    let _ = core::hint::black_box(core::hint::black_box(0.0_f32) / core::hint::black_box(0.0_f32));
}

// C23 pi-scaled trig: sinpi(x)=sin(pi*x), cospi(x)=cos(pi*x), tanpi(x)=tan(pi*x),
// computed via the exact identity f(n+r) with n=round(x), r=x-n in [-0.5,0.5]
// (exact by Sterbenz for |x|<2^53). This yields EXACT results at integer and
// half-integer arguments (sinpi(1)=+0, cospi(0.5)=+0, tanpi(0.5)=+inf) and
// stays correct for huge arguments where the naive sin(x*PI) loses all
// precision. |x|>=2^53 is always an even integer: sinpi=±0, cospi=1, tanpi=±0.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cospi(x: f64) -> f64 {
    // glibc 2.43 returns every NaN with the sign bit SET (quieted; FE_INVALID
    // for a signaling one) and +-inf the default NaN, FE_INVALID.
    if x.is_nan() {
        return f64::from_bits(std::hint::black_box(x).to_bits() | (1 << 63)) + 0.0;
    }
    if x.is_infinite() {
        set_domain_errno();
        pi_fn_raise_invalid_f64();
        return f64::from_bits(0xfff8_0000_0000_0000);
    }
    if x.abs() >= 9007199254740992.0 {
        return 1.0; // even integer → cos(pi*even)=+1
    }
    let n = frankenlibc_membrane::util::round_f64(x);
    let r = x - n;
    let n_odd = (n as i64) & 1 != 0;
    if r == 0.0 {
        return if n_odd { -1.0 } else { 1.0 };
    }
    if r == 0.5 || r == -0.5 {
        return 0.0; // cos at odd multiple of pi/2 is +0
    }
    let c = frankenlibc_core::math::cos(r * std::f64::consts::PI);
    if n_odd { -c } else { c }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cospif(x: f32) -> f32 {
    // glibc computes cospif in double precision and rounds once. Doing the
    // arg-reduction in f32 loses enormous ULP near cospi's zeros (x = k+0.5),
    // where cosf amplifies the f32 `r*pi` rounding error (up to ~28000 ULP).
    // Routing through the f64 cospi is byte-exact vs glibc (0 ULP over a
    // 400k-point sweep), and the f64 path handles inf/large-x identically. A
    // NaN is only quieted: glibc's cospif does not set its sign as cospi does.
    if x.is_nan() {
        return quiet_nan_f32(x);
    }
    unsafe { cospi(x as f64) as f32 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cospil(x: f64) -> f64 {
    unsafe { cospi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cospif32(x: f32) -> f32 {
    unsafe { cospif(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cospif32x(x: f64) -> f64 {
    unsafe { cospi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cospif64(x: f64) -> f64 {
    unsafe { cospi(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cospif64x(x: f64) -> f64 {
    unsafe { cospi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cospif128(x: f128) -> f128 {
    // glibc s_cospi_template, on the byte-exact sinl/cosl.
    const PI: f128 = 3.141592653589793238462643383279502884f128;
    const EPS: f128 = f128::from_bits(16271u128 << 112); // 2^-112
    if x.abs() < EPS {
        return 1.0;
    }
    if x.is_infinite() {
        set_domain_errno();
    }
    let xr = (x - 2.0 * finite_roundf128(0.5 * x)).abs();
    if xr <= 0.25 {
        cosl_f128(PI * xr)
    } else if xr == 0.5 {
        0.0
    } else if xr <= 0.75 {
        sinl_f128(PI * (0.5 - xr))
    } else {
        -cosl_f128(PI * (1.0 - xr))
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinpi(x: f64) -> f64 {
    // glibc: a NaN quieted; +-inf the x86 default NaN (sign set), FE_INVALID.
    if x.is_nan() {
        return quiet_nan_f64(x);
    }
    if x.is_infinite() {
        set_domain_errno();
        pi_fn_raise_invalid_f64();
        return f64::from_bits(0xfff8_0000_0000_0000);
    }
    if x.abs() >= 9007199254740992.0 {
        // even integer → sin(pi*even)=±0 with sign of x
        return if x.is_sign_negative() { -0.0 } else { 0.0 };
    }
    let n = frankenlibc_membrane::util::round_f64(x);
    let r = x - n;
    let n_odd = (n as i64) & 1 != 0;
    if r == 0.0 {
        return if x.is_sign_negative() { -0.0 } else { 0.0 };
    }
    if r == 0.5 || r == -0.5 {
        let m = if r > 0.0 { 1.0 } else { -1.0 };
        return if n_odd { -m } else { m };
    }
    let s = frankenlibc_core::math::sin(r * std::f64::consts::PI);
    if n_odd { -s } else { s }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinpif(x: f32) -> f32 {
    // Compute in double + round once, matching glibc (byte-exact, 0 ULP); the
    // direct f32 arg-reduction is up to ~1 ULP off. The f64 sinpi handles
    // NaN/inf (FE_INVALID)/large-x and signed-zero identically.
    unsafe { sinpi(x as f64) as f32 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn sinpil(x: f64) -> f64 {
    unsafe { sinpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinpif32(x: f32) -> f32 {
    unsafe { sinpif(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinpif32x(x: f64) -> f64 {
    unsafe { sinpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinpif64(x: f64) -> f64 {
    unsafe { sinpi(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn sinpif64x(x: f64) -> f64 {
    unsafe { sinpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinpif128(x: f128) -> f128 {
    // glibc s_sinpi_template, on the byte-exact sinl/cosl.
    const PI: f128 = 3.141592653589793238462643383279502884f128;
    const EPS: f128 = f128::from_bits(16271u128 << 112);
    if x.abs() < EPS {
        return PI * x;
    }
    if x.is_infinite() {
        set_domain_errno();
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111)); // x86 neg qNaN
    }
    let y = x - 2.0 * finite_roundf128(0.5 * x);
    let absy = y.abs();
    if absy == 0.0 || absy == 1.0 {
        (0.0f128).copysign(x)
    } else if absy <= 0.25 {
        sinl_f128(PI * y)
    } else if absy <= 0.75 {
        cosl_f128(PI * (0.5 - absy)).copysign(y)
    } else {
        sinl_f128(PI * (1.0 - absy)).copysign(y)
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanpi(x: f64) -> f64 {
    // glibc: a NaN quieted; +-inf the x86 default NaN (sign set), FE_INVALID.
    if x.is_nan() {
        return quiet_nan_f64(x);
    }
    if x.is_infinite() {
        set_domain_errno();
        pi_fn_raise_invalid_f64();
        return f64::from_bits(0xfff8_0000_0000_0000);
    }
    // tanpi = sinpi/cospi: the (-1)^n factors cancel, the half-integer pole
    // becomes ±1/±0 (auto-raising FE_DIVBYZERO → ±inf + ERANGE), and the
    // integer zero becomes ±0/±1 with the correct sign.
    let s = unsafe { sinpi(x) };
    let c = unsafe { cospi(x) };
    let out = s / c;
    if out.is_infinite() {
        set_range_errno();
    }
    out
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanpif(x: f32) -> f32 {
    // Compute in double + round once, matching glibc (byte-exact, 0 ULP); the
    // direct f32 path loses huge ULP near tanpi's poles. The f64 tanpi raises
    // FE_DIVBYZERO + ERANGE at the poles and FE_INVALID + EDOM on inf.
    let out = unsafe { tanpi(x as f64) as f32 };
    if x.is_finite() && out.is_infinite() {
        set_range_errno();
    }
    out
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn tanpil(x: f64) -> f64 {
    unsafe { tanpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanpif32(x: f32) -> f32 {
    unsafe { tanpif(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanpif32x(x: f64) -> f64 {
    unsafe { tanpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanpif64(x: f64) -> f64 {
    unsafe { tanpi(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn tanpif64x(x: f64) -> f64 {
    unsafe { tanpi(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanpif128(x: f128) -> f128 {
    // glibc s_tanpi_template, on the byte-exact tanl.
    const PI: f128 = 3.141592653589793238462643383279502884f128;
    const EPS: f128 = f128::from_bits(16271u128 << 112);
    if x.abs() < EPS {
        return PI * x;
    }
    if x.is_infinite() {
        set_domain_errno();
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111)); // x86 neg qNaN
    }
    let mut y = x - 2.0 * finite_roundf128(0.5 * x);
    let mut absy = y.abs();
    if absy == 0.0 {
        return (0.0f128).copysign(x);
    } else if absy == 1.0 {
        return (0.0f128).copysign(-x);
    } else if absy == 0.5 {
        set_range_errno();
        return 1.0 / (0.0f128).copysign(y);
    } else if absy > 0.5 {
        y -= (1.0f128).copysign(y);
        absy = y.abs();
    }
    if absy <= 0.25 {
        tanl_f128(PI * y)
    } else {
        (1.0 / tanl_f128(PI * (0.5 - absy))).copysign(y)
    }
}

// --- roundeven ---

// Round to nearest integer, ties to EVEN, implemented purely in the integer
// (bit) domain. Unlike a float-arithmetic formulation (x.round() + tie fixup +
// `as i64` casts), this raises NO floating-point exceptions: glibc's roundeven
// is the IEEE roundToIntegralTiesToEven operation, which never signals
// FE_INEXACT (even on non-integers) nor FE_INVALID (on infinities). The earlier
// implementation produced bit-exact results but spuriously raised FE_INEXACT on
// every non-integer and FE_INVALID on ±inf (the float->int cast), diverging from
// glibc's exception-free contract.
fn roundeven_impl(x: f64) -> f64 {
    let bits = x.to_bits();
    let sign = bits & 0x8000_0000_0000_0000;
    let e = ((bits >> 52) & 0x7ff) as i32;
    // |x| >= 2^52 and inf: already integral, returned unchanged; a NaN is
    // quieted (FE_INVALID for a signaling one), as glibc.
    if e >= 1023 + 52 {
        if x.is_nan() {
            return std::hint::black_box(x) + 0.0;
        }
        return x;
    }
    // |x| < 1: result is ±0 (|x| <= 0.5, ties-to-even rounds 0.5 to 0) or ±1.
    if e < 1023 {
        let mag = f64::from_bits(bits & 0x7fff_ffff_ffff_ffff);
        let r = if mag > 0.5 { 1.0_f64 } else { 0.0_f64 };
        return f64::from_bits(r.to_bits() | sign);
    }
    // 1 <= |x| < 2^52: split mantissa into integer/fractional bits.
    let frac_bits = 1075 - e; // 1..=52 fractional mantissa bits
    let half = 1u64 << (frac_bits - 1);
    let frac_mask = (1u64 << frac_bits) - 1;
    let int_part = bits & !frac_mask;
    let frac = bits & frac_mask;
    // Round up when above the halfway point, or exactly halfway with an odd
    // integer (ties to even). Integer add carries naturally into the exponent.
    let round_up = frac > half || (frac == half && (int_part & (1u64 << frac_bits)) != 0);
    let out = if round_up {
        int_part + (1u64 << frac_bits)
    } else {
        int_part
    };
    f64::from_bits(out)
}
fn roundevenf_impl(x: f32) -> f32 {
    let bits = x.to_bits();
    let sign = bits & 0x8000_0000;
    let e = ((bits >> 23) & 0xff) as i32;
    // |x| >= 2^23 and inf: already integral; a NaN is quieted (FE_INVALID
    // for a signaling one), as glibc.
    if e >= 127 + 23 {
        if x.is_nan() {
            return std::hint::black_box(x) + 0.0;
        }
        return x;
    }
    // |x| < 1: ±0 or ±1.
    if e < 127 {
        let mag = f32::from_bits(bits & 0x7fff_ffff);
        let r = if mag > 0.5 { 1.0_f32 } else { 0.0_f32 };
        return f32::from_bits(r.to_bits() | sign);
    }
    let frac_bits = 150 - e; // 1..=23 fractional mantissa bits
    let half = 1u32 << (frac_bits - 1);
    let frac_mask = (1u32 << frac_bits) - 1;
    let int_part = bits & !frac_mask;
    let frac = bits & frac_mask;
    let round_up = frac > half || (frac == half && (int_part & (1u32 << frac_bits)) != 0);
    let out = if round_up {
        int_part + (1u32 << frac_bits)
    } else {
        int_part
    };
    f32::from_bits(out)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn roundeven(x: f64) -> f64 {
    roundeven_impl(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn roundevenf(x: f32) -> f32 {
    roundevenf_impl(x)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn roundevenl(x: f64) -> f64 {
    unsafe { roundeven(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn roundevenf32(x: f32) -> f32 {
    unsafe { roundevenf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn roundevenf32x(x: f64) -> f64 {
    unsafe { roundeven(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn roundevenf64(x: f64) -> f64 {
    unsafe { roundeven(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn roundevenf64x(x: f64) -> f64 {
    unsafe { roundeven(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn roundevenf128(x: f128) -> f128 {
    finite_roundevenf128(x)
}

// --- nextdown / nextup ---

/// A NaN operand to `nextup`/`nextdown` is returned QUIETED, and a SIGNALING
/// NaN additionally raises FE_INVALID. Returns `None` when `x` is not a NaN.
///
/// Measured on the host, values and flags together:
///
/// ```text
///   nextup  (sNaN 0x7ff4000000000000) -> 0x7ffc000000000000  flags 0x1 (FE_INVALID)
///   nextdown(sNaN 0x7ff4000000000000) -> 0x7ffc000000000000  flags 0x1
///   nextupf (sNaN 0x7fa00000)         -> 0x7fe00000          flags 0x1
///   nextup  (qNaN 0x7ff8000000000000) -> unchanged           flags 0x0
/// ```
///
/// fl returned every NaN unchanged and raised nothing, except `nextdown_impl`
/// (f64) which quieted but still raised nothing — one of four paths half-right.
/// The gate compares values only, so the missing flag was an unchecked
/// divergence on top of the one it caught; the gate now asserts both.
///
/// FE_INVALID is raised arithmetically rather than through `fenv_abi`, which
/// `lib.rs` gates `#[cfg(not(test))]` — the same idiom core uses for its own
/// `fe_invalid_*` helpers. bd-4ojokx.
#[inline]
fn quiet_nan_operand_f64(x: f64) -> Option<f64> {
    const EXP: u64 = 0x7ff0_0000_0000_0000;
    const MANT: u64 = 0x000f_ffff_ffff_ffff;
    const QUIET: u64 = 0x0008_0000_0000_0000;
    let b = x.to_bits();
    if (b & EXP) != EXP || (b & MANT) == 0 {
        return None;
    }
    if b & QUIET == 0 {
        let _ =
            core::hint::black_box(core::hint::black_box(0.0_f64) / core::hint::black_box(0.0_f64));
    }
    Some(f64::from_bits(b | QUIET))
}

/// f32 counterpart of [`quiet_nan_operand_f64`]. bd-4ojokx.
#[inline]
fn quiet_nan_operand_f32(x: f32) -> Option<f32> {
    const EXP: u32 = 0x7f80_0000;
    const MANT: u32 = 0x007f_ffff;
    const QUIET: u32 = 0x0040_0000;
    let b = x.to_bits();
    if (b & EXP) != EXP || (b & MANT) == 0 {
        return None;
    }
    if b & QUIET == 0 {
        let _ =
            core::hint::black_box(core::hint::black_box(0.0_f32) / core::hint::black_box(0.0_f32));
    }
    Some(f32::from_bits(b | QUIET))
}

fn nextdown_impl(x: f64) -> f64 {
    if let Some(q) = quiet_nan_operand_f64(x) {
        return q;
    }
    if x == f64::NEG_INFINITY {
        return f64::NEG_INFINITY;
    }
    if x == 0.0 {
        return -f64::MIN_POSITIVE * f64::EPSILON;
    }
    let bits = x.to_bits();
    let next = if x > 0.0 { bits - 1 } else { bits + 1 };
    f64::from_bits(next)
}
fn nextdownf_impl(x: f32) -> f32 {
    if let Some(q) = quiet_nan_operand_f32(x) {
        return q;
    }
    if x == f32::NEG_INFINITY {
        return f32::NEG_INFINITY;
    }
    if x == 0.0f32 {
        return -f32::MIN_POSITIVE * f32::EPSILON;
    }
    let bits = x.to_bits();
    let next = if x > 0.0f32 { bits - 1 } else { bits + 1 };
    f32::from_bits(next)
}
fn nextup_impl(x: f64) -> f64 {
    if let Some(q) = quiet_nan_operand_f64(x) {
        return q;
    }
    if x == f64::INFINITY {
        return f64::INFINITY;
    }
    if x == 0.0 {
        return f64::MIN_POSITIVE * f64::EPSILON;
    }
    let bits = x.to_bits();
    let next = if x > 0.0 { bits + 1 } else { bits - 1 };
    f64::from_bits(next)
}
fn nextupf_impl(x: f32) -> f32 {
    if let Some(q) = quiet_nan_operand_f32(x) {
        return q;
    }
    if x == f32::INFINITY {
        return f32::INFINITY;
    }
    if x == 0.0f32 {
        return f32::MIN_POSITIVE * f32::EPSILON;
    }
    let bits = x.to_bits();
    let next = if x > 0.0f32 { bits + 1 } else { bits - 1 };
    f32::from_bits(next)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextdown(x: f64) -> f64 {
    nextdown_impl(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextdownf(x: f32) -> f32 {
    nextdownf_impl(x)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nextdownl(x: f64) -> f64 {
    unsafe { nextdown(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextdownf32(x: f32) -> f32 {
    unsafe { nextdownf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextdownf32x(x: f64) -> f64 {
    unsafe { nextdown(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextdownf64(x: f64) -> f64 {
    unsafe { nextdown(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nextdownf64x(x: f64) -> f64 {
    unsafe { nextdown(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextdownf128(x: f128) -> f128 {
    x.next_down()
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextup(x: f64) -> f64 {
    nextup_impl(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextupf(x: f32) -> f32 {
    nextupf_impl(x)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nextupl(x: f64) -> f64 {
    unsafe { nextup(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextupf32(x: f32) -> f32 {
    unsafe { nextupf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextupf32x(x: f64) -> f64 {
    unsafe { nextup(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextupf64(x: f64) -> f64 {
    unsafe { nextup(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nextupf64x(x: f64) -> f64 {
    unsafe { nextup(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextupf128(x: f128) -> f128 {
    x.next_up()
}

// --- rsqrt (1/sqrt) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rsqrt(x: f64) -> f64 {
    let s = unsafe { sqrt(x) };
    1.0 / s
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rsqrtf(x: f32) -> f32 {
    let s = unsafe { sqrtf(x) };
    1.0f32 / s
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn rsqrtl(x: f64) -> f64 {
    unsafe { rsqrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rsqrtf32(x: f32) -> f32 {
    unsafe { rsqrtf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rsqrtf32x(x: f64) -> f64 {
    unsafe { rsqrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rsqrtf64(x: f64) -> f64 {
    unsafe { rsqrt(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn rsqrtf64x(x: f64) -> f64 {
    unsafe { rsqrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rsqrtf128(x: f128) -> f128 {
    // glibc s_rsqrt: errno on islessequal(x,0) (false for NaN), then 1/sqrt(x).
    if x <= 0.0 {
        if x < 0.0 {
            set_domain_errno();
            // sqrtl(negative) is the canonical NEGATIVE qNaN on glibc; 1/that
            // propagates the same NaN. (Rust's f128 sqrt yields a +qNaN, so we
            // produce glibc's bit pattern explicitly.)
            return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
        }
        set_range_errno();
    }
    1.0 / finite_sqrtf128(x)
}

// --- llogb (long ilogb) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llogb(x: f64) -> c_long {
    // `llogb` shares `ilogb`'s exponent result for finite normal/subnormal
    // inputs, but its special-case sentinels are the `long` variants, not the
    // `int` ones: glibc returns FP_LLOGB0 (LONG_MIN) for 0, FP_LLOGBNAN
    // (LONG_MIN) for NaN, and LONG_MAX for infinity — whereas a plain
    // `ilogb(x) as c_long` would widen INT_MIN/INT_MAX and report the wrong
    // sentinel. ilogb already raised FE_INVALID for these inputs.
    map_ilogb_to_llogb(unsafe { ilogb(x) })
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llogbf(x: f32) -> c_long {
    map_ilogb_to_llogb(unsafe { ilogbf(x) })
}

/// Widen an `ilogb` result to the `llogb` return type, translating the
/// `int`-width special sentinels (FP_ILOGB0/FP_ILOGBNAN = INT_MIN, infinity =
/// INT_MAX) to their `long`-width counterparts. Finite exponents (|e| <= 16383
/// even for long double) are far from the i32 extremes, so only the sentinels
/// are remapped.
#[inline]
fn map_ilogb_to_llogb(r: c_int) -> c_long {
    match r {
        c_int::MIN => c_long::MIN, // FP_ILOGB0 / FP_ILOGBNAN -> FP_LLOGB0 / FP_LLOGBNAN
        c_int::MAX => c_long::MAX, // infinity
        other => other as c_long,
    }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn llogbl(x: f64) -> c_long {
    unsafe { llogb(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llogbf32(x: f32) -> c_long {
    unsafe { llogbf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llogbf32x(x: f64) -> c_long {
    unsafe { llogb(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llogbf64(x: f64) -> c_long {
    unsafe { llogb(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn llogbf64x(x: f64) -> c_long {
    unsafe { llogb(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llogbf128(x: f128) -> c_long {
    let bits = x.to_bits();
    let exp_field = (bits >> 112) & 0x7fff;
    let mant = bits & ((1u128 << 112) - 1);
    if exp_field == 0x7fff {
        unsafe { set_abi_errno(libc::EDOM) };
        return if mant == 0 { c_long::MAX } else { c_long::MIN }; // inf, nan (FP_LLOGBNAN)
    }
    if exp_field == 0 && mant == 0 {
        unsafe { set_abi_errno(libc::EDOM) };
        return c_long::MIN; // FP_LLOGB0
    }
    f128_unbiased_exp(bits) as c_long
}

// --- logp1, log2p1, log10p1 (C23 aliases) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logp1(x: f64) -> f64 {
    unsafe { log1p(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logp1f(x: f32) -> f32 {
    unsafe { log1pf(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn logp1l(x: f64) -> f64 {
    unsafe { logp1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logp1f32(x: f32) -> f32 {
    unsafe { logp1f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logp1f32x(x: f64) -> f64 {
    unsafe { logp1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logp1f64(x: f64) -> f64 {
    unsafe { logp1(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn logp1f64x(x: f64) -> f64 {
    unsafe { logp1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logp1f128(x: f128) -> f128 {
    // C23 logp1 is an exact alias of log1p.
    let r = log1pl_f128(x);
    if x == -1.0 {
        set_range_errno();
    } else if x < -1.0 {
        set_domain_errno();
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2p1(x: f64) -> f64 {
    let r = unsafe { log1p(x) };
    r / std::f64::consts::LN_2
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2p1f(x: f32) -> f32 {
    // glibc computes in double + rounds once; the f32 path (log1pf(x)/LN_2_f32)
    // is ~2 ULP off. Routing through f64 log2p1 is byte-exact (0 ULP).
    // Restored: 517d0a233 reverted this to the f32 form (bd-6x4jt0).
    unsafe { log2p1(x as f64) as f32 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn log2p1l(x: f64) -> f64 {
    unsafe { log2p1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2p1f32(x: f32) -> f32 {
    unsafe { log2p1f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2p1f32x(x: f64) -> f64 {
    unsafe { log2p1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2p1f64(x: f64) -> f64 {
    unsafe { log2p1(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn log2p1f64x(x: f64) -> f64 {
    unsafe { log2p1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2p1f128(x: f128) -> f128 {
    // glibc s_log2p1_template: log2(e)·log1p(x), linear near 0.
    const LOG2E: f128 = 1.442695040888963407359924681001892137f128;
    if x <= -1.0 {
        if x == -1.0 {
            set_range_errno();
        } else {
            set_domain_errno();
        }
    }
    if x.abs() < f128::from_bits(16269u128 << 112) {
        return LOG2E * x; // |x| < EPSILON/4 = 2^-114
    }
    LOG2E * log1pl_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10p1(x: f64) -> f64 {
    let r = unsafe { log1p(x) };
    r / std::f64::consts::LN_10
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10p1f(x: f32) -> f32 {
    // Compute in double + round once, matching glibc (byte-exact); the f32 path
    // (log1pf(x)/LN_10_f32) is ~2 ULP off.
    // Restored: 517d0a233 reverted this to the f32 form (bd-6x4jt0).
    unsafe { log10p1(x as f64) as f32 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn log10p1l(x: f64) -> f64 {
    unsafe { log10p1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10p1f32(x: f32) -> f32 {
    unsafe { log10p1f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10p1f32x(x: f64) -> f64 {
    unsafe { log10p1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10p1f64(x: f64) -> f64 {
    unsafe { log10p1(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn log10p1f64x(x: f64) -> f64 {
    unsafe { log10p1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10p1f128(x: f128) -> f128 {
    // glibc s_log10p1_template: log10(e)·log1p(x), linear near 0.
    const LOG10E: f128 = 0.434294481903251827651128918916605082f128;
    if x <= -1.0 {
        if x == -1.0 {
            set_range_errno();
        } else {
            set_domain_errno();
        }
    }
    if x.abs() < f128::from_bits(16269u128 << 112) {
        let ret = LOG10E * x; // |x| < EPSILON/4
        if x != 0.0 && ret == 0.0 {
            set_range_errno();
        }
        return ret;
    }
    LOG10E * log1pl_f128(x)
}

// --- exp2m1, exp10m1 (C23) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2m1(x: f64) -> f64 {
    // C23 2^x - 1. The naive expm1(x*LN_2) amplifies the LN_2 round-off in the
    // argument reduction by the exponential, diverging from glibc by hundreds of
    // ULP for large |x| (e.g. 703 ULP at x~956). Away from 0, 2^x is far from 1 so
    // exp2(x) - 1 is benign and tracks glibc's correctly-rounded exp2 to 0 ULP;
    // only inside |x| < 1 (where 1 is within an ULP of the result) is expm1 needed
    // to avoid catastrophic cancellation. NaN/inf flow through exp2 unchanged.
    // Negative saturation: 2^x - 1 rounds to exactly -1.0 for x <= -54 (2^-54 <
    // half-ULP(1) = 2^-53); glibc returns -1.0. Skip the exp2 call (exp2m1(-inf)=-1).
    if x <= -54.0 {
        return -1.0;
    }
    if x.abs() < 1.0 {
        unsafe { expm1(x * std::f64::consts::LN_2) }
    } else {
        unsafe { exp2(x) - 1.0 }
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2m1f(x: f32) -> f32 {
    // Compute in double + round once, matching glibc (byte-exact); the f32
    // split path is ~2 ULP off. The f64 exp2m1 keeps the C23 overflow/underflow
    // and clamping semantics.
    unsafe { exp2m1(x as f64) as f32 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn exp2m1l(x: f64) -> f64 {
    unsafe { exp2m1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2m1f32(x: f32) -> f32 {
    unsafe { exp2m1f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2m1f32x(x: f64) -> f64 {
    unsafe { exp2m1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2m1f64(x: f64) -> f64 {
    unsafe { exp2m1(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn exp2m1f64x(x: f64) -> f64 {
    unsafe { exp2m1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2m1f128(x: f128) -> f128 {
    const LN2: f128 = 0.6931471805599453094172321214581765680755f128;
    if x.abs() < 1.0 {
        expm1l_f128(x * LN2)
    } else {
        (unsafe { exp2f128(x) }) - 1.0
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10m1(x: f64) -> f64 {
    // C23 10^x - 1. Same argument-reduction hazard as exp2m1 (naive form diverges
    // ~1080 ULP at x~301). exp10(x) - 1 matches glibc to 0 ULP for |x| >= 0.5;
    // inside that band expm1(x*LN_10) avoids the near-1 cancellation.
    // Negative saturation: 10^x - 1 rounds to exactly -1.0 for x <= -17 (10^-17 =
    // 1e-17 < half-ULP(1) = 1.11e-16); glibc returns -1.0. Skip the exp10 call.
    if x <= -17.0 {
        return -1.0;
    }
    if x.abs() < 0.5 {
        unsafe { expm1(x * std::f64::consts::LN_10) }
    } else {
        unsafe { exp10(x) - 1.0 }
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10m1f(x: f32) -> f32 {
    // Compute in double + round once, matching glibc (byte-exact); the f32
    // split path is ~3 ULP off.
    unsafe { exp10m1(x as f64) as f32 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn exp10m1l(x: f64) -> f64 {
    unsafe { exp10m1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10m1f32(x: f32) -> f32 {
    unsafe { exp10m1f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10m1f32x(x: f64) -> f64 {
    unsafe { exp10m1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10m1f64(x: f64) -> f64 {
    unsafe { exp10m1(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn exp10m1f64x(x: f64) -> f64 {
    unsafe { exp10m1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10m1f128(x: f128) -> f128 {
    // glibc s_exp10m1_template: small |x| via expm1(ln10·x), large via exp10.
    const M_LN10: f128 = 2.302585092994045684017991454684364208f128;
    if x >= -0.5 && x <= 0.5 {
        expm1l_f128(M_LN10 * x)
    } else if x > 39.0 {
        // M_MANT_DIG/3 + 2 = 113/3 + 2 = 39
        let ret = exp10l_f128(x);
        if !ret.is_finite() && x.is_finite() {
            set_range_errno();
        }
        ret
    } else if x < -39.0 {
        -1.0
    } else {
        exp10l_f128(x) - 1.0
    }
}

// --- compoundn ((1+x)^n) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn compoundn(x: f64, n: i64) -> f64 {
    // C23 7.12.7.1: compoundn(x, n) = (1+x)^n is defined only for x >= -1;
    // x < -1 is a domain error (NaN + FE_INVALID). For x >= -1, pow already
    // gives the exact contract: pow(anything,0)=1 (incl NaN/inf), pow(0,n<0)=
    // inf+DBZ, NaN propagation.
    if x < -1.0 {
        pi_fn_raise_invalid_f64();
        return f64::NAN;
    }
    frankenlibc_core::math::pow(1.0 + x, n as f64)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn compoundnf(x: f32, n: i64) -> f32 {
    if x < -1.0 {
        pi_fn_raise_invalid_f32();
        return f32::NAN;
    }
    frankenlibc_core::math::powf(1.0f32 + x, n as f32)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn compoundnl(x: f64, n: i64) -> f64 {
    unsafe { compoundn(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn compoundnf32(x: f32, n: i64) -> f32 {
    unsafe { compoundnf(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn compoundnf32x(x: f64, n: i64) -> f64 {
    unsafe { compoundn(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn compoundnf64(x: f64, n: i64) -> f64 {
    unsafe { compoundn(x, n) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn compoundnf64x(x: f64, n: i64) -> f64 {
    unsafe { compoundn(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn compoundnf128(x: f128, n: i64) -> f128 {
    compoundn_f128(x, n)
}

// --- pown (x^n integer) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pown(x: f64, n: i64) -> f64 {
    frankenlibc_core::math::pow(x, n as f64)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pownf(x: f32, n: i64) -> f32 {
    frankenlibc_core::math::powf(x, n as f32)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn pownl(x: f64, n: i64) -> f64 {
    unsafe { pown(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pownf32(x: f32, n: i64) -> f32 {
    unsafe { pownf(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pownf32x(x: f64, n: i64) -> f64 {
    unsafe { pown(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pownf64(x: f64, n: i64) -> f64 {
    unsafe { pown(x, n) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn pownf64x(x: f64, n: i64) -> f64 {
    unsafe { pown(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn pownf128(x: f128, n: i64) -> f128 {
    // glibc s_pown: for MANT_DIG(113) >= 63, pown(x,n) = pow(x, (f128)n) exactly.
    let ret = powl_f128(x, n as f128);
    if !ret.is_finite() {
        if x.is_finite() {
            set_range_errno();
        }
    } else if ret == 0.0 && x.is_finite() && x != 0.0 {
        set_range_errno();
    }
    ret
}

// --- powr (x^y for positive x) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn powr(x: f64, y: f64) -> f64 {
    // C23 7.12.7.2: powr(x, y) = exp(y*log(x)), defined for x >= 0. Unlike pow,
    // powr propagates NaN in BOTH args (powr(NaN,0)=NaN, not 1) and the
    // indeterminate forms 0^0, inf^0, 1^±inf are domain errors (NaN+INVALID).
    if x.is_nan() || y.is_nan() {
        return f64::NAN;
    }
    if x < 0.0 {
        pi_fn_raise_invalid_f64();
        return f64::NAN;
    }
    if (x == 0.0 && y == 0.0) || (x.is_infinite() && y == 0.0) || (x == 1.0 && y.is_infinite()) {
        pi_fn_raise_invalid_f64();
        return f64::NAN;
    }
    frankenlibc_core::math::pow(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn powrf(x: f32, y: f32) -> f32 {
    if x.is_nan() || y.is_nan() {
        return f32::NAN;
    }
    if x < 0.0f32 {
        pi_fn_raise_invalid_f32();
        return f32::NAN;
    }
    if (x == 0.0 && y == 0.0) || (x.is_infinite() && y == 0.0) || (x == 1.0 && y.is_infinite()) {
        pi_fn_raise_invalid_f32();
        return f32::NAN;
    }
    frankenlibc_core::math::powf(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn powrl(x: f64, y: f64) -> f64 {
    unsafe { powr(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn powrf32(x: f32, y: f32) -> f32 {
    unsafe { powrf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn powrf32x(x: f64, y: f64) -> f64 {
    unsafe { powr(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn powrf64(x: f64, y: f64) -> f64 {
    unsafe { powr(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn powrf64x(x: f64, y: f64) -> f64 {
    unsafe { powr(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn powrf128(x: f128, y: f128) -> f128 {
    // glibc s_powr: powr(x,y) = |x|^y (x>0 required), exp(y·log x) semantics.
    if x < 0.0
        || (x == 0.0 && y == 0.0)
        || (x == 1.0 && y.is_infinite())
        || (x.is_infinite() && y == 0.0)
    {
        set_domain_errno();
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111)); // neg qNaN
    }
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    let x = x.abs();
    let ret = powl_f128(x, y);
    if !ret.is_finite() {
        if x.is_finite() && y.is_finite() {
            set_range_errno();
        }
    } else if ret == 0.0 && x.is_finite() && x != 0.0 && y.is_finite() {
        set_range_errno();
    }
    ret
}

// --- rootn (nth root) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rootn(x: f64, n: i64) -> f64 {
    // C23 7.12.7.4: rootn(x, n) = x^(1/n). Naive pow(x, 1/n) is wrong for
    // negative x with ODD n (the real n-th root exists, e.g. rootn(-8,3)=-2,
    // but pow(-8, 0.333…)=NaN). Handle the sign explicitly.
    if n == 0 {
        pi_fn_raise_invalid_f64(); // rootn(x,0) is a domain error
        return f64::NAN;
    }
    if x.is_nan() {
        return x;
    }
    if x < 0.0 {
        if n & 1 == 0 {
            pi_fn_raise_invalid_f64(); // even root of a negative is undefined
            return f64::NAN;
        }
        return -frankenlibc_core::math::pow(-x, 1.0 / n as f64);
    }
    let r = frankenlibc_core::math::pow(x, 1.0 / n as f64);
    // pow(-0.0, +/-frac) loses the sign for an odd root; restore it.
    if x == 0.0 && (n & 1 != 0) {
        r.copysign(x)
    } else {
        r
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rootnf(x: f32, n: i64) -> f32 {
    if n == 0 {
        pi_fn_raise_invalid_f32();
        return f32::NAN;
    }
    if x.is_nan() {
        return x;
    }
    if x < 0.0 {
        if n & 1 == 0 {
            pi_fn_raise_invalid_f32();
            return f32::NAN;
        }
        return -frankenlibc_core::math::powf(-x, 1.0f32 / n as f32);
    }
    let r = frankenlibc_core::math::powf(x, 1.0f32 / n as f32);
    if x == 0.0 && (n & 1 != 0) {
        r.copysign(x)
    } else {
        r
    }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn rootnl(x: f64, n: i64) -> f64 {
    unsafe { rootn(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rootnf32(x: f32, n: i64) -> f32 {
    unsafe { rootnf(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rootnf32x(x: f64, n: i64) -> f64 {
    unsafe { rootn(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rootnf64(x: f64, n: i64) -> f64 {
    unsafe { rootn(x, n) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn rootnf64x(x: f64, n: i64) -> f64 {
    unsafe { rootn(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rootnf128(x: f128, y: i64) -> f128 {
    // glibc s_rootn: x^(1/y) for integer y, sign-preserving, via powl with an
    // extended-precision 1/y split. NaN qNaN = x86 negative pattern.
    const NEG_QNAN: u128 = (0xffff_u128 << 112) | (1u128 << 111);
    if y == 0 {
        set_domain_errno(); // domain error even for NaN x
        return f128::from_bits(NEG_QNAN);
    }
    if x.is_nan() {
        return x + x;
    }
    if x < 0.0 && (y & 1) == 0 {
        set_domain_errno();
        return f128::from_bits(NEG_QNAN);
    }
    if x.is_infinite() {
        return if y > 0 { x } else { 1.0 / x }; // X<0 ⇒ Y odd
    }
    if x == 0.0 {
        if y > 0 {
            return if (y & 1) == 0 { 0.0 } else { x };
        } else {
            set_range_errno();
            return 1.0 / (if (y & 1) == 0 { 0.0 } else { x });
        }
    }
    if y == 1 {
        return x;
    }
    if y == -1 {
        let ret = 1.0 / x;
        if ret.is_infinite() {
            set_range_errno();
        }
        return ret;
    }
    let ax = x.abs();
    let yf = y as f128;
    if y >= 4 * 16384 || y <= -4 * 16384 {
        return powl_f128(ax, 1.0 / yf).copysign(x);
    }
    let qhi = 1.0 / yf;
    let qlo = (-qhi).mul_add(yf, 1.0) / yf; // fma(-qhi, y, 1) / y
    (powl_f128(ax, qhi) * powl_f128(ax, qlo)).copysign(x)
}

// --- fmaxmag / fminmag (C23) ---

// glibc fmaxmag/fminmag: the non-NaN argument wins when one is NaN, and on an
// equal-magnitude tie the result is the larger/smaller VALUE — `if x > y`, NOT
// fmax. fmax(+0,-0) yields +0, but glibc fmaxmag(+0,-0) is -0 (`+0 > -0` is
// false, so it returns y). Using fmax/fmin here was a signed-zero parity bug.
fn fmaxmag_impl(x: f64, y: f64) -> f64 {
    let ax = x.abs();
    let ay = y.abs();
    if ax > ay || ay.is_nan() {
        x
    } else if ay > ax || ax.is_nan() {
        y
    } else if x > y {
        x
    } else {
        y
    }
}
fn fmaxmagf_impl(x: f32, y: f32) -> f32 {
    let ax = x.abs();
    let ay = y.abs();
    if ax > ay || ay.is_nan() {
        x
    } else if ay > ax || ax.is_nan() {
        y
    } else if x > y {
        x
    } else {
        y
    }
}
fn fminmag_impl(x: f64, y: f64) -> f64 {
    let ax = x.abs();
    let ay = y.abs();
    if ax < ay || ay.is_nan() {
        x
    } else if ay < ax || ax.is_nan() {
        y
    } else if x < y {
        x
    } else {
        y
    }
}
fn fminmagf_impl(x: f32, y: f32) -> f32 {
    let ax = x.abs();
    let ay = y.abs();
    if ax < ay || ay.is_nan() {
        x
    } else if ay < ax || ax.is_nan() {
        y
    } else if x < y {
        x
    } else {
        y
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaxmag(x: f64, y: f64) -> f64 {
    if let Some(r) = min_max_nan_f64(x, y, MinMaxNan::Number) {
        return r;
    }
    fmaxmag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaxmagf(x: f32, y: f32) -> f32 {
    if let Some(r) = min_max_nan_f32(x, y, MinMaxNan::Number) {
        return r;
    }
    fmaxmagf_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaxmagl(x: f64, y: f64) -> f64 {
    unsafe { fmaxmag(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaxmagf32(x: f32, y: f32) -> f32 {
    unsafe { fmaxmagf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaxmagf32x(x: f64, y: f64) -> f64 {
    unsafe { fmaxmag(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaxmagf64(x: f64, y: f64) -> f64 {
    unsafe { fmaxmag(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaxmagf64x(x: f64, y: f64) -> f64 {
    unsafe { fmaxmag(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaxmagf128(x: f128, y: f128) -> f128 {
    // Greater magnitude; equal magnitude or a NaN operand defers to fmax.
    if x.is_nan() {
        return if y.is_nan() { x } else { y };
    }
    if y.is_nan() {
        return x;
    }
    let (ax, ay) = (x.abs(), y.abs());
    if ax > ay {
        x
    } else if ay > ax {
        y
    } else if x > y {
        x
    } else {
        y
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminmag(x: f64, y: f64) -> f64 {
    if let Some(r) = min_max_nan_f64(x, y, MinMaxNan::Number) {
        return r;
    }
    fminmag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminmagf(x: f32, y: f32) -> f32 {
    if let Some(r) = min_max_nan_f32(x, y, MinMaxNan::Number) {
        return r;
    }
    fminmagf_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminmagl(x: f64, y: f64) -> f64 {
    unsafe { fminmag(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminmagf32(x: f32, y: f32) -> f32 {
    unsafe { fminmagf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminmagf32x(x: f64, y: f64) -> f64 {
    unsafe { fminmag(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminmagf64(x: f64, y: f64) -> f64 {
    unsafe { fminmag(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminmagf64x(x: f64, y: f64) -> f64 {
    unsafe { fminmag(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminmagf128(x: f128, y: f128) -> f128 {
    // Lesser magnitude; equal magnitude or a NaN operand defers to fmin.
    if x.is_nan() {
        return if y.is_nan() { x } else { y };
    }
    if y.is_nan() {
        return x;
    }
    let (ax, ay) = (x.abs(), y.abs());
    if ax < ay {
        x
    } else if ay < ax {
        y
    } else if x < y {
        x
    } else {
        y
    }
}

// --- totalorder / totalordermag (IEEE 754-2019) ---

fn totalorder_impl(x: *const f64, y: *const f64) -> c_int {
    let a = unsafe { *x };
    let b = unsafe { *y };
    let ai = a.to_bits() as i64;
    let bi = b.to_bits() as i64;
    // Convert sign-magnitude to monotonic ordering:
    // negative floats: flip magnitude bits (preserves sign, reverses magnitude order)
    // positive floats: leave as-is (already monotonically ordered)
    let a_tc = if ai < 0 { ai ^ i64::MAX } else { ai };
    let b_tc = if bi < 0 { bi ^ i64::MAX } else { bi };
    if a_tc <= b_tc { 1 } else { 0 }
}
fn totalorderf_impl(x: *const f32, y: *const f32) -> c_int {
    let a = unsafe { *x };
    let b = unsafe { *y };
    let ai = a.to_bits() as i32;
    let bi = b.to_bits() as i32;
    let a_tc = if ai < 0 { ai ^ i32::MAX } else { ai };
    let b_tc = if bi < 0 { bi ^ i32::MAX } else { bi };
    if a_tc <= b_tc { 1 } else { 0 }
}
fn totalorderf128_impl(x: *const f128, y: *const f128) -> c_int {
    const SIGN_MASK: u128 = 1u128 << 127;

    // SAFETY: C totalorderf128 has glibc's pointer contract: both arguments
    // must point to valid binary128 objects for the duration of the call.
    let a = unsafe { *x }.to_bits();
    // SAFETY: same pointer contract as above for the second operand.
    let b = unsafe { *y }.to_bits();
    let a_key = if (a & SIGN_MASK) != 0 {
        !a
    } else {
        a | SIGN_MASK
    };
    let b_key = if (b & SIGN_MASK) != 0 {
        !b
    } else {
        b | SIGN_MASK
    };
    if a_key <= b_key { 1 } else { 0 }
}
fn totalordermag_impl(x: *const f64, y: *const f64) -> c_int {
    let a = unsafe { (*x).abs() };
    let b = unsafe { (*y).abs() };
    totalorder_impl(&a as *const f64, &b as *const f64)
}
fn totalordermagf_impl(x: *const f32, y: *const f32) -> c_int {
    let a = unsafe { (*x).abs() };
    let b = unsafe { (*y).abs() };
    totalorderf_impl(&a as *const f32, &b as *const f32)
}
fn totalordermagf128_impl(x: *const f128, y: *const f128) -> c_int {
    const SIGN_MASK: u128 = 1u128 << 127;

    // SAFETY: C totalordermagf128 has glibc's pointer contract: both arguments
    // must point to valid binary128 objects for the duration of the call.
    let a = f128::from_bits(unsafe { *x }.to_bits() & !SIGN_MASK);
    // SAFETY: same pointer contract as above for the second operand.
    let b = f128::from_bits(unsafe { *y }.to_bits() & !SIGN_MASK);
    totalorderf128_impl(&a as *const f128, &b as *const f128)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalorder(x: *const f64, y: *const f64) -> c_int {
    totalorder_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalorderf(x: *const f32, y: *const f32) -> c_int {
    totalorderf_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn totalorderl(x: *const f64, y: *const f64) -> c_int {
    totalorder_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalorderf32(x: *const f32, y: *const f32) -> c_int {
    totalorderf_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalorderf32x(x: *const f64, y: *const f64) -> c_int {
    totalorder_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalorderf64(x: *const f64, y: *const f64) -> c_int {
    totalorder_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn totalorderf64x(x: *const f64, y: *const f64) -> c_int {
    totalorder_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalorderf128(x: *const f128, y: *const f128) -> c_int {
    totalorderf128_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalordermag(x: *const f64, y: *const f64) -> c_int {
    totalordermag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalordermagf(x: *const f32, y: *const f32) -> c_int {
    totalordermagf_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn totalordermagl(x: *const f64, y: *const f64) -> c_int {
    totalordermag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalordermagf32(x: *const f32, y: *const f32) -> c_int {
    totalordermagf_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalordermagf32x(x: *const f64, y: *const f64) -> c_int {
    totalordermag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalordermagf64(x: *const f64, y: *const f64) -> c_int {
    totalordermag_impl(x, y)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn totalordermagf64x(x: *const f64, y: *const f64) -> c_int {
    totalordermag_impl(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn totalordermagf128(x: *const f128, y: *const f128) -> c_int {
    totalordermagf128_impl(x, y)
}

// --- canonicalize (C23 IEEE 754) ---

fn canonicalize_impl(cx: *mut f64, x: *const f64) -> c_int {
    // Every IEEE binary64 value is canonical, so canonicalize always succeeds
    // (returns 0). The only transformation glibc applies is quieting a
    // signaling NaN (set the mantissa MSB) — preserving sign and payload.
    let mut bits = unsafe { *x }.to_bits();
    let is_nan = (bits & 0x7ff0_0000_0000_0000) == 0x7ff0_0000_0000_0000
        && (bits & 0x000f_ffff_ffff_ffff) != 0;
    if is_nan {
        bits |= 0x0008_0000_0000_0000; // quiet bit
    }
    if !cx.is_null() {
        unsafe {
            *cx = f64::from_bits(bits);
        }
    }
    0
}
fn canonicalizef_impl(cx: *mut f32, x: *const f32) -> c_int {
    let mut bits = unsafe { *x }.to_bits();
    let is_nan = (bits & 0x7f80_0000) == 0x7f80_0000 && (bits & 0x007f_ffff) != 0;
    if is_nan {
        bits |= 0x0040_0000; // quiet bit
    }
    if !cx.is_null() {
        unsafe {
            *cx = f32::from_bits(bits);
        }
    }
    0
}
fn canonicalizef128_impl(cx: *mut f128, x: *const f128) -> c_int {
    const EXP_MASK: u128 = 0x7fff_u128 << 112;
    const FRAC_MASK: u128 = (1u128 << 112) - 1;
    const QUIET_BIT: u128 = 1u128 << 111;

    // SAFETY: C canonicalizef128 requires `x` to point to a valid binary128
    // input object. A null `cx` is allowed and handled below.
    let mut bits = unsafe { *x }.to_bits();
    let is_nan = (bits & EXP_MASK) == EXP_MASK && (bits & FRAC_MASK) != 0;
    if is_nan {
        bits |= QUIET_BIT;
    }
    if !cx.is_null() {
        // SAFETY: `cx` was checked non-null above; the C API requires it to
        // point to writable binary128 storage when supplied.
        unsafe {
            *cx = f128::from_bits(bits);
        }
    }
    0
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn canonicalize(cx: *mut f64, x: *const f64) -> c_int {
    canonicalize_impl(cx, x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn canonicalizef(cx: *mut f32, x: *const f32) -> c_int {
    canonicalizef_impl(cx, x)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn canonicalizel(cx: *mut f64, x: *const f64) -> c_int {
    canonicalize_impl(cx, x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn canonicalizef32(cx: *mut f32, x: *const f32) -> c_int {
    canonicalizef_impl(cx, x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn canonicalizef32x(cx: *mut f64, x: *const f64) -> c_int {
    canonicalize_impl(cx, x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn canonicalizef64(cx: *mut f64, x: *const f64) -> c_int {
    canonicalize_impl(cx, x)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn canonicalizef64x(cx: *mut f64, x: *const f64) -> c_int {
    canonicalize_impl(cx, x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn canonicalizef128(cx: *mut f128, x: *const f128) -> c_int {
    canonicalizef128_impl(cx, x)
}

// --- getpayload / setpayload / setpayloadsig (C23) ---

fn getpayload_impl(x: *const f64) -> f64 {
    let val = unsafe { *x };
    if !val.is_nan() {
        return -1.0;
    }
    let bits = val.to_bits();
    (bits & 0x0007_FFFF_FFFF_FFFF) as f64
}
fn getpayloadf_impl(x: *const f32) -> f32 {
    let val = unsafe { *x };
    if !val.is_nan() {
        return -1.0f32;
    }
    let bits = val.to_bits();
    (bits & 0x003F_FFFF) as f32
}
/// C23 payload validity for `setpayload`/`setpayloadsig` (+f32).
///
/// `pl` is a valid payload iff it is a NON-NEGATIVE INTEGER strictly below
/// 2^51 (2^22 for f32) — and `-0.0` is REJECTED even though it compares equal
/// to zero. Ground truth from the host:
///
/// ```text
///   setpayload(0.0)      ret 0  res 0x7ff8000000000000
///   setpayload(1.0)      ret 0  res 0x7ff8000000000001
///   setpayload(42.0)     ret 0  res 0x7ff800000000002a
///   setpayload(2^51-1)   ret 0  res 0x7fffffffffffffff
///   setpayload(1.5)      ret 1  res 0x0000000000000000
///   setpayload(42.7)     ret 1  res 0x0000000000000000
///   setpayload(-1.0)     ret 1  res 0x0000000000000000
///   setpayload(-0.0)     ret 1  res 0x0000000000000000
///   setpayload(2^51)     ret 1  res 0x0000000000000000
///   setpayload(inf)      ret 1  res 0x0000000000000000
///   setpayload(nan)      ret 1  res 0x0000000000000000
/// ```
///
/// Two things fl got wrong, both from writing `payload as u64` and testing the
/// result: the cast TRUNCATES a non-integer (1.5 and 42.7 became payloads 1 and
/// 42 and returned success) and SATURATES a NaN to 0 (so a NaN payload was
/// accepted outright). And on failure fl returned without touching `*res`,
/// where every failing row above leaves +0.0. bd-fguecq.
///
/// Integrality is checked through core's `trunc`, not `f64::trunc`: the latter
/// lowers to the `trunc` symbol, which in the shipped `libc.so` is fl's own.
#[inline]
fn payload_value_f64(payload: f64) -> Option<u64> {
    if payload.to_bits() >> 63 != 0 || !payload.is_finite() {
        return None;
    }
    if frankenlibc_core::math::trunc(payload) != payload {
        return None;
    }
    let p = payload as u64;
    (p < (1u64 << 51)).then_some(p)
}

/// f32 counterpart of [`payload_value_f64`]; the payload field is 22 bits.
/// bd-fguecq.
#[inline]
fn payload_value_f32(payload: f32) -> Option<u32> {
    if payload.to_bits() >> 31 != 0 || !payload.is_finite() {
        return None;
    }
    if frankenlibc_core::math::truncf(payload) != payload {
        return None;
    }
    let p = payload as u32;
    (p < (1u32 << 22)).then_some(p)
}

fn setpayload_impl(res: *mut f64, payload: f64) -> c_int {
    match payload_value_f64(payload) {
        Some(p) => {
            unsafe { *res = f64::from_bits(0x7FF8_0000_0000_0000 | p) };
            0
        }
        None => {
            unsafe { *res = 0.0 };
            1
        }
    }
}
fn setpayloadf_impl(res: *mut f32, payload: f32) -> c_int {
    match payload_value_f32(payload) {
        Some(p) => {
            unsafe { *res = f32::from_bits(0x7FC0_0000 | p) };
            0
        }
        None => {
            unsafe { *res = 0.0 };
            1
        }
    }
}
fn setpayloadsig_impl(res: *mut f64, payload: f64) -> c_int {
    // A signaling NaN needs a NON-ZERO payload: with the quiet bit clear a zero
    // mantissa is an infinity, not a NaN.
    match payload_value_f64(payload).filter(|p| *p != 0) {
        Some(p) => {
            unsafe { *res = f64::from_bits(0x7FF0_0000_0000_0000 | p) };
            0
        }
        None => {
            unsafe { *res = 0.0 };
            1
        }
    }
}
fn setpayloadsigf_impl(res: *mut f32, payload: f32) -> c_int {
    match payload_value_f32(payload).filter(|p| *p != 0) {
        Some(p) => {
            unsafe { *res = f32::from_bits(0x7F80_0000 | p) };
            0
        }
        None => {
            unsafe { *res = 0.0 };
            1
        }
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getpayload(x: *const f64) -> f64 {
    getpayload_impl(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getpayloadf(x: *const f32) -> f32 {
    getpayloadf_impl(x)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn getpayloadl(x: *const f64) -> f64 {
    getpayload_impl(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getpayloadf32(x: *const f32) -> f32 {
    getpayloadf_impl(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getpayloadf32x(x: *const f64) -> f64 {
    getpayload_impl(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getpayloadf64(x: *const f64) -> f64 {
    getpayload_impl(x)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn getpayloadf64x(x: *const f64) -> f64 {
    getpayload_impl(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn getpayloadf128(x: *const f128) -> f128 {
    let bits = unsafe { (*x).to_bits() };
    let exp = (bits >> 112) & 0x7fff;
    let mant = bits & ((1u128 << 112) - 1);
    if exp == 0x7fff && mant != 0 {
        // NaN: payload is the significand bits below the quiet bit (bit 111).
        (mant & ((1u128 << 111) - 1)) as f128
    } else {
        -1.0
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayload(res: *mut f64, pl: f64) -> c_int {
    setpayload_impl(res, pl)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadf(res: *mut f32, pl: f32) -> c_int {
    setpayloadf_impl(res, pl)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn setpayloadl(res: *mut f64, pl: f64) -> c_int {
    setpayload_impl(res, pl)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadf32(res: *mut f32, pl: f32) -> c_int {
    setpayloadf_impl(res, pl)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadf32x(res: *mut f64, pl: f64) -> c_int {
    setpayload_impl(res, pl)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadf64(res: *mut f64, pl: f64) -> c_int {
    setpayload_impl(res, pl)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn setpayloadf64x(res: *mut f64, pl: f64) -> c_int {
    setpayload_impl(res, pl)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadf128(res: *mut f128, pl: f128) -> c_int {
    // Quiet NaN with payload pl (an integer in [0, 2^111)); else *res = +0, rc 1.
    let two111 = f128::from_bits((111u128 + 16383) << 112);
    if pl.is_finite() && pl >= 0.0 && pl == finite_truncf128(pl) && pl < two111 {
        let payload = pl as u128;
        unsafe { *res = f128::from_bits((0x7fff_u128 << 112) | (1u128 << 111) | payload) };
        0
    } else {
        unsafe { *res = 0.0 };
        1
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadsig(res: *mut f64, pl: f64) -> c_int {
    setpayloadsig_impl(res, pl)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadsigf(res: *mut f32, pl: f32) -> c_int {
    setpayloadsigf_impl(res, pl)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn setpayloadsigl(res: *mut f64, pl: f64) -> c_int {
    setpayloadsig_impl(res, pl)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadsigf32(res: *mut f32, pl: f32) -> c_int {
    setpayloadsigf_impl(res, pl)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadsigf32x(res: *mut f64, pl: f64) -> c_int {
    setpayloadsig_impl(res, pl)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadsigf64(res: *mut f64, pl: f64) -> c_int {
    setpayloadsig_impl(res, pl)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn setpayloadsigf64x(res: *mut f64, pl: f64) -> c_int {
    setpayloadsig_impl(res, pl)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn setpayloadsigf128(res: *mut f128, pl: f128) -> c_int {
    // Signaling NaN with payload pl (an integer in [1, 2^111) — must be nonzero
    // so the result is a NaN, not infinity); else *res = +0, rc 1.
    let two111 = f128::from_bits((111u128 + 16383) << 112);
    if pl.is_finite() && pl >= 1.0 && pl == finite_truncf128(pl) && pl < two111 {
        let payload = pl as u128;
        unsafe { *res = f128::from_bits((0x7fff_u128 << 112) | payload) };
        0
    } else {
        unsafe { *res = 0.0 };
        1
    }
}

// --- fromfp / ufromfp / fromfpx / ufromfpx (C23) ---

#[allow(dead_code)]
const FP_INT_UPWARD: c_int = 0;
#[allow(dead_code)]
const FP_INT_DOWNWARD: c_int = 1;
#[allow(dead_code)]
const FP_INT_TOWARDZERO: c_int = 2;
#[allow(dead_code)]
const FP_INT_TONEARESTFROMZERO: c_int = 3;
#[allow(dead_code)]
const FP_INT_TONEAREST: c_int = 4;

/// Raise FE_INEXACT via a safe force_eval (1/3 is inexact). Used by the
/// fromfpx/ufromfpx variants when the kept (in-range) result differs from x.
#[inline]
#[allow(dead_code)]
fn raise_inexact_f64() {
    let _ = core::hint::black_box(core::hint::black_box(1.0_f64) / core::hint::black_box(3.0_f64));
}

/// 2^n for n in 0..=64, exact and FE-flag-free (bit construction). `2f64.powi(n)`
/// with a runtime n lowers to a libm pow call that raises FE_INEXACT even though
/// 2^n is exact, which would pollute fromfp's flag contract.
#[inline]
fn pow2_exact(n: u32) -> f64 {
    f64::from_bits((1023u64 + n as u64) << 52)
}

/// Round in the requested FP_INT direction WITHOUT raising FP exceptions.
/// `fromfp` must raise only FE_INVALID (the *x variants add FE_INEXACT
/// explicitly), so the rounding itself must be flag-free and must not call
/// the exported `ceil`/`floor`/`trunc` symbols on baseline x86-64.
#[inline]
fn fromfp_round(x: f64, rnd: c_int) -> f64 {
    match rnd {
        FP_INT_UPWARD => frankenlibc_membrane::util::ceil_f64(x),
        FP_INT_DOWNWARD => frankenlibc_membrane::util::floor_f64(x),
        FP_INT_TOWARDZERO => frankenlibc_membrane::util::trunc_f64(x),
        FP_INT_TONEARESTFROMZERO => frankenlibc_membrane::util::round_f64(x),
        FP_INT_TONEAREST => roundeven_impl(x),
        _ => frankenlibc_membrane::util::trunc_f64(x),
    }
}

/// Shared core for fromfp/fromfpx. Matches glibc: round x in the requested
/// direction to a signed integer of `width` bits; NaN/±inf and out-of-range
/// results raise FE_INVALID, set EDOM, and return glibc's clamp (max for
/// NaN/+inf/overflow, min for -inf/underflow). With `inexact`, also raise
/// FE_INEXACT when the kept result differs from x (the fromfpx variant).
const FE_INVALID_BIT: c_int = 0x01;
#[cfg(target_arch = "aarch64")]
const FE_INEXACT_BIT: c_int = 0x10;
#[cfg(not(target_arch = "aarch64"))]
const FE_INEXACT_BIT: c_int = 0x20;

#[cfg(test)]
unsafe extern "C" {
    fn feraiseexcept(excepts: c_int) -> c_int;
    fn feclearexcept(excepts: c_int) -> c_int;
    fn fetestexcept(excepts: c_int) -> c_int;
}

#[cfg(not(test))]
#[inline]
unsafe fn feraiseexcept(excepts: c_int) -> c_int {
    unsafe { crate::fenv_abi::feraiseexcept(excepts) }
}

#[cfg(not(test))]
#[inline]
unsafe fn feclearexcept(excepts: c_int) -> c_int {
    unsafe { crate::fenv_abi::feclearexcept(excepts) }
}

#[cfg(not(test))]
#[inline]
unsafe fn fetestexcept(excepts: c_int) -> c_int {
    unsafe { crate::fenv_abi::fetestexcept(excepts) }
}

/// fmod/remainder/remquo/drem are EXACT operations: they raise FE_INVALID on a
/// domain error (y == 0 or x infinite) but must NEVER raise FE_INEXACT. fl's
/// kernel/membrane can leave a spurious FE_INEXACT on the NaN-producing domain
/// path (flags 0x21 where glibc gives 0x01), so the wrappers snapshot
/// FE_INEXACT on entry and clear it iff the caller had not already set it.
/// Pinned by conformance_diff_fmod_rem_flags.
///
/// Restored under bd-wq67e2: this pair and all eight of its call sites were
/// deleted by 517d0a233 (670 insertions, 6914 deletions), whose message
/// describes only what it added.
#[inline]
fn exact_op_inexact_guard() -> c_int {
    let raised = unsafe { fetestexcept(FE_INEXACT_BIT) };
    raised & FE_INEXACT_BIT
}

#[inline]
fn exact_op_clear_inexact(had_inexact: c_int) {
    if had_inexact == 0 {
        unsafe { feclearexcept(FE_INEXACT_BIT) };
    }
}

/// glibc's EDOM rule for the fmod/remainder/drem family: a genuine domain error
/// is x infinite OR y zero, with NEITHER operand NaN.
///
/// The older form, `y == 0.0 || (x.is_infinite() && y.is_finite())`, is wrong in
/// both directions. It MISSES `fmod(±inf, ±inf)` because it demands y finite,
/// and it WRONGLY fires for `fmod(NaN, 0)` — a NaN operand must leave errno
/// untouched, since the NaN result is propagation rather than a domain error.
///
/// This rule was shipped once and reverted by 517d0a233 along with the
/// FE_INEXACT guard above; restored under bd-xkpa5i. Pinned by
/// conformance_math_errno.
#[inline]
fn remainder_family_domain_error(x: f64, y: f64) -> bool {
    !x.is_nan() && !y.is_nan() && (x.is_infinite() || y == 0.0)
}

/// f128 counterpart of [`remainder_family_domain_error`].
///
/// Same predicate as the f64 and f32 forms: a domain error is an infinite `x`
/// or a zero `y`, with neither argument already NaN.
#[inline]
fn remainder_family_domain_error_f128(x: f128, y: f128) -> bool {
    !x.is_nan() && !y.is_nan() && (x.is_infinite() || y == 0.0)
}

/// Exact finite binary128 remainder without using the `fmodf128` compiler
/// builtin.
///
/// The release ABI exports a strong `fmodf128` symbol. Rust lowers binary128
/// `%` to the compiler-builtins weak symbol of that same name, so using `%`
/// from the export resolves straight back to the export and recurses until the
/// stack faults. Reduce normalized significands directly instead: every step
/// is an exact binary subtraction/shift and the final remainder is exactly
/// representable in binary128.
fn finite_fmodf128(x: f128, y: f128) -> f128 {
    const SIGN: u128 = 1u128 << 127;
    const HIDDEN: u128 = 1u128 << 112;
    const FRACTION: u128 = HIDDEN - 1;

    fn significand_and_exponent(bits: u128) -> (u128, i32) {
        let fraction = bits & (HIDDEN - 1);
        let exponent_field = ((bits >> 112) & 0x7fff) as i32;
        if exponent_field != 0 {
            (HIDDEN | fraction, exponent_field - 16383)
        } else {
            let mut significand = fraction;
            let mut exponent = -16382;
            while significand < HIDDEN {
                significand <<= 1;
                exponent -= 1;
            }
            (significand, exponent)
        }
    }

    let x_bits = x.to_bits();
    let x_sign = x_bits & SIGN;
    let x_abs = x_bits & !SIGN;
    let y_abs = y.to_bits() & !SIGN;
    if x_abs == 0 || y_abs == 0x7fff_u128 << 112 {
        return x;
    }

    let (mut remainder, mut x_exponent) = significand_and_exponent(x_abs);
    let (y_significand, y_exponent) = significand_and_exponent(y_abs);
    if x_exponent < y_exponent {
        return x;
    }

    while x_exponent > y_exponent {
        if remainder >= y_significand {
            remainder -= y_significand;
        }
        remainder <<= 1;
        x_exponent -= 1;
    }
    if remainder >= y_significand {
        remainder -= y_significand;
    }
    if remainder == 0 {
        return f128::from_bits(x_sign);
    }

    let mut exponent = y_exponent;
    while remainder < HIDDEN {
        remainder <<= 1;
        exponent -= 1;
    }
    let magnitude = if exponent >= -16382 {
        ((exponent + 16383) as u128) << 112 | (remainder & FRACTION)
    } else {
        let shift = (-16382 - exponent) as u32;
        remainder >> shift
    };
    f128::from_bits(x_sign | magnitude)
}

/// f32 counterpart of [`remainder_family_domain_error`].
#[inline]
fn remainder_family_domain_error_f32(x: f32, y: f32) -> bool {
    !x.is_nan() && !y.is_nan() && (x.is_infinite() || y == 0.0)
}

/// ERANGE for the nextafter/nexttoward family, whose result steps one
/// representable value and can leave the normal range in either direction.
///
/// `stepped` is the result widened to f64, `from` the starting value widened
/// the same way; `tiny` is the smallest positive NORMAL of the RESULT's type,
/// so an f32 result is judged against f32's threshold rather than f64's.
///
/// Two exemptions, both load-bearing and both exercised by the gate:
///   - `from == 0.0`: glibc early-returns before any errno handling, so growing
///     out of zero into the smallest subnormal is NOT an underflow.
///     `nextafter(0, 1)` must leave errno at 0.
///   - `stepped == from`: x == y returns y early, likewise with no errno.
///
/// A naive "result is subnormal -> ERANGE" rule violates the first of these.
#[inline]
fn nextafter_range_errno(from: f64, stepped: f64, tiny: f64) {
    if from == 0.0 || !from.is_finite() || stepped.is_nan() || stepped == from {
        return;
    }
    if stepped.is_infinite() || stepped.abs() < tiny {
        set_range_errno();
    }
}

/// errno for the second-kind Bessel functions y0/y1/yn and their f32 siblings.
///
/// x == 0 is a POLE, not a domain error: the result is -inf, which is a RANGE
/// error (ERANGE). Only x < 0 is outside the domain (EDOM). The previous guard
/// collapsed both into `x <= 0.0 -> EDOM`, so every y*(0) reported the wrong
/// errno. Pinned by conformance_math_errno (bd-rfy5fv).
///
/// f32 callers widen with `.into()`, which is exact and preserves the sign,
/// zero-ness and finiteness this classification depends on.
#[inline]
fn bessel_y_errno(x: f64) {
    if !x.is_finite() {
        return;
    }
    if x == 0.0 {
        set_range_errno();
    } else if x < 0.0 {
        set_domain_errno();
    }
}

/// Set the FP exception state for the fromfp family to EXACTLY the caller's
/// pre-existing flags plus `want` (FE_INVALID/FE_INEXACT). The decision logic
/// itself performs FP arithmetic (rounding, 2^w construction) that can raise
/// spurious flags; computing the intended flags as pure booleans and then
/// stamping them here makes the contract exact regardless.
#[inline]
fn fromfp_set_flags(entry: c_int, want: c_int) {
    unsafe {
        feclearexcept(FE_INVALID_BIT | FE_INEXACT_BIT);
        let f = (entry & (FE_INVALID_BIT | FE_INEXACT_BIT)) | want;
        if f != 0 {
            feraiseexcept(f);
        }
    }
}

fn fromfp_core(x: f64, rnd: c_int, width: u32, inexact: bool) -> i64 {
    let entry = unsafe { fetestexcept(FE_INVALID_BIT | FE_INEXACT_BIT) };
    let w = width.min(64);
    if w == 0 {
        fromfp_set_flags(entry, FE_INVALID_BIT);
        set_domain_errno();
        return 0;
    }
    // Signed `width`-bit target range [min, max] = [-2^(w-1), 2^(w-1)-1], held
    // as exact integers (no float rounding of the bound — that was the old bug:
    // the f64 model clamped a width-64 overflow to 2^63 with a spurious
    // FE_INEXACT, where glibc returns exactly 2^63-1 with FE_INVALID only).
    let max: i64 = if w == 64 {
        i64::MAX
    } else {
        (1i64 << (w - 1)) - 1
    };
    let min: i64 = if w == 64 {
        i64::MIN
    } else {
        -(1i64 << (w - 1))
    };
    // 2^(w-1) as an exact f64 — the first out-of-range high value, used only to
    // classify the (integer-valued) rounded result, never as the return value.
    let thresh_hi = pow2_exact(w - 1);

    if x.is_nan() {
        fromfp_set_flags(entry, FE_INVALID_BIT);
        set_domain_errno();
        return max;
    }
    if x.is_infinite() {
        fromfp_set_flags(entry, FE_INVALID_BIT);
        set_domain_errno();
        return if x > 0.0 { max } else { min };
    }
    let r = fromfp_round(x, rnd); // exact integer-valued f64, raises no flags
    if r >= thresh_hi {
        fromfp_set_flags(entry, FE_INVALID_BIT);
        set_domain_errno();
        return max;
    }
    if r < -thresh_hi {
        fromfp_set_flags(entry, FE_INVALID_BIT);
        set_domain_errno();
        return min;
    }
    // In range: r is an integer-valued f64 in [min, max] (|r| < 2^63), so the
    // cast is exact. fromfpx (inexact=true) reports FE_INEXACT when rounding
    // changed the value; fromfp (inexact=false) never does. The float->int cast
    // (cvttsd2si) can itself raise a spurious FE_INEXACT, so it must run BEFORE
    // the final flag stamp — fromfp_set_flags clears and re-raises the exact set.
    let inx = if inexact && r != x { FE_INEXACT_BIT } else { 0 };
    let result = r as i64;
    fromfp_set_flags(entry, inx);
    result
}

/// Shared core for ufromfp/ufromfpx. Unsigned range [0, 2^width-1]; negatives
/// that round into range are valid (e.g. ufromfp(-0.4, UPWARD) = 0). Returns the
/// rounded value as a `uintmax_t`, matching glibc.
fn ufromfp_core(x: f64, rnd: c_int, width: u32, inexact: bool) -> u64 {
    let entry = unsafe { fetestexcept(FE_INVALID_BIT | FE_INEXACT_BIT) };
    let w = width.min(64);
    if w == 0 {
        fromfp_set_flags(entry, FE_INVALID_BIT);
        set_domain_errno();
        return 0;
    }
    let max: u64 = if w == 64 { u64::MAX } else { (1u64 << w) - 1 };
    let thresh_hi = pow2_exact(w); // 2^w as exact f64 — first out-of-range value

    if x.is_nan() {
        fromfp_set_flags(entry, FE_INVALID_BIT);
        set_domain_errno();
        return max;
    }
    if x.is_infinite() {
        fromfp_set_flags(entry, FE_INVALID_BIT);
        set_domain_errno();
        return if x > 0.0 { max } else { 0 };
    }
    let r = fromfp_round(x, rnd);
    if r >= thresh_hi {
        fromfp_set_flags(entry, FE_INVALID_BIT);
        set_domain_errno();
        return max;
    }
    if r < 0.0 {
        fromfp_set_flags(entry, FE_INVALID_BIT);
        set_domain_errno();
        return 0;
    }
    // In range: r is an integer-valued f64 in [0, 2^64), cast is exact. The
    // cvttsd2usi cast can raise a spurious FE_INEXACT, so cast BEFORE stamping.
    let inx = if inexact && r != x { FE_INEXACT_BIT } else { 0 };
    let result = r as u64;
    fromfp_set_flags(entry, inx);
    result
}

fn fromfp_impl(x: f64, rnd: c_int, width: u32) -> i64 {
    fromfp_core(x, rnd, width, false)
}
fn fromfpx_impl(x: f64, rnd: c_int, width: u32) -> i64 {
    fromfp_core(x, rnd, width, true)
}
// f32 input widens to f64 losslessly, so the rounding/clamp is identical.
fn fromfpf_impl(x: f32, rnd: c_int, width: u32) -> i64 {
    fromfp_core(x as f64, rnd, width, false)
}
fn fromfpxf_impl(x: f32, rnd: c_int, width: u32) -> i64 {
    fromfp_core(x as f64, rnd, width, true)
}
fn ufromfp_impl(x: f64, rnd: c_int, width: u32) -> u64 {
    ufromfp_core(x, rnd, width, false)
}
fn ufromfpx_impl(x: f64, rnd: c_int, width: u32) -> u64 {
    ufromfp_core(x, rnd, width, true)
}
fn ufromfpf_impl(x: f32, rnd: c_int, width: u32) -> u64 {
    ufromfp_core(x as f64, rnd, width, false)
}
fn ufromfpxf_impl(x: f32, rnd: c_int, width: u32) -> u64 {
    ufromfp_core(x as f64, rnd, width, true)
}

// An assembler can only rename definitions in its own object. Keep these
// directives with the integer implementations, separate from the C23 module.
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
))]
use crate::math_abi::bind_integer_versions;
#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
))]
crate::math_abi::fromfp_scalars!(bind_integer_versions);

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfp(x: f64, rnd: c_int, width: u32) -> i64 {
    fromfp_impl(x, rnd, width)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfpf(x: f32, rnd: c_int, width: u32) -> i64 {
    fromfpf_impl(x, rnd, width)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fromfpl(x: f64, rnd: c_int, width: u32) -> i64 {
    unsafe { fromfp(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfpf32(x: f32, rnd: c_int, width: u32) -> i64 {
    unsafe { fromfpf(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfpf32x(x: f64, rnd: c_int, width: u32) -> i64 {
    unsafe { fromfp(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfpf64(x: f64, rnd: c_int, width: u32) -> i64 {
    unsafe { fromfp(x, rnd, width) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fromfpf64x(x: f64, rnd: c_int, width: u32) -> i64 {
    unsafe { fromfp(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfpf128(x: f128, rnd: c_int, width: u32) -> i64 {
    fromfp_signed_f128(x, rnd, width)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfp(x: f64, rnd: c_int, width: u32) -> u64 {
    ufromfp_impl(x, rnd, width)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfpf(x: f32, rnd: c_int, width: u32) -> u64 {
    ufromfpf_impl(x, rnd, width)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ufromfpl(x: f64, rnd: c_int, width: u32) -> u64 {
    unsafe { ufromfp(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfpf32(x: f32, rnd: c_int, width: u32) -> u64 {
    unsafe { ufromfpf(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfpf32x(x: f64, rnd: c_int, width: u32) -> u64 {
    unsafe { ufromfp(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfpf64(x: f64, rnd: c_int, width: u32) -> u64 {
    unsafe { ufromfp(x, rnd, width) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ufromfpf64x(x: f64, rnd: c_int, width: u32) -> u64 {
    unsafe { ufromfp(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfpf128(x: f128, rnd: c_int, width: u32) -> u64 {
    fromfp_unsigned_f128(x, rnd, width)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfpx(x: f64, rnd: c_int, width: u32) -> i64 {
    fromfpx_impl(x, rnd, width)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfpxf(x: f32, rnd: c_int, width: u32) -> i64 {
    fromfpxf_impl(x, rnd, width)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fromfpxl(x: f64, rnd: c_int, width: u32) -> i64 {
    unsafe { fromfpx(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfpxf32(x: f32, rnd: c_int, width: u32) -> i64 {
    unsafe { fromfpxf(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfpxf32x(x: f64, rnd: c_int, width: u32) -> i64 {
    unsafe { fromfpx(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfpxf64(x: f64, rnd: c_int, width: u32) -> i64 {
    unsafe { fromfpx(x, rnd, width) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fromfpxf64x(x: f64, rnd: c_int, width: u32) -> i64 {
    unsafe { fromfpx(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fromfpxf128(x: f128, rnd: c_int, width: u32) -> i64 {
    // Same value/errno as fromfp; the distinguishing FE_INEXACT flag is omitted.
    fromfp_signed_f128(x, rnd, width)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfpx(x: f64, rnd: c_int, width: u32) -> u64 {
    ufromfpx_impl(x, rnd, width)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfpxf(x: f32, rnd: c_int, width: u32) -> u64 {
    ufromfpxf_impl(x, rnd, width)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ufromfpxl(x: f64, rnd: c_int, width: u32) -> u64 {
    unsafe { ufromfpx(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfpxf32(x: f32, rnd: c_int, width: u32) -> u64 {
    unsafe { ufromfpxf(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfpxf32x(x: f64, rnd: c_int, width: u32) -> u64 {
    unsafe { ufromfpx(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfpxf64(x: f64, rnd: c_int, width: u32) -> u64 {
    unsafe { ufromfpx(x, rnd, width) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ufromfpxf64x(x: f64, rnd: c_int, width: u32) -> u64 {
    unsafe { ufromfpx(x, rnd, width) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ufromfpxf128(x: f128, rnd: c_int, width: u32) -> u64 {
    // Same value/errno as ufromfp; FE_INEXACT flag omitted.
    fromfp_unsigned_f128(x, rnd, width)
}

// --- clog10 (complex log base 10) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clog10(z: CDoubleComplex) -> CDoubleComplex {
    let r = unsafe { clog(z) };
    let ln10 = std::f64::consts::LN_10;
    CDoubleComplex {
        re: r.re / ln10,
        im: r.im / ln10,
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clog10f(z: CFloatComplex) -> CFloatComplex {
    let r = unsafe { clogf(z) };
    let ln10 = std::f32::consts::LN_10;
    CFloatComplex {
        re: r.re / ln10,
        im: r.im / ln10,
    }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn clog10l(z: CLongDoubleComplex) -> CLongDoubleComplex {
    let r = unsafe { clog10(CDoubleComplex { re: z.re, im: z.im }) };
    CLongDoubleComplex { re: r.re, im: r.im }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __clog10(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { clog10(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __clog10f(z: CFloatComplex) -> CFloatComplex {
    unsafe { clog10f(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __clog10l(z: CLongDoubleComplex) -> CLongDoubleComplex {
    unsafe { clog10l(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clog10f32(z: CFloatComplex) -> CFloatComplex {
    unsafe { clog10f(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clog10f32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { clog10(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clog10f64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { clog10(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn clog10f64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { clog10(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clog10f128(z: CFloat128Complex) -> CFloat128Complex {
    const LN10: f128 = 2.302585092994045684017991454684364208f128;
    let r = clog_f128(z);
    CFloat128Complex {
        re: r.re / LN10,
        im: r.im / LN10,
    }
}

// --- lgamma*_r width variants ---
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn lgammal_r(x: f64, signgamp: *mut c_int) -> f64 {
    unsafe { lgamma_r(x, signgamp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf32_r(x: f32, signgamp: *mut c_int) -> f32 {
    unsafe { lgammaf_r(x, signgamp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf32x_r(x: f64, signgamp: *mut c_int) -> f64 {
    unsafe { lgamma_r(x, signgamp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf64_r(x: f64, signgamp: *mut c_int) -> f64 {
    unsafe { lgamma_r(x, signgamp) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn lgammaf64x_r(x: f64, signgamp: *mut c_int) -> f64 {
    unsafe { lgamma_r(x, signgamp) }
}

/// Pure-native IEEE 754-2008 binary128 `lgammaf128_r(x, signgamp)` computed via
/// 226-bit double-binary128 (`F256`) error-free arithmetic backed by our pure-integer
/// `soft_fma_f128_core`. Eliminates the host `libm.so.6::lgammaf128_r` dependency
/// while matching glibc's binary128 result bit-for-bit across all ranges.
#[derive(Clone, Copy)]
struct F256 {
    hi: f128,
    lo: f128,
}

impl F256 {
    const ZERO: Self = Self {
        hi: 0.0f128,
        lo: 0.0f128,
    };
    const ONE: Self = Self {
        hi: 1.0f128,
        lo: 0.0f128,
    };
    const TWO: Self = Self {
        hi: 2.0f128,
        lo: 0.0f128,
    };

    #[inline]
    const fn from_pair_bits(pair: (u128, u128)) -> Self {
        Self {
            hi: f128::from_bits(pair.0),
            lo: f128::from_bits(pair.1),
        }
    }

    #[inline]
    const fn from_f128(x: f128) -> Self {
        Self { hi: x, lo: 0.0f128 }
    }

    #[inline]
    fn neg(self) -> Self {
        Self {
            hi: -self.hi,
            lo: -self.lo,
        }
    }

    #[inline]
    fn quick_two_sum(a: f128, b: f128) -> Self {
        let s = a + b;
        let e = b - (s - a);
        Self { hi: s, lo: e }
    }

    #[inline]
    fn two_sum(a: f128, b: f128) -> Self {
        let s = a + b;
        let v = s - a;
        let e = (a - (s - v)) + (b - v);
        Self { hi: s, lo: e }
    }

    #[inline]
    fn two_prod(a: f128, b: f128) -> Self {
        let p = a * b;
        let e = soft_fma_f128_core(a, b, -p, 0, false);
        Self { hi: p, lo: e }
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        let s = Self::two_sum(self.hi, rhs.hi);
        let t = Self::two_sum(self.lo, rhs.lo);
        let c = Self::quick_two_sum(s.hi, s.lo + t.hi);
        Self::quick_two_sum(c.hi, c.lo + t.lo)
    }

    #[inline]
    fn add_f128(self, rhs: f128) -> Self {
        let s = Self::two_sum(self.hi, rhs);
        Self::two_sum(s.hi, s.lo + self.lo)
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        self.add(rhs.neg())
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        let p = Self::two_prod(self.hi, rhs.hi);
        let lo = soft_fma_f128_core(
            self.hi,
            rhs.lo,
            soft_fma_f128_core(self.lo, rhs.hi, p.lo, 0, false),
            0,
            false,
        );
        Self::quick_two_sum(p.hi, lo)
    }

    #[inline]
    fn mul_f128(self, rhs: f128) -> Self {
        let p = Self::two_prod(self.hi, rhs);
        let lo = soft_fma_f128_core(self.lo, rhs, p.lo, 0, false);
        Self::quick_two_sum(p.hi, lo)
    }

    #[inline]
    fn div(self, rhs: Self) -> Self {
        let q1 = self.hi / rhs.hi;
        let r = self.sub(rhs.mul_f128(q1));
        let q2 = r.hi / rhs.hi;
        let r2 = r.sub(rhs.mul_f128(q2));
        let q3 = r2.hi / rhs.hi;
        Self::quick_two_sum(q1, q2).add_f128(q3)
    }

    #[inline]
    fn sqrt(self) -> Self {
        if self.hi <= 0.0f128 {
            return Self::ZERO;
        }
        let s = finite_sqrtf128(self.hi);
        let s2 = Self::two_prod(s, s);
        let rem = self.sub(s2);
        let corr = rem.hi / (2.0f128 * s);
        Self::quick_two_sum(s, corr)
    }

    #[inline]
    fn ldexp(mut self, mut exp: i32) -> Self {
        while exp != 0 {
            let step = exp.clamp(-16_380, 16_380);
            let scale = f128::from_bits(((step + 16_383) as u128) << 112);
            self.hi *= scale;
            self.lo *= scale;
            exp -= step;
        }
        self
    }

    #[inline]
    fn to_f128(self) -> f128 {
        self.hi + self.lo
    }
}

const PI_F256: (u128, u128) = (
    0x4000_921f_b544_42d1_8469_898c_c517_01b8,
    0x3f8d_cd12_9024_e088_a67c_c740_20bb_ea64,
);
const LN2_F256: (u128, u128) = (
    0x3ffe_62e4_2fef_a39e_f357_93c7_6730_07e6,
    0xbf8a_2a17_e197_9b31_ace9_3a4e_be5d_148f,
);
const LN_PI_F256: (u128, u128) = (
    0x3fff_250d_048e_7a1b_d0bd_5f95_6c6a_843f,
    0x3f8d_2661_79b7_6fce_cfc9_81b8_ce00_bb2c,
);
const HALF_LN_2PI_F256: (u128, u128) = (
    0x3ffe_d67f_1c86_4beb_4a69_2979_2002_8832,
    0x3f8c_011e_7d84_7c68_9a2c_5a6e_f635_189a,
);
const EULER_GAMMA_F256: (u128, u128) = (
    0x3ffe_2788_cfc6_fb61_8f49_a37c_7f02_02a6,
    0xbf8c_a54a_f189_9e28_4d19_ff37_9fe1_065c,
);
const ONE_MINUS_GAMMA_F256: (u128, u128) = (
    0x3ffd_b0ee_6072_093c_e16c_b907_01fb_fab5,
    0xbf8a_6ad4_39d9_875e_cb98_0321_807b_e68e,
);

const LGAMMA_F256_STIRLING: [(u128, u128); 24] = [
    (
        0x3ffb5555555555555555555555555555,
        0x3f895555555555555555555555555555,
    ),
    (
        0xbff66c16c16c16c16c16c16c16c16c17,
        0x3f83f49f49f49f49f49f49f49f49f49f,
    ),
    (
        0x3ff4a01a01a01a01a01a01a01a01a01a,
        0x3f7ca01a01a01a01a01a01a01a01a01a,
    ),
    (
        0xbff43813813813813813813813813814,
        0x3f82fb1fb1fb1fb1fb1fb1fb1fb1fb20,
    ),
    (
        0x3ff4b951e2b18ff23570ea73806e5479,
        0xbf824e700dca8f158c7f91ab87539c03,
    ),
    (
        0xbff5f6ab0d9993c7c81f6ab0d9993c7d,
        0x3f83f82553c999b0e0df82553c999b0e,
    ),
    (
        0x3ff7a41a41a41a41a41a41a41a41a41a,
        0x3f850690690690690690690690690690,
    ),
    (
        0xbff9e4286cb0f5397dc2064a8ed3175c,
        0x3f87806f5e4d3c2b1a08f7e6d5c4b3a3,
    ),
    (
        0x3ffc6fe96381e067ffa1876fe96381e0,
        0x3f8a9ffe861dbfa58e07819ffe861dc0,
    ),
    (
        0xbfff6476701181f39edbdb9ce625987d,
        0xbf8d303a458a60fa5538111d9c04607d,
    ),
    (
        0x4002ace44322ce005a74f53910c8b380,
        0x3f8e69d3d4e44322ce005a74f53910c9,
    ),
    (
        0xc00639b2525cccc1aab67ee25d73c0f9,
        0xbf941ceda254949733306aad9fb8975d,
    ),
    (
        0x400a12234e81b4e81b4e81b4e81b4e82,
        0xbf982c5f92c5f92c5f92c5f92c5f92c6,
    ),
    (
        0xc00e1a198ae1c4ab7eb3feddd8496920,
        0x3f9ac98d64da3a05b5ef7a6e557c6487,
    ),
    (
        0x401251a2089a6e11a38433dc9fb888d4,
        0xbfa09a891a7fcb3ee5953ea34fb61509,
    ),
    (
        0xc016d1089b142d3577880c2d3577880c,
        0xbfa369abbc406169abbc406169abbc40,
    ),
    (
        0x401b6d29a0f6433b79890cede62433b8,
        0xbfa99dbcc48676f31219dbcc48676f31,
    ),
    (
        0xc020445119d9e466ed5d4c049ab892ec,
        0xbfad634da88c0793f07a1f8f3066b7ea,
    ),
    (
        0x402543779bc9d4024e6a171024e6a171,
        0x3fae27350b88127350b88127350b8812,
    ),
    (
        0xc02a6800b7bc07a8c854486b02e295ed,
        0x3fb8eaede53f475a84deaede53f475a8,
    ),
    (
        0x402fbc8cd6f8f1f755c78753cdb5d5c9,
        0xbfbc267111353617a8c12e1553f6ad2c,
    ),
    (
        0xc0352efaec50eee5379680a13e9fb109,
        0x3fc2bb48dfc83a1eae99e4b342a96c98,
    ),
    (
        0x403ac5c266feb5e17db216d6146a5a9e,
        0x3fc89ae41ed32cbe9913537a35d291d0,
    ),
    (
        0xc04073c1280b15b1202d69f25ff30d9c,
        0x3fcd15df627277e52ba8ea9e0af582cf,
    ),
];

const LGAMMA_F256_ZETA1: [(u128, u128); 37] = [
    (
        0x3ffea51a6625307d3230e7b122440176,
        0xbf8c8d0a51bb92abf74e93a6653e9fe7,
    ),
    (
        0xbffd9a4d55beab2d6f59ec9725cd336b,
        0xbf8b5090803d4907c3115749b1897e3b,
    ),
    (
        0x3ffd151322ac7d84836bf2242232dca4,
        0x3f8bafde2c358985c0142c96f47f56db,
    ),
    (
        0xbffca8b9c17aa614925d04d49fb5c332,
        0xbf873702661b4dc8ecb7e20a993e9d76,
    ),
    (
        0x3ffc5b40cb100c30614a79940f15695b,
        0x3f88df6855ddc2e2b9afd63d4fbcd724,
    ),
    (
        0xbffc2703a1dcea3ae58c1ff41e52b0e0,
        0xbf89a43fc6dd53d60f99bca7c9e0c475,
    ),
    (
        0x3ffc010b36af86396e8be59ca4ddb5a6,
        0x3f8a336e1bce5c27526bf6095225ee93,
    ),
    (
        0xbffbc806706d57db455aaa01bf74fb64,
        0xbf89118f486d67589808dac3915eb996,
    ),
    (
        0x3ffb9a01e385d5f8f3026831e6ed19ad,
        0xbf884f11c21cb4920629053843d41954,
    ),
    (
        0xbffb748c33114c6d60f52bb1204038fe,
        0xbf88587b33f9590cbd968940f4f8ba46,
    ),
    (
        0x3ffb556ad63243bc40577a1603eba074,
        0x3f88cccd6abe647ed46fa68c510c5e74,
    ),
    (
        0xbffb3b1d971fc5984c34f3f036d8406d,
        0xbf897f8e44b702ea25d96c37e908e586,
    ),
    (
        0x3ffb2496df8320c5f73d2d2b8102fa15,
        0xbf88bbe99dc4e8bd171215ad749e29be,
    ),
    (
        0xbffb11133476e7fe03b9349fe72ddc6a,
        0x3f883dcef9615d28e7ae2acbd479ef7b,
    ),
    (
        0x3ffb00010064cdeb22f0f3a02ad5ffb8,
        0xbf89f7a53e5ffd213b218ee5f1914506,
    ),
    (
        0xbffae1e2d311e8abc9cb57bbcc5aa52a,
        0x3f87f74542c656fc38c17d58a06ee76b,
    ),
    (
        0x3ffac71ce3a20b418905a7a0bf293e86,
        0x3f8737575079d8b711825a49099d5ce8,
    ),
    (
        0xbffaaf28a1b5688a05d1d07a217fbed2,
        0x3f882e20f2814f44ebe1980115650edd,
    ),
    (
        0x3ffa9999b3352d5ba0a4a8da635f2b67,
        0x3f8751c1c260a5421986c8bd56b1b53c,
    ),
    (
        0xbffa86186db77bfbf5b7b7bc7d61ddf0,
        0xbf88f31b566b5df4fdd404b47f6dfb49,
    ),
    (
        0x3ffa745d1d1778df9102b8fe0a898e77,
        0x3f866cbda5ba25e18192959451747a52,
    ),
    (
        0xbffa642c88591b66cbbe2eab8d40e804,
        0x3f88463adad1a255226d3e6fee7b278f,
    ),
    (
        0x3ffa555556aaafdcd552817f3813bd8c,
        0xbf884ee5bd23206e3918a893db0fd7e6,
    ),
    (
        0xbffa47ae151eb9fb7740e3535194f098,
        0x3f8641bd7cd0ca2b5c29fe8c123d9b22,
    ),
    (
        0x3ffa3b13b189d925e7d2b56a27e1831c,
        0x3f87dd35d2303963b792d6c4f4fd3272,
    ),
    (
        0xbffa2f684c00002bc41568ee979a8477,
        0xbf884121d161ac08d26cad1e708164f2,
    ),
    (
        0x3ffa24924936db7bc7c98c70d3cb2f03,
        0xbf872cc99c062f9918e49cb0d4669d73,
    ),
    (
        0xbffa1a7b961a7b9a987ba4b43b919118,
        0x3f8845ec02a07060a4208d6b6179e2b2,
    ),
    (
        0x3ffa111111155556cab60c76f4a0dc3c,
        0x3f88ca4529b60845d4d2ec9b64b14bf8,
    ),
    (
        0xbffa08421086318cdb892c9c0d45ce8c,
        0xbf885feaf29d5711b5a5fe3a8cedbcfb,
    ),
    (
        0x3ffa00000001000026e3f644f4d51a98,
        0x3f865322257c297d2bcfccfffc031deb,
    ),
    (
        0xbff9f07c1f08ba2ea4c6ecba40d98cb7,
        0xbf875c1cb105f6e22336115fa942792b,
    ),
    (
        0x3ff9e1e1e1e25a5a627c8dd5407f3989,
        0x3f87f2a5ff9155361b1cb7727dbed54b,
    ),
    (
        0xbff9d41d41d457c57ef9ff99e0f0f1ca,
        0x3f8403f306ce01bb541bcd102a48b4fa,
    ),
    (
        0x3ff9c71c71c738e38f1362d55331854b,
        0xbf879db6cd5bcb8951de94d4b266a68e,
    ),
    (
        0xbff9bacf914c298375e5ff9f1cfca67a,
        0x3f87a39cef321979cad1a518c8ca0d67,
    ),
    (
        0x3ff9af286bca21af2882c9f283f5d0db,
        0xbf87fedcb4086611762e068021af282f,
    ),
];

const LGAMMA_F256_ZETA2: [(u128, u128); 37] = [
    (
        0x3ffd4a34cc4a60fa6461cf62448802eb,
        0x3f8acbd6b911b55022c5b1666b058063,
    ),
    (
        0xbffb13e001a5576068125d0741df7858,
        0x3f8531354603136490ff82e8f2f5c692,
    ),
    (
        0x3ff951322ac7d84836bf2242232dca47,
        0xbf87021d3ca767a3febd3690b80a924c,
    ),
    (
        0xbff7e404fc218f5f186d6760c385330e,
        0xbf80e799740d4adcc2576bb305b5219a,
    ),
    (
        0x3ff67add6eadb6c2fd490fae70050172,
        0x3f834260110db1ac8b501cff4cf039d1,
    ),
    (
        0xbff538ac5c2bf8e07ceb67c604c626f6,
        0x3f833932daf42f0e62b56856ac612be4,
    ),
    (
        0x3ff40b36af86396e8be59ca4ddb5a64d,
        0xbf8123c86347b15b2813ed5bb422da74,
    ),
    (
        0xbff2d3fd4c76d2fc7c70754606688fa5,
        0xbf7fcb5a992b9b43b1a3f1d3b3c9e803,
    ),
    (
        0x3ff1a127b0f17d65a33a61354e004cf2,
        0x3f7d0b88b3f50968516fd77af8cef854,
    ),
    (
        0xbff078de5bd7c81eef2efd5f190dc2cd,
        0x3f7d3da606abf72a91876cb55173a34b,
    ),
    (
        0x3fef580dcee66eb0224c0ae964b1ee44,
        0x3f7d16009dcea14e27df0d330d9e47b7,
    ),
    (
        0xbfee3cbc963ce2242856a464e0ab35d5,
        0xbf79f5f2169b60ed1d72fcba2099b4e6,
    ),
    (
        0x3fed2597a39f34aab901bbae75609fd8,
        0xbf7bc601c1a9ec06d4fed3260e5c476e,
    ),
    (
        0xbfec11b2eb76795411c76b0e65ac639b,
        0x3f7ae07a796c5c0dacd517409e00df8c,
    ),
    (
        0x3feb0064cdeb22f0f3a02ad5ffb78217,
        0xbf793e5ffd213b218ee5f1914505d1c1,
    ),
    (
        0xbfe9e2600d93cfd2ebb3d4f1868fbe6b,
        0x3f754755982d1f42319ebdf7d9e7816a,
    ),
    (
        0x3fe8c76bbb3f07a4d7668adddda6d48f,
        0x3f75b3ae7f4e0d25daeb42e73abca6c1,
    ),
    (
        0xbfe7af5a6cbbf8a97657c89fa5b60f88,
        0xbf74af7f41964f5fc34cfa86a664fc9b,
    ),
    (
        0x3fe699b93c2070b0f40c9c591cd909ea,
        0xbf724d84f15668c081eec362f2103465,
    ),
    (
        0xbfe5862c734df3eac6cca00afb036818,
        0x3f7363574d91088b9a331e7159fb30f2,
    ),
    (
        0x3fe47469daccfadccb258b1dcc5155df,
        0x3f72445c8ca3bc121373a2ea8dd70e94,
    ),
    (
        0xbfe36434a8447aead035ee5dbf0edf9a,
        0x3f71ee61dca7796791025ef7f3c6c231,
    ),
    (
        0x3fe2555a877ffd2c29e2be683656f13b,
        0x3f70878a3c71920216cf9ad2c4eb20cb,
    ),
    (
        0xbfe147b1679258d0e413cdb83a1538f4,
        0xbf6ee787c028f4b9c5d9478396448d12,
    ),
    (
        0x3fe03b15d2b2fc10bc50c1202229ae9a,
        0x3f6e4cc18c5b74727638bf51325a302c,
    ),
    (
        0xbfdf2f69a9fabe3df97a755322ce1db6,
        0x3f6d188cc2e7dcf5dd13a8fe5fc944f4,
    ),
    (
        0x3fde24932a337434c41820a7091423a3,
        0x3f6c855ea4efb688303838cb4067c633,
    ),
    (
        0xbfdd1a7c26ec2523c53d3af6d2812d29,
        0x3f6ac3d18a229ef0ea06320d8351f073,
    ),
    (
        0x3fdc11116e693ed978e3f2cad8600e57,
        0x3f68c401908ea857206d07b42b9c6c5c,
    ),
    (
        0xbfdb08424cbc543d8281df041b793d4b,
        0xbf69a346ca4ede1504665a5c7c8500a1,
    ),
    (
        0x3fda000026e3f644f4d51a9815322258,
        0xbf67eb416a18198001fe710a8cfc00c3,
    ),
    (
        0xbfd8f07c514fc9f0a0badb5f2a2d6045,
        0x3f64412cf5d355faf3fbba8bc99d50d5,
    ),
    (
        0x3fd7e1e2026aafcd7a755e9e6b1e780a,
        0xbf64928b635680a84e4591e08245cf56,
    ),
    (
        0xbfd6d41d56e5ee2e1d78ed65b062543e,
        0x3f630ac71d3eea955be1defaa4a39dd2,
    ),
    (
        0x3fd5c71c7f6f10e36bfbe2e26cb30374,
        0x3f63804e704f9643127925518becbd72,
    ),
    (
        0xbfd4bacf9a27bc89ad6b4bbd43f5ee38,
        0x3f612e040084f32b47451471a04edc6f,
    ),
    (
        0x3fd3af28718a10d6e281afe37085970e,
        0xbf605992ab39251e50d775c1332251c4,
    ),
];

fn f256_ln(mut x: F256) -> F256 {
    let mut e_total = 0i32;
    let hi_bits = x.hi.to_bits();
    let raw_exp = ((hi_bits >> 112) & 0x7fff) as i32;
    if raw_exp == 0 {
        // Normalize subnormals before extracting exponent.
        x = x.ldexp(128);
        e_total -= 128;
    }
    if (x.hi - 1.0f128).abs() >= 0.025f128 {
        let bits = x.hi.to_bits();
        let e = (((bits >> 112) & 0x7fff) as i32) - 16_383;
        let mut m = x.ldexp(-e);
        let mut e_adj = e;
        if m.hi >= 1.414_213_562_373_095_1f128 {
            m = m.ldexp(-1);
            e_adj += 1;
        }
        e_total += e_adj;
        // 4 square roots reduce m into [2^(-1/32), 2^(1/32)], so |(r-1)/(r+1)| < 0.01083.
        let r = m.sqrt().sqrt().sqrt().sqrt();
        let t = r.sub(F256::ONE).div(r.add(F256::ONE));
        let t2 = t.mul(t);
        let mut poly = F256::ONE.div(F256::from_f128(35.0f128));
        let mut k = 16i32;
        while k >= 0 {
            let denom = F256::from_f128((2 * k + 1) as f128);
            poly = poly.mul(t2).add(F256::ONE.div(denom));
            k -= 1;
        }
        let ln_m = t.mul(poly).ldexp(5); // 2 * 16 = 32 = 2^5
        let ln2 = F256::from_pair_bits(LN2_F256);
        return ln_m.add(ln2.mul_f128(e_total as f128));
    }
    let t = x.sub(F256::ONE).div(x.add(F256::ONE));
    let t2 = t.mul(t);
    let mut poly = F256::ONE.div(F256::from_f128(37.0f128));
    let mut k = 17i32;
    while k >= 0 {
        let denom = F256::from_f128((2 * k + 1) as f128);
        poly = poly.mul(t2).add(F256::ONE.div(denom));
        k -= 1;
    }
    let ln_near = t.mul(poly).ldexp(1);
    if e_total == 0 {
        ln_near
    } else {
        let ln2 = F256::from_pair_bits(LN2_F256);
        ln_near.add(ln2.mul_f128(e_total as f128))
    }
}

fn f256_abs_sin_pi(x: f128) -> F256 {
    let ax = x.abs();
    let n = finite_roundf128(ax);
    let f = (ax - n).abs();
    let pi = F256::from_pair_bits(PI_F256);
    if f <= 0.25f128 {
        let u = pi.mul_f128(f);
        let neg_u2 = u.mul(u).neg();
        let mut acc = F256::ONE;
        let mut k = 24i32;
        while k >= 1 {
            let denom = F256::from_f128(((2 * k) * (2 * k + 1)) as f128);
            acc = F256::ONE.add(acc.mul(neg_u2).div(denom));
            k -= 1;
        }
        u.mul(acc)
    } else {
        let g = 0.5f128 - f;
        let u = pi.mul_f128(g);
        let neg_u2 = u.mul(u).neg();
        let mut acc = F256::ONE;
        let mut k = 24i32;
        while k >= 1 {
            let denom = F256::from_f128(((2 * k - 1) * (2 * k)) as f128);
            acc = F256::ONE.add(acc.mul(neg_u2).div(denom));
            k -= 1;
        }
        acc
    }
}

fn lgamma_stirling_f256(w: F256) -> F256 {
    let ln_w = f256_ln(w);
    let ln_m1 = ln_w.sub(F256::ONE);
    // Compute w * (ln(w) - 1) - 0.5 * ln(w) + 0.5 * ln(2*pi) + Stirling(w).
    let half_ln_2pi = F256::from_pair_bits(HALF_LN_2PI_F256);
    let mut sum = w.mul(ln_m1).sub(ln_w.ldexp(-1)).add(half_ln_2pi);
    // For w >= 2^130, 1/(12*w) is > 130 bits below HALF_LN_2PI (and > 260 bits below sum).
    if w.hi < f128::from_bits((16_383u128 + 130) << 112) {
        let inv_w = F256::ONE.div(w);
        let inv_w2 = inv_w.mul(inv_w);
        let mut s = F256::from_pair_bits(LGAMMA_F256_STIRLING[LGAMMA_F256_STIRLING.len() - 1]);
        let mut i = LGAMMA_F256_STIRLING.len() - 1;
        while i > 0 {
            i -= 1;
            s = s
                .mul(inv_w2)
                .add(F256::from_pair_bits(LGAMMA_F256_STIRLING[i]));
        }
        sum = sum.add(inv_w.mul(s));
    }
    sum
}

fn lgamma_pos_f256(u: F256) -> F256 {
    if u.hi >= 40.0f128 {
        return lgamma_stirling_f256(u);
    }
    let mut cur = u;
    let mut prod = F256::ONE;
    while cur.hi < 40.0f128 {
        prod = prod.mul(cur);
        cur = cur.add_f128(1.0f128);
    }
    lgamma_stirling_f256(cur).sub(f256_ln(prod))
}

fn lgamma_near_one_f256(t: F256) -> F256 {
    let mut poly = F256::from_pair_bits(LGAMMA_F256_ZETA1[LGAMMA_F256_ZETA1.len() - 1]);
    let mut i = LGAMMA_F256_ZETA1.len() - 1;
    while i > 0 {
        i -= 1;
        poly = poly.mul(t).add(F256::from_pair_bits(LGAMMA_F256_ZETA1[i]));
    }
    let gamma = F256::from_pair_bits(EULER_GAMMA_F256);
    poly.mul(t).sub(gamma).mul(t)
}

fn lgamma_near_two_f256(t: F256) -> F256 {
    let mut poly = F256::from_pair_bits(LGAMMA_F256_ZETA2[LGAMMA_F256_ZETA2.len() - 1]);
    let mut i = LGAMMA_F256_ZETA2.len() - 1;
    while i > 0 {
        i -= 1;
        poly = poly.mul(t).add(F256::from_pair_bits(LGAMMA_F256_ZETA2[i]));
    }
    let c1 = F256::from_pair_bits(ONE_MINUS_GAMMA_F256);
    poly.mul(t).add(c1).mul(t)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf128_r(x: f128, signgamp: *mut c_int) -> f128 {
    let write_sign = |s: c_int| {
        if !signgamp.is_null() {
            // SAFETY: caller provided a writable sign output pointer.
            unsafe { *signgamp = s };
        }
    };

    if x.is_nan() {
        write_sign(1);
        return x + x;
    }
    if x == 0.0f128 {
        write_sign(if x.is_sign_negative() { -1 } else { 1 });
        set_range_errno();
        let _ =
            core::hint::black_box(core::hint::black_box(1.0_f64) / core::hint::black_box(0.0_f64));
        return f128::INFINITY;
    }
    if x.is_infinite() {
        write_sign(1);
        return f128::INFINITY;
    }

    // Small |x| < 1/64 (including subnormals): Gamma(x) = Gamma(1 + x) / x.
    if x.abs() < (1.0f128 / 64.0f128) {
        write_sign(if x.is_sign_negative() { -1 } else { 1 });
        let ax = F256::from_f128(x.abs());
        let neg_ln_ax = f256_ln(ax).neg();
        if x.abs() < f128::from_bits((16_383u128 - 120) << 112) {
            return neg_ln_ax.to_f128();
        }
        return neg_ln_ax
            .add(lgamma_near_one_f256(F256::from_f128(x)))
            .to_f128();
    }

    if x < 0.0f128 {
        if finite_truncf128(x) == x {
            // Negative integer pole.
            write_sign(1);
            set_range_errno();
            let _ = core::hint::black_box(
                core::hint::black_box(1.0_f64) / core::hint::black_box(0.0_f64),
            );
            return f128::INFINITY;
        }
        // Non-integer negative x has |x| < 2^112, so floor(-x) fits in u128 exactly.
        let n = finite_floorf128(-x) as u128;
        write_sign(if (n & 1) == 1 { 1 } else { -1 });
        let one_minus_x = F256::ONE.sub(F256::from_f128(x));
        let ln_pi = F256::from_pair_bits(LN_PI_F256);
        let ln_sin = f256_ln(f256_abs_sin_pi(x));
        let res = ln_pi
            .sub(ln_sin)
            .sub(lgamma_pos_f256(one_minus_x))
            .to_f128();
        if res.is_infinite() {
            set_range_errno();
        }
        return res;
    }

    // Positive x >= 1/64: Gamma(x) > 0 everywhere.
    write_sign(1);
    if x == 1.0f128 || x == 2.0f128 {
        return 0.0f128;
    }
    if (x - 1.0f128).abs() <= (1.0f128 / 64.0f128) {
        return lgamma_near_one_f256(F256::from_f128(x).sub(F256::ONE)).to_f128();
    }
    if (x - 2.0f128).abs() <= (1.0f128 / 64.0f128) {
        return lgamma_near_two_f256(F256::from_f128(x).sub(F256::TWO)).to_f128();
    }
    // Above 2^16371, x * (ln(x) - 1) > 2^16384.47 > f128::MAX (~2^16384)
    // unconditionally. Note that 2^16370 itself is STILL finite (~1.385 * 2^16383)
    // and is handled by the scaled path below.
    let return_overflow = || -> f128 {
        let _ = core::hint::black_box(
            core::hint::black_box(f64::MAX) * core::hint::black_box(f64::MAX),
        );
        let rm = active_rounding_mode();
        if rm == ARCH_FE_DOWNWARD || rm == ARCH_FE_TOWARDZERO {
            f128::MAX
        } else {
            set_range_errno();
            f128::INFINITY
        }
    };
    if x >= f128::from_bits((16_383u128 + 16_371) << 112) {
        return return_overflow();
    }
    // Near the binary128 overflow threshold (x * (ln(x) - 1) > f128::MAX around x ~ 1.445 * 2^16370),
    // scale x down by 2^-16 before forming the leading product so intermediate F256 overflow
    // cannot occur prematurely.
    let overflow_scale_thresh = f128::from_bits((16_383u128 + 16_350) << 112);
    if x >= overflow_scale_thresh {
        let wx = F256::from_f128(x);
        let ln_x = f256_ln(wx);
        let scaled = wx.ldexp(-16).mul(ln_x.sub(F256::ONE));
        let result = scaled.to_f128() * f128::from_bits((16_383u128 + 16) << 112);
        if result.is_infinite() {
            return return_overflow();
        }
        return result;
    }
    let result = lgamma_pos_f256(F256::from_f128(x)).to_f128();
    if result.is_infinite() {
        set_range_errno();
    }
    result
}

// =========================================================================
// Long-double variants (forward to double)
// =========================================================================

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn acoshl(x: f64) -> f64 {
    unsafe { acosh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn acosl(x: f64) -> f64 {
    unsafe { acos(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn asinhl(x: f64) -> f64 {
    unsafe { asinh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn asinl(x: f64) -> f64 {
    unsafe { asin(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn atanhl(x: f64) -> f64 {
    unsafe { atanh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn atanl(x: f64) -> f64 {
    unsafe { atan(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cbrtl(x: f64) -> f64 {
    unsafe { cbrt(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ceill(x: f64) -> f64 {
    unsafe { ceil(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn coshl(x: f64) -> f64 {
    unsafe { cosh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cosl(x: f64) -> f64 {
    unsafe { cos(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn erfcl(x: f64) -> f64 {
    unsafe { erfc(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn erfl(x: f64) -> f64 {
    unsafe { erf(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn exp10l(x: f64) -> f64 {
    unsafe { exp10(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn exp2l(x: f64) -> f64 {
    unsafe { exp2(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn expl(x: f64) -> f64 {
    unsafe { exp(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn expm1l(x: f64) -> f64 {
    unsafe { expm1(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fabsl(x: f64) -> f64 {
    unsafe { fabs(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn floorl(x: f64) -> f64 {
    unsafe { floor(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn lgammal(x: f64) -> f64 {
    unsafe { lgamma(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn log10l(x: f64) -> f64 {
    unsafe { log10(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn log1pl(x: f64) -> f64 {
    unsafe { log1p(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn log2l(x: f64) -> f64 {
    unsafe { log2(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn logbl(x: f64) -> f64 {
    unsafe { logb(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn logl(x: f64) -> f64 {
    unsafe { log(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nearbyintl(x: f64) -> f64 {
    unsafe { nearbyint(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn rintl(x: f64) -> f64 {
    unsafe { rint(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn roundl(x: f64) -> f64 {
    unsafe { round(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn sinhl(x: f64) -> f64 {
    unsafe { sinh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn sinl(x: f64) -> f64 {
    unsafe { sin(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn sqrtl(x: f64) -> f64 {
    unsafe { sqrt(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn tanhl(x: f64) -> f64 {
    unsafe { tanh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn tanl(x: f64) -> f64 {
    unsafe { tan(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn tgammal(x: f64) -> f64 {
    unsafe { tgamma(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn truncl(x: f64) -> f64 {
    unsafe { trunc(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn atan2l(x: f64, y: f64) -> f64 {
    unsafe { atan2(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fdiml(x: f64, y: f64) -> f64 {
    unsafe { fdim(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaxl(x: f64, y: f64) -> f64 {
    unsafe { fmax(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminl(x: f64, y: f64) -> f64 {
    unsafe { fmin(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmodl(x: f64, y: f64) -> f64 {
    unsafe { fmod(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn hypotl(x: f64, y: f64) -> f64 {
    unsafe { hypot(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nextafterl(x: f64, y: f64) -> f64 {
    unsafe { nextafter(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn powl(x: f64, y: f64) -> f64 {
    unsafe { pow(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn remainderl(x: f64, y: f64) -> f64 {
    unsafe { remainder(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmal(x: f64, y: f64, z: f64) -> f64 {
    unsafe { fma(x, y, z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ilogbl(x: f64) -> c_int {
    unsafe { ilogb(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn lrintl(x: f64) -> c_long {
    unsafe { lrint(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn lroundl(x: f64) -> c_long {
    unsafe { lround(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn llrintl(x: f64) -> i64 {
    unsafe { llrint(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn llroundl(x: f64) -> i64 {
    unsafe { llround(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn scalblnl(x: f64, n: c_long) -> f64 {
    unsafe { scalbln(x, n) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn remquol(x: f64, y: f64, quo: *mut c_int) -> f64 {
    unsafe { remquo(x, y, quo) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nanl(tagp: *const std::ffi::c_char) -> f64 {
    unsafe { nan(tagp) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nexttowardl(x: f64, y: f64) -> f64 {
    unsafe { nextafter(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn jnl(n: c_int, x: f64) -> f64 {
    unsafe { jn(n, x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn j0l(x: f64) -> f64 {
    unsafe { j0(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn j1l(x: f64) -> f64 {
    unsafe { j1(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ynl(n: c_int, x: f64) -> f64 {
    unsafe { yn(n, x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn y0l(x: f64) -> f64 {
    unsafe { y0(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn y1l(x: f64) -> f64 {
    unsafe { y1(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn pow10l(x: f64) -> f64 {
    unsafe { pow10(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn gammal(x: f64) -> f64 {
    unsafe { gamma(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn dreml(x: f64, y: f64) -> f64 {
    unsafe { drem(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn significandl(x: f64) -> f64 {
    unsafe { significand(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn sincosl(x: f64, s: *mut f64, c: *mut f64) {
    unsafe { sincos(x, s, c) }
}
/// SVID `scalb(x, n)` — glibc's `__ieee754_scalb`.
///
/// This is NOT `x * 2^n`. The defining behaviour of the SVID function is that a
/// NON-INTEGRAL exponent is a domain error: it returns NaN, raises FE_INVALID
/// and sets EDOM. `scalb` is the obsolete System V spelling, but glibc still
/// implements it, so it must be implemented here too rather than stubbed.
///
/// Evaluation order matters and follows glibc exactly:
///   1. x NaN                -> x * n, so a NaN propagates without a domain error
///   2. n == +inf (or NaN)   -> x * n, which makes scalb(0, +inf) an invalid NaN
///   3. n == -inf            -> signed zero, but inf / inf is an invalid NaN
///   4. n not integral       -> invalid NaN
///   5. |n| beyond i32       -> clamp the exponent to +/-65000 before scalbn
///   6. otherwise            -> scalbn(x, n as i32)
///
/// Pinned by conformance_diff_scalb (bd-vi2w1m).
fn ieee754_scalb_f64(x: f64, n: f64) -> f64 {
    if x.is_nan() {
        return x * n;
    }
    if !n.is_finite() {
        if n.is_nan() || n > 0.0 {
            // 0 * inf is the invalid NaN glibc produces for scalb(0, +inf).
            return x * n;
        }
        // n == -inf: x / +inf collapses to a correctly signed zero, and
        // inf / inf is the invalid NaN glibc produces.
        if x == 0.0 {
            return x;
        }
        return x / -n;
    }
    if n != f64::from(n as i32) {
        if !is_integral_f64(n) {
            // Domain error. 0.0/0.0 both produces the NaN and raises FE_INVALID
            // in one operation; black_box keeps the compiler from folding it and
            // discarding the exception.
            return core::hint::black_box(
                core::hint::black_box(0.0_f64) / core::hint::black_box(0.0_f64),
            );
        }
        // Integral but outside i32: glibc clamps rather than converting.
        let clamped = if n > 0.0 { 65000 } else { -65000 };
        return frankenlibc_core::math::scalbn(x, clamped);
    }
    frankenlibc_core::math::scalbn(x, n as i32)
}

/// f32 counterpart of [`ieee754_scalb_f64`], kept in f32 arithmetic throughout
/// so the NaN payload and the overflow threshold match glibc's `scalbf`.
fn ieee754_scalb_f32(x: f32, n: f32) -> f32 {
    if x.is_nan() {
        return x * n;
    }
    if !n.is_finite() {
        if n.is_nan() || n > 0.0 {
            return x * n;
        }
        if x == 0.0 {
            return x;
        }
        return x / -n;
    }
    if n != (n as i32) as f32 {
        if !is_integral_f32(n) {
            return core::hint::black_box(
                core::hint::black_box(0.0_f32) / core::hint::black_box(0.0_f32),
            );
        }
        let clamped = if n > 0.0 { 65000 } else { -65000 };
        return frankenlibc_core::math::scalbnf(x, clamped);
    }
    frankenlibc_core::math::scalbnf(x, n as i32)
}

/// glibc's `w_scalb` errno wrapper. The exception flags come from the kernel
/// above; only errno is decided here, and only for a non-finite or zero result.
pub(crate) fn svid_scalb_f64(x: f64, n: f64) -> f64 {
    let z = ieee754_scalb_f64(x, n);
    if !z.is_finite() || z == 0.0 {
        if z.is_nan() {
            // A NaN that came from a NaN INPUT is not a domain error.
            if !x.is_nan() && !n.is_nan() {
                set_domain_errno();
            }
        } else if z.is_infinite() {
            if !x.is_infinite() && !n.is_infinite() {
                set_range_errno();
            }
        } else if x != 0.0 && !n.is_infinite() {
            // Underflowed to zero from a nonzero x.
            set_range_errno();
        }
    }
    z
}

/// f32 counterpart of [`svid_scalb_f64`].
#[allow(dead_code)]
pub(crate) fn svid_scalb_f32(x: f32, n: f32) -> f32 {
    let z = ieee754_scalb_f32(x, n);
    if !z.is_finite() || z == 0.0 {
        if z.is_nan() {
            if !x.is_nan() && !n.is_nan() {
                set_domain_errno();
            }
        } else if z.is_infinite() {
            if !x.is_infinite() && !n.is_infinite() {
                set_range_errno();
            }
        } else if x != 0.0 && !n.is_infinite() {
            set_range_errno();
        }
    }
    z
}

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn scalbl(x: f64, y: f64) -> f64 {
    svid_scalb_f64(x, y)
}

// =========================================================================
// C23 narrowing math functions
// =========================================================================

/// Boldo–Melquiond round-to-odd: `(x OP y) as f32` double-rounds (round the
/// exact result to f64, then to f32), which disagrees with the C23 contract of
/// a SINGLE correct rounding to f32 — e.g. fadd(1+2^-24, 2^-53) double-rounds
/// to 1.0 but the correctly-rounded f32 is 1.0000001. Given the f64
/// round-to-nearest result `t` and the SIGN of the exact residual (E - t)
/// carried in `resid` (resid == 0 ⟺ E is exactly t), nudge `t` to an
/// odd-significand f64 toward the residual before the f32 cast. Since f64 has
/// 53 > 2*24+1 bits, round-to-odd-to-f64 then round-to-nearest-to-f32 equals
/// the single correctly-rounded f32 of E.
#[inline]
fn narrow_round_odd(t: f64, resid: f64) -> f32 {
    if !t.is_finite() || resid == 0.0 {
        return t as f32;
    }
    let ro = if t.to_bits() & 1 == 1 {
        t // already odd: it is the round-to-odd value
    } else {
        let dir = if resid > 0.0 {
            f64::INFINITY
        } else {
            f64::NEG_INFINITY
        };
        frankenlibc_core::math::nextafter(t, dir)
    };
    ro as f32
}

/// Round-to-odd for binary128: given the round-to-nearest f128 result `t` and
/// the exact residual `resid` (sign of E - t; resid==0 ⟺ E is exactly t), nudge
/// `t` to an odd-significand f128 on E's side. Casting the result to f64 or f32
/// then gives the single correctly-rounded narrow value — f128's 113 bits
/// exceed 2·53+2, so the otherwise-double rounding (f128→f64/f32 cast) is
/// defeated. This is the wide-operand analogue of `narrow_round_odd`, used by
/// the C23 `fN{op}f128` narrowing functions.
#[inline]
fn narrow_round_odd_f128(t: f128, resid: f128) -> f128 {
    if !t.is_finite() || resid == 0.0 {
        return t;
    }
    if t == 0.0 {
        // Underflow to zero: the round-to-odd value is the smallest subnormal
        // toward E (sign matches the residual; +0/-0 are consistent with it).
        let sign = if resid < 0.0 { 1u128 << 127 } else { 0 };
        return f128::from_bits(sign | 1);
    }
    if t.to_bits() & 1 == 1 {
        return t; // already odd
    }
    // Step one ULP toward E. Toward +inf raises the bit pattern for positive t
    // and lowers it for negative t (the format is monotone in bits per sign).
    let bits = t.to_bits();
    let positive = bits >> 127 == 0;
    let toward_pos = resid > 0.0;
    let nb = if toward_pos == positive {
        bits + 1
    } else {
        bits - 1
    };
    f128::from_bits(nb)
}

/// On x86_64/glibc an invalid operation on non-NaN operands yields the
/// canonical NEGATIVE qNaN (0xffff8…), whereas Rust's f128 software arithmetic
/// yields a positive qNaN. When `r` is NaN but no operand was NaN (a freshly
/// raised invalid op), return glibc's negative qNaN; otherwise pass `r` through
/// unchanged (NaN-propagation and finite/inf results are already correct).
#[inline]
fn fixup_invalid_nan_f128(r: f128, operand_nan: bool) -> f128 {
    if r.is_nan() && !operand_nan {
        f128::from_bits((0xffff_u128 << 112) | (1u128 << 111))
    } else {
        r
    }
}

// C23 narrowing from binary128 operands: compute the operation in f128 (one
// correct rounding to f128), recover the exact residual, then round-to-odd so
// the f64/f32/x87 cast lands on the single correctly-rounded narrow result in
// every IEEE-754 rounding mode.
#[inline]
fn f128_is_snan(x: f128) -> bool {
    let b = x.to_bits();
    (b & !(1u128 << 127)) > (0x7fff_u128 << 112) && (b & (1u128 << 111)) == 0
}

#[inline]
fn quiet_nan_f128_with_invalid(x: f128) -> f128 {
    if f128_is_snan(x) {
        raise_invalid_fp();
    }
    f128::from_bits(x.to_bits() | (1u128 << 111))
}

#[inline]
fn active_rm_code() -> u32 {
    match active_rounding_mode() {
        ARCH_FE_DOWNWARD => 1,
        ARCH_FE_UPWARD => 2,
        ARCH_FE_TOWARDZERO => 3,
        _ => 0,
    }
}

#[inline]
fn narrow_f128_to_f64(value: f128) -> f64 {
    let (res, inexact, overflow, underflow, invalid) =
        frankenlibc_core::float128::binary128_to_f64_rounded(value.to_bits(), active_rm_code());
    if invalid {
        raise_invalid_fp();
    } else if overflow {
        if res.is_infinite() {
            set_range_errno();
        }
        raise_overflow_fp();
    } else if underflow {
        if res == 0.0 && value != 0.0f128 {
            set_range_errno();
        }
        raise_underflow_fp();
    } else if inexact {
        let _ = core::hint::black_box(
            core::hint::black_box(1.0_f64) + core::hint::black_box(1e-30_f64),
        );
    }
    res
}

#[inline]
fn narrow_f128_to_f32(value: f128) -> f32 {
    let (res, inexact, overflow, underflow, invalid) =
        frankenlibc_core::float128::binary128_to_f32_rounded(value.to_bits(), active_rm_code());
    if invalid {
        raise_invalid_fp();
    } else if overflow {
        if res.is_infinite() {
            set_range_errno();
        }
        raise_overflow_fp();
    } else if underflow {
        if res == 0.0 && value != 0.0f128 {
            set_range_errno();
        }
        raise_underflow_fp();
    } else if inexact {
        let _ = core::hint::black_box(
            core::hint::black_box(1.0_f64) + core::hint::black_box(1e-30_f64),
        );
    }
    res
}

#[inline]
fn f128_max_signed(s: f128) -> f128 {
    let sign = s.to_bits() & (1u128 << 127);
    f128::from_bits(sign | (0x7ffe_u128 << 112) | ((1u128 << 112) - 1))
}

#[inline]
fn nadd_ro_f128(x: f128, y: f128) -> f128 {
    if f128_is_snan(x) || f128_is_snan(y) {
        raise_invalid_fp();
    }
    let s = x + y;
    if !s.is_finite() {
        if s.is_nan() && !x.is_nan() && !y.is_nan() {
            set_domain_errno();
            raise_invalid_fp();
            return fixup_invalid_nan_f128(s, false);
        }
        if s.is_infinite() && x.is_finite() && y.is_finite() {
            // Only pre-raise FE_OVERFLOW when true |x + y| >= 2^16384; if
            // LDBL_MAX < |x + y| < 2^16384, leave FE_OVERFLOW to the narrowing
            // step so FE_TOWARDZERO / FE_DOWNWARD / FE_UPWARD do not raise it
            // spuriously on finite LDBL_MAX results.
            let hx = x * 0.5f128;
            let hy = y * 0.5f128;
            let hs = hx + hy;
            let (ha, hb) = if hx.abs() >= hy.abs() {
                (hx, hy)
            } else {
                (hy, hx)
            };
            let hr = hb - (hs - ha);
            let lim = f128::from_bits((16_383u128 + 16_383u128) << 112);
            if hs.abs() > lim || (hs.abs() == lim && (hr == 0.0 || (hr > 0.0) == (hs > 0.0))) {
                raise_overflow_fp();
            }
            return f128_max_signed(s);
        }
        return fixup_invalid_nan_f128(s, x.is_nan() || y.is_nan());
    }
    if s == 0.0 && active_rounding_mode() == ARCH_FE_DOWNWARD {
        let x_neg = (x.to_bits() >> 127) != 0;
        let y_neg = (y.to_bits() >> 127) != 0;
        if (x != 0.0 && x == -y) || (x == 0.0 && y == 0.0 && x_neg != y_neg) {
            return -0.0f128;
        }
    }
    // Overflow-free Fast2Sum (Boldo et al. 2017): exact residual whenever `s` is finite.
    let (a, b) = if x.abs() >= y.abs() { (x, y) } else { (y, x) };
    let resid = b - (s - a);
    narrow_round_odd_f128(s, resid)
}
#[inline]
fn nsub_ro_f128(x: f128, y: f128) -> f128 {
    nadd_ro_f128(x, -y)
}
#[inline]
fn nmul_ro_f128(x: f128, y: f128) -> f128 {
    if f128_is_snan(x) || f128_is_snan(y) {
        raise_invalid_fp();
    }
    let p = x * y;
    if !p.is_finite() {
        if p.is_nan() && !x.is_nan() && !y.is_nan() {
            set_domain_errno();
            raise_invalid_fp();
            return fixup_invalid_nan_f128(p, false);
        }
        if p.is_infinite() && x.is_finite() && y.is_finite() {
            let (x2, y2) = if x.abs() >= y.abs() {
                (x * 0.5f128, y)
            } else {
                (x, y * 0.5f128)
            };
            let p2 = x2 * y2;
            let lim = f128::from_bits((16_383u128 + 16_383u128) << 112);
            let true_ovf = if !p2.is_finite() || p2.abs() > lim {
                true
            } else if p2.abs() == lim {
                let r2 = soft_fma_f128_impl(x2, y2, -p2, 0, false, true);
                r2 == 0.0 || (r2 > 0.0) == (p2 > 0.0)
            } else {
                false
            };
            if true_ovf {
                raise_overflow_fp();
            }
            return f128_max_signed(p);
        }
        return fixup_invalid_nan_f128(p, x.is_nan() || y.is_nan());
    }
    // Use silent round-to-odd FMA so underflowing residuals never raise spurious
    // FE_UNDERFLOW on normal products and never lose their nonzero sign bit.
    let mut resid = soft_fma_f128_impl(x, y, -p, 0, false, true);
    if resid == 0.0 && p == 0.0 && x != 0.0 && y != 0.0 && x.is_finite() && y.is_finite() {
        resid = if (x > 0.0) == (y > 0.0) {
            f128::MIN_POSITIVE
        } else {
            -f128::MIN_POSITIVE
        };
    }
    narrow_round_odd_f128(p, resid)
}
#[inline]
fn ndiv_ro_f128(x: f128, y: f128) -> f128 {
    if f128_is_snan(x) || f128_is_snan(y) {
        raise_invalid_fp();
    }
    let q = x / y;
    if !q.is_finite() {
        if q.is_nan() && !x.is_nan() && !y.is_nan() {
            set_domain_errno();
            raise_invalid_fp();
            return fixup_invalid_nan_f128(q, false);
        }
        if q.is_infinite() && x.is_finite() {
            if y == 0.0 {
                set_range_errno();
                raise_divbyzero_fp();
                return q;
            }
            let (x2, y2) = if x.abs() >= 1.0f128 {
                (x * 0.5f128, y)
            } else {
                (x, y * 2.0f128)
            };
            let q2 = x2 / y2;
            let lim = f128::from_bits((16_383u128 + 16_383u128) << 112);
            let true_ovf = if !q2.is_finite() || q2.abs() > lim {
                true
            } else if q2.abs() == lim {
                let r2 = soft_fma_f128_impl(-q2, y2, x2, 0, false, true);
                r2 == 0.0 || ((r2 > 0.0) == (y2 > 0.0)) == (q2 > 0.0)
            } else {
                false
            };
            if true_ovf {
                raise_overflow_fp();
            }
            return f128_max_signed(q);
        }
        return fixup_invalid_nan_f128(q, x.is_nan() || y.is_nan());
    }
    if q == 0.0 {
        if x != 0.0 && x.is_finite() && y.is_finite() {
            let neg = (x.to_bits() ^ y.to_bits()) >> 127 != 0;
            return f128::from_bits((u128::from(neg) << 127) | 1);
        }
        return q;
    }
    let r = soft_fma_f128_impl(-q, y, x, 0, false, true); // x - q*y, exact silent sign
    if !r.is_finite() {
        return q;
    }
    // sign(E - q) = sign(r / y) = sign(r) * sign(y)
    let resid = if r == 0.0 {
        0.0
    } else if (r > 0.0) == (y > 0.0) {
        1.0
    } else {
        -1.0
    };
    narrow_round_odd_f128(q, resid)
}
#[inline]
fn nsqrt_ro_f128(x: f128) -> f128 {
    if f128_is_snan(x) {
        raise_invalid_fp();
    }
    if x < 0.0f128 {
        set_domain_errno();
        raise_invalid_fp();
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
    }
    let s = finite_sqrtf128(x);
    if !s.is_finite() || s == 0.0 {
        return fixup_invalid_nan_f128(s, x.is_nan());
    }
    let r = soft_fma_f128_impl(-s, s, x, 0, false, true); // x - s^2; silent round-to-odd preserves sign
    narrow_round_odd_f128(s, r)
}
#[inline]
fn nfma_ro_f128(x: f128, y: f128, z: f128) -> f128 {
    soft_fma_f128_impl(x, y, z, active_rounding_mode(), true, true)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fadd(x: f64, y: f64) -> f32 {
    let s = x + y;
    let bb = s - x; // 2Sum (Knuth): exact residual of x+y
    let resid = (x - (s - bb)) + (y - bb);
    narrow_round_odd(s, resid)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn faddl(x: f64, y: f64) -> f32 {
    unsafe { fadd(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fdiv(x: f64, y: f64) -> f32 {
    let q = x / y;
    // Exact / non-finite results need no round-to-odd. q == 0 (incl finite/±inf
    // and true underflow below f64 range) is exact-to-f32; the fma residual
    // would also be NaN for a ±inf divisor (0*inf), so guard it.
    if !q.is_finite() || q == 0.0 {
        return q as f32;
    }
    let r = frankenlibc_core::math::fma(-q, y, x); // x - q*y, exact residual numerator
    if !r.is_finite() {
        return q as f32;
    }
    // sign(E - q) = sign(r / y) = sign(r) * sign(y)
    let resid = if r == 0.0 {
        0.0
    } else if (r > 0.0) == (y > 0.0) {
        1.0
    } else {
        -1.0
    };
    narrow_round_odd(q, resid)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fdivl(x: f64, y: f64) -> f32 {
    unsafe { fdiv(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmul(x: f64, y: f64) -> f32 {
    let p = x * y;
    let resid = frankenlibc_core::math::fma(x, y, -p); // exact x*y - p
    narrow_round_odd(p, resid)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmull(x: f64, y: f64) -> f32 {
    unsafe { fmul(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fsqrt(x: f64) -> f32 {
    let s = frankenlibc_core::math::sqrt(x);
    if !s.is_finite() || s == 0.0 {
        return s as f32;
    }
    let r = frankenlibc_core::math::fma(-s, s, x); // x - s^2; sign(E - s) = sign(r) since s>0
    narrow_round_odd(s, r)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fsqrtl(x: f64) -> f32 {
    unsafe { fsqrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fsub(x: f64, y: f64) -> f32 {
    let ny = -y;
    let s = x + ny;
    let bb = s - x; // 2Sum residual of x-y
    let resid = (x - (s - bb)) + (ny - bb);
    narrow_round_odd(s, resid)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fsubl(x: f64, y: f64) -> f32 {
    unsafe { fsub(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ffma(x: f64, y: f64, z: f64) -> f32 {
    use frankenlibc_core::math::fma as fma64;
    // C23 ffma: round the EXACT x*y+z a SINGLE time to f32. `fma(x,y,z) as f32`
    // double-rounds. Recover the sign of the exact residual via Boldo–Muller
    // ErrFma, then apply round-to-odd (see narrow_round_odd).
    let r = fma64(x, y, z);
    if !r.is_finite() {
        return r as f32;
    }
    // 2Prod: x*y = u1 + u2 exact (u1 finite here, since r is finite).
    let u1 = x * y;
    let u2 = fma64(x, y, -u1);
    // 2Sum(z, u2) = (a1, a2)
    let a1 = z + u2;
    let bz = a1 - z;
    let a2 = (z - (a1 - bz)) + (u2 - bz);
    // 2Sum(u1, a1) = (b1, b2)
    let b1 = u1 + a1;
    let bu = b1 - u1;
    let b2 = (u1 - (b1 - bu)) + (a1 - bu);
    let gamma = (b1 - r) + b2;
    // FastTwoSum(gamma, a2) = (e1, e2): exact x*y+z = r + e1 + e2.
    let e1 = gamma + a2;
    let e2 = a2 - (e1 - gamma);
    let resid = if e1 != 0.0 { e1 } else { e2 };
    narrow_round_odd(r, resid)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ffmal(x: f64, y: f64, z: f64) -> f32 {
    unsafe { ffma(x, y, z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn daddl(x: f64, y: f64) -> f64 {
    x + y
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ddivl(x: f64, y: f64) -> f64 {
    x / y
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn dmull(x: f64, y: f64) -> f64 {
    x * y
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn dsqrtl(x: f64) -> f64 {
    unsafe { sqrt(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn dsubl(x: f64, y: f64) -> f64 {
    x - y
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn dfmal(x: f64, y: f64, z: f64) -> f64 {
    unsafe { fma(x, y, z) }
}

// Type-generic narrowing operations
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32addf32x(x: f64, y: f64) -> f32 {
    // _Float32x is `double` on x86_64, so this equals f32addf64/fadd; route
    // through fadd for correct single rounding.
    unsafe { fadd(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32addf64(x: f64, y: f64) -> f32 {
    // Identical operation to `fadd` (f32 = round(x+y)). Route through it so this
    // explicit-width spelling gets the correct single rounding (round-to-odd),
    // not the double-rounding `(x+y) as f32`.
    unsafe { fadd(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32addf64x(x: f64, y: f64) -> f32 {
    // _Float64x is f64 in fl, so this is the same op as f32addf64/fadd; route
    // through fadd for correct single rounding (not double-rounding).
    unsafe { fadd(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32addf128(x: f128, y: f128) -> f32 {
    narrow_f128_to_f32(nadd_ro_f128(x, y))
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xaddf64(x: f64, y: f64) -> f64 {
    x + y
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32xaddf64x(x: f64, y: f64) -> f64 {
    x + y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xaddf128(x: f128, y: f128) -> f64 {
    // _Float32x is `double` (f64) on x86_64.
    narrow_f128_to_f64(nadd_ro_f128(x, y))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64addf64x(x: f64, y: f64) -> f64 {
    x + y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f64addf128(x: f128, y: f128) -> f64 {
    narrow_f128_to_f64(nadd_ro_f128(x, y))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64xaddf128(x: f64, y: f64) -> f64 {
    x + y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32divf32x(x: f64, y: f64) -> f32 {
    unsafe { fdiv(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32divf64(x: f64, y: f64) -> f32 {
    // Route through `fdiv` for correct single rounding (round-to-odd).
    unsafe { fdiv(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32divf64x(x: f64, y: f64) -> f32 {
    unsafe { fdiv(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32divf128(x: f128, y: f128) -> f32 {
    narrow_f128_to_f32(ndiv_ro_f128(x, y))
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xdivf64(x: f64, y: f64) -> f64 {
    x / y
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32xdivf64x(x: f64, y: f64) -> f64 {
    x / y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xdivf128(x: f128, y: f128) -> f64 {
    narrow_f128_to_f64(ndiv_ro_f128(x, y))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64divf64x(x: f64, y: f64) -> f64 {
    x / y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f64divf128(x: f128, y: f128) -> f64 {
    narrow_f128_to_f64(ndiv_ro_f128(x, y))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64xdivf128(x: f64, y: f64) -> f64 {
    x / y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32mulf32x(x: f64, y: f64) -> f32 {
    unsafe { fmul(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32mulf64(x: f64, y: f64) -> f32 {
    // Route through `fmul` for correct single rounding (round-to-odd).
    unsafe { fmul(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32mulf64x(x: f64, y: f64) -> f32 {
    unsafe { fmul(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32mulf128(x: f128, y: f128) -> f32 {
    narrow_f128_to_f32(nmul_ro_f128(x, y))
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xmulf64(x: f64, y: f64) -> f64 {
    x * y
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32xmulf64x(x: f64, y: f64) -> f64 {
    x * y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xmulf128(x: f128, y: f128) -> f64 {
    narrow_f128_to_f64(nmul_ro_f128(x, y))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64mulf64x(x: f64, y: f64) -> f64 {
    x * y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f64mulf128(x: f128, y: f128) -> f64 {
    narrow_f128_to_f64(nmul_ro_f128(x, y))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64xmulf128(x: f64, y: f64) -> f64 {
    x * y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32sqrtf32x(x: f64) -> f32 {
    unsafe { fsqrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32sqrtf64(x: f64) -> f32 {
    // Route through `fsqrt` for correct single rounding (round-to-odd).
    unsafe { fsqrt(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32sqrtf64x(x: f64) -> f32 {
    unsafe { fsqrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32sqrtf128(x: f128) -> f32 {
    narrow_f128_to_f32(nsqrt_ro_f128(x))
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xsqrtf64(x: f64) -> f64 {
    unsafe { sqrt(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32xsqrtf64x(x: f64) -> f64 {
    unsafe { sqrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xsqrtf128(x: f128) -> f64 {
    narrow_f128_to_f64(nsqrt_ro_f128(x))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64sqrtf64x(x: f64) -> f64 {
    unsafe { sqrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f64sqrtf128(x: f128) -> f64 {
    narrow_f128_to_f64(nsqrt_ro_f128(x))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64xsqrtf128(x: f64) -> f64 {
    unsafe { sqrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32subf32x(x: f64, y: f64) -> f32 {
    unsafe { fsub(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32subf64(x: f64, y: f64) -> f32 {
    // Route through `fsub` for correct single rounding (round-to-odd).
    unsafe { fsub(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32subf64x(x: f64, y: f64) -> f32 {
    unsafe { fsub(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32subf128(x: f128, y: f128) -> f32 {
    narrow_f128_to_f32(nsub_ro_f128(x, y))
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xsubf64(x: f64, y: f64) -> f64 {
    x - y
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32xsubf64x(x: f64, y: f64) -> f64 {
    x - y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xsubf128(x: f128, y: f128) -> f64 {
    narrow_f128_to_f64(nsub_ro_f128(x, y))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64subf64x(x: f64, y: f64) -> f64 {
    x - y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f64subf128(x: f128, y: f128) -> f64 {
    narrow_f128_to_f64(nsub_ro_f128(x, y))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64xsubf128(x: f64, y: f64) -> f64 {
    x - y
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32fmaf32x(x: f64, y: f64, z: f64) -> f32 {
    unsafe { ffma(x, y, z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32fmaf64(x: f64, y: f64, z: f64) -> f32 {
    // Route through `ffma` for correct single rounding (round-to-odd).
    unsafe { ffma(x, y, z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32fmaf64x(x: f64, y: f64, z: f64) -> f32 {
    unsafe { ffma(x, y, z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32fmaf128(x: f128, y: f128, z: f128) -> f32 {
    narrow_f128_to_f32(nfma_ro_f128(x, y, z))
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xfmaf64(x: f64, y: f64, z: f64) -> f64 {
    unsafe { fma(x, y, z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f32xfmaf64x(x: f64, y: f64, z: f64) -> f64 {
    unsafe { fma(x, y, z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f32xfmaf128(x: f128, y: f128, z: f128) -> f64 {
    narrow_f128_to_f64(nfma_ro_f128(x, y, z))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64fmaf64x(x: f64, y: f64, z: f64) -> f64 {
    unsafe { fma(x, y, z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn f64fmaf128(x: f128, y: f128, z: f128) -> f64 {
    narrow_f128_to_f64(nfma_ro_f128(x, y, z))
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn f64xfmaf128(x: f64, y: f64, z: f64) -> f64 {
    unsafe { fma(x, y, z) }
}

// =========================================================================
// Internal glibc math helpers
// =========================================================================

#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __fpclassifyl(x: f64) -> c_int {
    unsafe { __fpclassify(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __iscanonicall(_x: f64) -> c_int {
    1
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iseqsig(x: f64, y: f64) -> c_int {
    if x == y { 1 } else { 0 }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iseqsigf(x: f32, y: f32) -> c_int {
    if x == y { 1 } else { 0 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __iseqsigl(x: f64, y: f64) -> c_int {
    if x == y { 1 } else { 0 }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __iseqsigf128(x: f128, y: f128) -> c_int {
    // Signaling equality: a NaN operand is a domain error (EDOM + FE_INVALID).
    if x.is_nan() || y.is_nan() {
        unsafe { set_abi_errno(libc::EDOM) };
        return 0;
    }
    (x == y) as c_int
}

fn is_signaling_nan_f64(x: f64) -> bool {
    if !x.is_nan() {
        return false;
    }
    let bits = x.to_bits();
    (bits & 0x0008_0000_0000_0000) == 0 && (bits & 0x0007_FFFF_FFFF_FFFF) != 0
}
fn is_signaling_nan_f32(x: f32) -> bool {
    if !x.is_nan() {
        return false;
    }
    let bits = x.to_bits();
    (bits & 0x0040_0000) == 0 && (bits & 0x003F_FFFF) != 0
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __issignaling(x: f64) -> c_int {
    if is_signaling_nan_f64(x) { 1 } else { 0 }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __issignalingf(x: f32) -> c_int {
    if is_signaling_nan_f32(x) { 1 } else { 0 }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __issignalingl(x: f64) -> c_int {
    if is_signaling_nan_f64(x) { 1 } else { 0 }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __issignalingf128(x: f128) -> c_int {
    // Signaling NaN: max exponent, nonzero mantissa, quiet bit (bit 111) clear.
    let b = x.to_bits();
    let exp = (b >> 112) & 0x7fff;
    let mant = b & ((1u128 << 112) - 1);
    (exp == 0x7fff && mant != 0 && (mant >> 111) & 1 == 0) as c_int
}

#[allow(non_upper_case_globals)]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut signgam: c_int = 0;
#[allow(non_upper_case_globals)]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut __signgam: c_int = 0;

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn matherr(_exc: *mut std::ffi::c_void) -> c_int {
    0
}

/// SVID error-handling mode, `_POSIX_` (2) as in glibc. It was 0 (`_SVID_`),
/// which made glibc's own libm wrappers -- reachable when libm.so.6 is loaded
/// next to fl -- print "asin: DOMAIN error" to stderr on every domain error.
/// It must be writable (`static mut`, `.data`): legacy programs assign
/// `_LIB_VERSION = _IEEE_;`, which faulted on the former `.rodata` constant.
#[allow(non_upper_case_globals)]
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub static mut _LIB_VERSION: c_int = 2;

// =========================================================================
// TS 18661 / C23 type-generic math width aliases
// =========================================================================
//
// Width mapping: f32→float, f32x→double, f64→double, f64x→f64, f128→f64
// On x86-64 we map long double and _Float128 to f64 (double precision).

// --- unary real (f64→f64, f32→f32) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acosf32(x: f32) -> f32 {
    unsafe { acosf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acosf32x(x: f64) -> f64 {
    unsafe { acos(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acosf64(x: f64) -> f64 {
    unsafe { acos(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn acosf64x(x: f64) -> f64 {
    unsafe { acos(x) }
}

#[inline]
fn report_inverse_trig_f128_errors(x: f128, report_errno: bool) {
    // Classify bits so quiet NaNs leave errno and exception flags alone.
    // Binary128 software arithmetic quiets signaling NaNs without raising the
    // hardware flag, so use the existing observable invalid operation here.
    let magnitude = x.to_bits() & !(1_u128 << 127);
    let infinity = 0x7fff_u128 << 112;
    let domain_error = magnitude > (0x3fff_u128 << 112) && magnitude <= infinity;
    let signaling_nan = magnitude > infinity && magnitude & (1_u128 << 111) == 0;
    if domain_error && report_errno {
        set_domain_errno();
    }
    if domain_error || signaling_nan {
        pi_fn_raise_invalid_f64();
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acosf128(x: f128) -> f128 {
    report_inverse_trig_f128_errors(x, true);
    acos_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acoshf32(x: f32) -> f32 {
    unsafe { acoshf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acoshf32x(x: f64) -> f64 {
    unsafe { acosh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acoshf64(x: f64) -> f64 {
    unsafe { acosh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn acoshf64x(x: f64) -> f64 {
    unsafe { acosh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn acoshf128(x: f128) -> f128 {
    // glibc acosh wrapper: EDOM for x<1 (genuine NaN inputs carry no errno).
    if x < 1.0 {
        set_domain_errno();
    }
    acoshl_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinf32(x: f32) -> f32 {
    unsafe { asinf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinf32x(x: f64) -> f64 {
    unsafe { asin(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinf64(x: f64) -> f64 {
    unsafe { asin(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn asinf64x(x: f64) -> f64 {
    unsafe { asin(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinf128(x: f128) -> f128 {
    report_inverse_trig_f128_errors(x, true);
    asin_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinhf32(x: f32) -> f32 {
    unsafe { asinhf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinhf32x(x: f64) -> f64 {
    unsafe { asinh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinhf64(x: f64) -> f64 {
    unsafe { asinh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn asinhf64x(x: f64) -> f64 {
    unsafe { asinh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn asinhf128(x: f128) -> f128 {
    asinhl_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanf32(x: f32) -> f32 {
    unsafe { atanf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanf32x(x: f64) -> f64 {
    unsafe { atan(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanf64(x: f64) -> f64 {
    unsafe { atan(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn atanf64x(x: f64) -> f64 {
    unsafe { atan(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanf128(x: f128) -> f128 {
    atan_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanhf32(x: f32) -> f32 {
    unsafe { atanhf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanhf32x(x: f64) -> f64 {
    unsafe { atanh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanhf64(x: f64) -> f64 {
    unsafe { atanh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn atanhf64x(x: f64) -> f64 {
    unsafe { atanh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atanhf128(x: f128) -> f128 {
    // glibc atanh wrapper: ERANGE pole at |x|==1, EDOM for |x|>1.
    let ax = x.abs();
    if ax == 1.0 {
        set_range_errno();
    } else if ax > 1.0 {
        set_domain_errno();
    }
    atanhl_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cbrtf32(x: f32) -> f32 {
    unsafe { cbrtf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cbrtf32x(x: f64) -> f64 {
    unsafe { cbrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cbrtf64(x: f64) -> f64 {
    unsafe { cbrt(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cbrtf64x(x: f64) -> f64 {
    unsafe { cbrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cbrtf128(x: f128) -> f128 {
    cbrt_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ceilf32(x: f32) -> f32 {
    unsafe { ceilf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ceilf32x(x: f64) -> f64 {
    unsafe { ceil(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ceilf64(x: f64) -> f64 {
    unsafe { ceil(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ceilf64x(x: f64) -> f64 {
    unsafe { ceil(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ceilf128(x: f128) -> f128 {
    finite_ceilf128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cosf32(x: f32) -> f32 {
    unsafe { cosf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cosf32x(x: f64) -> f64 {
    unsafe { cos(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cosf64(x: f64) -> f64 {
    unsafe { cos(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cosf64x(x: f64) -> f64 {
    unsafe { cos(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cosf128(x: f128) -> f128 {
    cosl_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn coshf32(x: f32) -> f32 {
    unsafe { coshf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn coshf32x(x: f64) -> f64 {
    unsafe { cosh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn coshf64(x: f64) -> f64 {
    unsafe { cosh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn coshf64x(x: f64) -> f64 {
    unsafe { cosh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn coshf128(x: f128) -> f128 {
    let r = coshl_f128(x);
    if x.is_finite() && r.is_infinite() {
        set_range_errno(); // overflow
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erff32(x: f32) -> f32 {
    unsafe { erff(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erff32x(x: f64) -> f64 {
    unsafe { erf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erff64(x: f64) -> f64 {
    unsafe { erf(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn erff64x(x: f64) -> f64 {
    unsafe { erf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erff128(x: f128) -> f128 {
    erfl_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erfcf32(x: f32) -> f32 {
    unsafe { erfcf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erfcf32x(x: f64) -> f64 {
    unsafe { erfc(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erfcf64(x: f64) -> f64 {
    unsafe { erfc(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn erfcf64x(x: f64) -> f64 {
    unsafe { erfc(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn erfcf128(x: f128) -> f128 {
    erfcl_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn expf32(x: f32) -> f32 {
    unsafe { expf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn expf32x(x: f64) -> f64 {
    unsafe { exp(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn expf64(x: f64) -> f64 {
    unsafe { exp(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn expf64x(x: f64) -> f64 {
    unsafe { exp(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn expf128(x: f128) -> f128 {
    let r = expl_f128(x);
    // glibc's exp wrapper: ERANGE on overflow (finite x → inf) / underflow
    // (finite x → 0). x == -inf → 0 legitimately (x not finite, no errno).
    if x.is_finite() && (r.is_infinite() || r == 0.0) {
        set_range_errno();
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10f32(x: f32) -> f32 {
    unsafe { exp10f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10f32x(x: f64) -> f64 {
    unsafe { exp10(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10f64(x: f64) -> f64 {
    unsafe { exp10(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn exp10f64x(x: f64) -> f64 {
    unsafe { exp10(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp10f128(x: f128) -> f128 {
    let r = exp10l_f128(x);
    if x.is_finite() && (r.is_infinite() || r == 0.0) {
        set_range_errno(); // overflow / underflow
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2f32(x: f32) -> f32 {
    unsafe { exp2f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2f32x(x: f64) -> f64 {
    unsafe { exp2(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2f64(x: f64) -> f64 {
    unsafe { exp2(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn exp2f64x(x: f64) -> f64 {
    unsafe { exp2(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn exp2f128(x: f128) -> f128 {
    const LN2: f128 = 0.6931471805599453094172321214581765680755f128;
    let r = expl_f128(x * LN2);
    if x.is_finite() && (r.is_infinite() || r == 0.0) {
        set_range_errno();
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn expm1f32(x: f32) -> f32 {
    unsafe { expm1f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn expm1f32x(x: f64) -> f64 {
    unsafe { expm1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn expm1f64(x: f64) -> f64 {
    unsafe { expm1(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn expm1f64x(x: f64) -> f64 {
    unsafe { expm1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn expm1f128(x: f128) -> f128 {
    let r = expm1l_f128(x);
    if x.is_finite() && r.is_infinite() {
        set_range_errno(); // overflow
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fabsf32(x: f32) -> f32 {
    unsafe { fabsf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fabsf32x(x: f64) -> f64 {
    unsafe { fabs(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fabsf64(x: f64) -> f64 {
    unsafe { fabs(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fabsf64x(x: f64) -> f64 {
    unsafe { fabs(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fabsf128(x: f128) -> f128 {
    f128::from_bits(x.to_bits() & !(1u128 << 127))
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn floorf32(x: f32) -> f32 {
    unsafe { floorf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn floorf32x(x: f64) -> f64 {
    unsafe { floor(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn floorf64(x: f64) -> f64 {
    unsafe { floor(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn floorf64x(x: f64) -> f64 {
    unsafe { floor(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn floorf128(x: f128) -> f128 {
    finite_floorf128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf32(x: f32) -> f32 {
    unsafe { lgammaf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf32x(x: f64) -> f64 {
    unsafe { lgamma(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf64(x: f64) -> f64 {
    unsafe { lgamma(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn lgammaf64x(x: f64) -> f64 {
    unsafe { lgamma(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lgammaf128(x: f128) -> f128 {
    let mut sign = 1;
    let result = unsafe { lgammaf128_r(x, &mut sign) };
    unsafe {
        signgam = sign;
        __signgam = sign;
    }
    result
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logf32(x: f32) -> f32 {
    unsafe { logf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logf32x(x: f64) -> f64 {
    unsafe { log(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logf64(x: f64) -> f64 {
    unsafe { log(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn logf64x(x: f64) -> f64 {
    unsafe { log(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logf128(x: f128) -> f128 {
    let r = logl_f128(x);
    // glibc log wrapper: pole error ERANGE at 0, domain error EDOM for x<0.
    if x == 0.0 {
        set_range_errno();
    } else if x < 0.0 {
        set_domain_errno();
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10f32(x: f32) -> f32 {
    unsafe { log10f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10f32x(x: f64) -> f64 {
    unsafe { log10(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10f64(x: f64) -> f64 {
    unsafe { log10(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn log10f64x(x: f64) -> f64 {
    unsafe { log10(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log10f128(x: f128) -> f128 {
    let r = log10l_f128(x);
    if x == 0.0 {
        set_range_errno(); // pole
    } else if x < 0.0 {
        set_domain_errno();
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log1pf32(x: f32) -> f32 {
    unsafe { log1pf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log1pf32x(x: f64) -> f64 {
    unsafe { log1p(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log1pf64(x: f64) -> f64 {
    unsafe { log1p(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn log1pf64x(x: f64) -> f64 {
    unsafe { log1p(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log1pf128(x: f128) -> f128 {
    let r = log1pl_f128(x);
    // glibc log1p wrapper: ERANGE pole at x==-1, EDOM for x<-1.
    if x == -1.0 {
        set_range_errno();
    } else if x < -1.0 {
        set_domain_errno();
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2f32(x: f32) -> f32 {
    unsafe { log2f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2f32x(x: f64) -> f64 {
    unsafe { log2(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2f64(x: f64) -> f64 {
    unsafe { log2(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn log2f64x(x: f64) -> f64 {
    unsafe { log2(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn log2f128(x: f128) -> f128 {
    let r = log2l_f128(x);
    if x == 0.0 {
        set_range_errno(); // pole
    } else if x < 0.0 {
        set_domain_errno();
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logbf32(x: f32) -> f32 {
    unsafe { logbf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logbf32x(x: f64) -> f64 {
    unsafe { logb(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logbf64(x: f64) -> f64 {
    unsafe { logb(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn logbf64x(x: f64) -> f64 {
    unsafe { logb(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn logbf128(x: f128) -> f128 {
    let bits = x.to_bits();
    let exp_field = (bits >> 112) & 0x7fff;
    let mant = bits & ((1u128 << 112) - 1);
    if exp_field == 0x7fff {
        return if mant == 0 { x.abs() } else { x }; // inf -> +inf, nan -> nan
    }
    if exp_field == 0 && mant == 0 {
        return f128::from_bits(0xffff_u128 << 112); // logb(0) = -inf
    }
    f128_unbiased_exp(bits) as f128
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nearbyintf32(x: f32) -> f32 {
    unsafe { nearbyintf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nearbyintf32x(x: f64) -> f64 {
    unsafe { nearbyint(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nearbyintf64(x: f64) -> f64 {
    unsafe { nearbyint(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nearbyintf64x(x: f64) -> f64 {
    unsafe { nearbyint(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nearbyintf128(x: f128) -> f128 {
    round_f128_current_mode(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rintf32(x: f32) -> f32 {
    unsafe { rintf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rintf32x(x: f64) -> f64 {
    unsafe { rint(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rintf64(x: f64) -> f64 {
    unsafe { rint(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn rintf64x(x: f64) -> f64 {
    unsafe { rint(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn rintf128(x: f128) -> f128 {
    // Honours the dynamic rounding mode, like nearbyint/lrint/llrint and like
    // glibc -- see the note on `round_f128_nearest` for the measurement that
    // overturned the previous "glibc ignores the mode here" claim.
    round_f128_current_mode(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn roundf32(x: f32) -> f32 {
    unsafe { roundf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn roundf32x(x: f64) -> f64 {
    unsafe { round(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn roundf64(x: f64) -> f64 {
    unsafe { round(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn roundf64x(x: f64) -> f64 {
    unsafe { round(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn roundf128(x: f128) -> f128 {
    finite_roundf128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinf32(x: f32) -> f32 {
    unsafe { sinf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinf32x(x: f64) -> f64 {
    unsafe { sin(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinf64(x: f64) -> f64 {
    unsafe { sin(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn sinf64x(x: f64) -> f64 {
    unsafe { sin(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinf128(x: f128) -> f128 {
    sinl_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinhf32(x: f32) -> f32 {
    unsafe { sinhf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinhf32x(x: f64) -> f64 {
    unsafe { sinh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinhf64(x: f64) -> f64 {
    unsafe { sinh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn sinhf64x(x: f64) -> f64 {
    unsafe { sinh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sinhf128(x: f128) -> f128 {
    let r = sinhl_f128(x);
    if x.is_finite() && r.is_infinite() {
        set_range_errno(); // overflow
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sqrtf32(x: f32) -> f32 {
    unsafe { sqrtf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sqrtf32x(x: f64) -> f64 {
    unsafe { sqrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sqrtf64(x: f64) -> f64 {
    unsafe { sqrt(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn sqrtf64x(x: f64) -> f64 {
    unsafe { sqrt(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sqrtf128(x: f128) -> f128 {
    // The f128 sqrt intrinsic is IEEE correctly-rounded (byte-exact vs glibc).
    //
    // The domain error was missing, exactly as in `fmodf128` and for the same
    // reason: conformance_diff_f128_round_sqrt never reached glibc, so nothing
    // reported that glibc sets EDOM for sqrt of a negative. The f64 `sqrt`
    // above has always set it.
    // Same negative-QNaN parity as fmodf128 above, for the same reason.
    if x < 0.0 {
        set_domain_errno();
        return -f128::NAN;
    }
    let out = finite_sqrtf128(x);
    // `x < 0.0`, NOT `x.is_finite() && x < 0.0`: sqrt(-inf) is a domain error
    // too, and glibc sets EDOM for it. The comparison is already false for NaN
    // and for -0.0, so the finiteness guard only excluded the infinity case.
    // Measured: it was the single remaining errno divergence in
    // conformance_diff_f128_round_sqrt after the rest were fixed.
    if x < 0.0 {
        set_domain_errno();
    }
    out
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanf32(x: f32) -> f32 {
    unsafe { tanf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanf32x(x: f64) -> f64 {
    unsafe { tan(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanf64(x: f64) -> f64 {
    unsafe { tan(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn tanf64x(x: f64) -> f64 {
    unsafe { tan(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanf128(x: f128) -> f128 {
    tanl_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanhf32(x: f32) -> f32 {
    unsafe { tanhf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanhf32x(x: f64) -> f64 {
    unsafe { tanh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanhf64(x: f64) -> f64 {
    unsafe { tanh(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn tanhf64x(x: f64) -> f64 {
    unsafe { tanh(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tanhf128(x: f128) -> f128 {
    tanhl_f128(x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tgammaf32(x: f32) -> f32 {
    unsafe { tgammaf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tgammaf32x(x: f64) -> f64 {
    unsafe { tgamma(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tgammaf64(x: f64) -> f64 {
    unsafe { tgamma(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn tgammaf64x(x: f64) -> f64 {
    unsafe { tgamma(x) }
}
#[inline]
fn f128_overflow_for_rm(neg: bool) -> f128 {
    match active_rounding_mode() {
        ARCH_FE_TOWARDZERO => {
            if neg {
                -f128::MAX
            } else {
                f128::MAX
            }
        }
        ARCH_FE_DOWNWARD => {
            if neg {
                f128::NEG_INFINITY
            } else {
                f128::MAX
            }
        }
        ARCH_FE_UPWARD => {
            if neg {
                -f128::MAX
            } else {
                f128::INFINITY
            }
        }
        _ => {
            if neg {
                f128::NEG_INFINITY
            } else {
                f128::INFINITY
            }
        }
    }
}

fn f128_underflow_for_rm(neg: bool) -> f128 {
    let rm = active_rounding_mode();
    let min_sub = f128::from_bits(1);
    match rm {
        ARCH_FE_UPWARD => {
            if neg {
                -0.0f128
            } else {
                min_sub
            }
        }
        ARCH_FE_DOWNWARD => {
            if neg {
                -min_sub
            } else {
                0.0f128
            }
        }
        _ => {
            if neg {
                -0.0f128
            } else {
                0.0f128
            }
        }
    }
}

fn f256_exp_to_f128(y: F256, neg: bool) -> f128 {
    // f128::MAX ~ exp(11356.5234), f128::MIN_POSITIVE_SUBNORMAL = 2^-16494 ~ exp(-11432.78).
    if y.hi > 11_360.0f128 {
        set_range_errno();
        raise_overflow_fp();
        return f128_overflow_for_rm(neg);
    }
    if y.hi < -11_440.0f128 {
        set_range_errno();
        raise_underflow_fp();
        return f128_underflow_for_rm(neg);
    }
    let ln2 = F256::from_pair_bits(LN2_F256);
    let kf = finite_roundf128(y.hi / ln2.hi);
    let mut k = kf as i32;
    let r = y.sub(ln2.mul_f128(kf));
    // Halve 4 times so |r_s| <= ln(2)/32 < 0.0217; 24-term Taylor converges < 2^-222.
    let r_s = r.ldexp(-4);
    let mut acc = F256::ONE;
    let mut j = 24i32;
    while j >= 1 {
        acc = F256::ONE.add(acc.mul(r_s).div(F256::from_f128(j as f128)));
        j -= 1;
    }
    for _ in 0..4 {
        acc = acc.mul(acc);
    }
    let mut val = acc.to_f128();
    if neg {
        val = -val;
    }
    while k > 16_380 {
        val *= f128::from_bits(((16_380 + 16_383) as u128) << 112);
        k -= 16_380;
    }
    while k < -16_380 {
        val *= f128::from_bits(((-16_380 + 16_383) as u128) << 112);
        k += 16_380;
    }
    if k != 0 {
        val *= f128::from_bits(((k + 16_383) as u128) << 112);
    }
    if val.is_infinite() {
        set_range_errno();
        raise_overflow_fp();
        return f128_overflow_for_rm(neg);
    } else if val == 0.0f128 {
        set_range_errno();
        raise_underflow_fp();
        return f128_underflow_for_rm(neg);
    } else if (val.to_bits() & !(1u128 << 127)) < (1u128 << 112) {
        raise_underflow_fp();
    }
    val
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn tgammaf128(x: f128) -> f128 {
    if x.is_nan() {
        return quiet_nan_f128_with_invalid(x);
    }
    if x == 0.0f128 {
        set_range_errno();
        let _ =
            core::hint::black_box(core::hint::black_box(1.0_f64) / core::hint::black_box(0.0_f64));
        return if x.is_sign_negative() {
            f128::NEG_INFINITY
        } else {
            f128::INFINITY
        };
    }
    if x.is_infinite() {
        if x.is_sign_negative() {
            set_domain_errno();
            raise_invalid_fp();
            return f128::from_bits(0xffff_8000_0000_0000_0000_0000_0000_0000);
        }
        return f128::INFINITY;
    }
    // Small |x| < 1/64 (including subnormals): Gamma(x) = exp(lgamma(1 + x)) / x.
    if x.abs() < (1.0f128 / 64.0f128) {
        let neg = x.is_sign_negative();
        let ax = F256::from_f128(x.abs());
        let ln_mag = if x.abs() < f128::from_bits((16_383u128 - 120) << 112) {
            f256_ln(ax).neg()
        } else {
            lgamma_near_one_f256(F256::from_f128(x)).sub(f256_ln(ax))
        };
        return f256_exp_to_f128(ln_mag, neg);
    }
    if x < 0.0f128 {
        if finite_truncf128(x) == x {
            set_domain_errno();
            raise_invalid_fp();
            return f128::from_bits(0xffff_8000_0000_0000_0000_0000_0000_0000);
        }
        let n = finite_floorf128(-x) as u128;
        let neg = (n & 1) == 0;
        if x < -1_780.0f128 {
            set_range_errno();
            let _ = core::hint::black_box(
                core::hint::black_box(f64::MIN_POSITIVE) * core::hint::black_box(f64::MIN_POSITIVE),
            );
            return f128_underflow_for_rm(neg);
        }
        // Reflection formula in log-space avoids intermediate overflow near -1755:
        // ln|Gamma(x)| = ln(pi) - ln|sin(pi * x)| - lgamma(1 - x).
        let one_minus_x = F256::ONE.sub(F256::from_f128(x));
        let ln_mag = F256::from_pair_bits(LN_PI_F256)
            .sub(f256_ln(f256_abs_sin_pi(x)))
            .sub(lgamma_pos_f256(one_minus_x));
        return f256_exp_to_f128(ln_mag, neg);
    }
    // Positive integers 1..=38 have bit-exact (n-1)! in binary128.
    if x <= 38.0f128 && finite_truncf128(x) == x {
        let mut acc = 1.0f128;
        let n = x as u32;
        for k in 2..n {
            acc *= k as f128;
        }
        return acc;
    }
    if x > 1_756.0f128 {
        set_range_errno();
        let _ = core::hint::black_box(
            core::hint::black_box(f64::MAX) * core::hint::black_box(f64::MAX),
        );
        return f128_overflow_for_rm(false);
    }
    let ln_mag = if (x - 1.0f128).abs() <= (1.0f128 / 64.0f128) {
        lgamma_near_one_f256(F256::from_f128(x).sub(F256::ONE))
    } else if (x - 2.0f128).abs() <= (1.0f128 / 64.0f128) {
        lgamma_near_two_f256(F256::from_f128(x).sub(F256::TWO))
    } else {
        lgamma_pos_f256(F256::from_f128(x))
    };
    f256_exp_to_f128(ln_mag, false)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn truncf32(x: f32) -> f32 {
    unsafe { truncf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn truncf32x(x: f64) -> f64 {
    unsafe { trunc(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn truncf64(x: f64) -> f64 {
    unsafe { trunc(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn truncf64x(x: f64) -> f64 {
    unsafe { trunc(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn truncf128(x: f128) -> f128 {
    finite_truncf128(x)
}

// --- binary real (f64,f64→f64, f32,f32→f32) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2f32(x: f32, y: f32) -> f32 {
    unsafe { atan2f(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2f32x(x: f64, y: f64) -> f64 {
    unsafe { atan2(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2f64(x: f64, y: f64) -> f64 {
    unsafe { atan2(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn atan2f64x(x: f64, y: f64) -> f64 {
    unsafe { atan2(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn atan2f128(y: f128, x: f128) -> f128 {
    atan2_f128(y, x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn copysignf32(x: f32, y: f32) -> f32 {
    unsafe { copysignf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn copysignf32x(x: f64, y: f64) -> f64 {
    unsafe { copysign(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn copysignf64(x: f64, y: f64) -> f64 {
    unsafe { copysign(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn copysignf64x(x: f64, y: f64) -> f64 {
    unsafe { copysign(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn copysignf128(x: f128, y: f128) -> f128 {
    let sign = y.to_bits() & (1u128 << 127);
    f128::from_bits((x.to_bits() & !(1u128 << 127)) | sign)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fdimf32(x: f32, y: f32) -> f32 {
    unsafe { fdimf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fdimf32x(x: f64, y: f64) -> f64 {
    unsafe { fdim(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fdimf64(x: f64, y: f64) -> f64 {
    unsafe { fdim(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fdimf64x(x: f64, y: f64) -> f64 {
    unsafe { fdim(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fdimf128(x: f128, y: f128) -> f128 {
    if x.is_nan() || y.is_nan() {
        return x + y; // NaN propagation
    }
    if x > y {
        let d = x - y;
        if d.is_infinite() && x.is_finite() && y.is_finite() {
            set_range_errno();
        }
        d
    } else {
        0.0
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaxf32(x: f32, y: f32) -> f32 {
    unsafe { fmaxf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaxf32x(x: f64, y: f64) -> f64 {
    unsafe { fmax(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaxf64(x: f64, y: f64) -> f64 {
    unsafe { fmax(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaxf64x(x: f64, y: f64) -> f64 {
    unsafe { fmax(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaxf128(x: f128, y: f128) -> f128 {
    // glibc: isgreaterequal(x,y) ? x : y (returns the first arg on a ±0 tie,
    // unlike Rust's .max() which prefers +0).
    if x.is_nan() {
        y
    } else if y.is_nan() {
        x
    } else if x < y {
        y
    } else {
        x
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminf32(x: f32, y: f32) -> f32 {
    unsafe { fminf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminf32x(x: f64, y: f64) -> f64 {
    unsafe { fmin(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminf64(x: f64, y: f64) -> f64 {
    unsafe { fmin(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fminf64x(x: f64, y: f64) -> f64 {
    unsafe { fmin(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fminf128(x: f128, y: f128) -> f128 {
    // glibc returns the FIRST argument on a ±0 tie, exactly as `fmaxf128` above
    // already documents for its own tie. This comment used to claim the second,
    // and the code implemented that claim: `x < y` sends a tie to `y`. A real
    // glibc oracle disagrees -- fmin(+0,-0) is +0 and fmin(-0,+0) is -0, i.e.
    // the first argument both times. The old claim was presumably checked
    // against the compiler_builtins arm that made conformance_diff_f128_minmax
    // hollow (bd-v0388t), the same way two other "glibc does X" comments in this
    // file turned out to be wrong.
    //
    // C leaves the choice unspecified for equal operands, so this is parity, not
    // correctness. Note fl's separate `fminimumf128` implements the IEEE 754-2019
    // `minimum` semantics and its gate passes -- fmin follows the older minNum
    // behaviour on purpose, which is what C's fmin maps to.
    if x.is_nan() {
        y
    } else if y.is_nan() || x <= y {
        x
    } else {
        y
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmodf32(x: f32, y: f32) -> f32 {
    unsafe { fmodf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmodf32x(x: f64, y: f64) -> f64 {
    unsafe { fmod(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmodf64(x: f64, y: f64) -> f64 {
    unsafe { fmod(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmodf64x(x: f64, y: f64) -> f64 {
    unsafe { fmod(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmodf128(x: f128, y: f128) -> f128 {
    // As with the f64 wrapper, genuine domain errors set EDOM. The f128
    // differential gate resolves glibc's errno accessor independently so a
    // release interposition cannot confuse host and replacement TLS storage.
    if remainder_family_domain_error_f128(x, y) {
        set_domain_errno();
        // The NEGATIVE quiet NaN, not Rust's positive f128::NAN. This is not
        // over-fitting to glibc: 0xffff8000... is the x86 default QNaN ("real
        // indefinite"), i.e. what the hardware itself yields for an invalid
        // operation, and glibc returns it because the FPU produced it. A
        // caller that formats the result sees "-nan" from glibc and "nan" from
        // us -- a difference this project has already had to fix once, in
        // gcvt. C leaves the sign of a returned NaN unspecified, so this is a
        // deliberate parity choice rather than a correctness fix.
        return -f128::NAN;
    }
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    finite_fmodf128(x, y)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn hypotf32(x: f32, y: f32) -> f32 {
    unsafe { hypotf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn hypotf32x(x: f64, y: f64) -> f64 {
    unsafe { hypot(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn hypotf64(x: f64, y: f64) -> f64 {
    unsafe { hypot(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn hypotf64x(x: f64, y: f64) -> f64 {
    unsafe { hypot(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn hypotf128(x: f128, y: f128) -> f128 {
    let r = hypot_f128(x, y);
    // glibc's hypot wrapper sets ERANGE when finite operands overflow to inf.
    if r.is_infinite() && x.is_finite() && y.is_finite() {
        set_range_errno();
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextafterf32(x: f32, y: f32) -> f32 {
    unsafe { nextafterf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextafterf32x(x: f64, y: f64) -> f64 {
    unsafe { nextafter(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextafterf64(x: f64, y: f64) -> f64 {
    unsafe { nextafter(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nextafterf64x(x: f64, y: f64) -> f64 {
    unsafe { nextafter(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nextafterf128(x: f128, y: f128) -> f128 {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if x == y {
        return y;
    }
    let r = if x < y { x.next_up() } else { x.next_down() };
    // glibc raises ERANGE when the result's exponent field is 0 (subnormal or
    // zero) or it overflowed a finite x to infinity.
    let r_exp = (r.to_bits() >> 112) & 0x7fff;
    if (x.is_finite() && r.is_infinite()) || (r_exp == 0 && x != 0.0) {
        set_range_errno();
    }
    r
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn powf32(x: f32, y: f32) -> f32 {
    unsafe { powf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn powf32x(x: f64, y: f64) -> f64 {
    unsafe { pow(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn powf64(x: f64, y: f64) -> f64 {
    unsafe { pow(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn powf64x(x: f64, y: f64) -> f64 {
    unsafe { pow(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn powf128(x: f128, y: f128) -> f128 {
    let z = powl_f128(x, y);
    // glibc w_pow wrapper: EDOM (neg**non-int), ERANGE (pole/overflow/underflow).
    if !z.is_finite() {
        if x.is_finite() && y.is_finite() {
            if z.is_nan() {
                set_domain_errno();
            } else {
                set_range_errno();
            }
        }
    } else if z == 0.0 && x.is_finite() && x != 0.0 && y.is_finite() {
        set_range_errno();
    }
    z
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remainderf32(x: f32, y: f32) -> f32 {
    unsafe { remainderf(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remainderf32x(x: f64, y: f64) -> f64 {
    unsafe { remainder(x, y) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remainderf64(x: f64, y: f64) -> f64 {
    unsafe { remainder(x, y) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn remainderf64x(x: f64, y: f64) -> f64 {
    unsafe { remainder(x, y) }
}
/// IEEE remainder for binary128: x - n*y where n = round-to-nearest-even(x/y).
/// Exact (built from fmod + an exact tie-break), no rounding.
fn remainder_f128(x: f128, y: f128) -> f128 {
    let ax = x.abs();
    let ay = y.abs();
    let mut r = finite_fmodf128(ax, ay); // fmod: r in [0, ay)
    let two_r = r + r; // exact (no overflow: r < ay)
    if two_r > ay {
        r -= ay;
    } else if two_r == ay {
        // Tie -> round to even quotient. The quotient n is even iff
        // fmod(ax, 2*ay) < ay (mod-2y keeps the low quotient bit).
        let two_ay = ay + ay;
        if finite_fmodf128(ax, two_ay) >= ay {
            r -= ay;
        }
    }
    if x.is_sign_negative() { -r } else { r }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remainderf128(x: f128, y: f128) -> f128 {
    let ax = x.abs();
    let ay = y.abs();
    if x.is_nan() || y.is_nan() {
        return x + y; // NaN propagation, no errno
    }
    if ay == 0.0 || ax.is_infinite() {
        unsafe { set_abi_errno(libc::EDOM) };
        // glibc returns a negative quiet NaN for the domain error.
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
    }
    remainder_f128(x, y)
}

// --- ternary real ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaf32(x: f32, y: f32, z: f32) -> f32 {
    unsafe { fmaf(x, y, z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaf32x(x: f64, y: f64, z: f64) -> f64 {
    unsafe { fma(x, y, z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaf64(x: f64, y: f64, z: f64) -> f64 {
    unsafe { fma(x, y, z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn fmaf64x(x: f64, y: f64, z: f64) -> f64 {
    unsafe { fma(x, y, z) }
}
#[inline]
fn mul_u128_wide(a: u128, b: u128) -> (u128, u128) {
    let a_lo = a as u64 as u128;
    let a_hi = a >> 64;
    let b_lo = b as u64 as u128;
    let b_hi = b >> 64;

    let ll = a_lo * b_lo;
    let lh = a_lo * b_hi;
    let hl = a_hi * b_lo;
    let hh = a_hi * b_hi;

    let mid = (ll >> 64) + (lh as u64 as u128) + (hl as u64 as u128);
    let lo = (ll as u64 as u128) | ((mid as u64 as u128) << 64);
    let hi = hh + (lh >> 64) + (hl >> 64) + (mid >> 64);
    (hi, lo)
}

#[inline]
fn add_384(a: [u128; 3], b: [u128; 3]) -> [u128; 3] {
    let (w0, c0) = a[0].overflowing_add(b[0]);
    let (t1, c1a) = a[1].overflowing_add(b[1]);
    let (w1, c1b) = t1.overflowing_add(u128::from(c0));
    let w2 = a[2].wrapping_add(b[2]).wrapping_add(u128::from(c1a || c1b));
    [w0, w1, w2]
}

#[inline]
fn sub_384(a: [u128; 3], b: [u128; 3]) -> [u128; 3] {
    let (w0, b0) = a[0].overflowing_sub(b[0]);
    let (t1, b1a) = a[1].overflowing_sub(b[1]);
    let (w1, b1b) = t1.overflowing_sub(u128::from(b0));
    let w2 = a[2].wrapping_sub(b[2]).wrapping_sub(u128::from(b1a || b1b));
    [w0, w1, w2]
}

#[inline]
fn cmp_384(a: [u128; 3], b: [u128; 3]) -> core::cmp::Ordering {
    a[2].cmp(&b[2])
        .then_with(|| a[1].cmp(&b[1]))
        .then_with(|| a[0].cmp(&b[0]))
}

#[inline]
fn leading_zeros_384(a: [u128; 3]) -> u32 {
    if a[2] != 0 {
        a[2].leading_zeros()
    } else if a[1] != 0 {
        128 + a[1].leading_zeros()
    } else {
        256 + a[0].leading_zeros()
    }
}

#[inline]
fn shl_384(a: [u128; 3], shift: u32) -> [u128; 3] {
    if shift == 0 {
        return a;
    }
    if shift >= 384 {
        return [0, 0, 0];
    }
    if shift >= 256 {
        let s = shift - 256;
        return [0, 0, a[0] << s];
    }
    if shift >= 128 {
        let s = shift - 128;
        if s == 0 {
            return [0, a[0], a[1]];
        }
        return [0, a[0] << s, (a[1] << s) | (a[0] >> (128 - s))];
    }
    let inv = 128 - shift;
    [
        a[0] << shift,
        (a[1] << shift) | (a[0] >> inv),
        (a[2] << shift) | (a[1] >> inv),
    ]
}

#[inline]
fn shr_384_sticky(a: [u128; 3], shift: u32) -> [u128; 3] {
    if shift == 0 {
        return a;
    }
    if shift >= 384 {
        let sticky = u128::from((a[0] | a[1] | a[2]) != 0);
        return [sticky, 0, 0];
    }
    if shift >= 256 {
        let s = shift - 256;
        let shifted_out = a[0] != 0 || a[1] != 0 || (s > 0 && (a[2] << (128 - s)) != 0);
        let w0 = (a[2] >> s) | u128::from(shifted_out);
        return [w0, 0, 0];
    }
    if shift >= 128 {
        let s = shift - 128;
        if s == 0 {
            let shifted_out = a[0] != 0;
            return [a[1] | u128::from(shifted_out), a[2], 0];
        }
        let inv = 128 - s;
        let shifted_out = a[0] != 0 || (a[1] << inv) != 0;
        let w0 = ((a[1] >> s) | (a[2] << inv)) | u128::from(shifted_out);
        let w1 = a[2] >> s;
        return [w0, w1, 0];
    }
    let inv = 128 - shift;
    let shifted_out = (a[0] << inv) != 0;
    let w0 = ((a[0] >> shift) | (a[1] << inv)) | u128::from(shifted_out);
    let w1 = (a[1] >> shift) | (a[2] << inv);
    let w2 = a[2] >> shift;
    [w0, w1, w2]
}

#[inline]
fn unpack_f128_nonzero(bits: u128) -> (bool, i32, u128) {
    const FRAC_MASK: u128 = (1u128 << 112) - 1;
    let neg = (bits >> 127) != 0;
    let raw_exp = ((bits >> 112) & 0x7fff) as i32;
    let frac = bits & FRAC_MASK;
    if raw_exp != 0 {
        (neg, raw_exp - 16_383, frac | (1u128 << 112))
    } else {
        let lz = frac.leading_zeros() as i32;
        let shift = lz - 15;
        (neg, 1 - 16_383 - shift, frac << (shift as u32))
    }
}

/// Pure-integer IEEE 754-2008 binary128 fused multiply-add (`x * y + z`).
///
/// Never calls `f128::mul_add` (which `-Wl,-Bsymbolic-functions` would bind
/// back to our own exported `fmaf128` symbol). Handles all 4 IEEE rounding
/// modes (`FE_TONEAREST`, `FE_DOWNWARD`, `FE_UPWARD`, `FE_TOWARDZERO`),
/// subnormals, massive cancellation, overflow, underflow, signed zero, and NaN
/// quieting without any host libm dependency.
fn soft_fma_f128_core(x: f128, y: f128, z: f128, rm: c_int, raise_flags: bool) -> f128 {
    soft_fma_f128_impl(x, y, z, rm, raise_flags, false)
}

fn soft_fma_f128_impl(
    x: f128,
    y: f128,
    z: f128,
    rm: c_int,
    raise_flags: bool,
    round_to_odd: bool,
) -> f128 {
    const SIGN_MASK: u128 = 1u128 << 127;
    const EXP_INF: u128 = 0x7fff_u128 << 112;
    const FRAC_MASK: u128 = (1u128 << 112) - 1;
    const QNAN_BIT: u128 = 1u128 << 111;
    const CANONICAL_NEG_QNAN: u128 = (0xffff_u128 << 112) | QNAN_BIT;

    let xb = x.to_bits();
    let yb = y.to_bits();
    let zb = z.to_bits();
    let x_abs = xb & !SIGN_MASK;
    let y_abs = yb & !SIGN_MASK;
    let z_abs = zb & !SIGN_MASK;

    let x_nan = x_abs > EXP_INF;
    let y_nan = y_abs > EXP_INF;
    let z_nan = z_abs > EXP_INF;
    let x_inf = x_abs == EXP_INF;
    let y_inf = y_abs == EXP_INF;
    let z_inf = z_abs == EXP_INF;
    let x_zero = x_abs == 0;
    let y_zero = y_abs == 0;
    let z_zero = z_abs == 0;
    let zero_times_inf = (x_zero && y_inf) || (x_inf && y_zero);

    if x_nan || y_nan || z_nan {
        let any_snan = (x_nan && (xb & QNAN_BIT) == 0)
            || (y_nan && (yb & QNAN_BIT) == 0)
            || (z_nan && (zb & QNAN_BIT) == 0);
        if raise_flags && (any_snan || zero_times_inf) {
            let _ = core::hint::black_box(
                core::hint::black_box(0.0_f64) / core::hint::black_box(0.0_f64),
            );
        }
        let chosen = if x_nan {
            xb
        } else if y_nan {
            yb
        } else if zero_times_inf {
            CANONICAL_NEG_QNAN
        } else {
            zb
        };
        return f128::from_bits(chosen | QNAN_BIT);
    }

    if zero_times_inf {
        if raise_flags {
            if round_to_odd {
                set_domain_errno();
            }
            let _ = core::hint::black_box(
                core::hint::black_box(0.0_f64) / core::hint::black_box(0.0_f64),
            );
        }
        return f128::from_bits(CANONICAL_NEG_QNAN);
    }

    let p_neg = ((xb ^ yb) >> 127) != 0;
    if x_inf || y_inf {
        if z_inf && (((zb >> 127) != 0) != p_neg) {
            if raise_flags {
                if round_to_odd {
                    set_domain_errno();
                }
                let _ = core::hint::black_box(
                    core::hint::black_box(0.0_f64) / core::hint::black_box(0.0_f64),
                );
            }
            return f128::from_bits(CANONICAL_NEG_QNAN);
        }
        return f128::from_bits((u128::from(p_neg) << 127) | EXP_INF);
    }

    if z_inf {
        return z;
    }

    if x_zero || y_zero {
        if z_zero {
            let z_neg = (zb >> 127) != 0;
            let neg = if p_neg == z_neg {
                p_neg
            } else {
                rm == ARCH_FE_DOWNWARD
            };
            return f128::from_bits(u128::from(neg) << 127);
        }
        return z;
    }

    let (xn, ex, sx) = unpack_f128_nonzero(xb);
    let (yn, ey, sy) = unpack_f128_nonzero(yb);
    let prod_neg = xn ^ yn;
    let (mut p_hi, mut p_lo) = mul_u128_wide(sx, sy);
    let mut ep = ex + ey;
    if (p_hi & (1u128 << 97)) != 0 {
        ep += 1;
    } else {
        p_hi = (p_hi << 1) | (p_lo >> 127);
        p_lo <<= 1;
    }
    // Place 226-bit product with MSB at bit 382 (shift left by 157 = 128 + 29).
    let p_aligned = [0u128, p_lo << 29, (p_hi << 29) | (p_lo >> 99)];

    let (sum, res_neg, base_exp) = if z_zero {
        (p_aligned, prod_neg, ep)
    } else {
        let (zn, ez, sz) = unpack_f128_nonzero(zb);
        // Place 113-bit addend with MSB at bit 382 (shift left by 270 = 256 + 14).
        let z_aligned = [0u128, 0u128, sz << 14];
        let (big, big_neg, small, small_neg, exp_hi, diff) = if ep >= ez {
            (p_aligned, prod_neg, z_aligned, zn, ep, (ep - ez) as u32)
        } else {
            (z_aligned, zn, p_aligned, prod_neg, ez, (ez - ep) as u32)
        };
        let small_shifted = shr_384_sticky(small, diff);
        if big_neg == small_neg {
            (add_384(big, small_shifted), big_neg, exp_hi)
        } else {
            match cmp_384(big, small_shifted) {
                core::cmp::Ordering::Equal => {
                    let neg = rm == ARCH_FE_DOWNWARD;
                    return f128::from_bits(u128::from(neg) << 127);
                }
                core::cmp::Ordering::Greater => (sub_384(big, small_shifted), big_neg, exp_hi),
                core::cmp::Ordering::Less => (sub_384(small_shifted, big), small_neg, exp_hi),
            }
        }
    };

    let lz = leading_zeros_384(sum);
    let norm = shl_384(sum, lz);
    let res_exp = base_exp + 1 - (lz as i32);

    let mut sig = norm[2] >> 15; // 113 bits, MSB at bit 112
    let mut round_bit = ((norm[2] >> 14) & 1) != 0;
    let mut sticky = (norm[2] & ((1u128 << 14) - 1)) != 0 || norm[1] != 0 || norm[0] != 0;

    let mut biased_exp = if res_exp < -16_382 {
        let sub_shift = (-16_382 - res_exp) as u32;
        if sub_shift >= 114 {
            sig = 0;
            round_bit = false;
            sticky = true;
        } else {
            let old_inexact = round_bit || sticky;
            let new_round = ((sig >> (sub_shift - 1)) & 1) != 0;
            let low_mask = if sub_shift == 1 {
                0u128
            } else {
                (1u128 << (sub_shift - 1)) - 1
            };
            let new_sticky = old_inexact || ((sig & low_mask) != 0);
            sig >>= sub_shift;
            round_bit = new_round;
            sticky = new_sticky;
        }
        0i32
    } else {
        res_exp + 16_383
    };

    let inexact = round_bit || sticky;
    if round_to_odd {
        if biased_exp >= 0x7fff {
            if raise_flags {
                raise_overflow_fp();
            }
            return f128::from_bits(
                (u128::from(res_neg) << 127) | (0x7ffe_u128 << 112) | FRAC_MASK,
            );
        }
        if inexact {
            // Boldo–Melquiond round-to-odd on the exact truncated significand:
            // preserves exact single-rounding for all subsequent narrowing casts
            // (f32, f64, x87) under every IEEE-754 rounding mode.
            sig |= 1;
        }
        return f128::from_bits(
            (u128::from(res_neg) << 127) | ((biased_exp as u128) << 112) | (sig & FRAC_MASK),
        );
    }
    let inc = match rm {
        ARCH_FE_DOWNWARD => res_neg && inexact,
        ARCH_FE_UPWARD => !res_neg && inexact,
        ARCH_FE_TOWARDZERO => false,
        _ => round_bit && (sticky || (sig & 1) != 0),
    };
    if inc {
        sig += 1;
        if biased_exp == 0 && sig == (1u128 << 112) {
            biased_exp = 1;
        } else if sig == (1u128 << 113) {
            sig >>= 1;
            biased_exp += 1;
        }
    }

    if biased_exp >= 0x7fff {
        if raise_flags {
            let _ = core::hint::black_box(
                core::hint::black_box(f64::MAX) * core::hint::black_box(f64::MAX),
            );
        }
        let max_finite = rm == ARCH_FE_TOWARDZERO
            || (rm == ARCH_FE_DOWNWARD && !res_neg)
            || (rm == ARCH_FE_UPWARD && res_neg);
        if max_finite {
            return f128::from_bits(
                (u128::from(res_neg) << 127) | (0x7ffe_u128 << 112) | FRAC_MASK,
            );
        }
        return f128::from_bits((u128::from(res_neg) << 127) | EXP_INF);
    }

    if raise_flags {
        if biased_exp == 0 && inexact {
            let _ = core::hint::black_box(
                core::hint::black_box(f64::MIN_POSITIVE) * core::hint::black_box(f64::MIN_POSITIVE),
            );
        } else if inexact {
            let _ = core::hint::black_box(
                core::hint::black_box(1.0_f64) + core::hint::black_box(1.0e-30_f64),
            );
        }
    }

    f128::from_bits(
        (u128::from(res_neg) << 127) | ((biased_exp as u128) << 112) | (sig & FRAC_MASK),
    )
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn fmaf128(x: f128, y: f128, z: f128) -> f128 {
    soft_fma_f128_core(x, y, z, active_rounding_mode(), true)
}

// --- unary → c_int ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ilogbf32(x: f32) -> c_int {
    unsafe { ilogbf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ilogbf32x(x: f64) -> c_int {
    unsafe { ilogb(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ilogbf64(x: f64) -> c_int {
    unsafe { ilogb(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ilogbf64x(x: f64) -> c_int {
    unsafe { ilogb(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ilogbf128(x: f128) -> c_int {
    let bits = x.to_bits();
    let exp_field = (bits >> 112) & 0x7fff;
    let mant = bits & ((1u128 << 112) - 1);
    if exp_field == 0x7fff {
        unsafe { set_abi_errno(libc::EDOM) };
        return if mant == 0 { c_int::MAX } else { c_int::MIN }; // inf -> INT_MAX, nan -> FP_ILOGBNAN
    }
    if exp_field == 0 && mant == 0 {
        unsafe { set_abi_errno(libc::EDOM) };
        return c_int::MIN; // FP_ILOGB0
    }
    f128_unbiased_exp(bits)
}

// --- unary → c_long ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lrintf32(x: f32) -> c_long {
    unsafe { lrintf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lrintf32x(x: f64) -> c_long {
    unsafe { lrint(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lrintf64(x: f64) -> c_long {
    unsafe { lrint(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn lrintf64x(x: f64) -> c_long {
    unsafe { lrint(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lrintf128(x: f128) -> c_long {
    f128_to_i64_sat(round_f128_current_mode(x))
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lroundf32(x: f32) -> c_long {
    unsafe { lroundf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lroundf32x(x: f64) -> c_long {
    unsafe { lround(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lroundf64(x: f64) -> c_long {
    unsafe { lround(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn lroundf64x(x: f64) -> c_long {
    unsafe { lround(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn lroundf128(x: f128) -> c_long {
    f128_to_i64_sat(finite_roundf128(x))
}

// --- unary → i64 ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llrintf32(x: f32) -> i64 {
    unsafe { llrintf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llrintf32x(x: f64) -> i64 {
    unsafe { llrint(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llrintf64(x: f64) -> i64 {
    unsafe { llrint(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn llrintf64x(x: f64) -> i64 {
    unsafe { llrint(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llrintf128(x: f128) -> i64 {
    f128_to_i64_sat(round_f128_current_mode(x))
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llroundf32(x: f32) -> i64 {
    unsafe { llroundf(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llroundf32x(x: f64) -> i64 {
    unsafe { llround(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llroundf64(x: f64) -> i64 {
    unsafe { llround(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn llroundf64x(x: f64) -> i64 {
    unsafe { llround(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn llroundf128(x: f128) -> i64 {
    f128_to_i64_sat(finite_roundf128(x))
}

// --- frexp-like (f, *mut c_int → f) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn frexpf32(x: f32, exp: *mut c_int) -> f32 {
    unsafe { frexpf(x, exp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn frexpf32x(x: f64, exp: *mut c_int) -> f64 {
    unsafe { frexp(x, exp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn frexpf64(x: f64, exp: *mut c_int) -> f64 {
    unsafe { frexp(x, exp) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn frexpf64x(x: f64, exp: *mut c_int) -> f64 {
    unsafe { frexp(x, exp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn frexpf128(x: f128, exp: *mut c_int) -> f128 {
    let bits = x.to_bits();
    let e = ((bits >> 112) & 0x7fff) as i32;
    if e == 0x7fff || x == 0.0 {
        // inf / nan / signed zero: *exp = 0, value unchanged.
        unsafe { *exp = 0 };
        return x;
    }
    let (norm_bits, base_exp) = if e == 0 {
        // Subnormal: renormalize via x * 2^113, then back out the 113.
        let xn = x * f128::from_bits((113u128 + 16383) << 112);
        (xn.to_bits(), ((xn.to_bits() >> 112) & 0x7fff) as i32 - 113)
    } else {
        (bits, e)
    };
    unsafe { *exp = base_exp - 16382 };
    // Mantissa in [0.5, 1): force the exponent field to 0x3FFE.
    f128::from_bits((norm_bits & !(0x7fffu128 << 112)) | (0x3FFEu128 << 112))
}

// --- ldexp/scalbn-like (f, c_int → f) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ldexpf32(x: f32, n: c_int) -> f32 {
    unsafe { ldexpf(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ldexpf32x(x: f64, n: c_int) -> f64 {
    unsafe { ldexp(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ldexpf64(x: f64, n: c_int) -> f64 {
    unsafe { ldexp(x, n) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ldexpf64x(x: f64, n: c_int) -> f64 {
    unsafe { ldexp(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ldexpf128(x: f128, n: c_int) -> f128 {
    scalbn_f128(x, n as i64)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalbnf32(x: f32, n: c_int) -> f32 {
    unsafe { scalbnf(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalbnf32x(x: f64, n: c_int) -> f64 {
    unsafe { scalbn(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalbnf64(x: f64, n: c_int) -> f64 {
    unsafe { scalbn(x, n) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn scalbnf64x(x: f64, n: c_int) -> f64 {
    unsafe { scalbn(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalbnf128(x: f128, n: c_int) -> f128 {
    scalbn_f128(x, n as i64)
}

/// x * 2^n for binary128, via glibc's staged FP-multiply (so the FPU performs
/// the single correct rounding for subnormal/overflow results), then ERANGE on
/// an inf or zero result coming from a finite nonzero x.
fn scalbn_f128(x: f128, n: i64) -> f128 {
    let p_big = f128::from_bits(0x7ffe_u128 << 112); // 2^16383
    let p_min = f128::from_bits(1u128 << 112); // 2^-16382 (smallest normal)
    let p_renorm = f128::from_bits((113u128 + 16383) << 112); // 2^113
    let orig_nonzero_finite = x != 0.0 && x.is_finite();
    let mut x = x;
    let mut n = n;
    if n > 16383 {
        x *= p_big;
        n -= 16383;
        if n > 16383 {
            x *= p_big;
            n -= 16383;
            if n > 16383 {
                n = 16383;
            }
        }
    } else if n < -16382 {
        x *= p_min * p_renorm;
        n += 16382 - 113;
        if n < -16382 {
            x *= p_min * p_renorm;
            n += 16382 - 113;
            if n < -16382 {
                n = -16382;
            }
        }
    }
    let scale = f128::from_bits(((n + 16383) as u128) << 112);
    let r = x * scale;
    // glibc range error: overflow to inf, or a nonzero value flushed to zero.
    if orig_nonzero_finite && (r.is_infinite() || r == 0.0) {
        set_range_errno();
    }
    r
}

/// Cube root for binary128 — verbatim port of glibc's ldbl-128 `__cbrtl`
/// (Cephes/Moshier, sysdeps/ieee754/ldbl-128/s_cbrtl.c): extract power of two
/// with frexp, a degree-5 polynomial on the mantissa in [0.5,1), multiply by
/// cbrt(2^{e mod 3}), reapply the exponent with ldexp, then three Newton
/// iterations `x -= (x - z/x²)/3`. Uses only IEEE-correctly-rounded f128
/// `+ - * /` plus exact frexp/ldexp, so it is byte-exact vs glibc cbrtf128.
fn cbrt_f128(x: f128) -> f128 {
    const CBRT2: f128 = 1.259921049894873164767210607278228350570251f128;
    const CBRT4: f128 = 1.587401051968199474751705639272308260391493f128;
    const CBRT2I: f128 = 0.7937005259840997373758528196361541301957467f128;
    const CBRT4I: f128 = 0.6299605249474365823836053036391141752851257f128;
    const THIRD: f128 = 0.3333333333333333333333333333333333333333f128;

    if !x.is_finite() {
        return x + x;
    }
    if x == 0.0 {
        return x; // preserves the sign of zero
    }
    let (mut x, sign) = if x > 0.0 { (x, 1) } else { (-x, -1) };
    let z = x;

    // frexp: split into mantissa in [0.5,1) and a power-of-two exponent e.
    let mut e: i32;
    {
        let bits = x.to_bits();
        let ef = ((bits >> 112) & 0x7fff) as i32;
        let (norm_bits, base_exp) = if ef == 0 {
            let xn = x * f128::from_bits((113u128 + 16383) << 112); // *2^113
            (xn.to_bits(), ((xn.to_bits() >> 112) & 0x7fff) as i32 - 113)
        } else {
            (bits, ef)
        };
        e = base_exp - 16382;
        x = f128::from_bits((norm_bits & !(0x7fffu128 << 112)) | (0x3FFEu128 << 112));
    }

    // Approximate cube root of the mantissa, peak relative error 1.2e-6.
    x = ((((1.3584464340920900529734e-1f128 * x - 6.3986917220457538402318e-1f128) * x
        + 1.2875551670318751538055e0f128)
        * x
        - 1.4897083391357284957891e0f128)
        * x
        + 1.3304961236013647092521e0f128)
        * x
        + 3.7568280825958912391243e-1f128;

    // exponent divided by 3, scaling the mantissa by cbrt(2^rem).
    let rem;
    if e >= 0 {
        rem = e % 3;
        e /= 3;
        if rem == 1 {
            x *= CBRT2;
        } else if rem == 2 {
            x *= CBRT4;
        }
    } else {
        e = -e;
        rem = e % 3;
        e /= 3;
        if rem == 1 {
            x *= CBRT2I;
        } else if rem == 2 {
            x *= CBRT4I;
        }
        e = -e;
    }

    x = scalbn_f128(x, e as i64);

    // Newton iteration, three times.
    x -= (x - (z / (x * x))) * THIRD;
    x -= (x - (z / (x * x))) * THIRD;
    x -= (x - (z / (x * x))) * THIRD;

    if sign < 0 { -x } else { x }
}

/// True iff `x` is a signaling NaN (binary128): NaN with the quiet bit clear.
fn is_signaling_f128(x: f128) -> bool {
    let b = x.to_bits();
    (b >> 112) & 0x7fff == 0x7fff && (b & ((1u128 << 112) - 1)) != 0 && (b & (1u128 << 111)) == 0
}

/// Borges' "MyHypot3" correction kernel (arXiv:1904.09481). Inputs must be
/// pre-adjusted so ax >= ay >= 0 and squaring ax, ay, (ax-ay) neither overflows
/// nor underflows. Uses f128 sqrt + correctly-rounded `+ - * /`.
fn hypot_kernel_f128(ax: f128, ay: f128) -> f128 {
    let mut h = finite_sqrtf128(ax * ax + ay * ay);
    let (t1, t2);
    if h <= 2.0 * ay {
        let delta = h - ay;
        t1 = ax * (2.0 * delta - ax);
        t2 = (delta - 2.0 * (ax - ay)) * delta;
    } else {
        let delta = h - ax;
        t1 = 2.0 * delta * (ax - 2.0 * ay);
        t2 = (4.0 * delta - ay) * ay + delta * delta;
    }
    h -= (t1 + t2) / (2.0 * h);
    h
}

/// Euclidean distance for binary128 — verbatim port of glibc's ldbl-128
/// `__ieee754_hypotl` (Borges' MyHypot3): scale huge/tiny/widely-varying
/// operands into a safe range, run the correction kernel, unscale. Byte-exact
/// vs glibc; does NOT set errno (the finite alias — the errno wrapper layers on
/// top in `hypotf128`).
fn hypot_f128(x: f128, y: f128) -> f128 {
    let scale = f128::from_bits(8080u128 << 112); // 2^-8303
    let large_val = f128::from_bits((24574u128 << 112) | 0x6a09_e667_f3bc_c908_b2fb_1366_ea95); // 0x1.6a09e667f3bcc908b2fb1366ea95p+8191
    let tiny_val = f128::from_bits(8192u128 << 112); // 2^-8191
    let eps = f128::from_bits(16269u128 << 112); // 2^-114

    if !x.is_finite() || !y.is_finite() {
        if (x.is_infinite() || y.is_infinite()) && !is_signaling_f128(x) && !is_signaling_f128(y) {
            return f128::INFINITY;
        }
        return x + y;
    }

    let x = x.abs();
    let y = y.abs();
    let ax = if x < y { y } else { x };
    let ay = if x < y { x } else { y };

    // ax huge: scale both down.
    if ax > large_val {
        if ay <= ax * eps {
            return ax + ay;
        }
        return hypot_kernel_f128(ax * scale, ay * scale) / scale;
    }
    // ay tiny: scale both up.
    if ay < tiny_val {
        if ax >= ay / eps {
            return ax + ay;
        }
        return hypot_kernel_f128(ax / scale, ay / scale) * scale;
    }
    // Common case.
    if ay <= ax * eps {
        return ax + ay;
    }
    hypot_kernel_f128(ax, ay)
}

/// arctan(k/8) for k = 0..=82, plus pi/2 at index 83 — glibc ldbl-128 table.
#[rustfmt::skip]
static ATAN_TBL_F128: [f128; 84] = [
    0.0000000000000000000000000000000000000000E0f128,
    1.2435499454676143503135484916387102557317E-1f128,
    2.4497866312686415417208248121127581091414E-1f128,
    3.5877067027057222039592006392646049977698E-1f128,
    4.6364760900080611621425623146121440202854E-1f128,
    5.5859931534356243597150821640166127034645E-1f128,
    6.4350110879328438680280922871732263804151E-1f128,
    7.1882999962162450541701415152590465395142E-1f128,
    7.8539816339744830961566084581987572104929E-1f128,
    8.4415398611317100251784414827164750652594E-1f128,
    8.9605538457134395617480071802993782702458E-1f128,
    9.4200004037946366473793717053459358607166E-1f128,
    9.8279372324732906798571061101466601449688E-1f128,
    1.0191413442663497346383429170230636487744E0f128,
    1.0516502125483736674598673120862998296302E0f128,
    1.0808390005411683108871567292171998202703E0f128,
    1.1071487177940905030170654601785370400700E0f128,
    1.1309537439791604464709335155363278047493E0f128,
    1.1525719972156675180401498626127513797495E0f128,
    1.1722738811284763866005949441337046149712E0f128,
    1.1902899496825317329277337748293183376012E0f128,
    1.2068173702852525303955115800565576303133E0f128,
    1.2220253232109896370417417439225704908830E0f128,
    1.2360594894780819419094519711090786987027E0f128,
    1.2490457723982544258299170772810901230778E0f128,
    1.2610933822524404193139408812473357720101E0f128,
    1.2722973952087173412961937498224804940684E0f128,
    1.2827408797442707473628852511364955306249E0f128,
    1.2924966677897852679030914214070816845853E0f128,
    1.3016288340091961438047858503666855921414E0f128,
    1.3101939350475556342564376891719053122733E0f128,
    1.3182420510168370498593302023271362531155E0f128,
    1.3258176636680324650592392104284756311844E0f128,
    1.3329603993374458675538498697331558093700E0f128,
    1.3397056595989995393283037525895557411039E0f128,
    1.3460851583802539310489409282517796256512E0f128,
    1.3521273809209546571891479413898128509842E0f128,
    1.3578579772154994751124898859640585287459E0f128,
    1.3633001003596939542892985278250991189943E0f128,
    1.3684746984165928776366381936948529556191E0f128,
    1.3734007669450158608612719264449611486510E0f128,
    1.3780955681325110444536609641291551522494E0f128,
    1.3825748214901258580599674177685685125566E0f128,
    1.3868528702577214543289381097042486034883E0f128,
    1.3909428270024183486427686943836432060856E0f128,
    1.3948567013423687823948122092044222644895E0f128,
    1.3986055122719575950126700816114282335732E0f128,
    1.4021993871854670105330304794336492676944E0f128,
    1.4056476493802697809521934019958079881002E0f128,
    1.4089588955564736949699075250792569287156E0f128,
    1.4121410646084952153676136718584891599630E0f128,
    1.4152014988178669079462550975833894394929E0f128,
    1.4181469983996314594038603039700989523716E0f128,
    1.4209838702219992566633046424614466661176E0f128,
    1.4237179714064941189018190466107297503086E0f128,
    1.4263547484202526397918060597281265695725E0f128,
    1.4288992721907326964184700745371983590908E0f128,
    1.4313562697035588982240194668401779312122E0f128,
    1.4337301524847089866404719096698873648610E0f128,
    1.4360250423171655234964275337155008780675E0f128,
    1.4382447944982225979614042479354815855386E0f128,
    1.4403930189057632173997301031392126865694E0f128,
    1.4424730991091018200252920599377292525125E0f128,
    1.4444882097316563655148453598508037025938E0f128,
    1.4464413322481351841999668424758804165254E0f128,
    1.4483352693775551917970437843145232637695E0f128,
    1.4501726582147939000905940595923466567576E0f128,
    1.4519559822271314199339700039142990228105E0f128,
    1.4536875822280323362423034480994649820285E0f128,
    1.4553696664279718992423082296859928222270E0f128,
    1.4570043196511885530074841089245667532358E0f128,
    1.4585935117976422128825857356750737658039E0f128,
    1.4601391056210009726721818194296893361233E0f128,
    1.4616428638860188872060496086383008594310E0f128,
    1.4631064559620759326975975316301202111560E0f128,
    1.4645314639038178118428450961503371619177E0f128,
    1.4659193880646627234129855241049975398470E0f128,
    1.4672716522843522691530527207287398276197E0f128,
    1.4685896086876430842559640450619880951144E0f128,
    1.4698745421276027686510391411132998919794E0f128,
    1.4711276743037345918528755717617308518553E0f128,
    1.4723501675822635384916444186631899205983E0f128,
    1.4735431285433308455179928682541563973416E0f128,
    1.5707963267948966192313216916397514420986E0f128,
];

/// Arctangent for binary128 — verbatim port of glibc's ldbl-128 Cephes/Moshier
/// `__atanl` (sysdeps/ieee754/ldbl-128/s_atanl.c). Range-reduce x into a table
/// cell arctan(k/8), reduce the residual with the arctan subtraction identity
/// `t = (x - k/8)/(1 + x·k/8)`, evaluate a rational `t + t³·p(t²)/q(t²)`, and
/// add back the table value. Fully self-contained (no other transcendental),
/// only f128 `+ - * /`, so byte-exact vs glibc.
fn atan_f128(x: f128) -> f128 {
    const P0: f128 = -4.283708356338736809269381409828726405572E1f128;
    const P1: f128 = -8.636132499244548540964557273544599863825E1f128;
    const P2: f128 = -5.713554848244551350855604111031839613216E1f128;
    const P3: f128 = -1.371405711877433266573835355036413750118E1f128;
    const P4: f128 = -8.638214309119210906997318946650189640184E-1f128;
    const Q0: f128 = 1.285112506901621042780814422948906537959E2f128;
    const Q1: f128 = 3.361907253914337187957855834229672347089E2f128;
    const Q2: f128 = 3.180448303864130128268191635189365331680E2f128;
    const Q3: f128 = 1.307244136980865800160844625025280344686E2f128;
    const Q4: f128 = 2.173623741810414221251136181221172551416E1f128;

    let bits = x.to_bits();
    let w0 = (bits >> 96) as u32;
    let sign = w0 & 0x8000_0000 != 0;
    let k0 = w0 & 0x7fff_ffff;

    // NaN / Infinity.
    if k0 >= 0x7fff_0000 {
        if x.is_nan() {
            return x + x;
        }
        return if sign {
            -ATAN_TBL_F128[83]
        } else {
            ATAN_TBL_F128[83]
        };
    }
    // |x| < 2^-58: atan(x) == x to full precision.
    if k0 <= 0x3fc5_0000 {
        return x;
    }
    // |x| > 2^115: saturate to +/- pi/2.
    if k0 >= 0x4072_0000 {
        return if sign {
            -ATAN_TBL_F128[83]
        } else {
            ATAN_TBL_F128[83]
        };
    }

    let x = if sign { -x } else { x };
    let (k, t) = if k0 >= 0x4002_4800 {
        // |x| >= 10.25: t = -1/x, table cell pi/2.
        (83usize, -1.0 / x)
    } else {
        // Index of nearest table element (asymmetric round per fdlibm).
        let ki = (8.0 * x + 0.25) as i32;
        let u = 0.125 * (ki as f128);
        (ki as usize, (x - u) / (1.0 + x * u))
    };

    let u = t * t;
    let p = ((((P4 * u) + P3) * u + P2) * u + P1) * u + P0;
    let q = ((((u + Q4) * u + Q3) * u + Q2) * u + Q1) * u + Q0;
    let u = t * u * p / q + t;
    let u = ATAN_TBL_F128[k] + u;
    if sign { -u } else { u }
}

/// Two-argument arctangent for binary128 — verbatim port of glibc's ldbl-128
/// `__ieee754_atan2l` (sysdeps/ieee754/ldbl-128/e_atan2l.c). All the IEEE
/// special cases, then quadrant placement of `__atanl(|y/x|)`. Depends only on
/// the byte-exact `atan_f128` plus algebraic f128 ops, so it is byte-exact.
fn atan2_f128(y: f128, x: f128) -> f128 {
    const TINY: f128 = 1.0e-4900f128;
    const PI_O_4: f128 = 7.85398163397448309615660845819875699e-01f128;
    const PI_O_2: f128 = 1.57079632679489661923132169163975140e+00f128;
    const PI: f128 = 3.14159265358979323846264338327950280e+00f128;
    const PI_LO: f128 = 8.67181013012378102479704402604335225e-35f128;
    let zero = 0.0f128;

    let xb = x.to_bits();
    let yb = y.to_bits();
    let hx = (xb >> 64) as i64;
    let lx = xb as u64;
    let hy = (yb >> 64) as i64;
    let ly = yb as u64;
    let ix = hx & 0x7fff_ffff_ffff_ffff;
    let iy = hy & 0x7fff_ffff_ffff_ffff;

    // x or y is NaN.
    if (ix as u64 | ((lx | lx.wrapping_neg()) >> 63)) > 0x7fff_0000_0000_0000
        || (iy as u64 | ((ly | ly.wrapping_neg()) >> 63)) > 0x7fff_0000_0000_0000
    {
        return x + y;
    }
    if hx == 0x3fff_0000_0000_0000 && lx == 0 {
        return atan_f128(y); // x == 1.0
    }
    let m = ((hy >> 63) & 1) | ((hx >> 62) & 2); // 2*sign(x)+sign(y)

    // y == 0.
    if iy == 0 && ly == 0 {
        return match m {
            0 | 1 => y,      // atan(+-0,+anything) = +-0
            2 => PI + TINY,  // atan(+0,-anything) = pi
            _ => -PI - TINY, // atan(-0,-anything) = -pi
        };
    }
    // x == 0.
    if ix == 0 && lx == 0 {
        return if hy < 0 {
            -PI_O_2 - TINY
        } else {
            PI_O_2 + TINY
        };
    }
    // x is INF.
    if ix == 0x7fff_0000_0000_0000 {
        if iy == 0x7fff_0000_0000_0000 {
            return match m {
                0 => PI_O_4 + TINY,
                1 => -PI_O_4 - TINY,
                2 => 3.0 * PI_O_4 + TINY,
                _ => -3.0 * PI_O_4 - TINY,
            };
        }
        return match m {
            0 => zero,
            1 => -zero,
            2 => PI + TINY,
            _ => -PI - TINY,
        };
    }
    // y is INF.
    if iy == 0x7fff_0000_0000_0000 {
        return if hy < 0 {
            -PI_O_2 - TINY
        } else {
            PI_O_2 + TINY
        };
    }

    // Compute y/x.
    let k = (iy - ix) >> 48;
    let z = if k > 120 {
        PI_O_2 + 0.5 * PI_LO // |y/x| > 2^120
    } else if hx < 0 && k < -120 {
        zero // |y|/x < -2^120
    } else {
        atan_f128((y / x).abs())
    };
    match m {
        0 => z,                                             // atan(+,+)
        1 => f128::from_bits(z.to_bits() ^ (1u128 << 127)), // atan(-,+) = -z
        2 => PI - (z - PI_LO),                              // atan(+,-)
        _ => (z - PI_LO) - PI,                              // atan(-,-)
    }
}

/// Arcsine for binary128 — verbatim port of glibc's ldbl-128 Sun/fdlibm
/// `__ieee754_asinl` (e_asinl.c). Three rational approximations by range
/// (|x|<0.5 via pS/qS, [0.5625±] via rS/sS, |x|>=0.625 via sqrt((1-|x|)/2) +
/// pS/qS with a hi/lo split of the sqrt). Self-contained (only sqrtl +
/// algebraic f128 ops); polynomials written as sequential Horner statements
/// that reproduce glibc's exact mul-then-add operation order, so byte-exact.
#[allow(clippy::excessive_precision)]
fn asin_f128(x: f128) -> f128 {
    const PIO2_HI: f128 = 1.5707963267948966192313216916397514420986f128;
    const PIO2_LO: f128 = 4.3359050650618905123985220130216759843812E-35f128;
    const PIO4_HI: f128 = 7.8539816339744830961566084581987569936977E-1f128;
    const PS0: f128 = -8.358099012470680544198472400254596543711E2f128;
    const PS1: f128 = 3.674973957689619490312782828051860366493E3f128;
    const PS2: f128 = -6.730729094812979665807581609853656623219E3f128;
    const PS3: f128 = 6.643843795209060298375552684423454077633E3f128;
    const PS4: f128 = -3.817341990928606692235481812252049415993E3f128;
    const PS5: f128 = 1.284635388402653715636722822195716476156E3f128;
    const PS6: f128 = -2.410736125231549204856567737329112037867E2f128;
    const PS7: f128 = 2.219191969382402856557594215833622156220E1f128;
    const PS8: f128 = -7.249056260830627156600112195061001036533E-1f128;
    const PS9: f128 = 1.055923570937755300061509030361395604448E-3f128;
    const QS0: f128 = -5.014859407482408326519083440151745519205E3f128;
    const QS1: f128 = 2.430653047950480068881028451580393430537E4f128;
    const QS2: f128 = -4.997904737193653607449250593976069726962E4f128;
    const QS3: f128 = 5.675712336110456923807959930107347511086E4f128;
    const QS4: f128 = -3.881523118339661268482937768522572588022E4f128;
    const QS5: f128 = 1.634202194895541569749717032234510811216E4f128;
    const QS6: f128 = -4.151452662440709301601820849901296953752E3f128;
    const QS7: f128 = 5.956050864057192019085175976175695342168E2f128;
    const QS8: f128 = -4.175375777334867025769346564600396877176E1f128;
    const RS0: f128 = -5.619049346208901520945464704848780243887E0f128;
    const RS1: f128 = 4.460504162777731472539175700169871920352E1f128;
    const RS2: f128 = -1.317669505315409261479577040530751477488E2f128;
    const RS3: f128 = 1.626532582423661989632442410808596009227E2f128;
    const RS4: f128 = -3.144806644195158614904369445440583873264E1f128;
    const RS5: f128 = -9.806674443470740708765165604769099559553E1f128;
    const RS6: f128 = 5.708468492052010816555762842394927806920E1f128;
    const RS7: f128 = 1.396540499232262112248553357962639431922E1f128;
    const RS8: f128 = -1.126243289311910363001762058295832610344E1f128;
    const RS9: f128 = -4.956179821329901954211277873774472383512E-1f128;
    const RS10: f128 = 3.313227657082367169241333738391762525780E-1f128;
    const SS0: f128 = -4.645814742084009935700221277307007679325E0f128;
    const SS1: f128 = 3.879074822457694323970438316317961918430E1f128;
    const SS2: f128 = -1.221986588013474694623973554726201001066E2f128;
    const SS3: f128 = 1.658821150347718105012079876756201905822E2f128;
    const SS4: f128 = -4.804379630977558197953176474426239748977E1f128;
    const SS5: f128 = -1.004296417397316948114344573811562952793E2f128;
    const SS6: f128 = 7.530281592861320234941101403870010111138E1f128;
    const SS7: f128 = 1.270735595411673647119592092304357226607E1f128;
    const SS8: f128 = -1.815144839646376500705105967064792930282E1f128;
    const SS9: f128 = -7.821597334910963922204235247786840828217E-2f128;
    const ASINR5625: f128 = 5.9740641664535021430381036628424864397707E-1f128;

    let xb = x.to_bits();
    let w0 = (xb >> 96) as u32;
    let neg = w0 & 0x8000_0000 != 0;
    let ix = w0 & 0x7fff_ffff;
    let absx = f128::from_bits(xb & !(1u128 << 127)); // |x|

    if ix >= 0x3fff_0000 {
        // |x| >= 1
        if ix == 0x3fff_0000 && (xb & ((1u128 << 96) - 1)) == 0 {
            return x * PIO2_HI + x * PIO2_LO; // asin(±1) = ±pi/2
        }
        if x.is_nan() {
            return (x - x) / (x - x); // propagate the input NaN
        }
        // asin(|x|>1): glibc's (x-x)/(x-x) is the canonical NEGATIVE qNaN on x86.
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
    }

    let mut flag = false;
    let t;
    if ix < 0x3ffe_0000 {
        // |x| < 0.5
        if ix < 0x3fc6_0000 {
            return x; // |x| < 2^-57: asin(x) == x
        }
        t = x * x;
        flag = true;
    } else if ix < 0x3ffe_4000 {
        // |x| < 0.625: asin(0.5625 + tt) = asinr5625 + tt·rS(tt)/sS(tt)
        let tt = absx - 0.5625;
        let mut p = RS10 * tt + RS9;
        p = p * tt + RS8;
        p = p * tt + RS7;
        p = p * tt + RS6;
        p = p * tt + RS5;
        p = p * tt + RS4;
        p = p * tt + RS3;
        p = p * tt + RS2;
        p = p * tt + RS1;
        p = p * tt + RS0;
        p *= tt;
        let mut q = tt + SS9;
        q = q * tt + SS8;
        q = q * tt + SS7;
        q = q * tt + SS6;
        q = q * tt + SS5;
        q = q * tt + SS4;
        q = q * tt + SS3;
        q = q * tt + SS2;
        q = q * tt + SS1;
        q = q * tt + SS0;
        let r = ASINR5625 + p / q;
        return if neg { -r } else { r };
    } else {
        // 1 > |x| >= 0.625
        let w = 1.0 - absx;
        t = w * 0.5;
    }

    // pS/qS rational on t.
    let mut p = PS9 * t + PS8;
    p = p * t + PS7;
    p = p * t + PS6;
    p = p * t + PS5;
    p = p * t + PS4;
    p = p * t + PS3;
    p = p * t + PS2;
    p = p * t + PS1;
    p = p * t + PS0;
    p *= t;
    let mut q = t + QS8;
    q = q * t + QS7;
    q = q * t + QS6;
    q = q * t + QS5;
    q = q * t + QS4;
    q = q * t + QS3;
    q = q * t + QS2;
    q = q * t + QS1;
    q = q * t + QS0;

    if flag {
        let w = p / q;
        return x + x * w;
    }

    let s = finite_sqrtf128(t);
    let tres = if ix >= 0x3ffe_f333 {
        // |x| > 0.975
        let w = p / q;
        PIO2_HI - (2.0 * (s + s * w) - PIO2_LO)
    } else {
        // hi/lo split of s: clear the low 64 mantissa bits.
        let w = f128::from_bits(s.to_bits() & (!0u128 << 64));
        let c = (t - w * w) / (s + w);
        let r = p / q;
        let pp = 2.0 * s * r - (PIO2_LO - 2.0 * c);
        let qq = PIO4_HI - 2.0 * w;
        PIO4_HI - (pp - qq)
    };
    if neg { -tres } else { tres }
}

/// Arccosine for binary128 — verbatim port of glibc's ldbl-128 `__ieee754_acosl`
/// (e_acosl.c). Five range branches: |x|<2^-113 → pi/2; |x|<0.4375 via
/// pS/qS (acos = pi/2 - asin); [0.4375±] via P/Q; [0.5625±] via rS/sS (acos-
/// specific signs); |x|>=0.625 via acos = 2·asin(sqrt((1-|x|)/2)) with an
/// extended-precision sqrt correction. Self-contained (only sqrtl + algebraic
/// f128); sequential-Horner polynomials reproduce glibc's op order → byte-exact.
#[allow(clippy::excessive_precision)]
fn acos_f128(x: f128) -> f128 {
    const PIO2_HI: f128 = 1.5707963267948966192313216916397514420986f128;
    const PIO2_LO: f128 = 4.3359050650618905123985220130216759843812E-35f128;
    const RS0: f128 = 5.619049346208901520945464704848780243887E0f128;
    const RS1: f128 = -4.460504162777731472539175700169871920352E1f128;
    const RS2: f128 = 1.317669505315409261479577040530751477488E2f128;
    const RS3: f128 = -1.626532582423661989632442410808596009227E2f128;
    const RS4: f128 = 3.144806644195158614904369445440583873264E1f128;
    const RS5: f128 = 9.806674443470740708765165604769099559553E1f128;
    const RS6: f128 = -5.708468492052010816555762842394927806920E1f128;
    const RS7: f128 = -1.396540499232262112248553357962639431922E1f128;
    const RS8: f128 = 1.126243289311910363001762058295832610344E1f128;
    const RS9: f128 = 4.956179821329901954211277873774472383512E-1f128;
    const RS10: f128 = -3.313227657082367169241333738391762525780E-1f128;
    const SS0: f128 = -4.645814742084009935700221277307007679325E0f128;
    const SS1: f128 = 3.879074822457694323970438316317961918430E1f128;
    const SS2: f128 = -1.221986588013474694623973554726201001066E2f128;
    const SS3: f128 = 1.658821150347718105012079876756201905822E2f128;
    const SS4: f128 = -4.804379630977558197953176474426239748977E1f128;
    const SS5: f128 = -1.004296417397316948114344573811562952793E2f128;
    const SS6: f128 = 7.530281592861320234941101403870010111138E1f128;
    const SS7: f128 = 1.270735595411673647119592092304357226607E1f128;
    const SS8: f128 = -1.815144839646376500705105967064792930282E1f128;
    const SS9: f128 = -7.821597334910963922204235247786840828217E-2f128;
    const ACOSR5625: f128 = 9.7338991014954640492751132535550279812151E-1f128;
    const PIMACOSR5625: f128 = 2.1682027434402468335351320579240000860757E0f128;
    const P0: f128 = 2.177690192235413635229046633751390484892E0f128;
    const P1: f128 = -2.848698225706605746657192566166142909573E1f128;
    const P2: f128 = 1.040076477655245590871244795403659880304E2f128;
    const P3: f128 = -1.400087608918906358323551402881238180553E2f128;
    const P4: f128 = 2.221047917671449176051896400503615543757E1f128;
    const P5: f128 = 9.643714856395587663736110523917499638702E1f128;
    const P6: f128 = -5.158406639829833829027457284942389079196E1f128;
    const P7: f128 = -1.578651828337585944715290382181219741813E1f128;
    const P8: f128 = 1.093632715903802870546857764647931045906E1f128;
    const P9: f128 = 5.448925479898460003048760932274085300103E-1f128;
    const P10: f128 = -3.315886001095605268470690485170092986337E-1f128;
    const Q0: f128 = -1.958219113487162405143608843774587557016E0f128;
    const Q1: f128 = 2.614577866876185080678907676023269360520E1f128;
    const Q2: f128 = -9.990858606464150981009763389881793660938E1f128;
    const Q3: f128 = 1.443958741356995763628660823395334281596E2f128;
    const Q4: f128 = -3.206441012484232867657763518369723873129E1f128;
    const Q5: f128 = -1.048560885341833443564920145642588991492E2f128;
    const Q6: f128 = 6.745883931909770880159915641984874746358E1f128;
    const Q7: f128 = 1.806809656342804436118449982647641392951E1f128;
    const Q8: f128 = -1.770150690652438294290020775359580915464E1f128;
    const Q9: f128 = -5.659156469628629327045433069052560211164E-1f128;
    const ACOSR4375: f128 = 1.1179797320499710475919903296900511518755E0f128;
    const PIMACOSR4375: f128 = 2.0236129215398221908706530535894517323217E0f128;
    const PS0: f128 = -8.358099012470680544198472400254596543711E2f128;
    const PS1: f128 = 3.674973957689619490312782828051860366493E3f128;
    const PS2: f128 = -6.730729094812979665807581609853656623219E3f128;
    const PS3: f128 = 6.643843795209060298375552684423454077633E3f128;
    const PS4: f128 = -3.817341990928606692235481812252049415993E3f128;
    const PS5: f128 = 1.284635388402653715636722822195716476156E3f128;
    const PS6: f128 = -2.410736125231549204856567737329112037867E2f128;
    const PS7: f128 = 2.219191969382402856557594215833622156220E1f128;
    const PS8: f128 = -7.249056260830627156600112195061001036533E-1f128;
    const PS9: f128 = 1.055923570937755300061509030361395604448E-3f128;
    const QS0: f128 = -5.014859407482408326519083440151745519205E3f128;
    const QS1: f128 = 2.430653047950480068881028451580393430537E4f128;
    const QS2: f128 = -4.997904737193653607449250593976069726962E4f128;
    const QS3: f128 = 5.675712336110456923807959930107347511086E4f128;
    const QS4: f128 = -3.881523118339661268482937768522572588022E4f128;
    const QS5: f128 = 1.634202194895541569749717032234510811216E4f128;
    const QS6: f128 = -4.151452662440709301601820849901296953752E3f128;
    const QS7: f128 = 5.956050864057192019085175976175695342168E2f128;
    const QS8: f128 = -4.175375777334867025769346564600396877176E1f128;

    let xb = x.to_bits();
    let w0 = (xb >> 96) as u32;
    let neg = w0 & 0x8000_0000 != 0;
    let ix = w0 & 0x7fff_ffff;
    let absx = f128::from_bits(xb & !(1u128 << 127)); // |x|

    if ix >= 0x3fff_0000 {
        // |x| >= 1
        if ix == 0x3fff_0000 && (xb & ((1u128 << 96) - 1)) == 0 {
            // |x| == 1
            return if !neg {
                0.0
            } else {
                2.0 * PIO2_HI + 2.0 * PIO2_LO
            }; // acos(1)=0 / acos(-1)=pi
        }
        if x.is_nan() {
            return (x - x) / (x - x);
        }
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111)); // acos(|x|>1) NaN
    }

    if ix < 0x3ffe_0000 {
        // |x| < 0.5
        if ix < 0x3f8e_0000 {
            return PIO2_HI + PIO2_LO; // |x| < 2^-113
        }
        if ix < 0x3ffd_e000 {
            // |x| < 0.4375 — acos via asin(x).
            let z = x * x;
            let mut p = PS9 * z + PS8;
            p = p * z + PS7;
            p = p * z + PS6;
            p = p * z + PS5;
            p = p * z + PS4;
            p = p * z + PS3;
            p = p * z + PS2;
            p = p * z + PS1;
            p = p * z + PS0;
            p *= z;
            let mut q = z + QS8;
            q = q * z + QS7;
            q = q * z + QS6;
            q = q * z + QS5;
            q = q * z + QS4;
            q = q * z + QS3;
            q = q * z + QS2;
            q = q * z + QS1;
            q = q * z + QS0;
            let r = x + x * p / q;
            return PIO2_HI - (r - PIO2_LO);
        }
        // 0.4375 <= |x| < 0.5 via P/Q.
        let t = absx - 0.4375;
        let mut p = P10 * t + P9;
        p = p * t + P8;
        p = p * t + P7;
        p = p * t + P6;
        p = p * t + P5;
        p = p * t + P4;
        p = p * t + P3;
        p = p * t + P2;
        p = p * t + P1;
        p = p * t + P0;
        p *= t;
        let mut q = t + Q9;
        q = q * t + Q8;
        q = q * t + Q7;
        q = q * t + Q6;
        q = q * t + Q5;
        q = q * t + Q4;
        q = q * t + Q3;
        q = q * t + Q2;
        q = q * t + Q1;
        q = q * t + Q0;
        let r = p / q;
        return if neg { PIMACOSR4375 - r } else { ACOSR4375 + r };
    }

    if ix < 0x3ffe_4000 {
        // |x| < 0.625 via rS/sS.
        let t = absx - 0.5625;
        let mut p = RS10 * t + RS9;
        p = p * t + RS8;
        p = p * t + RS7;
        p = p * t + RS6;
        p = p * t + RS5;
        p = p * t + RS4;
        p = p * t + RS3;
        p = p * t + RS2;
        p = p * t + RS1;
        p = p * t + RS0;
        p *= t;
        let mut q = t + SS9;
        q = q * t + SS8;
        q = q * t + SS7;
        q = q * t + SS6;
        q = q * t + SS5;
        q = q * t + SS4;
        q = q * t + SS3;
        q = q * t + SS2;
        q = q * t + SS1;
        q = q * t + SS0;
        let pq = p / q;
        return if neg {
            PIMACOSR5625 - pq
        } else {
            ACOSR5625 + pq
        };
    }

    // |x| >= 0.625 via acos = 2·asin(sqrt((1-|x|)/2)).
    let z = (1.0 - absx) * 0.5;
    let s = finite_sqrtf128(z);
    // Extended-precision sqrt correction (split f1 = high 64 bits of s).
    let f1 = f128::from_bits(s.to_bits() & (!0u128 << 64));
    let f2 = s - f1;
    let mut w = z - f1 * f1;
    w -= 2.0 * f1 * f2;
    w -= f2 * f2;
    w /= 2.0 * s;
    let mut p = PS9 * z + PS8;
    p = p * z + PS7;
    p = p * z + PS6;
    p = p * z + PS5;
    p = p * z + PS4;
    p = p * z + PS3;
    p = p * z + PS2;
    p = p * z + PS1;
    p = p * z + PS0;
    p *= z;
    let mut q = z + QS8;
    q = q * z + QS7;
    q = q * z + QS6;
    q = q * z + QS5;
    q = q * z + QS4;
    q = q * z + QS3;
    q = q * z + QS2;
    q = q * z + QS1;
    q = q * z + QS0;
    let r = s + (w + s * p / q);
    let w2 = if neg { PIO2_HI + (PIO2_LO - r) } else { r };
    2.0 * w2
}

/// `logtbl[k] = ln(t) - (t-1)` for t = 0.5 + (k+26)/128, k = 0..=91 — glibc
/// ldbl-128 e_logl.c lookup table. Index 38 is exactly 0 (the `ZERO` anchor).
#[rustfmt::skip]
static LOG_TBL_F128: [f128; 92] = [
    -5.5345593589352099112142921677820359632418E-2f128,
    -5.2108257402767124761784665198737642086148E-2f128,
    -4.8991686870576856279407775480686721935120E-2f128,
    -4.5993270766361228596215288742353061431071E-2f128,
    -4.3110481649613269682442058976885699556950E-2f128,
    -4.0340872319076331310838085093194799765520E-2f128,
    -3.7682072451780927439219005993827431503510E-2f128,
    -3.5131785416234343803903228503274262719586E-2f128,
    -3.2687785249045246292687241862699949178831E-2f128,
    -3.0347913785027239068190798397055267411813E-2f128,
    -2.8110077931525797884641940838507561326298E-2f128,
    -2.5972247078357715036426583294246819637618E-2f128,
    -2.3932450635346084858612873953407168217307E-2f128,
    -2.1988775689981395152022535153795155900240E-2f128,
    -2.0139364778244501615441044267387667496733E-2f128,
    -1.8382413762093794819267536615342902718324E-2f128,
    -1.6716169807550022358923589720001638093023E-2f128,
    -1.5138929457710992616226033183958974965355E-2f128,
    -1.3649036795397472900424896523305726435029E-2f128,
    -1.2244881690473465543308397998034325468152E-2f128,
    -1.0924898127200937840689817557742469105693E-2f128,
    -9.6875626072830301572839422532631079809328E-3f128,
    -8.5313926245226231463436209313499745894157E-3f128,
    -7.4549452072765973384933565912143044991706E-3f128,
    -6.4568155251217050991200599386801665681310E-3f128,
    -5.5356355563671005131126851708522185605193E-3f128,
    -4.6900728132525199028885749289712348829878E-3f128,
    -3.9188291218610470766469347968659624282519E-3f128,
    -3.2206394539524058873423550293617843896540E-3f128,
    -2.5942708080877805657374888909297113032132E-3f128,
    -2.0385211375711716729239156839929281289086E-3f128,
    -1.5522183228760777967376942769773768850872E-3f128,
    -1.1342191863606077520036253234446621373191E-3f128,
    -7.8340854719967065861624024730268350459991E-4f128,
    -4.9869831458030115699628274852562992756174E-4f128,
    -2.7902661731604211834685052867305795169688E-4f128,
    -1.2335696813916860754951146082826952093496E-4f128,
    -3.0677461025892873184042490943581654591817E-5f128,
    0.0000000000000000000000000000000000000000E0f128,
    -3.0359557945051052537099938863236321874198E-5f128,
    -1.2081346403474584914595395755316412213151E-4f128,
    -2.7044071846562177120083903771008342059094E-4f128,
    -4.7834133324631162897179240322783590830326E-4f128,
    -7.4363569786340080624467487620270965403695E-4f128,
    -1.0654639687057968333207323853366578860679E-3f128,
    -1.4429854811877171341298062134712230604279E-3f128,
    -1.8753781835651574193938679595797367137975E-3f128,
    -2.3618380914922506054347222273705859653658E-3f128,
    -2.9015787624124743013946600163375853631299E-3f128,
    -3.4938307889254087318399313316921940859043E-3f128,
    -4.1378413103128673800485306215154712148146E-3f128,
    -4.8328735414488877044289435125365629849599E-3f128,
    -5.5782063183564351739381962360253116934243E-3f128,
    -6.3731336597098858051938306767880719015261E-3f128,
    -7.2169643436165454612058905294782949315193E-3f128,
    -8.1090214990427641365934846191367315083867E-3f128,
    -9.0486422112807274112838713105168375482480E-3f128,
    -1.0035177140880864314674126398350812606841E-2f128,
    -1.1067990155502102718064936259435676477423E-2f128,
    -1.2146457974158024928196575103115488672416E-2f128,
    -1.3269969823361415906628825374158424754308E-2f128,
    -1.4437927104692837124388550722759686270765E-2f128,
    -1.5649743073340777659901053944852735064621E-2f128,
    -1.6904842527181702880599758489058031645317E-2f128,
    -1.8202661505988007336096407340750378994209E-2f128,
    -1.9542647000370545390701192438691126552961E-2f128,
    -2.0924256670080119637427928803038530924742E-2f128,
    -2.2346958571309108496179613803760727786257E-2f128,
    -2.3810230892650362330447187267648486279460E-2f128,
    -2.5313561699385640380910474255652501521033E-2f128,
    -2.6856448685790244233704909690165496625399E-2f128,
    -2.8438398935154170008519274953860128449036E-2f128,
    -3.0058928687233090922411781058956589863039E-2f128,
    -3.1717563112854831855692484086486099896614E-2f128,
    -3.3413836095418743219397234253475252001090E-2f128,
    -3.5147290019036555862676702093393332533702E-2f128,
    -3.6917475563073933027920505457688955423688E-2f128,
    -3.8723951502862058660874073462456610731178E-2f128,
    -4.0566284516358241168330505467000838017425E-2f128,
    -4.2444048996543693813649967076598766917965E-2f128,
    -4.4356826869355401653098777649745233339196E-2f128,
    -4.6304207416957323121106944474331029996141E-2f128,
    -4.8285787106164123613318093945035804818364E-2f128,
    -5.0301169421838218987124461766244507342648E-2f128,
    -5.2349964705088137924875459464622098310997E-2f128,
    -5.4431789996103111613753440311680967840214E-2f128,
    -5.6546268881465384189752786409400404404794E-2f128,
    -5.8693031345788023909329239565012647817664E-2f128,
    -6.0871713627532018185577188079210189048340E-2f128,
    -6.3081958078862169742820420185833800925568E-2f128,
    -6.5323413029406789694910800219643791556918E-2f128,
    -6.7595732653791419081537811574227049288168E-2f128,
];

/// Natural log for binary128 — verbatim port of glibc's ldbl-128
/// `__ieee754_logl` (e_logl.c, Cody & Waite): frexp to [0.703125,1.40625),
/// pick a table point t = 0.5+(k+26)/128, write log(u) = log(t) + log(1+z) with
/// z = (u-t)/t, sum a degree-15 series for log(1+z) plus the tabulated
/// log(t)-(t-1) and e·ln2 (split ln2a+ln2b). A near-1 interval skips the table
/// to dodge cancellation. Self-contained (only frexp + algebraic f128 ops), so
/// byte-exact. Builds the table argument t via direct exponent-field bits.
#[allow(clippy::excessive_precision)]
fn logl_f128(x: f128) -> f128 {
    const L3: f128 = 3.333333333333333333333333333333336096926E-1f128;
    const L4: f128 = -2.499999999999999999999999999486853077002E-1f128;
    const L5: f128 = 1.999999999999999999999999998515277861905E-1f128;
    const L6: f128 = -1.666666666666666666666798448356171665678E-1f128;
    const L7: f128 = 1.428571428571428571428808945895490721564E-1f128;
    const L8: f128 = -1.249999999999999987884655626377588149000E-1f128;
    const L9: f128 = 1.111111111111111093947834982832456459186E-1f128;
    const L10: f128 = -1.000000000000532974938900317952530453248E-1f128;
    const L11: f128 = 9.090909090915566247008015301349979892689E-2f128;
    const L12: f128 = -8.333333211818065121250921925397567745734E-2f128;
    const L13: f128 = 7.692307559897661630807048686258659316091E-2f128;
    const L14: f128 = -7.144242754190814657241902218399056829264E-2f128;
    const L15: f128 = 6.668057591071739754844678883223432347481E-2f128;
    const LN2A: f128 = 6.93145751953125e-1f128;
    const LN2B: f128 = 1.4286068203094172321214581765680755001344E-6f128;

    let xb = x.to_bits();
    let w0 = (xb >> 96) as u32;
    let k0 = w0 & 0x7fff_ffff;
    // log(0) = -inf.
    if k0 == 0 && (xb & ((1u128 << 96) - 1)) == 0 {
        return -0.5 / 0.0;
    }
    // log(x<0) = NaN (negative qNaN on x86; genuine NaN inputs propagate).
    if w0 & 0x8000_0000 != 0 {
        if x.is_nan() {
            return x + x;
        }
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
    }
    // log(+inf) = +inf; log(+nan) = nan.
    if k0 >= 0x7fff_0000 {
        return x + x;
    }

    // frexp: mantissa in [0.5,1), exponent e.
    let bits = x.to_bits();
    let ef = ((bits >> 112) & 0x7fff) as i32;
    let (u_frexp, mut e) = if ef == 0 {
        let xn = x * f128::from_bits((113u128 + 16383) << 112);
        let efn = ((xn.to_bits() >> 112) & 0x7fff) as i32;
        (
            f128::from_bits((xn.to_bits() & !(0x7fff_u128 << 112)) | (0x3FFE_u128 << 112)),
            efn - 113 - 16382,
        )
    } else {
        (
            f128::from_bits((bits & !(0x7fff_u128 << 112)) | (0x3FFE_u128 << 112)),
            ef - 16382,
        )
    };

    let ub0 = u_frexp.to_bits();
    let m = ((ub0 >> 96) as u32 & 0xffff) | 0x10000;
    let mut k: i32;
    let t;
    let u_val;
    if m < 0x16800 {
        k = ((m - 0xff00) >> 9) as i32;
        t = f128::from_bits(((0x3fff_0000u32.wrapping_add((k as u32) << 9)) as u128) << 96);
        u_val = f128::from_bits(ub0 + (0x10000u128 << 96)); // w0 += 0x10000
        e -= 1;
        k += 64;
    } else {
        k = ((m - 0xfe00) >> 10) as i32;
        t = f128::from_bits(((0x3ffe_0000u32.wrapping_add((k as u32) << 10)) as u128) << 96);
        u_val = u_frexp;
    }

    let z;
    let mut tval = t;
    let mut kk = k;
    let mut ee = e;
    if x <= 1.0078125 && x >= 0.9921875 {
        if x == 1.0 {
            return 0.0;
        }
        z = x - 1.0;
        kk = 64;
        tval = 1.0;
        ee = 0;
    } else {
        z = (u_val - t) / t;
    }

    let w = z * z;
    let mut y = L15 * z + L14;
    y = y * z + L13;
    y = y * z + L12;
    y = y * z + L11;
    y = y * z + L10;
    y = y * z + L9;
    y = y * z + L8;
    y = y * z + L7;
    y = y * z + L6;
    y = y * z + L5;
    y = y * z + L4;
    y = y * z + L3;
    y = y * z * w; // (poly) * z * w
    y -= 0.5 * w;
    y += (ee as f128) * LN2B;
    y += z;
    y += LOG_TBL_F128[(kk - 26) as usize];
    y += tval - 1.0;
    y += (ee as f128) * LN2A;
    y
}

/// Add `k` to the 15-bit biased exponent field of a binary128, matching glibc's
/// `ieee.exponent += k` bitfield arithmetic (wraps mod 2^15). Callers keep the
/// result in the normal range (the `unsafe`/scale split in expl guarantees it).
#[inline]
fn add_exp_field_f128(v: f128, k: i32) -> f128 {
    let bits = v.to_bits();
    let exp = ((bits >> 112) & 0x7fff) as i32;
    let new_exp = ((exp + k) as u32 & 0x7fff) as u128;
    f128::from_bits((bits & !(0x7fff_u128 << 112)) | (new_exp << 112))
}

/// e^x for binary128 — verbatim port of glibc's ldbl-128 `__ieee754_expl`
/// (e_expl.c): reduce x = n·ln2 + (arg1 table) + (arg2 table) + r with two
/// 256/32768-spaced tables (t_expl.h), evaluate a degree-7 Chebyshev poly for
/// e^r-1, recombine 2^n · e^(arg1) · e^(arg2) via direct exponent-field adds.
/// The fenv save/restore (round-to-nearest, exception hold) is omitted: the
/// default environment is already round-to-nearest and only the value is gated.
/// Uses only algebraic f128 ops + the table, so byte-exact in default rounding.
#[allow(clippy::excessive_precision)]
fn expl_f128(x: f128) -> f128 {
    use crate::expl_table::{EXPL_TABLE, T_EXPL_ARG1, T_EXPL_ARG2, T_EXPL_RES1, T_EXPL_RES2};
    const HIMARK: f128 = 11356.523406294143949491931077970765f128;
    const LOMARK: f128 = -11433.4627433362978788372438434526231f128;
    const THREEP96: f128 = 237684487542793012780631851008.0f128;
    const THREEP103: f128 = 30423614405477505635920876929024.0f128;
    const THREEP111: f128 = 7788445287802241442795744493830144.0f128;
    const M_1_LN2: f128 = 1.44269504088896340735992468100189204f128;
    const M_LN2_0: f128 = 0.693147180559945309417232121457981864f128;
    const M_LN2_1: f128 = -1.94704509238074995158795957333327386E-31f128;
    const TINY: f128 = 1.0e-4900f128;
    const TWO16383: f128 = 5.94865747678615882542879663314003565E+4931f128;
    const TWO8: f128 = 256.0f128;
    const TWO15: f128 = 32768.0f128;
    const P1: f128 = 0.5f128;
    const P2: f128 = 1.66666666666666666666666666666666683E-01f128;
    const P3: f128 = 4.16666666666666666666654902320001674E-02f128;
    const P4: f128 = 8.33333333333333333333314659767198461E-03f128;
    const P5: f128 = 1.38888888889899438565058018857254025E-03f128;
    const P6: f128 = 1.98412698413981650382436541785404286E-04f128;

    if x < HIMARK && x > LOMARK {
        // Calculate n.
        let mut n = x * M_1_LN2 + THREEP111;
        n -= THREEP111;
        let mut x = x - n * M_LN2_0;
        let mut xl = n * M_LN2_1;

        // Calculate t/256, then tval1.
        let mut t = x + THREEP103;
        t -= THREEP103;
        let tval1 = (t * TWO8) as i32;
        x -= EXPL_TABLE[(T_EXPL_ARG1 as i32 + 2 * tval1) as usize];
        xl -= EXPL_TABLE[(T_EXPL_ARG1 as i32 + 2 * tval1 + 1) as usize];

        // Calculate t/32768, then tval2.
        t = x + THREEP96;
        t -= THREEP96;
        let tval2 = (t * TWO15) as i32;
        x -= EXPL_TABLE[(T_EXPL_ARG2 as i32 + 2 * tval2) as usize];
        xl -= EXPL_TABLE[(T_EXPL_ARG2 as i32 + 2 * tval2 + 1) as usize];

        x += xl;

        // ex2 = 2^n_0 · e^(arg1) · e^(arg2).
        let mut ex2 = EXPL_TABLE[(T_EXPL_RES1 as i32 + tval1) as usize]
            * EXPL_TABLE[(T_EXPL_RES2 as i32 + tval2) as usize];
        let n_i = n as i32;
        // 'unsafe_n' is true iff n_1 != 0 (i.e. |n| would overflow a single add).
        let unsafe_n = n_i.abs() >= 15000;
        let shift = if unsafe_n { 1 } else { 0 };
        ex2 = add_exp_field_f128(ex2, n_i >> shift);
        // scale = 2^n_1.
        let scale = add_exp_field_f128(1.0, n_i - (n_i >> shift));

        // Degree-7 Chebyshev poly for e^x2 - 1.
        let x22 = x + x * x * (P1 + x * (P2 + x * (P3 + x * (P4 + x * (P5 + x * P6)))));

        let result = x22 * ex2 + ex2;
        if !unsafe_n {
            result
        } else {
            result * scale // math_check_force_underflow_nonneg: flag only
        }
    } else if x < HIMARK {
        // x <= lomark (incl -inf).
        if x.is_infinite() {
            0.0 // e^-inf = 0
        } else {
            TINY * TINY // underflow
        }
    } else {
        // x >= himark, or x is NaN/+inf: overflow / propagate.
        TWO16383 * x
    }
}

/// e^x - 1 for binary128 — verbatim port of glibc's ldbl-128 `__expm1l`
/// (s_expm1l.c, Cephes): for x>=64 plain expl; else reduce x = ln2·(k+r) and
/// evaluate exp(r)-1 via a P/Q rational, then 2^k·(qx+1)-1. Self-contained given
/// the byte-exact expl_f128; only algebraic f128 ops otherwise → byte-exact.
#[allow(clippy::excessive_precision)]
fn expm1l_f128(x: f128) -> f128 {
    const P0: f128 = 2.943520915569954073888921213330863757240E8f128;
    const P1: f128 = -5.722847283900608941516165725053359168840E7f128;
    const P2: f128 = 8.944630806357575461578107295909719817253E6f128;
    const P3: f128 = -7.212432713558031519943281748462837065308E5f128;
    const P4: f128 = 4.578962475841642634225390068461943438441E4f128;
    const P5: f128 = -1.716772506388927649032068540558788106762E3f128;
    const P6: f128 = 4.401308817383362136048032038528753151144E1f128;
    const P7: f128 = -4.888737542888633647784737721812546636240E-1f128;
    const Q0: f128 = 1.766112549341972444333352727998584753865E9f128;
    const Q1: f128 = -7.848989743695296475743081255027098295771E8f128;
    const Q2: f128 = 1.615869009634292424463780387327037251069E8f128;
    const Q3: f128 = -2.019684072836541751428967854947019415698E7f128;
    const Q4: f128 = 1.682912729190313538934190635536631941751E6f128;
    const Q5: f128 = -9.615511549171441430850103489315371768998E4f128;
    const Q6: f128 = 3.697714952261803935521187272204485251835E3f128;
    const Q7: f128 = -8.802340681794263968892934703309274564037E1f128;
    const C1: f128 = 6.93145751953125E-1f128;
    const C2: f128 = 1.428606820309417232121458176568075500134E-6f128;
    const MINARG: f128 = -7.9018778583833765273564461846232128760607E1f128;
    const BIG: f128 = 1e4932f128;

    let xb = x.to_bits();
    let w0 = (xb >> 96) as u32;
    let sign = w0 & 0x8000_0000 != 0;
    let ix = w0 & 0x7fff_ffff;

    // Positive and exp large: exp(x)-1 == exp(x) in f128.
    if !sign && ix >= 0x4006_0000 {
        return expl_f128(x);
    }
    // inf / NaN (positive inf already handled above, so this is -inf or NaN).
    if ix >= 0x7fff_0000 {
        if (xb & ((1u128 << 112) - 1)) == 0 {
            return -1.0; // expm1(-inf) = -1
        }
        return x + x; // NaN
    }
    // expm1(±0) = ±0.
    if ix == 0 && (xb & ((1u128 << 112) - 1)) == 0 {
        return x;
    }
    // Very negative: result -> -1.
    if x < MINARG {
        return 4.0 / BIG - 1.0;
    }
    // Tiny: expm1(x) == x.
    if x.abs() < f128::from_bits(16270u128 << 112) {
        return x; // |x| < 2^-113
    }

    // Reduce x = ln2 (k + remainder), |remainder| <= 1/2.
    let ln2 = C1 + C2;
    let pf = finite_floorf128(0.5 + x / ln2);
    let k = pf as i32;
    let mut xr = x - pf * C1;
    xr -= pf * C2;

    // exp(remainder ln2) - 1 via P/Q.
    let mut px = P7 * xr + P6;
    px = px * xr + P5;
    px = px * xr + P4;
    px = px * xr + P3;
    px = px * xr + P2;
    px = px * xr + P1;
    px = px * xr + P0;
    px *= xr;
    let mut qx = xr + Q7;
    qx = qx * xr + Q6;
    qx = qx * xr + Q5;
    qx = qx * xr + Q4;
    qx = qx * xr + Q3;
    qx = qx * xr + Q2;
    qx = qx * xr + Q1;
    qx = qx * xr + Q0;
    let xx = xr * xr;
    let qx = xr + (0.5 * xx + xx * px / qx);

    // exp(x)-1 = 2^k (qx+1) - 1 = 2^k qx + 2^k - 1.
    let p2k = scalbn_f128(1.0, k as i64);
    p2k * qx + (p2k - 1.0)
}

/// Hyperbolic cosine for binary128 — verbatim port of glibc ldbl-128
/// `__ieee754_coshl` (e_coshl.c): range-split cosh via expm1l (small) / expl
/// (mid/large) / expl(x/2)² (near overflow). Built on byte-exact expm1l_f128 +
/// expl_f128 → byte-exact. Overflow returns +inf.
#[allow(clippy::excessive_precision)]
fn coshl_f128(x: f128) -> f128 {
    const HUGE: f128 = 1.0e4900f128;
    const OVF_THRESH: f128 = 1.1357216553474703894801348310092223067821E4f128;
    let xb = x.to_bits();
    let ex = (xb >> 96) as u32 & 0x7fff_ffff;
    let absx = f128::from_bits(xb & !(1u128 << 127));
    if ex >= 0x7fff_0000 {
        return x * x; // |x| for ±inf/NaN
    }
    if ex < 0x3ffd_62e4 {
        if ex < 0x3fb8_0000 {
            return 1.0; // cosh(tiny) = 1
        }
        let t = expm1l_f128(absx);
        let w = 1.0 + t;
        return 1.0 + (t * t) / (w + w);
    }
    if ex < 0x4004_4000 {
        let t = expl_f128(absx);
        return 0.5 * t + 0.5 / t;
    }
    if ex <= 0x400c_62e3 {
        return 0.5 * expl_f128(absx);
    }
    if absx <= OVF_THRESH {
        let w = expl_f128(0.5 * absx);
        let t = 0.5 * w;
        return t * w;
    }
    HUGE * HUGE // overflow
}

/// Hyperbolic sine for binary128 — verbatim port of glibc ldbl-128
/// `__ieee754_sinhl` (e_sinhl.c): sign·0.5·range-split via expm1l / expl. Built
/// on byte-exact expm1l_f128 + expl_f128 → byte-exact. Overflow returns ±inf.
#[allow(clippy::excessive_precision)]
fn sinhl_f128(x: f128) -> f128 {
    const SHUGE: f128 = 1.0e4931f128;
    const OVF_THRESH: f128 = 1.1357216553474703894801348310092223067821E4f128;
    let xb = x.to_bits();
    let jx = (xb >> 96) as u32;
    let ix = jx & 0x7fff_ffff;
    if ix >= 0x7fff_0000 {
        return x + x; // inf/nan
    }
    let h: f128 = if jx & 0x8000_0000 != 0 { -0.5 } else { 0.5 };
    let absx = f128::from_bits(xb & !(1u128 << 127));
    if ix <= 0x4004_4000 {
        if ix < 0x3fc6_0000 {
            return x; // sinh(tiny) = x (shuge + x > 1 always holds)
        }
        let t = expm1l_f128(absx);
        if ix < 0x3fff_0000 {
            return h * (2.0 * t - t * t / (t + 1.0));
        }
        return h * (t + t / (t + 1.0));
    }
    if ix <= 0x400c_62e3 {
        return h * expl_f128(absx);
    }
    if absx <= OVF_THRESH {
        let w = expl_f128(0.5 * absx);
        let t = h * w;
        return t * w;
    }
    x * SHUGE // overflow
}

/// Hyperbolic tangent for binary128 — verbatim port of glibc ldbl-128 `__tanhl`
/// (s_tanhl.c): tanh via expm1l(±2|x|), saturating to ±1 for |x|>=40. Built on
/// byte-exact expm1l_f128 → byte-exact. No errno (tanh never over/underflows to
/// a range error).
#[allow(clippy::excessive_precision)]
fn tanhl_f128(x: f128) -> f128 {
    const TINY: f128 = 1.0e-4900f128;
    let xb = x.to_bits();
    let jx = (xb >> 96) as u32;
    let ix = jx & 0x7fff_ffff;
    let neg = jx & 0x8000_0000 != 0;

    if ix >= 0x7fff_0000 {
        // tanh(±inf) = ±1; tanh(NaN) = NaN.
        return if neg { 1.0 / x - 1.0 } else { 1.0 / x + 1.0 };
    }

    let z;
    if ix < 0x4004_4000 {
        if x == 0.0 {
            return x; // ±0
        }
        if ix < 0x3fc6_0000 {
            return x * (1.0 + TINY); // |x| < 2^-57
        }
        let absx = f128::from_bits(xb & !(1u128 << 127));
        if ix >= 0x3fff_0000 {
            let t = expm1l_f128(2.0 * absx);
            z = 1.0 - 2.0 / (t + 2.0);
        } else {
            let t = expm1l_f128(-2.0 * absx);
            z = -t / (t + 2.0);
        }
    } else {
        z = 1.0 - TINY; // |x| > 40 → ±1
    }
    if neg { -z } else { z }
}

/// log(1+x) for binary128 — verbatim port of glibc's ldbl-128 `__log1pl`
/// (s_log1pl.c, Cephes): for |e|>2 the z=2(x-1)/(x+1) form with the R/S
/// rational, otherwise log(1+x)=x-.5x²+x³·P(x)/Q(x). Self-contained (frexp +
/// algebraic f128 ops) → byte-exact. Sequential-Horner polynomials.
#[allow(clippy::excessive_precision)]
fn log1pl_f128(xm1: f128) -> f128 {
    const P12: f128 = 1.538612243596254322971797716843006400388E-6f128;
    const P11: f128 = 4.998469661968096229986658302195402690910E-1f128;
    const P10: f128 = 2.321125933898420063925789532045674660756E1f128;
    const P9: f128 = 4.114517881637811823002128927449878962058E2f128;
    const P8: f128 = 3.824952356185897735160588078446136783779E3f128;
    const P7: f128 = 2.128857716871515081352991964243375186031E4f128;
    const P6: f128 = 7.594356839258970405033155585486712125861E4f128;
    const P5: f128 = 1.797628303815655343403735250238293741397E5f128;
    const P4: f128 = 2.854829159639697837788887080758954924001E5f128;
    const P3: f128 = 3.007007295140399532324943111654767187848E5f128;
    const P2: f128 = 2.014652742082537582487669938141683759923E5f128;
    const P1: f128 = 7.771154681358524243729929227226708890930E4f128;
    const P0: f128 = 1.313572404063446165910279910527789794488E4f128;
    const Q11: f128 = 4.839208193348159620282142911143429644326E1f128;
    const Q10: f128 = 9.104928120962988414618126155557301584078E2f128;
    const Q9: f128 = 9.147150349299596453976674231612674085381E3f128;
    const Q8: f128 = 5.605842085972455027590989944010492125825E4f128;
    const Q7: f128 = 2.248234257620569139969141618556349415120E5f128;
    const Q6: f128 = 6.132189329546557743179177159925690841200E5f128;
    const Q5: f128 = 1.158019977462989115839826904108208787040E6f128;
    const Q4: f128 = 1.514882452993549494932585972882995548426E6f128;
    const Q3: f128 = 1.347518538384329112529391120390701166528E6f128;
    const Q2: f128 = 7.777690340007566932935753241556479363645E5f128;
    const Q1: f128 = 2.626900195321832660448791748036714883242E5f128;
    const Q0: f128 = 3.940717212190338497730839731583397586124E4f128;
    const R5: f128 = -8.828896441624934385266096344596648080902E-1f128;
    const R4: f128 = 8.057002716646055371965756206836056074715E1f128;
    const R3: f128 = -2.024301798136027039250415126250455056397E3f128;
    const R2: f128 = 2.048819892795278657810231591630928516206E4f128;
    const R1: f128 = -8.977257995689735303686582344659576526998E4f128;
    const R0: f128 = 1.418134209872192732479751274970992665513E5f128;
    const S5: f128 = -1.186359407982897997337150403816839480438E2f128;
    const S4: f128 = 3.998526750980007367835804959888064681098E3f128;
    const S3: f128 = -5.748542087379434595104154610899551484314E4f128;
    const S2: f128 = 4.001557694070773974936904547424676279307E5f128;
    const S1: f128 = -1.332535117259762928288745111081235577029E6f128;
    const S0: f128 = 1.701761051846631278975701529965589676574E6f128;
    const C1: f128 = 6.93145751953125E-1f128;
    const C2: f128 = 1.428606820309417232121458176568075500134E-6f128;
    const SQRTH: f128 = 0.7071067811865475244008443621048490392848f128;

    let xb = xm1.to_bits();
    let hx = (xb >> 96) as u32;
    if (hx & 0x7fff_ffff) >= 0x7fff_0000 {
        // +inf→+inf, NaN→NaN; -inf→NaN (glibc's -inf+inf is the negative qNaN).
        if xm1.is_infinite() && (hx & 0x8000_0000) != 0 {
            return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
        }
        return xm1 + xm1.abs();
    }
    if (hx & 0x7fff_ffff) == 0 && (xb & ((1u128 << 96) - 1)) == 0 {
        return xm1; // ±0
    }
    if (hx & 0x7fff_ffff) < 0x3f8e_0000 {
        return xm1; // tiny: (int)xm1 == 0
    }

    let mut x = if xm1 >= f128::from_bits(16496u128 << 112) {
        xm1
    } else {
        xm1 + 1.0
    };
    if x <= 0.0 {
        if x == 0.0 {
            return -1.0 / 0.0; // log1p(-1) = -inf
        }
        // x < -1 → NaN (glibc's 0/(x-x) is the canonical NEGATIVE qNaN on x86).
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
    }

    // frexp x (>0) into [0.5,1).
    let bits = x.to_bits();
    let ef = ((bits >> 112) & 0x7fff) as i32;
    let mut e;
    if ef == 0 {
        let xn = x * f128::from_bits((113u128 + 16383) << 112);
        e = ((xn.to_bits() >> 112) & 0x7fff) as i32 - 113 - 16382;
        x = f128::from_bits((xn.to_bits() & !(0x7fff_u128 << 112)) | (0x3FFE_u128 << 112));
    } else {
        e = ef - 16382;
        x = f128::from_bits((bits & !(0x7fff_u128 << 112)) | (0x3FFE_u128 << 112));
    }

    if !(-2..=2).contains(&e) {
        let (y, zz) = if x < SQRTH {
            e -= 1;
            let z = x - 0.5;
            (0.5 * z + 0.5, z)
        } else {
            let mut z = x - 0.5;
            z -= 0.5;
            (0.5 * x + 0.5, z)
        };
        let xr = zz / y;
        let z = xr * xr;
        let mut r = R5 * z + R4;
        r = r * z + R3;
        r = r * z + R2;
        r = r * z + R1;
        r = r * z + R0;
        let mut s = z + S5;
        s = s * z + S4;
        s = s * z + S3;
        s = s * z + S2;
        s = s * z + S1;
        s = s * z + S0;
        let mut zr = xr * (z * r / s);
        zr += (e as f128) * C2;
        zr += xr;
        zr += (e as f128) * C1;
        return zr;
    }

    // log(1+x) = x - .5x^2 + x^3 P(x)/Q(x).
    let xr = if x < SQRTH {
        e -= 1;
        if e != 0 { 2.0 * x - 1.0 } else { xm1 }
    } else if e != 0 {
        x - 1.0
    } else {
        xm1
    };
    let z = xr * xr;
    let mut r = P12 * xr + P11;
    r = r * xr + P10;
    r = r * xr + P9;
    r = r * xr + P8;
    r = r * xr + P7;
    r = r * xr + P6;
    r = r * xr + P5;
    r = r * xr + P4;
    r = r * xr + P3;
    r = r * xr + P2;
    r = r * xr + P1;
    r = r * xr + P0;
    let mut s = xr + Q11;
    s = s * xr + Q10;
    s = s * xr + Q9;
    s = s * xr + Q8;
    s = s * xr + Q7;
    s = s * xr + Q6;
    s = s * xr + Q5;
    s = s * xr + Q4;
    s = s * xr + Q3;
    s = s * xr + Q2;
    s = s * xr + Q1;
    s = s * xr + Q0;
    let mut y = xr * (z * r / s);
    y += (e as f128) * C2;
    let mut zr = y - 0.5 * z;
    zr += xr;
    zr += (e as f128) * C1;
    zr
}

/// Shared Cephes log coefficients (glibc ldbl-128 e_log2l.c / e_log10l.c):
/// ln(1+x) = x - x²/2 + x³·P(x)/Q(x) and log(x) = z + z³·R(z²)/S(z²). Ascending
/// index = ascending power; Q,S are monic (implicit leading 1).
#[rustfmt::skip]
static LOGB_P: [f128; 13] = [
    1.313572404063446165910279910527789794488E4f128,
    7.771154681358524243729929227226708890930E4f128,
    2.014652742082537582487669938141683759923E5f128,
    3.007007295140399532324943111654767187848E5f128,
    2.854829159639697837788887080758954924001E5f128,
    1.797628303815655343403735250238293741397E5f128,
    7.594356839258970405033155585486712125861E4f128,
    2.128857716871515081352991964243375186031E4f128,
    3.824952356185897735160588078446136783779E3f128,
    4.114517881637811823002128927449878962058E2f128,
    2.321125933898420063925789532045674660756E1f128,
    4.998469661968096229986658302195402690910E-1f128,
    1.538612243596254322971797716843006400388E-6f128,
];
#[rustfmt::skip]
static LOGB_Q: [f128; 12] = [
    3.940717212190338497730839731583397586124E4f128,
    2.626900195321832660448791748036714883242E5f128,
    7.777690340007566932935753241556479363645E5f128,
    1.347518538384329112529391120390701166528E6f128,
    1.514882452993549494932585972882995548426E6f128,
    1.158019977462989115839826904108208787040E6f128,
    6.132189329546557743179177159925690841200E5f128,
    2.248234257620569139969141618556349415120E5f128,
    5.605842085972455027590989944010492125825E4f128,
    9.147150349299596453976674231612674085381E3f128,
    9.104928120962988414618126155557301584078E2f128,
    4.839208193348159620282142911143429644326E1f128,
];
#[rustfmt::skip]
static LOGB_R: [f128; 6] = [
    1.418134209872192732479751274970992665513E5f128,
    -8.977257995689735303686582344659576526998E4f128,
    2.048819892795278657810231591630928516206E4f128,
    -2.024301798136027039250415126250455056397E3f128,
    8.057002716646055371965756206836056074715E1f128,
    -8.828896441624934385266096344596648080902E-1f128,
];
#[rustfmt::skip]
static LOGB_S: [f128; 6] = [
    1.701761051846631278975701529965589676574E6f128,
    -1.332535117259762928288745111081235577029E6f128,
    4.001557694070773974936904547424676279307E5f128,
    -5.748542087379434595104154610899551484314E4f128,
    3.998526750980007367835804959888064681098E3f128,
    -1.186359407982897997337150403816839480438E2f128,
];

/// Horner: p[n]·xⁿ + … + p[0]. Matches glibc's `neval`.
#[inline]
fn neval_f128(x: f128, p: &[f128]) -> f128 {
    let n = p.len() - 1;
    let mut y = p[n];
    for i in (0..n).rev() {
        y = y * x + p[i];
    }
    y
}
/// Monic Horner: xⁿ⁺¹ + p[n]·xⁿ + … + p[0]. Matches glibc's `deval`.
#[inline]
fn deval_f128(x: f128, p: &[f128]) -> f128 {
    let n = p.len() - 1;
    let mut y = x + p[n];
    for i in (0..n).rev() {
        y = y * x + p[i];
    }
    y
}

/// Shared Cephes log reduction (glibc ldbl-128 e_log2l/e_log10l): handle the
/// IEEE special cases, then frexp + the R/S (|e|>2) or P/Q form. Returns
/// Err(special-value) for 0/neg/inf/NaN/1, else Ok((y, xm, e)) — the reduced
/// log of the fraction `y`, the reduced argument `xm`, and the binary exponent
/// `e`, which each `logN` then combines with its own base constants.
#[allow(clippy::excessive_precision)]
fn cephes_log_reduce_f128(x: f128) -> Result<(f128, f128, i32), f128> {
    const SQRTH: f128 = 7.071067811865475244008443621048490392848359E-1f128;
    let bits = x.to_bits();
    let hx = (bits >> 64) as i64;
    let lx = bits as u64;
    if (hx & 0x7fff_ffff_ffff_ffff) == 0 && lx == 0 {
        return Err(-1.0 / x.abs()); // logN(±0) = -inf
    }
    if hx < 0 {
        if x.is_nan() {
            return Err((x - x) / (x - x));
        }
        return Err(f128::from_bits((0xffff_u128 << 112) | (1u128 << 111))); // x<0 NaN
    }
    if hx >= 0x7fff_0000_0000_0000 {
        return Err(x + x); // +inf / NaN
    }
    if x == 1.0 {
        return Err(0.0);
    }

    // frexp into [0.5,1).
    let xb = x.to_bits();
    let ef = ((xb >> 112) & 0x7fff) as i32;
    let mut e;
    let mut xm;
    if ef == 0 {
        let xn = x * f128::from_bits((113u128 + 16383) << 112);
        e = ((xn.to_bits() >> 112) & 0x7fff) as i32 - 113 - 16382;
        xm = f128::from_bits((xn.to_bits() & !(0x7fff_u128 << 112)) | (0x3FFE_u128 << 112));
    } else {
        e = ef - 16382;
        xm = f128::from_bits((xb & !(0x7fff_u128 << 112)) | (0x3FFE_u128 << 112));
    }

    let y = if !(-2..=2).contains(&e) {
        let yy;
        if xm < SQRTH {
            e -= 1;
            let z = xm - 0.5;
            yy = 0.5 * z + 0.5;
            xm = z / yy;
        } else {
            let mut z = xm - 0.5;
            z -= 0.5;
            yy = 0.5 * xm + 0.5;
            xm = z / yy;
        }
        let z = xm * xm;
        xm * (z * neval_f128(z, &LOGB_R) / deval_f128(z, &LOGB_S))
    } else {
        if xm < SQRTH {
            e -= 1;
            xm = 2.0 * xm - 1.0;
        } else {
            xm -= 1.0;
        }
        let z = xm * xm;
        let yy = xm * (z * neval_f128(xm, &LOGB_P) / deval_f128(xm, &LOGB_Q));
        yy - 0.5 * z
    };
    Ok((y, xm, e))
}

/// log2 for binary128 — glibc ldbl-128 `__ieee754_log2l`: combine via
/// LOG2EA = log2(e)-1 plus the integer exponent. Byte-exact.
#[allow(clippy::excessive_precision)]
fn log2l_f128(x: f128) -> f128 {
    const LOG2EA: f128 = 4.4269504088896340735992468100189213742664595E-1f128;
    let (y, xm, e) = match cephes_log_reduce_f128(x) {
        Ok(t) => t,
        Err(v) => return v,
    };
    let mut z = y * LOG2EA;
    z += xm * LOG2EA;
    z += y;
    z += xm;
    z += e as f128;
    z
}

/// log10 for binary128 — glibc ldbl-128 `__ieee754_log10l`: combine via
/// log10(e) split (L10EA+L10EB) and log10(2) split (L102A+L102B). Byte-exact.
#[allow(clippy::excessive_precision)]
fn log10l_f128(x: f128) -> f128 {
    const L102A: f128 = 0.3125f128;
    const L102B: f128 = -1.14700043360188047862611052755069732318101185E-2f128;
    const L10EA: f128 = 0.5f128;
    const L10EB: f128 = -6.570551809674817234887108108339491770560299E-2f128;
    let (y, xm, e) = match cephes_log_reduce_f128(x) {
        Ok(t) => t,
        Err(v) => return v,
    };
    let ef = e as f128;
    let mut z = y * L10EB;
    z += xm * L10EB;
    z += ef * L102B;
    z += y * L10EA;
    z += xm * L10EA;
    z += ef * L102A;
    z
}

/// Inverse hyperbolic tangent for binary128 — port of glibc `__ieee754_atanhl`
/// (e_atanhl.c): atanh via 0.5·log1p. Built on byte-exact log1pl_f128 →
/// byte-exact. ±1 is a pole (±inf), |x|>1 is NaN (negative qNaN on x86).
#[allow(clippy::excessive_precision)]
fn atanhl_f128(x: f128) -> f128 {
    let xb = x.to_bits();
    let jx = (xb >> 96) as u32;
    let ix = jx & 0x7fff_ffff;
    let absx = f128::from_bits(xb & !(1u128 << 127));
    if ix >= 0x3fff_0000 {
        if absx == 1.0 {
            // Software f128 division need not set the hardware exception flag.
            raise_divbyzero_fp();
            return x / 0.0; // atanh(±1) = ±inf
        }
        if x.is_nan() {
            return (x - x) / (x - x);
        }
        raise_invalid_fp();
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111)); // |x|>1 NaN
    }
    if ix < 0x3fc6_0000 {
        return x; // |x| < 2^-57
    }
    let t = if ix < 0x3ffe_0000 {
        let t2 = absx + absx;
        0.5 * log1pl_f128(t2 + t2 * absx / (1.0 - absx))
    } else {
        0.5 * log1pl_f128((absx + absx) / (1.0 - absx))
    };
    if jx & 0x8000_0000 != 0 { -t } else { t }
}

/// Inverse hyperbolic cosine for binary128 — port of glibc `__ieee754_acoshl`
/// (e_acoshl.c): logl(2x) for huge, logl/log1pl mid forms with sqrtl. Built on
/// byte-exact logl_f128 + log1pl_f128 → byte-exact. x<1 is NaN (EDOM).
#[allow(clippy::excessive_precision)]
fn acoshl_f128(x: f128) -> f128 {
    const LN2: f128 = 0.6931471805599453094172321214581766f128;
    let bits = x.to_bits();
    let hx = (bits >> 64) as i64;
    let lx = bits as u64;
    if hx < 0x3fff_0000_0000_0000 {
        // x < 1 (incl negatives); NaN inputs propagate, else negative qNaN.
        if x.is_nan() {
            (x - x) / (x - x)
        } else {
            raise_invalid_fp();
            f128::from_bits((0xffff_u128 << 112) | (1u128 << 111))
        }
    } else if hx >= 0x4035_0000_0000_0000 {
        if hx >= 0x7fff_0000_0000_0000 {
            x + x // inf/NaN
        } else {
            logl_f128(x) + LN2 // acosh(huge) = log(2x)
        }
    } else if hx == 0x3fff_0000_0000_0000 && lx == 0 {
        0.0 // acosh(1) = 0
    } else if hx > 0x4000_0000_0000_0000 {
        let t = x * x;
        logl_f128(2.0 * x - 1.0 / (x + finite_sqrtf128(t - 1.0)))
    } else {
        let t = x - 1.0;
        log1pl_f128(t + finite_sqrtf128(2.0 * t + t * t))
    }
}

/// Inverse hyperbolic sine for binary128 — port of glibc `__asinhl`
/// (s_asinhl.c): logl(2x)+ln2 for huge, logl/log1pl mid forms with sqrtl. Built
/// on byte-exact logl_f128 + log1pl_f128 → byte-exact. No errno (entire-domain).
#[allow(clippy::excessive_precision)]
fn asinhl_f128(x: f128) -> f128 {
    const LN2: f128 = 6.931471805599453094172321214581765681e-1f128;
    let xb = x.to_bits();
    let sign = (xb >> 96) as u32;
    let ix = sign & 0x7fff_ffff;
    if ix == 0x7fff_0000 {
        return x + x; // inf/NaN
    }
    if ix < 0x3fc7_0000 {
        return x; // |x| < 2^-56
    }
    let absx = f128::from_bits(xb & !(1u128 << 127));
    let w = if ix > 0x4035_0000 {
        logl_f128(absx) + LN2 // |x| > 2^54
    } else if ix > 0x4000_0000 {
        let t = absx;
        logl_f128(2.0 * t + 1.0 / (finite_sqrtf128(x * x + 1.0) + t)) // 2 < |x| <= 2^54
    } else {
        let t = x * x;
        log1pl_f128(absx + t / (1.0 + finite_sqrtf128(1.0 + t))) // |x| <= 2
    };
    if sign & 0x8000_0000 != 0 { -w } else { w }
}

/// Clear the low 59 mantissa bits of a binary128 (glibc's `w3=0; w2&=0xf8000000`
/// hi/lo split, keeping ~53 high significand bits).
#[inline]
fn pow_hi59_f128(v: f128) -> f128 {
    f128::from_bits(v.to_bits() & (!0u128 << 59))
}
/// Top 32 bits of a binary128 as a signed word (glibc `parts32.w0`).
#[inline]
fn pow_w0_f128(v: f128) -> i32 {
    (v.to_bits() >> 96) as i32
}
/// Replace the top 32 bits of a binary128 with `w` (glibc `parts32.w0 = w`).
#[inline]
fn pow_setw0_f128(v: f128, w: u32) -> f128 {
    f128::from_bits((v.to_bits() & ((1u128 << 96) - 1)) | ((w as u128) << 96))
}

/// x^y for binary128 — verbatim port of glibc's ldbl-128 `__ieee754_powl`
/// (e_powl.c, fdlibm-style): the full special-case lattice, then log2(x) in two
/// pieces via the LN/LD rational and 2/(3·log2) scaling, y·log2(x) in simulated
/// extended precision, and 2^n·exp(y'·log2) via the PN/PD rational. Self-
/// contained (only sqrtl/scalbn + algebraic f128) → byte-exact. Uses only
/// decimal coefficients + word-level hi/lo splits (pow_hi59_f128).
#[allow(clippy::excessive_precision)]
fn powl_f128(x: f128, y: f128) -> f128 {
    const BP: [f128; 2] = [1.0, 1.5];
    const DP_H: [f128; 2] = [0.0, 5.8496250072115607565592654282227158546448E-1f128];
    const DP_L: [f128; 2] = [0.0, 1.0579781240112554492329533686862998106046E-16f128];
    const ZERO: f128 = 0.0;
    const ONE: f128 = 1.0;
    const TWO: f128 = 2.0;
    const TWO113: f128 = 1.0384593717069655257060992658440192E34f128;
    const HUGE: f128 = 1.0e3000f128;
    const TINY: f128 = 1.0e-3000f128;
    const LN: [f128; 5] = [
        -3.0779177200290054398792536829702930623200E1f128,
        6.5135778082209159921251824580292116201640E1f128,
        -4.6312921812152436921591152809994014413540E1f128,
        1.2510208195629420304615674658258363295208E1f128,
        -9.9266909031921425609179910128531667336670E-1f128,
    ];
    const LD: [f128; 5] = [
        -5.129862866715009066465422805058933131960E1f128,
        1.452015077564081884387441590064272782044E2f128,
        -1.524043275549860505277434040464085593165E2f128,
        7.236063513651544224319663428634139768808E1f128,
        -1.494198912340228235853027849917095580053E1f128,
    ];
    const PN: [f128; 5] = [
        5.081801691915377692446852383385968225675E8f128,
        9.360895299872484512023336636427675327355E6f128,
        4.213701282274196030811629773097579432957E4f128,
        5.201006511142748908655720086041570288182E1f128,
        9.088368420359444263703202925095675982530E-3f128,
    ];
    const PD: [f128; 4] = [
        3.049081015149226615468111430031590411682E9f128,
        1.069833887183886839966085436512368982758E8f128,
        8.259257717868875207333991924545445705394E5f128,
        1.872583833284143212651746812884298360922E3f128,
    ];
    const LG2: f128 = 6.9314718055994530941723212145817656807550E-1f128;
    const LG2_H: f128 = 6.9314718055994528622676398299518041312695E-1f128;
    const LG2_L: f128 = 2.3190468138462996154948554638754786504121E-17f128;
    const OVT: f128 = 8.0085662595372944372e-0017f128;
    const CP: f128 = 9.6179669392597560490661645400126142495110E-1f128;
    const CP_H: f128 = 9.6179669392597555432899980587535537779331E-1f128;
    const CP_L: f128 = 5.0577616648125906047157785230014751039424E-17f128;

    let xbits = x.to_bits();
    let ybits = y.to_bits();
    let hx = pow_w0_f128(x);
    let mut ix = (hx as u32) & 0x7fff_ffff;
    let hy = pow_w0_f128(y);
    let iy = (hy as u32) & 0x7fff_ffff;
    let x_low96_nz = (xbits & ((1u128 << 96) - 1)) != 0;
    let y_low96_nz = (ybits & ((1u128 << 96) - 1)) != 0;

    // y == 0: x**0 = 1 (unless x sNaN).
    if iy == 0 && !y_low96_nz && !is_signaling_f128(x) {
        return ONE;
    }
    // 1**y = 1; -1**+-inf = 1.
    if x == ONE && !is_signaling_f128(y) {
        return ONE;
    }
    if x == -1.0 && iy == 0x7fff_0000 && !y_low96_nz {
        return ONE;
    }
    // +-NaN -> x+y.
    if ix > 0x7fff_0000
        || (ix == 0x7fff_0000 && x_low96_nz)
        || iy > 0x7fff_0000
        || (iy == 0x7fff_0000 && y_low96_nz)
    {
        return x + y;
    }

    // yisint: 0 not-int, 1 odd int, 2 even int (only matters for x<0).
    let mut yisint = 0;
    if hx < 0 {
        if iy >= 0x4070_0000 {
            yisint = 2;
        } else if iy >= 0x3fff_0000 && finite_floorf128(y) == y {
            let z = 0.5 * y;
            yisint = if finite_floorf128(z) == z { 2 } else { 1 };
        }
    }

    // special value of y
    if !y_low96_nz {
        if iy == 0x7fff_0000 {
            if ix == 0x3fff_0000 && !x_low96_nz {
                // +-1**inf = NaN (x86 negative qNaN; NaN inputs handled above).
                return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
            } else if ix >= 0x3fff_0000 {
                return if hy >= 0 { y } else { ZERO };
            } else {
                return if hy < 0 { -y } else { ZERO };
            }
        }
        if iy == 0x3fff_0000 {
            return if hy < 0 { ONE / x } else { x };
        }
        if hy == 0x4000_0000 {
            return x * x; // y == 2
        }
        if hy == 0x3ffe_0000 && hx >= 0 {
            return finite_sqrtf128(x); // y == 0.5, x >= +0
        }
    }

    let mut ax = x.abs();
    // special value of x (x is +-0, +-inf, +-1)
    if !x_low96_nz && (ix == 0x7fff_0000 || ix == 0 || ix == 0x3fff_0000) {
        let mut z = ax;
        if hy < 0 {
            z = ONE / z;
        }
        if hx < 0 {
            if ix == 0x3fff_0000 && yisint == 0 {
                // (-1)**non-int = NaN (x86 negative qNaN).
                z = f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
            } else if yisint == 1 {
                z = -z;
            }
        }
        return z;
    }

    // (x<0)**(non-int) = NaN (x86 negative qNaN; NaN inputs handled above).
    if (((hx as u32) >> 31).wrapping_sub(1) | (yisint as u32)) == 0 {
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
    }

    // sign of result (-ve ** odd) = -1.
    let mut sgn = ONE;
    if (((hx as u32) >> 31).wrapping_sub(1) | ((yisint as u32).wrapping_sub(1))) == 0 {
        sgn = -ONE;
    }

    // |y| huge -> over/underflow if x not close to 1.
    if iy > 0x401d_654b {
        if iy > 0x407d_654b {
            if ix <= 0x3ffe_ffff {
                return if hy < 0 { HUGE * HUGE } else { TINY * TINY };
            }
            if ix >= 0x3fff_0000 {
                return if hy > 0 { HUGE * HUGE } else { TINY * TINY };
            }
        }
        if ix < 0x3ffe_ffff {
            return if hy < 0 {
                sgn * HUGE * HUGE
            } else {
                sgn * TINY * TINY
            };
        }
        if ix > 0x3fff_0000 {
            return if hy > 0 {
                sgn * HUGE * HUGE
            } else {
                sgn * TINY * TINY
            };
        }
    }

    let mut y = y;
    let ay = if y > ZERO { y } else { -y };
    let p128 = f128::from_bits(16255u128 << 112); // 2^-128
    if ay < p128 {
        y = if y < ZERO { -p128 } else { p128 };
    }

    let mut n: i32 = 0;
    // subnormal x
    if ix < 0x0001_0000 {
        ax *= TWO113;
        n -= 113;
        ix = pow_w0_f128(ax) as u32;
    }
    n += ((ix >> 16) as i32) - 0x3fff;
    let j = (ix & 0x0000_ffff) as i32;
    // determine interval
    ix = (j as u32) | 0x3fff_0000;
    let k: usize;
    if j <= 0x3988 {
        k = 0; // |x| < sqrt(3/2)
    } else if j < 0xbb67 {
        k = 1; // |x| < sqrt(3)
    } else {
        k = 0;
        n += 1;
        ix -= 0x0001_0000;
    }
    ax = pow_setw0_f128(ax, ix);

    // s = (x-bp)/(x+bp)
    let mut u = ax - BP[k];
    let v = ONE / (ax + BP[k]);
    let s = u * v;
    let s_h = pow_hi59_f128(s);
    // t_h = ax + bp[k] high
    let mut t_h = pow_hi59_f128(ax + BP[k]);
    let mut t_l = ax - (t_h - BP[k]);
    let s_l = v * ((u - s_h * t_h) - s_h * t_l);
    // log(ax)
    let mut s2 = s * s;
    u = LN[0] + s2 * (LN[1] + s2 * (LN[2] + s2 * (LN[3] + s2 * LN[4])));
    let vv = LD[0] + s2 * (LD[1] + s2 * (LD[2] + s2 * (LD[3] + s2 * (LD[4] + s2))));
    let mut r = s2 * s2 * u / vv;
    r += s_l * (s_h + s);
    s2 = s_h * s_h;
    t_h = pow_hi59_f128(3.0 + s2 + r);
    t_l = r - ((t_h - 3.0) - s2);
    // u+v = s*(1+...)
    u = s_h * t_h;
    let v2 = s_l * t_h + t_l * s;
    // 2/(3log2)*(s+...)
    let mut p_h = pow_hi59_f128(u + v2);
    let mut p_l = v2 - (p_h - u);
    let z_h = CP_H * p_h;
    let z_l = CP_L * p_h + p_l * CP + DP_L[k];
    // log2(ax) = n + dp_h + z_h + z_l
    let t: f128 = n as f128;
    let mut t1 = pow_hi59_f128(((z_h + z_l) + DP_H[k]) + t);
    let t2 = z_l - (((t1 - t) - DP_H[k]) - z_h);

    // split y into y1+y2 and compute (y1+y2)*(t1+t2)
    let y1 = pow_hi59_f128(y);
    p_l = (y - y1) * t1 + y * t2;
    p_h = y1 * t1;
    let mut z = p_l + p_h;
    let mut j2 = pow_w0_f128(z);
    let z_low96_nz = (z.to_bits() & ((1u128 << 96) - 1)) != 0;
    if j2 >= 0x400d_0000 {
        // z >= 16384
        if (j2 != 0x400d_0000) || z_low96_nz {
            return sgn * HUGE * HUGE; // overflow
        } else if p_l + OVT > z - p_h {
            return sgn * HUGE * HUGE;
        }
    } else if (j2 & 0x7fff_ffff) >= 0x400d_01b9 {
        // z <= -16495
        if (((j2 as u32).wrapping_sub(0xc00d_01bc)) != 0) || z_low96_nz {
            return sgn * TINY * TINY; // underflow
        } else if p_l <= z - p_h {
            return sgn * TINY * TINY;
        }
    }

    // compute 2**(p_h+p_l)
    let i = j2 & 0x7fff_ffff;
    let _k2 = (i >> 16).wrapping_sub(0x3fff);
    n = 0;
    if i > 0x3ffe_0000 {
        // |z| > 0.5: n = [z + 0.5]
        n = finite_floorf128(z + 0.5) as i32;
        let tn: f128 = n as f128;
        p_h -= tn;
    }
    let mut t = pow_hi59_f128(p_l + p_h);
    u = t * LG2_H;
    let v = (p_l - (t - p_h)) * LG2 + t * LG2_L;
    z = u + v;
    let w = v - (z - u);
    // exp(z)
    t = z * z;
    u = PN[0] + t * (PN[1] + t * (PN[2] + t * (PN[3] + t * PN[4])));
    let vexp = PD[0] + t * (PD[1] + t * (PD[2] + t * (PD[3] + t)));
    t1 = z - t * u / vexp;
    r = (z * t1) / (t1 - TWO) - (w + z * w);
    z = ONE - (r - z);
    j2 = pow_w0_f128(z);
    j2 = j2.wrapping_add(n << 16);
    if (j2 >> 16) <= 0 {
        z = scalbn_f128(z, n as i64); // subnormal output
    } else {
        z = pow_setw0_f128(z, j2 as u32);
    }
    sgn * z
}

/// 10^x for binary128 — verbatim port of glibc's ldbl-128 `__ieee754_exp10l`
/// (e_exp10l.c): split arg into hi/lo (clearing the low 57 mantissa bits), form
/// arg·ln(10) in extended precision, and return expl(hi)·expl(lo). Built on the
/// byte-exact expl_f128 → byte-exact. The two ln(10)-split constants are the
/// exact f128 values of glibc's hex-float literals.
#[allow(clippy::excessive_precision)]
fn exp10l_f128(arg: f128) -> f128 {
    // log10_high = 0x2.4d763776aaa2bp0, log10_low = 0x5.ba95b58ae0b4c28a38a3fb3e7698p-60
    let log10_high = f128::from_bits(0x400026bb1bbb55515800000000000000u128);
    let log10_low = f128::from_bits(0x3fc56ea56d62b82d30a28e28fecf9da6u128);
    const M_LN10: f128 = 2.302585092994045684017991454684364208f128;

    if !arg.is_finite() {
        return expl_f128(arg); // inf→+inf (or 0 via expl(-inf)), NaN→NaN
    }
    if arg < -4974.0 {
        return f128::MIN_POSITIVE * f128::MIN_POSITIVE; // underflow → 0
    }
    if arg > 4933.0 {
        return f128::MAX * f128::MAX; // overflow → inf
    }
    if arg.abs() < f128::from_bits(16267u128 << 112) {
        return 1.0; // |arg| < 2^-116
    }

    let arg_high = f128::from_bits(arg.to_bits() & ((!0u128 << 64) | 0xfe00_0000_0000_0000));
    let arg_low = arg - arg_high;
    let exp_high = arg_high * log10_high;
    let exp_low = arg_high * log10_low + arg_low * M_LN10;
    expl_f128(exp_high) * expl_f128(exp_low)
}

/// (1+x)^y for binary128 integer y — verbatim port of glibc's `__compoundn`
/// (s_compoundn.c). Split 1+x into hi/lo (sign of lo == sign of x), pown(xhi,y),
/// then multiply by (1+xlo/xhi)^y via a compensated log1p(xlo/xhi) sum and exp.
/// NUM_PARTS=1 for binary128 (113-bit), so the multi-part machinery collapses to
/// a single 6-element mul3_split + compensated summation. Built on the
/// byte-exact powl_f128 + expl_f128 → byte-exact.
#[allow(clippy::excessive_precision)]
fn compoundn_f128(x: f128, y: i64) -> f128 {
    const NEG_QNAN: u128 = (0xffff_u128 << 112) | (1u128 << 111);
    const EPS_P65: f128 = f128::from_bits(16206u128 << 112); // 2^-112 · 2^-65 = 2^-177
    const EPS_P33: f128 = f128::from_bits(16238u128 << 112); // 2^-112 · 2^-33 = 2^-145
    fn add_split(a: f128, b: f128) -> (f128, f128) {
        let hi = a + b;
        let lo = (a - hi) + b;
        (hi, lo)
    }
    let sb = |v: f128| (v.to_bits() >> 127) != 0;
    let cmp_abs = |p: &f128, q: &f128| p.abs().partial_cmp(&q.abs()).unwrap();

    if is_signaling_f128(x) {
        return x + x;
    }
    if x < -1.0 {
        set_domain_errno();
        return f128::from_bits(NEG_QNAN);
    }
    if y == 0 {
        return 1.0;
    }
    if x.is_nan() {
        return x;
    }
    if x == -1.0 {
        if y > 0 {
            return 0.0;
        }
        set_range_errno();
        return 1.0 / 0.0;
    }
    if x.is_infinite() {
        return if y > 0 { x } else { 0.0 }; // x>-1 ⇒ +inf
    }
    if y == 1 {
        let ret = 1.0 + x;
        if ret.is_infinite() {
            set_range_errno();
        }
        return ret;
    }

    // X finite > -1, Y not 0 or 1.
    let (mut xhi, mut xlo) = if x >= 1.0 {
        add_split(x, 1.0)
    } else {
        add_split(1.0, x)
    };
    if xlo != 0.0 && (sb(xlo) != sb(x)) {
        let xhi_n = if sb(x) {
            xhi.next_up()
        } else {
            xhi.next_down()
        };
        xlo += xhi - xhi_n;
        xhi = xhi_n;
    }
    let mut ret = powl_f128(xhi, y as f128); // __pown(xhi, y)
    let big_enough = |num: f128| {
        if xhi >= 1.0 {
            num.abs() >= xhi * EPS_P65
        } else {
            xhi <= num.abs() / EPS_P65
        }
    };
    if ret.is_finite() && ret != 0.0 && big_enough(xlo) {
        let qhi = xlo / xhi;
        let xlo_rem = (-qhi).mul_add(xhi, xlo); // fma(-qhi, xhi, xlo)
        let qlo = if big_enough(xlo_rem) {
            xlo_rem / xhi
        } else {
            0.0
        };
        let nqhi2 = if qhi.abs() >= EPS_P33 {
            qhi * qhi * -0.5
        } else {
            0.0
        };

        // mul3_split: parts add up to a·(qhi + qlo + nqhi2). NUM_PARTS == 1.
        let a = y as f128;
        let mut parts = [0.0f128; 6];
        parts[0] = a * qhi;
        parts[1] = a.mul_add(qhi, -parts[0]);
        parts[2] = a * qlo;
        parts[3] = a.mul_add(qlo, -parts[2]);
        parts[4] = a * nqhi2;
        parts[5] = a.mul_add(nqhi2, -parts[4]);
        parts.sort_by(cmp_abs);
        // Compensated cascade up.
        for i in 0..=4 {
            let (hi, lo) = add_split(parts[i + 1], parts[i]);
            parts[i + 1] = hi;
            parts[i] = lo;
            parts[i + 1..6].sort_by(cmp_abs);
        }
        // Compensated cascade down, packing into the top.
        let mut dstpos: usize = 5;
        for i in 1..=5usize {
            let src = 5 - i;
            if parts[dstpos] == 0.0 {
                parts[dstpos] = parts[src];
                parts[src] = 0.0;
            } else {
                let (hi, lo) = add_split(parts[dstpos], parts[src]);
                parts[dstpos] = hi;
                parts[src] = lo;
                if parts[src] != 0.0 {
                    if src + 1 < dstpos {
                        parts[dstpos - 1] = parts[src];
                        parts[src] = 0.0;
                    }
                    dstpos -= 1;
                }
            }
        }
        ret *= expl_f128(parts[5]) * expl_f128(parts[4]);
    }
    if ret.is_infinite() {
        ret = f128::MAX * f128::MAX;
    } else if ret == 0.0 {
        ret = f128::MIN_POSITIVE * f128::MIN_POSITIVE;
    }
    if ret.is_infinite() || ret == 0.0 {
        set_range_errno();
    }
    ret
}

/// Payne–Hanek style reduction kernel — verbatim port of glibc/fdlibm
/// `__kernel_rem_pio2` (dbl-64 k_rem_pio2.c). Computes x·(2/pi) mod 1 in f64
/// multi-precision (24-bit limbs) using the caller's `ipio2` table; returns the
/// low 3 bits of the integer part and writes the fractional remainder into `y`.
#[allow(
    clippy::needless_range_loop,
    clippy::excessive_precision,
    clippy::explicit_counter_loop
)]
fn kernel_rem_pio2(x: &[f64], y: &mut [f64], e0: i32, nx: i32, prec: i32) -> i32 {
    use crate::trig_tables::TWO_OVER_PI as IPIO2;
    use frankenlibc_core::math::scalbn as fscalbn;
    const INIT_JK: [i32; 4] = [2, 3, 4, 6];
    const PIO2: [f64; 8] = [
        1.57079625129699707031e+00,
        7.54978941586159635335e-08,
        5.39030252995776476554e-15,
        3.28200341580791294123e-22,
        1.27065575308067607349e-29,
        1.22933308981111328932e-36,
        2.73370053816464559624e-44,
        2.16741683877804819444e-51,
    ];
    const TWO24: f64 = 1.67772160000000000000e+07;
    const TWON24: f64 = 5.96046447753906250000e-08;

    let mut iq = [0i32; 20];
    let mut f = [0.0f64; 20];
    let mut fq = [0.0f64; 20];
    let mut q = [0.0f64; 20];

    let jk = INIT_JK[prec as usize];
    let jp = jk;
    let jx = nx - 1;
    let mut jv = (e0 - 3) / 24;
    if jv < 0 {
        jv = 0;
    }
    let mut q0 = e0 - 24 * (jv + 1);

    // f[0..=jx+jk]
    let mut j = jv - jx;
    let m = jx + jk;
    for i in 0..=m {
        f[i as usize] = if j < 0 { 0.0 } else { IPIO2[j as usize] as f64 };
        j += 1;
    }
    // q[0..=jk]
    for i in 0..=jk {
        let mut fw = 0.0;
        for jj in 0..=jx {
            fw += x[jj as usize] * f[(jx + i - jj) as usize];
        }
        q[i as usize] = fw;
    }

    let mut jz = jk;
    let mut z;
    let mut n;
    let mut ih;
    loop {
        // distill q[] into iq[] reversingly
        let mut i = 0i32;
        let mut jj = jz;
        z = q[jz as usize];
        while jj > 0 {
            let fw = ((TWON24 * z) as i32) as f64;
            iq[i as usize] = (z - TWO24 * fw) as i32;
            z = q[(jj - 1) as usize] + fw;
            i += 1;
            jj -= 1;
        }
        // compute n
        z = fscalbn(z, q0);
        z -= 8.0 * frankenlibc_membrane::util::floor_f64(z * 0.125);
        n = z as i32;
        z -= n as f64;
        ih = 0;
        if q0 > 0 {
            let ii = iq[(jz - 1) as usize] >> (24 - q0);
            n += ii;
            iq[(jz - 1) as usize] -= ii << (24 - q0);
            ih = iq[(jz - 1) as usize] >> (23 - q0);
        } else if q0 == 0 {
            ih = iq[(jz - 1) as usize] >> 23;
        } else if z >= 0.5 {
            ih = 2;
        }

        if ih > 0 {
            n += 1;
            let mut carry = 0;
            for i in 0..jz {
                let jb = iq[i as usize];
                if carry == 0 {
                    if jb != 0 {
                        carry = 1;
                        iq[i as usize] = 0x1000000 - jb;
                    }
                } else {
                    iq[i as usize] = 0xffffff - jb;
                }
            }
            if q0 > 0 {
                match q0 {
                    1 => iq[(jz - 1) as usize] &= 0x7fffff,
                    2 => iq[(jz - 1) as usize] &= 0x3fffff,
                    _ => {}
                }
            }
            if ih == 2 {
                z = 1.0 - z;
                if carry != 0 {
                    z -= fscalbn(1.0, q0);
                }
            }
        }

        if z == 0.0 {
            let mut jbit = 0;
            let mut i = jz - 1;
            while i >= jk {
                jbit |= iq[i as usize];
                i -= 1;
            }
            if jbit == 0 {
                let mut k = 1;
                while iq[(jk - k) as usize] == 0 {
                    k += 1;
                }
                for i in (jz + 1)..=(jz + k) {
                    f[(jx + i) as usize] = IPIO2[(jv + i) as usize] as f64;
                    let mut fw = 0.0;
                    for jj in 0..=jx {
                        fw += x[jj as usize] * f[(jx + i - jj) as usize];
                    }
                    q[i as usize] = fw;
                }
                jz += k;
                continue;
            }
        }
        break;
    }

    // chop off zero terms
    if z == 0.0 {
        jz -= 1;
        q0 -= 24;
        while iq[jz as usize] == 0 {
            jz -= 1;
            q0 -= 24;
        }
    } else {
        z = fscalbn(z, -q0);
        if z >= TWO24 {
            let fw = ((TWON24 * z) as i32) as f64;
            iq[jz as usize] = (z - TWO24 * fw) as i32;
            jz += 1;
            q0 += 24;
            iq[jz as usize] = fw as i32;
        } else {
            iq[jz as usize] = z as i32;
        }
    }

    // convert integer chunks to fp
    let mut fw = fscalbn(1.0, q0);
    let mut i = jz;
    while i >= 0 {
        q[i as usize] = fw * (iq[i as usize] as f64);
        fw *= TWON24;
        i -= 1;
    }
    // PIo2 * q
    let mut i = jz;
    while i >= 0 {
        let mut s = 0.0;
        let mut k = 0;
        while k <= jp && k <= jz - i {
            s += PIO2[k as usize] * q[(i + k) as usize];
            k += 1;
        }
        fq[(jz - i) as usize] = s;
        i -= 1;
    }

    // compress fq[] into y[]
    match prec {
        0 => {
            let mut s = 0.0;
            let mut i = jz;
            while i >= 0 {
                s += fq[i as usize];
                i -= 1;
            }
            y[0] = if ih == 0 { s } else { -s };
        }
        1 | 2 => {
            let mut fv = 0.0;
            let mut i = jz;
            while i >= 0 {
                fv += fq[i as usize];
                i -= 1;
            }
            y[0] = if ih == 0 { fv } else { -fv };
            fv = fq[0] - fv;
            for i in 1..=jz {
                fv += fq[i as usize];
            }
            y[1] = if ih == 0 { fv } else { -fv };
        }
        _ => {
            let mut i = jz;
            while i > 0 {
                let fv = fq[(i - 1) as usize] + fq[i as usize];
                fq[i as usize] += fq[(i - 1) as usize] - fv;
                fq[(i - 1) as usize] = fv;
                i -= 1;
            }
            let mut i = jz;
            while i > 1 {
                let fv = fq[(i - 1) as usize] + fq[i as usize];
                fq[i as usize] += fq[(i - 1) as usize] - fv;
                fq[(i - 1) as usize] = fv;
                i -= 1;
            }
            let mut fw2 = 0.0;
            let mut i = jz;
            while i >= 2 {
                fw2 += fq[i as usize];
                i -= 1;
            }
            if ih == 0 {
                y[0] = fq[0];
                y[1] = fq[1];
                y[2] = fw2;
            } else {
                y[0] = -fq[0];
                y[1] = -fq[1];
                y[2] = -fw2;
            }
        }
    }
    n & 7
}

/// sin/cos kernel for binary128 on a reduced argument x (+ tail y) — verbatim
/// port of glibc `__kernel_sincosl` (k_sincosl.c): degree-16/17 Chebyshev for
/// |x| < 0.1484375, else a table lookup (SINCOSL_TABLE, 83 points) of sin/cos at
/// a nearby h plus a degree-10/11 correction for l = x - h. Returns (sin, cos).
#[allow(clippy::excessive_precision)]
fn kernel_sincosl_f128(x: f128, y: f128, iy: i32) -> (f128, f128) {
    use crate::trig_tables::SINCOSL_TABLE as TBL;
    const ONE: f128 = 1.0f128;
    const SCOS1: f128 = -5.00000000000000000000000000000000000E-01f128;
    const SCOS2: f128 = 4.16666666666666666666666666556146073E-02f128;
    const SCOS3: f128 = -1.38888888888888888888309442601939728E-03f128;
    const SCOS4: f128 = 2.48015873015862382987049502531095061E-05f128;
    const SCOS5: f128 = -2.75573112601362126593516899592158083E-07f128;
    const COS1: f128 = -4.99999999999999999999999999999999759E-01f128;
    const COS2: f128 = 4.16666666666666666666666666651287795E-02f128;
    const COS3: f128 = -1.38888888888888888888888742314300284E-03f128;
    const COS4: f128 = 2.48015873015873015867694002851118210E-05f128;
    const COS5: f128 = -2.75573192239858811636614709689300351E-07f128;
    const COS6: f128 = 2.08767569877762248667431926878073669E-09f128;
    const COS7: f128 = -1.14707451049343817400420280514614892E-11f128;
    const COS8: f128 = 4.77810092804389587579843296923533297E-14f128;
    const SSIN1: f128 = -1.66666666666666666666666666666666659E-01f128;
    const SSIN2: f128 = 8.33333333333333333333333333146298442E-03f128;
    const SSIN3: f128 = -1.98412698412698412697726277416810661E-04f128;
    const SSIN4: f128 = 2.75573192239848624174178393552189149E-06f128;
    const SSIN5: f128 = -2.50521016467996193495359189395805639E-08f128;
    const SIN1: f128 = -1.66666666666666666666666666666666538e-01f128;
    const SIN2: f128 = 8.33333333333333333333333333307532934e-03f128;
    const SIN3: f128 = -1.98412698412698412698412534478712057e-04f128;
    const SIN4: f128 = 2.75573192239858906520896496653095890e-06f128;
    const SIN5: f128 = -2.50521083854417116999224301266655662e-08f128;
    const SIN6: f128 = 1.60590438367608957516841576404938118e-10f128;
    const SIN7: f128 = -7.64716343504264506714019494041582610e-13f128;
    const SIN8: f128 = 2.81068754939739570236322404393398135e-15f128;
    // SINCOSL_COS_HI=0, COS_LO=1, SIN_HI=2, SIN_LO=3.

    let ix64 = (x.to_bits() >> 64) as i64;
    let tix = (((ix64 as u64) >> 32) as u32) & !0x8000_0000;
    if tix < 0x3ffc_3000 {
        // |x| < 0.1484375
        if tix < 0x3fc6_0000 {
            return (x, ONE); // |x| < 2^-57: (int)x == 0
        }
        let z = x * x;
        let sinx = x + x
            * (z * (SIN1
                + z * (SIN2
                    + z * (SIN3 + z * (SIN4 + z * (SIN5 + z * (SIN6 + z * (SIN7 + z * SIN8))))))));
        let cosx = ONE
            + z * (COS1
                + z * (COS2
                    + z * (COS3 + z * (COS4 + z * (COS5 + z * (COS6 + z * (COS7 + z * COS8)))))));
        return (sinx, cosx);
    }

    let index0 = 0x3ffe_u32.wrapping_sub(tix >> 16);
    let hix = (tix.wrapping_add(0x200u32 << index0)) & (0xfffffc00u32 << index0);
    let (mut xr, mut yr) = (x, y);
    if ix64 < 0 {
        xr = -xr;
        yr = -yr;
    }
    let index: usize = match index0 {
        0 => (((45u32 << 10).wrapping_add(hix).wrapping_sub(0x3ffe0000)) >> 8) as usize,
        1 => (((13u32 << 11).wrapping_add(hix).wrapping_sub(0x3ffd0000)) >> 9) as usize,
        _ => ((hix.wrapping_sub(0x3ffc3000)) >> 10) as usize,
    };

    let h = f128::from_bits((hix as u128) << 96);
    let l = if iy != 0 { yr - (h - xr) } else { xr - h };
    let z = l * l;
    let sin_l = l * (ONE + z * (SSIN1 + z * (SSIN2 + z * (SSIN3 + z * (SSIN4 + z * SSIN5)))));
    let cos_l_m1 = z * (SCOS1 + z * (SCOS2 + z * (SCOS3 + z * (SCOS4 + z * SCOS5))));

    let cos_hi = TBL[index];
    let cos_lo = TBL[index + 1];
    let sin_hi = TBL[index + 2];
    let sin_lo = TBL[index + 3];
    let zz = sin_hi + (sin_lo + (sin_hi * cos_l_m1) + (cos_hi * sin_l));
    let sinx = if ix64 < 0 { -zz } else { zz };
    let cosx = cos_hi + (cos_lo - (sin_hi * sin_l - cos_hi * cos_l_m1));
    (sinx, cosx)
}

/// Reduce x mod pi/2 for binary128 — port of glibc `__ieee754_rem_pio2l`:
/// fast Cody–Waite for |x| < 3pi/4, else the multi-precision kernel. Returns
/// (n mod 4, y_hi, y_lo) with x = n·(pi/2) + (y_hi + y_lo).
fn rem_pio2l_f128(x: f128) -> (i32, f128, f128) {
    const PI_2_1: f128 = f128::from_bits(0x3fff921fb54442d18469898cc51701b8u128);
    const PI_2_1T: f128 = f128::from_bits(0x3f8ccd129024e088a67cc74020bbea64u128);
    let bits = x.to_bits();
    let hx = (bits >> 64) as i64;
    let lx = bits as u64;
    let ix = hx & 0x7fff_ffff_ffff_ffff;

    if ix <= 0x3ffe_921f_b544_42d1 {
        return (0, x, 0.0); // |x| <= pi/4
    }
    if ix < 0x4000_2d97_c7f3_321d {
        // |x| in (pi/4, 3pi/4): one Cody–Waite step.
        if hx > 0 {
            let z = x - PI_2_1;
            let y0 = z - PI_2_1T;
            return (1, y0, (z - y0) - PI_2_1T);
        } else {
            let z = x + PI_2_1;
            let y0 = z + PI_2_1T;
            return (-1, y0, (z - y0) + PI_2_1T);
        }
    }
    if ix >= 0x7fff_0000_0000_0000 {
        let y0 = x - x; // inf/nan
        return (0, y0, y0);
    }

    // Large argument: split the 113-bit mantissa into five 24-bit doubles.
    let exp = (ix >> 48) - 16383 - 23;
    let ixu = ix as u64;
    let mut tx = [0.0f64; 8];
    tx[0] = (((ixu >> 25) & 0x7fffff) | 0x800000) as f64;
    tx[1] = ((ixu >> 1) & 0xffffff) as f64;
    tx[2] = (((ixu << 23) | (lx >> 41)) & 0xffffff) as f64;
    tx[3] = ((lx >> 17) & 0xffffff) as f64;
    tx[4] = ((lx << 7) & 0xffffff) as f64;
    let nx = if (lx << 7) & 0xffffff != 0 { 5 } else { 4 };
    let n = {
        let (txin, txout) = tx.split_at_mut(5);
        kernel_rem_pio2(txin, txout, exp as i32, nx, 3)
    };
    let t = (tx[6] as f128) + (tx[7] as f128);
    let w = tx[5] as f128;
    if hx >= 0 {
        let y0 = w + t;
        (n, y0, t - (y0 - w))
    } else {
        let y0 = -(w + t);
        (-n, y0, -t - (y0 + w))
    }
}

/// True iff `x` is +/- infinity (binary128) — for the trig EDOM check.
#[inline]
fn is_inf_f128(x: f128) -> bool {
    (x.to_bits() & !(1u128 << 127)) == (0x7fff_u128 << 112)
}

/// sin for binary128 — glibc s_sinl: kernel for |x|<=pi/4, else reduce mod pi/2.
fn sinl_f128(x: f128) -> f128 {
    let ix = (x.to_bits() >> 64) as i64 & 0x7fff_ffff_ffff_ffff;
    if ix <= 0x3ffe_921f_b544_42d1 {
        return kernel_sincosl_f128(x, 0.0, 0).0;
    }
    if ix >= 0x7fff_0000_0000_0000 {
        if is_inf_f128(x) {
            set_domain_errno();
            return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111)); // x86 neg qNaN
        }
        return x - x; // NaN propagate
    }
    let (n, y0, y1) = rem_pio2l_f128(x);
    let (s, c) = kernel_sincosl_f128(y0, y1, 1);
    match n & 3 {
        0 => s,
        1 => c,
        2 => -s,
        _ => -c,
    }
}

/// cos for binary128 — glibc s_cosl.
fn cosl_f128(x: f128) -> f128 {
    let ix = (x.to_bits() >> 64) as i64 & 0x7fff_ffff_ffff_ffff;
    if ix <= 0x3ffe_921f_b544_42d1 {
        return kernel_sincosl_f128(x, 0.0, 0).1;
    }
    if ix >= 0x7fff_0000_0000_0000 {
        if is_inf_f128(x) {
            set_domain_errno();
            return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111)); // x86 neg qNaN
        }
        return x - x; // NaN propagate
    }
    let (n, y0, y1) = rem_pio2l_f128(x);
    let (s, c) = kernel_sincosl_f128(y0, y1, 1);
    match n & 3 {
        0 => c,
        1 => -s,
        2 => -c,
        _ => s,
    }
}

/// tan/cot kernel for binary128 — verbatim port of glibc `__kernel_tanl`
/// (k_tanl.c): tan(x+y) for the reduced argument via x + x³·T(x²)/U(x²), with a
/// pi/4 fold for |x|>=0.674 and the accurate -1/(x+r) cotangent form when iy=-1.
#[allow(clippy::excessive_precision)]
fn kernel_tanl_f128(x: f128, y: f128, iy: i32) -> f128 {
    const ONE: f128 = 1.0f128;
    const PIO4HI: f128 = 7.8539816339744830961566084581987569936977E-1f128;
    const PIO4LO: f128 = 2.1679525325309452561992610065108379921906E-35f128;
    const TH: f128 = 3.333333333333333333333333333333333333333E-1f128;
    const T0: f128 = -1.813014711743583437742363284336855889393E7f128;
    const T1: f128 = 1.320767960008972224312740075083259247618E6f128;
    const T2: f128 = -2.626775478255838182468651821863299023956E4f128;
    const T3: f128 = 1.764573356488504935415411383687150199315E2f128;
    const T4: f128 = -3.333267763822178690794678978979803526092E-1f128;
    const U0: f128 = -1.359761033807687578306772463253710042010E8f128;
    const U1: f128 = 6.494370630656893175666729313065113194784E7f128;
    const U2: f128 = -4.180787672237927475505536849168729386782E6f128;
    const U3: f128 = 8.031643765106170040139966622980914621521E4f128;
    const U4: f128 = -5.323131271912475695157127875560667378597E2f128;
    let clr_lo64 = |v: f128| f128::from_bits(v.to_bits() & (!0u128 << 64));

    let w0 = (x.to_bits() >> 96) as u32;
    let ix = w0 & 0x7fff_ffff;
    if ix < 0x3fc6_0000 {
        // |x| < 2^-57; (int)x == 0 here.
        if (ix | ((x.to_bits() & ((1u128 << 96) - 1)) != 0) as u32) == 0 && (iy + 1) == 0 {
            return ONE / x.abs(); // x==0 && iy==-1: cot(0) = +inf
        } else if iy == 1 {
            return x;
        } else {
            return -ONE / x;
        }
    }

    let mut x = x;
    let mut y = y;
    let mut sign = 1;
    if ix >= 0x3ffe_5942 {
        if w0 & 0x8000_0000 != 0 {
            x = -x;
            y = -y;
            sign = -1;
        }
        let z = PIO4HI - x;
        let w = PIO4LO - y;
        x = z + w;
        y = 0.0;
    }
    let z = x * x;
    let mut r = T0 + z * (T1 + z * (T2 + z * (T3 + z * T4)));
    let v = U0 + z * (U1 + z * (U2 + z * (U3 + z * (U4 + z))));
    r /= v;
    let s = z * x;
    r = y + z * (s * r + y);
    r += TH * s;
    let w = x + r;
    if ix >= 0x3ffe_5942 {
        let v = iy as f128;
        let mut w = v - 2.0 * (x - (w * w / (w + v) - r));
        if sign < 0 {
            w = -w;
        }
        return w;
    }
    if iy == 1 {
        w
    } else {
        // accurate -1/(x+r)
        let u1 = clr_lo64(w);
        let v = r - (u1 - x);
        let z = -1.0 / w;
        let u = clr_lo64(z);
        let s = 1.0 + u * u1;
        u + z * (s + u * v)
    }
}

/// sincos with glibc's subnormal shortcut: for |v| <= smallest normal, sin==v
/// and cos==1 (avoids spurious work); else the byte-exact sinl/cosl.
#[inline]
fn sincos_pair_f128(v: f128) -> (f128, f128) {
    if v.abs() > f128::MIN_POSITIVE {
        (sinl_f128(v), cosl_f128(v))
    } else {
        (v, 1.0)
    }
}

/// `rx - rx` matching glibc's x86 NaN sign: inf-inf is the negative qNaN, a NaN
/// operand propagates.
#[inline]
fn sub_self_nan_f128(rx: f128) -> f128 {
    if rx.is_infinite() {
        f128::from_bits((0xffff_u128 << 112) | (1u128 << 111))
    } else {
        rx - rx
    }
}

/// Complex sine for binary128 — port of glibc's s_csin template:
/// sin(re)·cosh(im) + i·cos(re)·sinh(im) with overflow staging by exp(t) and the
/// full inf/NaN lattice. Built on byte-exact sincos/sinh/cosh/exp → byte-exact.
#[allow(clippy::excessive_precision)]
fn csin_f128(x: CFloat128Complex) -> CFloat128Complex {
    const T: f128 = 11355.0f128;
    let sb = |v: f128| (v.to_bits() >> 127) != 0;
    let negate = sb(x.re);
    let im = x.im;
    let rx = x.re.abs();
    let re_fin = x.re.is_finite();

    let (re, imo);
    if im.is_finite() {
        if re_fin {
            let (mut sinix, mut cosix) = sincos_pair_f128(rx);
            if negate {
                sinix = -sinix;
            }
            if im.abs() > T {
                let exp_t = expl_f128(T);
                let mut ixv = im.abs();
                if sb(im) {
                    cosix = -cosix;
                }
                ixv -= T;
                sinix *= exp_t / 2.0;
                cosix *= exp_t / 2.0;
                if ixv > T {
                    ixv -= T;
                    sinix *= exp_t;
                    cosix *= exp_t;
                }
                if ixv > T {
                    re = f128::MAX * sinix;
                    imo = f128::MAX * cosix;
                } else {
                    let ev = expl_f128(ixv);
                    re = ev * sinix;
                    imo = ev * cosix;
                }
            } else {
                re = coshl_f128(im) * sinix;
                imo = sinhl_f128(im) * cosix;
            }
        } else if im == 0.0 {
            re = sub_self_nan_f128(rx);
            imo = im;
        } else {
            re = f128::NAN;
            imo = f128::NAN;
        }
    } else if im.is_infinite() {
        if x.re == 0.0 {
            re = (0.0f128).copysign(if negate { -1.0 } else { 1.0 });
            imo = im;
        } else if re_fin {
            let (sinix, cosix) = sincos_pair_f128(rx);
            let mut rr = f128::INFINITY.copysign(sinix);
            let mut ii = f128::INFINITY.copysign(cosix);
            if negate {
                rr = -rr;
            }
            if sb(im) {
                ii = -ii;
            }
            re = rr;
            imo = ii;
        } else {
            re = sub_self_nan_f128(rx);
            imo = f128::INFINITY;
        }
    } else {
        re = if x.re == 0.0 {
            (0.0f128).copysign(if negate { -1.0 } else { 1.0 })
        } else {
            f128::NAN
        };
        imo = f128::NAN;
    }
    CFloat128Complex { re, im: imo }
}

/// Complex hyperbolic cosine for binary128 — port of glibc's s_ccosh template:
/// cosh(re)·cos(im) + i·sinh(re)·sin(im), overflow-staged, full inf/NaN lattice.
/// Built on byte-exact sincos/sinh/cosh/exp → byte-exact.
#[allow(clippy::excessive_precision)]
fn ccosh_f128(x: CFloat128Complex) -> CFloat128Complex {
    const T: f128 = 11355.0f128;
    let sb = |v: f128| (v.to_bits() >> 127) != 0;
    let rx = x.re;
    let im = x.im;
    let (re, imo);
    if rx.is_finite() {
        if im.is_finite() {
            let (mut sinix, mut cosix) = sincos_pair_f128(im);
            if rx.abs() > T {
                let exp_t = expl_f128(T);
                let mut rxv = rx.abs();
                if sb(rx) {
                    sinix = -sinix;
                }
                rxv -= T;
                sinix *= exp_t / 2.0;
                cosix *= exp_t / 2.0;
                if rxv > T {
                    rxv -= T;
                    sinix *= exp_t;
                    cosix *= exp_t;
                }
                if rxv > T {
                    re = f128::MAX * cosix;
                    imo = f128::MAX * sinix;
                } else {
                    let ev = expl_f128(rxv);
                    re = ev * cosix;
                    imo = ev * sinix;
                }
            } else {
                re = coshl_f128(rx) * cosix;
                imo = sinhl_f128(rx) * sinix;
            }
        } else {
            imo = if rx == 0.0 { 0.0 } else { f128::NAN };
            re = sub_self_nan_f128(im);
        }
    } else if rx.is_infinite() {
        if im.is_finite() && im != 0.0 {
            let (sinix, cosix) = sincos_pair_f128(im);
            re = f128::INFINITY.copysign(cosix);
            imo = f128::INFINITY.copysign(sinix) * (1.0f128).copysign(rx);
        } else if im == 0.0 {
            re = f128::INFINITY;
            imo = im * (1.0f128).copysign(rx);
        } else {
            re = f128::INFINITY;
            imo = sub_self_nan_f128(im);
        }
    } else {
        re = f128::NAN;
        imo = if im == 0.0 { im } else { f128::NAN };
    }
    CFloat128Complex { re, im: imo }
}

/// Complex hyperbolic sine for binary128 — port of glibc's s_csinh template.
/// Built on byte-exact sincos/sinh/cosh/exp → byte-exact.
#[allow(clippy::excessive_precision)]
fn csinh_f128(x: CFloat128Complex) -> CFloat128Complex {
    const T: f128 = 11355.0f128;
    let sb = |v: f128| (v.to_bits() >> 127) != 0;
    let negate = sb(x.re);
    let rx = x.re.abs();
    let im = x.im;
    let (re, imo);
    if rx.is_finite() {
        if im.is_finite() {
            let (mut sinix, mut cosix) = sincos_pair_f128(im);
            if negate {
                cosix = -cosix;
            }
            if rx > T {
                let exp_t = expl_f128(T);
                let mut rxv = rx;
                rxv -= T;
                sinix *= exp_t / 2.0;
                cosix *= exp_t / 2.0;
                if rxv > T {
                    rxv -= T;
                    sinix *= exp_t;
                    cosix *= exp_t;
                }
                if rxv > T {
                    re = f128::MAX * cosix;
                    imo = f128::MAX * sinix;
                } else {
                    let ev = expl_f128(rxv);
                    re = ev * cosix;
                    imo = ev * sinix;
                }
            } else {
                re = sinhl_f128(rx) * cosix;
                imo = coshl_f128(rx) * sinix;
            }
        } else if x.re == 0.0 {
            re = (0.0f128).copysign(if negate { -1.0 } else { 1.0 });
            imo = sub_self_nan_f128(im);
        } else {
            re = f128::NAN;
            imo = f128::NAN;
        }
    } else if rx.is_infinite() {
        if im.is_finite() && im != 0.0 {
            let (sinix, cosix) = sincos_pair_f128(im);
            let mut rr = f128::INFINITY.copysign(cosix);
            let ii = f128::INFINITY.copysign(sinix);
            if negate {
                rr = -rr;
            }
            re = rr;
            imo = ii;
        } else if im == 0.0 {
            re = if negate {
                -f128::INFINITY
            } else {
                f128::INFINITY
            };
            imo = im;
        } else {
            re = f128::INFINITY;
            imo = sub_self_nan_f128(im);
        }
    } else {
        re = f128::NAN;
        imo = if im == 0.0 { im } else { f128::NAN };
    }
    CFloat128Complex { re, im: imo }
}

/// Complex cosine — glibc s_ccos: ccos(z) = ccosh(-im + i·re).
fn ccos_f128(x: CFloat128Complex) -> CFloat128Complex {
    ccosh_f128(CFloat128Complex {
        re: -x.im,
        im: x.re,
    })
}

/// Complex hyperbolic tangent for binary128 — port of glibc's s_ctanh template:
/// tanh(x+iy) = (sinh x·cosh x + i·sin y·cos y)/(sinh²x + cos²y), with the
/// subnormal-result staging for |re|>t and the full inf/NaN lattice. Built on
/// byte-exact sincos/sinh/cosh/exp → byte-exact.
#[allow(clippy::excessive_precision)]
fn ctanh_f128(x: CFloat128Complex) -> CFloat128Complex {
    const T: f128 = 5677.0f128; // (int)((MAX_EXP-1)*ln2/2)
    const EPS: f128 = f128::from_bits(16271u128 << 112);
    let rx = x.re;
    let im = x.im;
    if !rx.is_finite() || !im.is_finite() {
        if rx.is_infinite() {
            let rre = (1.0f128).copysign(rx);
            let rim = if im.is_finite() && im.abs() > 1.0 {
                (0.0f128).copysign(sinl_f128(im) * cosl_f128(im))
            } else {
                (0.0f128).copysign(im)
            };
            return CFloat128Complex { re: rre, im: rim };
        } else if im == 0.0 {
            return x;
        } else {
            let rre = if rx == 0.0 { rx } else { f128::NAN };
            return CFloat128Complex {
                re: rre,
                im: f128::NAN,
            };
        }
    }
    let (sinix, cosix) = sincos_pair_f128(im);
    if rx.abs() > T {
        let exp_2t = expl_f128(2.0 * T);
        let rre = (1.0f128).copysign(rx);
        let mut rim = 4.0 * sinix * cosix;
        let rxv = rx.abs() - T;
        rim /= exp_2t;
        if rxv > T {
            rim /= exp_2t;
        } else {
            rim /= expl_f128(2.0 * rxv);
        }
        CFloat128Complex { re: rre, im: rim }
    } else {
        let (sinhrx, coshrx) = if rx.abs() > f128::MIN_POSITIVE {
            (sinhl_f128(rx), coshl_f128(rx))
        } else {
            (rx, 1.0)
        };
        let den = if sinhrx.abs() > cosix.abs() * EPS {
            sinhrx * sinhrx + cosix * cosix
        } else {
            cosix * cosix
        };
        CFloat128Complex {
            re: sinhrx * coshrx / den,
            im: sinix * cosix / den,
        }
    }
}

/// Complex tangent for binary128 — port of glibc's s_ctan template (re↔im mirror
/// of ctanh). Built on byte-exact sincos/sinh/cosh/exp → byte-exact.
#[allow(clippy::excessive_precision)]
fn ctan_f128(x: CFloat128Complex) -> CFloat128Complex {
    const T: f128 = 5677.0f128;
    const EPS: f128 = f128::from_bits(16271u128 << 112);
    let rx = x.re;
    let im = x.im;
    if !rx.is_finite() || !im.is_finite() {
        if im.is_infinite() {
            let rre = if rx.is_finite() && rx.abs() > 1.0 {
                (0.0f128).copysign(sinl_f128(rx) * cosl_f128(rx))
            } else {
                (0.0f128).copysign(rx)
            };
            return CFloat128Complex {
                re: rre,
                im: (1.0f128).copysign(im),
            };
        } else if rx == 0.0 {
            return x;
        } else {
            let rim = if im == 0.0 { im } else { f128::NAN };
            return CFloat128Complex {
                re: f128::NAN,
                im: rim,
            };
        }
    }
    let (sinrx, cosrx) = sincos_pair_f128(rx);
    if im.abs() > T {
        let exp_2t = expl_f128(2.0 * T);
        let rim = (1.0f128).copysign(im);
        let mut rre = 4.0 * sinrx * cosrx;
        let imv = im.abs() - T;
        rre /= exp_2t;
        if imv > T {
            rre /= exp_2t;
        } else {
            rre /= expl_f128(2.0 * imv);
        }
        CFloat128Complex { re: rre, im: rim }
    } else {
        let (sinhix, coshix) = if im.abs() > f128::MIN_POSITIVE {
            (sinhl_f128(im), coshl_f128(im))
        } else {
            (im, 1.0)
        };
        let den = if sinhix.abs() > cosrx.abs() * EPS {
            cosrx * cosrx + sinhix * sinhix
        } else {
            cosrx * cosrx
        };
        CFloat128Complex {
            re: sinrx * cosrx / den,
            im: sinhix * coshix / den,
        }
    }
}

/// Complex exponential for binary128 — port of glibc's s_cexp template:
/// e^z = e^re·(cos(im) + i·sin(im)) with overflow staging by exp(t) (t =
/// floor((MAX_EXP-1)·ln2)) and the full inf/NaN lattice. Built on the byte-exact
/// expl/sinl/cosl → byte-exact (FE_INVALID flag-raising omitted; value gated).
#[allow(clippy::excessive_precision)]
fn cexp_f128(x: CFloat128Complex) -> CFloat128Complex {
    const T: f128 = 11355.0f128; // (int)((MAX_EXP-1)*ln2) = (int)(16383*0.693147…) = 11355
    let rx = x.re;
    let ix = x.im;
    let sb = |v: f128| (v.to_bits() >> 127) != 0;
    let sincos = |im: f128| -> (f128, f128) {
        if im.abs() > f128::MIN_POSITIVE {
            (sinl_f128(im), cosl_f128(im))
        } else {
            (im, 1.0)
        }
    };

    if rx.is_finite() {
        if ix.is_finite() {
            let (mut sinix, mut cosix) = sincos(ix);
            let mut rxx = rx;
            if rxx > T {
                let exp_t = expl_f128(T);
                rxx -= T;
                sinix *= exp_t;
                cosix *= exp_t;
                if rxx > T {
                    rxx -= T;
                    sinix *= exp_t;
                    cosix *= exp_t;
                }
            }
            if rxx > T {
                CFloat128Complex {
                    re: f128::MAX * cosix,
                    im: f128::MAX * sinix,
                }
            } else {
                let ev = expl_f128(rxx);
                CFloat128Complex {
                    re: ev * cosix,
                    im: ev * sinix,
                }
            }
        } else {
            CFloat128Complex {
                re: f128::NAN,
                im: f128::NAN,
            }
        }
    } else if rx.is_infinite() {
        if ix.is_finite() {
            let value = if sb(rx) { 0.0 } else { f128::INFINITY };
            if ix == 0.0 {
                CFloat128Complex { re: value, im: ix }
            } else {
                let (sinix, cosix) = sincos(ix);
                CFloat128Complex {
                    re: value.copysign(cosix),
                    im: value.copysign(sinix),
                }
            }
        } else if !sb(rx) {
            // ix is inf/NaN: imag - imag (inf-inf is the x86 negative qNaN; a NaN
            // imag propagates with its sign, which Rust's ix-ix would canonicalize).
            let im = if ix.is_infinite() {
                f128::from_bits((0xffff_u128 << 112) | (1u128 << 111))
            } else {
                ix
            };
            CFloat128Complex {
                re: f128::INFINITY,
                im,
            }
        } else {
            CFloat128Complex {
                re: 0.0,
                im: (0.0f128).copysign(ix),
            }
        }
    } else {
        // real NaN
        if ix == 0.0 {
            CFloat128Complex {
                re: f128::NAN,
                im: ix,
            }
        } else {
            CFloat128Complex {
                re: f128::NAN,
                im: f128::NAN,
            }
        }
    }
}

/// tan for binary128 — glibc s_tanl: kernel for |x|<=pi/4, else reduce mod pi/2
/// with iy = +1 (n even) / -1 (n odd) selecting tan vs the cotangent form.
fn tanl_f128(x: f128) -> f128 {
    let ix = (x.to_bits() >> 64) as i64 & 0x7fff_ffff_ffff_ffff;
    if ix <= 0x3ffe_921f_b544_42d1 {
        return kernel_tanl_f128(x, 0.0, 1);
    }
    if ix >= 0x7fff_0000_0000_0000 {
        if is_inf_f128(x) {
            set_domain_errno();
            return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
        }
        return x - x;
    }
    let (n, y0, y1) = rem_pio2l_f128(x);
    kernel_tanl_f128(y0, y1, 1 - ((n & 1) << 1))
}

/// erf for binary128 — verbatim port of glibc's ldbl-128 `__erfl` (s_erfl.c):
/// |x|<0.875 via x + x·TN1/TD1, [0.875,1) via erf_const + TN2/TD2, |x|>=1 via
/// 1 - erfcl. Self-contained (neval/deval + expl) → byte-exact.
#[allow(clippy::excessive_precision)]
fn erfl_f128(x: f128) -> f128 {
    use crate::erf_tables::{TD1, TD2, TN1, TN2};
    const EFX: f128 = 1.2837916709551257389615890312154517168810E-1f128;
    const ERF_CONST: f128 = 0.845062911510467529296875f128;
    let bits = x.to_bits();
    let w0 = (bits >> 96) as u32;
    let neg = w0 & 0x8000_0000 != 0;
    let ix = w0 & 0x7fff_ffff;
    if ix >= 0x7fff_0000 {
        let i: i32 = if neg { 2 } else { 0 };
        return (1 - i) as f128 + 1.0 / x; // erf(±inf)=±1, erf(nan)=nan
    }
    if ix >= 0x3fff_0000 {
        // |x| >= 1
        if ix >= 0x4003_0000 && !neg {
            return 1.0; // x >= 16
        }
        return 1.0 - erfcl_f128(x);
    }
    let a = f128::from_bits(bits & !(1u128 << 127)); // |x|
    let mut y;
    if ix < 0x3ffe_c000 {
        // a < 0.875
        if ix < 0x3fc6_0000 {
            // |x| < 2^-57
            if ix < 0x0008_0000 {
                return 0.0625 * (16.0 * x + (16.0 * EFX) * x);
            }
            return x + EFX * x;
        }
        let z = x * x;
        y = a + a * neval_f128(z, &TN1) / deval_f128(z, &TD1);
    } else {
        let a = a - 1.0;
        y = ERF_CONST + neval_f128(a, &TN2) / deval_f128(a, &TD2);
    }
    if neg {
        y = -y;
    }
    y
}

/// erfc for binary128 — verbatim port of glibc's ldbl-128 `__erfcl` (s_erfl.c):
/// |x|<1/4 via 1-erfl, [1/4,1.25) via 8 sub-interval rationals about k/8,
/// [1.25,107) via exp(-z²-0.5625)·exp(...)·p/x with a hi/lo split, else
/// over/underflow. Self-contained (neval/deval + expl) → byte-exact.
#[allow(clippy::excessive_precision)]
fn erfcl_f128(x: f128) -> f128 {
    use crate::erf_tables::*;
    const TINY: f128 = 1e-4931f128;
    const TWO: f128 = 2.0f128;
    const C13A: f128 = 0.723663330078125f128;
    const C13B: f128 = 1.0279753638067014931732235184287934646022E-5f128;
    const C14A: f128 = 0.5958709716796875f128;
    const C14B: f128 = 1.2118885490201676174914080878232469565953E-5f128;
    const C15A: f128 = 0.4794921875f128;
    const C15B: f128 = 7.9346869534623172533461080354712635484242E-6f128;
    const C16A: f128 = 0.3767547607421875f128;
    const C16B: f128 = 4.3570693945275513594941232097252997287766E-6f128;
    const C17A: f128 = 0.2888336181640625f128;
    const C17B: f128 = 1.0748182422368401062165408589222625794046E-5f128;
    const C18A: f128 = 0.215911865234375f128;
    const C18B: f128 = 1.3073705765341685464282101150637224028267E-5f128;
    const C19A: f128 = 0.15728759765625f128;
    const C19B: f128 = 1.1609394035130658779364917390740703933002E-5f128;
    const C20A: f128 = 0.111602783203125f128;
    const C20B: f128 = 8.9850951672359304215530728365232161564636E-6f128;

    let bits = x.to_bits();
    let w0 = (bits >> 96) as u32;
    let neg = w0 & 0x8000_0000 != 0;
    let ix = w0 & 0x7fff_ffff;
    let absx = f128::from_bits(bits & !(1u128 << 127));

    if ix >= 0x7fff_0000 {
        return (if neg { 2.0 } else { 0.0 }) + 1.0 / x;
    }
    if ix < 0x3ffd_0000 {
        // |x| < 1/4
        if ix < 0x3f8d_0000 {
            return 1.0 - x; // |x| < 2^-114
        }
        return 1.0 - erfl_f128(x);
    }
    if ix < 0x3fff_4000 {
        // [1/4, 1.25)
        let xa = absx;
        let i = (8.0 * xa) as i32;
        let y = match i {
            2 => {
                let z = xa - 0.25;
                C13B + z * neval_f128(z, &RNr13) / deval_f128(z, &RDr13) + C13A
            }
            3 => {
                let z = xa - 0.375;
                C14B + z * neval_f128(z, &RNr14) / deval_f128(z, &RDr14) + C14A
            }
            4 => {
                let z = xa - 0.5;
                C15B + z * neval_f128(z, &RNr15) / deval_f128(z, &RDr15) + C15A
            }
            5 => {
                let z = xa - 0.625;
                C16B + z * neval_f128(z, &RNr16) / deval_f128(z, &RDr16) + C16A
            }
            6 => {
                let z = xa - 0.75;
                C17B + z * neval_f128(z, &RNr17) / deval_f128(z, &RDr17) + C17A
            }
            7 => {
                let z = xa - 0.875;
                C18B + z * neval_f128(z, &RNr18) / deval_f128(z, &RDr18) + C18A
            }
            8 => {
                let z = xa - 1.0;
                C19B + z * neval_f128(z, &RNr19) / deval_f128(z, &RDr19) + C19A
            }
            _ => {
                let z = xa - 1.125;
                C20B + z * neval_f128(z, &RNr20) / deval_f128(z, &RDr20) + C20A
            }
        };
        return if neg { 2.0 - y } else { y };
    }
    if ix < 0x4005_ac00 {
        // 1.25 < |x| < 107
        if ix >= 0x4002_2000 && neg {
            return TWO - TINY; // x < -9
        }
        let xa = absx;
        let z = 1.0 / (xa * xa);
        let i = (8.0 / xa) as i32;
        let p = match i {
            1 => neval_f128(z, &RNr2) / deval_f128(z, &RDr2),
            2 => neval_f128(z, &RNr3) / deval_f128(z, &RDr3),
            3 => neval_f128(z, &RNr4) / deval_f128(z, &RDr4),
            4 => neval_f128(z, &RNr5) / deval_f128(z, &RDr5),
            5 => neval_f128(z, &RNr6) / deval_f128(z, &RDr6),
            6 => neval_f128(z, &RNr7) / deval_f128(z, &RDr7),
            7 => neval_f128(z, &RNr8) / deval_f128(z, &RDr8),
            _ => neval_f128(z, &RNr1) / deval_f128(z, &RDr1),
        };
        let zz = f128::from_bits(xa.to_bits() & (!0u128 << 57)); // hi part
        let r = expl_f128(-zz * zz - 0.5625) * expl_f128((zz - xa) * (zz + xa) + p);
        if !neg {
            let ret = r / xa;
            if ret == 0.0 {
                set_range_errno();
            }
            ret
        } else {
            TWO - r / xa
        }
    } else if !neg {
        set_range_errno();
        TINY * TINY
    } else {
        TWO - TINY
    }
}

// --- scalbln-like (f, c_long → f) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalblnf32(x: f32, n: c_long) -> f32 {
    unsafe { scalblnf(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalblnf32x(x: f64, n: c_long) -> f64 {
    unsafe { scalbln(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalblnf64(x: f64, n: c_long) -> f64 {
    unsafe { scalbln(x, n) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn scalblnf64x(x: f64, n: c_long) -> f64 {
    unsafe { scalbln(x, n) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn scalblnf128(x: f128, n: c_long) -> f128 {
    scalbn_f128(x, n)
}

// --- modf-like (f, *mut f → f) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn modff32(x: f32, iptr: *mut f32) -> f32 {
    unsafe { modff(x, iptr) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn modff32x(x: f64, iptr: *mut f64) -> f64 {
    unsafe { modf(x, iptr) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn modff64(x: f64, iptr: *mut f64) -> f64 {
    unsafe { modf(x, iptr) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn modff64x(x: f64, iptr: *mut f64) -> f64 {
    unsafe { modf(x, iptr) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn modff128(x: f128, iptr: *mut f128) -> f128 {
    if x.is_nan() {
        unsafe { *iptr = x };
        return x;
    }
    if x.is_infinite() {
        unsafe { *iptr = x };
        return f128::from_bits(x.to_bits() & (1u128 << 127)); // signed zero
    }
    let t = finite_truncf128(x);
    unsafe { *iptr = t };
    // The fractional part carries x's sign (so -0 for negative whole numbers).
    (x - t).copysign(x)
}

// --- remquo-like (f, f, *mut c_int → f) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remquof32(x: f32, y: f32, quo: *mut c_int) -> f32 {
    unsafe { remquof(x, y, quo) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remquof32x(x: f64, y: f64, quo: *mut c_int) -> f64 {
    unsafe { remquo(x, y, quo) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remquof64(x: f64, y: f64, quo: *mut c_int) -> f64 {
    unsafe { remquo(x, y, quo) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn remquof64x(x: f64, y: f64, quo: *mut c_int) -> f64 {
    unsafe { remquo(x, y, quo) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn remquof128(x: f128, y: f128, quo: *mut c_int) -> f128 {
    let ax = x.abs();
    let ay = y.abs();
    // Domain / NaN cases: glibc leaves *quo untouched and sets no errno.
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if ay == 0.0 || ax.is_infinite() {
        return f128::from_bits((0xffff_u128 << 112) | (1u128 << 111)); // negative qNaN
    }
    // Low quotient bits = floor(fmod(ax, 8*ay)/ay) (<=7 exact subtractions),
    // then round-to-nearest-even adjustment, with the sign of x/y. (8*ay may
    // overflow to inf, but then ax/ay < 8 so the loop still runs < 8 times.)
    let mut m = finite_fmodf128(ax, ay * 8.0f128);
    let mut qt: i32 = 0;
    while m >= ay {
        m -= ay;
        qt += 1;
    }
    let two_r = m + m; // m is now fmod(ax, ay)
    let round_up = two_r > ay || (two_r == ay && (qt & 1) == 1);
    // glibc keeps the low 3 quotient bits then adds the round-up carry WITHOUT
    // re-masking, so the stored value can be 8 (or -8).
    let n_mod8 = if round_up { qt + 1 } else { qt };
    let neg_q = x.is_sign_negative() != y.is_sign_negative();
    unsafe { *quo = if neg_q { -n_mod8 } else { n_mod8 } };
    remainder_f128(x, y)
}

// --- sincos-like (f, *mut f, *mut f → void) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sincosf32(x: f32, s: *mut f32, c: *mut f32) {
    unsafe { sincosf(x, s, c) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sincosf32x(x: f64, s: *mut f64, c: *mut f64) {
    unsafe { sincos(x, s, c) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sincosf64(x: f64, s: *mut f64, c: *mut f64) {
    unsafe { sincos(x, s, c) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn sincosf64x(x: f64, s: *mut f64, c: *mut f64) {
    unsafe { sincos(x, s, c) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn sincosf128(x: f128, s: *mut f128, c: *mut f128) {
    // glibc s_sincosl.
    let ix = (x.to_bits() >> 64) as i64 & 0x7fff_ffff_ffff_ffff;
    let (sv, cv);
    if ix <= 0x3ffe_921f_b544_42d1 {
        let (a, b) = kernel_sincosl_f128(x, 0.0, 0);
        sv = a;
        cv = b;
    } else if ix >= 0x7fff_0000_0000_0000 {
        let r = if is_inf_f128(x) {
            set_domain_errno();
            f128::from_bits((0xffff_u128 << 112) | (1u128 << 111)) // x86 neg qNaN
        } else {
            x - x
        };
        sv = r;
        cv = r;
    } else {
        let (n, y0, y1) = rem_pio2l_f128(x);
        let (a, b) = kernel_sincosl_f128(y0, y1, 1);
        let (s2, c2) = match n & 3 {
            0 => (a, b),
            1 => (b, -a),
            2 => (-a, -b),
            _ => (-b, a),
        };
        sv = s2;
        cv = c2;
    }
    unsafe {
        *s = sv;
        *c = cv;
    }
}

// --- nan-like (*const c_char → f) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nanf32(tagp: *const std::ffi::c_char) -> f32 {
    unsafe { nanf(tagp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nanf32x(tagp: *const std::ffi::c_char) -> f64 {
    unsafe { nan(tagp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nanf64(tagp: *const std::ffi::c_char) -> f64 {
    unsafe { nan(tagp) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn nanf64x(tagp: *const std::ffi::c_char) -> f64 {
    unsafe { nan(tagp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn nanf128(tagp: *const std::ffi::c_char) -> f128 {
    // Quiet NaN whose payload is the base-0 integer parsed from `tagp` (stopping
    // at the first invalid digit; empty/NULL/invalid -> payload 0).
    let mut payload: u128 = 0;
    if !tagp.is_null() {
        let mut seq: Vec<u8> = Vec::new();
        let mut p = tagp.cast::<u8>();
        for _ in 0..128 {
            let c = unsafe { *p };
            if c == 0 {
                break;
            }
            seq.push(c);
            p = unsafe { p.add(1) };
        }
        let (base, digits): (u128, &[u8]) =
            if seq.len() >= 2 && seq[0] == b'0' && (seq[1] | 0x20) == b'x' {
                (16, &seq[2..])
            } else if seq.len() > 1 && seq[0] == b'0' {
                (8, &seq[1..])
            } else {
                (10, &seq[..])
            };
        // glibc requires the ENTIRE tag to be a valid integer; any invalid char
        // (or an empty digit sequence) yields payload 0, not a parsed prefix.
        let mut val: u128 = 0;
        let mut valid = !digits.is_empty();
        for &c in digits {
            match (c as char).to_digit(base as u32) {
                Some(d) => val = val.wrapping_mul(base).wrapping_add(d as u128),
                None => {
                    valid = false;
                    break;
                }
            }
        }
        if valid {
            payload = val;
        }
    }
    f128::from_bits((0x7fff_u128 << 112) | (1u128 << 111) | (payload & ((1u128 << 111) - 1)))
}

// --- int-first (c_int, f → f) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn jnf32(n: c_int, x: f32) -> f32 {
    unsafe { jnf(n, x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn jnf32x(n: c_int, x: f64) -> f64 {
    unsafe { jn(n, x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn jnf64(n: c_int, x: f64) -> f64 {
    unsafe { jn(n, x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn jnf64x(n: c_int, x: f64) -> f64 {
    unsafe { jn(n, x) }
}
fn f256_sin_cos_small(u: F256) -> (F256, F256) {
    let neg_u2 = u.mul(u).neg();
    let mut sin_acc = F256::ONE;
    let mut cos_acc = F256::ONE;
    let mut k = 24i32;
    while k >= 1 {
        let s_den = F256::from_f128(((2 * k) * (2 * k + 1)) as f128);
        sin_acc = F256::ONE.add(sin_acc.mul(neg_u2).div(s_den));
        let c_den = F256::from_f128(((2 * k - 1) * (2 * k)) as f128);
        cos_acc = F256::ONE.add(cos_acc.mul(neg_u2).div(c_den));
        k -= 1;
    }
    (u.mul(sin_acc), cos_acc)
}

fn f256_sin_cos_minus_pi_4(x: f128) -> (F256, F256) {
    let (mut q, y_hi, y_lo) = rem_pio2l_f128(x);
    let pi = F256::from_pair_bits(PI_F256);
    let pi_4 = pi.ldexp(-2);
    let pi_2 = pi.ldexp(-1);
    let mut u = F256 { hi: y_hi, lo: y_lo }.sub(pi_4);
    if u.hi < -pi_4.hi {
        u = u.add(pi_2);
        q = q.wrapping_sub(1);
    }
    let (s, c) = f256_sin_cos_small(u);
    match q & 3 {
        0 => (s, c),
        1 => (c, s.neg()),
        2 => (s.neg(), c.neg()),
        _ => (c.neg(), s),
    }
}

fn f256_hankel_pq(nu: u32, x: f128) -> (F256, F256) {
    let mu = F256::from_f128((4u64 * (nu as u64) * (nu as u64)) as f128);
    let inv_8x = F256::ONE.div(F256::from_f128(x)).ldexp(-3);
    let mut p = F256::ONE;
    let mut q = F256::ZERO;
    let mut term = F256::ONE;
    let mut prev_abs = f128::INFINITY;
    let eps = f128::from_bits((16_383u128 - 220) << 112);
    let mut m = 1i32;
    while m <= 128 {
        let odd = (2 * m - 1) as f128;
        let factor = mu.sub(F256::from_f128(odd * odd));
        let next = term.mul(factor).mul(inv_8x).div(F256::from_f128(m as f128));
        let next_abs = next.hi.abs();
        if !next_abs.is_finite() || next_abs > prev_abs {
            break;
        }
        term = next;
        prev_abs = next_abs;
        if (m & 1) == 1 {
            if ((m >> 1) & 1) == 0 {
                q = q.add(term);
            } else {
                q = q.sub(term);
            }
        } else if ((m >> 1) & 1) == 0 {
            p = p.add(term);
        } else {
            p = p.sub(term);
        }
        if next_abs < eps {
            break;
        }
        m += 1;
    }
    (p, q)
}

fn f256_j0_y0_pos(x: f128) -> (F256, F256) {
    let pi = F256::from_pair_bits(PI_F256);
    if x < f128::from_bits((16_383u128 - 130) << 112) {
        let ln_half_x = f256_ln(F256::from_f128(x)).sub(F256::from_pair_bits(LN2_F256));
        let y0 = F256::TWO
            .div(pi)
            .mul(ln_half_x.add(F256::from_pair_bits(EULER_GAMMA_F256)));
        return (F256::ONE, y0);
    }
    if x <= 48.0f128 {
        let z = F256::from_f128(x).ldexp(-1);
        let neg_z2 = z.mul(z).neg();
        let mut term = F256::ONE;
        let mut j0_sum = F256::ONE;
        let mut y0_series = F256::ZERO;
        let mut h_k = F256::ZERO;
        let eps = f128::from_bits((16_383u128 - 260) << 112);
        let min_k = if x < 1.0f128 { 1 } else { (x as i32) + 12 };
        let mut k = 1i32;
        while k <= 240 {
            let kf = F256::from_f128(k as f128);
            h_k = h_k.add(F256::ONE.div(kf));
            term = term.mul(neg_z2).div(kf.mul(kf));
            j0_sum = j0_sum.add(term);
            y0_series = y0_series.add(term.mul(h_k));
            if term.hi == 0.0f128 || (k > min_k && term.hi.abs() <= eps) {
                break;
            }
            k += 1;
        }
        let ln_z = f256_ln(z);
        let gamma = F256::from_pair_bits(EULER_GAMMA_F256);
        let y0 = F256::TWO
            .div(pi)
            .mul(ln_z.add(gamma).mul(j0_sum).sub(y0_series));
        return (j0_sum, y0);
    }
    let (sin_t0, cos_t0) = f256_sin_cos_minus_pi_4(x);
    let (p0, q0) = f256_hankel_pq(0, x);
    let amp = F256::TWO.div(pi).sqrt().div(F256::from_f128(x).sqrt());
    let j0 = amp.mul(p0.mul(cos_t0).sub(q0.mul(sin_t0)));
    let y0 = amp.mul(p0.mul(sin_t0).add(q0.mul(cos_t0)));
    (j0, y0)
}

fn f256_j1_y1_pos(x: f128) -> (F256, F256) {
    let pi = F256::from_pair_bits(PI_F256);
    if x < f128::from_bits((16_383u128 - 130) << 112) {
        let j1 = F256::from_f128(x).ldexp(-1);
        let inv_x_scaled = F256::ONE.div(F256::from_f128(x).ldexp(256));
        let y1 = F256::TWO.neg().div(pi).mul(inv_x_scaled).ldexp(256);
        return (j1, y1);
    }
    if x <= 48.0f128 {
        let z = F256::from_f128(x).ldexp(-1);
        let neg_z2 = z.mul(z).neg();
        let mut term = F256::ONE;
        let mut j1_sum = F256::ONE;
        let mut y1_series = F256::ONE;
        let mut h_kp1 = F256::ONE;
        let eps = f128::from_bits((16_383u128 - 260) << 112);
        let min_k = if x < 1.0f128 { 1 } else { (x as i32) + 12 };
        let mut k = 1i32;
        while k <= 240 {
            let kf = F256::from_f128(k as f128);
            let kp1f = F256::from_f128((k + 1) as f128);
            let h_k = h_kp1;
            h_kp1 = h_kp1.add(F256::ONE.div(kp1f));
            term = term.mul(neg_z2).div(kf.mul(kp1f));
            j1_sum = j1_sum.add(term);
            y1_series = y1_series.add(term.mul(h_k.add(h_kp1)));
            if term.hi == 0.0f128 || (k > min_k && term.hi.abs() <= eps) {
                break;
            }
            k += 1;
        }
        let j1 = z.mul(j1_sum);
        let ln_z = f256_ln(z);
        let gamma = F256::from_pair_bits(EULER_GAMMA_F256);
        let inv_x = F256::ONE.div(F256::from_f128(x));
        let y1 = F256::TWO.div(pi).mul(
            ln_z.add(gamma)
                .mul(j1)
                .sub(inv_x)
                .sub(z.ldexp(-1).mul(y1_series)),
        );
        return (j1, y1);
    }
    let (sin_t0, cos_t0) = f256_sin_cos_minus_pi_4(x);
    let (p1, q1) = f256_hankel_pq(1, x);
    let amp = F256::TWO.div(pi).sqrt().div(F256::from_f128(x).sqrt());
    // theta_1 = theta_0 - pi/2 => cos(theta_1) = sin(theta_0), sin(theta_1) = -cos(theta_0).
    let j1 = amp.mul(p1.mul(sin_t0).add(q1.mul(cos_t0)));
    let y1 = amp.mul(q1.mul(sin_t0).sub(p1.mul(cos_t0)));
    (j1, y1)
}

#[inline]
fn raise_invalid_fp() {
    let _ = core::hint::black_box(core::hint::black_box(0.0_f64) / core::hint::black_box(0.0_f64));
}

#[inline]
fn raise_divbyzero_fp() {
    let _ = core::hint::black_box(core::hint::black_box(-1.0_f64) / core::hint::black_box(0.0_f64));
}

#[inline]
fn raise_overflow_fp() {
    let _ =
        core::hint::black_box(core::hint::black_box(f64::MAX) * core::hint::black_box(f64::MAX));
}

#[inline]
fn raise_underflow_fp() {
    let _ = core::hint::black_box(
        core::hint::black_box(f64::MIN_POSITIVE) * core::hint::black_box(f64::MIN_POSITIVE),
    );
}

/// Strict Kapteyn/Debye exponent bound for 0 < x < n (DLMF 10.14.5):
/// returns `n * (ln(r / (1 + sqrt(1 - r^2))) + sqrt(1 - r^2)) < 0`,
/// computed directly from the unpacked binary128 exponent/significand so small
/// `x < n * 2^-1074` never underflows `f64` to `-inf`.
#[inline]
fn bessel_kapteyn_log_bound(n_abs: u32, ax: f128) -> f64 {
    let nf = n_abs as f64;
    let (_, ex, sx) = unpack_f128_nonzero(ax.to_bits());
    // ax = (sx / 2^112) * 2^ex, with sx / 2^112 in [1, 2).
    let mant_x = (sx >> 59) as f64 * f64::from_bits((1023u64 - 53) << 52);
    let ln_ax = mant_x.ln() + (ex as f64) * std::f64::consts::LN_2;
    let ln_r = ln_ax - nf.ln();
    let s = if ln_r < -40.0 {
        1.0
    } else {
        let r = ln_r.exp().min(1.0);
        (1.0 - r * r).max(0.0).sqrt()
    };
    nf * (ln_r - (1.0 + s).ln() + s)
}

#[inline]
fn f256_eval_poly_even(q2: F256, coeffs: &[u64], den: u64) -> F256 {
    let mut acc = F256::from_f128(*coeffs.last().unwrap() as f128);
    for &c in coeffs[..coeffs.len() - 1].iter().rev() {
        acc = acc.mul(q2).add(F256::from_f128(c as f128));
    }
    acc.div(F256::from_f128(den as f128))
}

/// DLMF 10.19.6 Debye oscillatory expansion for very large `n` (`n > 100_000`, `x > 2*n`),
/// avoiding O(n) multi-minute recurrence DoS while retaining full 113-bit binary128
/// precision across all finite `x <= FLT128_MAX`.
/// O(1) Olver uniform Airy turning-point approximation (DLMF 10.20.4-10.20.5)
/// for huge `n > 200_000` in the narrow transition ribbon around `x ≈ n`.
/// Computes only `J_n` (`compute_y == false`) or `Y_n` (`compute_y == true`)
/// so overflow/underflow flags and `errno` never cross-contaminate across
/// `jnf128` and `ynf128`.
fn bessel_olver_turning_point(n_abs: u32, ax: f128, compute_y: bool, neg_result: bool) -> f128 {
    // Exact 36+ digit Airy constants (DLMF 9.2.3-9.2.6) for F256 series evaluation.
    const AI0_F128: f128 = 0.355_028_053_887_817_239_260_063_186_004_183_176_f128;
    const AIP0_F128: f128 = -0.258_819_403_792_806_798_405_183_560_189_203_963_f128;
    const BI0_F128: f128 = 0.614_926_627_446_000_735_150_922_369_093_613_554_f128;
    const BIP0_F128: f128 = 0.448_288_357_353_826_357_914_823_710_398_828_391_f128;
    const INV_SQRT_PI: f64 = 0.564_189_583_547_756_3;

    let nf = n_abs as f64;
    let xf = ax as f64;
    let z = xf / nf;
    let n_cbrt = nf.cbrt();
    let n_two_thirds = n_cbrt * n_cbrt;

    let (zeta, scale) = if (1.0 - z).abs() < 1.0e-2 {
        // Cancellation-free power series for |1 - z| < 1e-2:
        //   z < 1: (2/3)*zeta^(3/2) = atanh(s) - s = s^3 * sum_{k>=1} s^(2k-2)/(2k+1)
        //   z > 1: (2/3)*(-zeta)^(3/2) = s - atan(s) = s^3 * sum_{k>=1} (-1)^(k-1) s^(2k-2)/(2k+1)
        // Factoring s^3 cancels the 0/0 singularity at z = 1 identically.
        let d = 1.0 - z;
        let abs_one_minus_z2 = d.abs() * (1.0 + z);
        let sign_s2 = if d >= 0.0 {
            abs_one_minus_z2
        } else {
            -abs_one_minus_z2
        };
        let mut poly = 1.0 / 21.0;
        poly = 1.0 / 19.0 + sign_s2 * poly;
        poly = 1.0 / 17.0 + sign_s2 * poly;
        poly = 1.0 / 15.0 + sign_s2 * poly;
        poly = 1.0 / 13.0 + sign_s2 * poly;
        poly = 1.0 / 11.0 + sign_s2 * poly;
        poly = 1.0 / 9.0 + sign_s2 * poly;
        poly = 1.0 / 7.0 + sign_s2 * poly;
        poly = 1.0 / 5.0 + sign_s2 * poly;
        poly = 1.0 / 3.0 + sign_s2 * poly;
        let c = (1.5 * poly).cbrt();
        let zeta_mag = abs_one_minus_z2 * c * c;
        let zeta = if d >= 0.0 { zeta_mag } else { -zeta_mag };
        let scale = (2.0 * c).sqrt();
        (zeta, scale)
    } else if z < 1.0 {
        let s = (1.0 - z * z).sqrt();
        let two_thirds_z32 = ((1.0 + s) / z).ln() - s;
        let zeta = (1.5 * two_thirds_z32).powf(2.0 / 3.0);
        let scale = (4.0 * zeta / (1.0 - z * z)).powf(0.25);
        (zeta, scale)
    } else {
        let s = (z * z - 1.0).sqrt();
        let two_thirds_z32 = s - (1.0 / z).acos();
        let neg_zeta = (1.5 * two_thirds_z32).powf(2.0 / 3.0);
        let scale = (4.0 * neg_zeta / (z * z - 1.0)).powf(0.25);
        (-neg_zeta, scale)
    };

    let pref = scale / n_cbrt;
    let t = n_two_thirds * zeta;

    if t.abs() <= 6.0 {
        // Evaluate Airy Maclaurin series in F256 (226-bit precision) so the
        // ~27-bit cancellation between AI0*f(t) and AIP0*g(t) near t = +6.0
        // loses zero significant bits.
        let t_q = F256::from_f128(t as f128);
        let t3 = t_q.mul(t_q).mul(t_q);
        let mut f = F256::ONE;
        let mut g = t_q;
        let mut ft = F256::ONE;
        let mut gt = t_q;
        for k in 1..=45 {
            let kf = k as f128;
            let df = F256::from_f128((3.0f128 * kf) * (3.0f128 * kf - 1.0f128));
            let dg = F256::from_f128((3.0f128 * kf + 1.0f128) * (3.0f128 * kf));
            ft = ft.mul(t3).div(df);
            gt = gt.mul(t3).div(dg);
            f = f.add(ft);
            g = g.add(gt);
            if ft.hi.abs() + gt.hi.abs() < 1.0e-42f128 * (f.hi.abs() + g.hi.abs()) {
                break;
            }
        }
        let pref_q = F256::from_f128(pref as f128);
        let raw = if compute_y {
            let bi = F256::from_f128(BI0_F128)
                .mul(f)
                .add(F256::from_f128(BIP0_F128).mul(g));
            pref_q.mul(bi).neg()
        } else {
            let ai = F256::from_f128(AI0_F128)
                .mul(f)
                .add(F256::from_f128(AIP0_F128).mul(g));
            pref_q.mul(ai)
        };
        return if neg_result {
            raw.neg().to_f128()
        } else {
            raw.to_f128()
        };
    }

    if t > 6.0 {
        // Exponential Airy regime (DLMF 9.7.5 / 9.7.7); evaluate in log-space
        // via `f256_exp_to_f128` for ONLY the requested function with the final
        // sign so directed rounding on overflow/underflow is never inverted.
        let xi = (2.0 / 3.0) * t * t.sqrt();
        let mut sum = 1.0;
        let mut uk = 1.0;
        let mut inv_xi_k = 1.0;
        let inv_xi = 1.0 / xi;
        let mut prev_term = f64::INFINITY;
        for k in 1..=12 {
            let kf = k as f64;
            uk *= (6.0 * kf - 5.0) * (6.0 * kf - 3.0) * (6.0 * kf - 1.0)
                / (216.0 * kf * (2.0 * kf - 1.0));
            inv_xi_k *= inv_xi;
            let term = uk * inv_xi_k;
            if term > prev_term {
                break;
            }
            prev_term = term;
            sum += if !compute_y && (k & 1) != 0 {
                -term
            } else {
                term
            };
        }
        let base_ln = (pref * INV_SQRT_PI / t.powf(0.25)).ln();
        let ln_mag = if compute_y {
            base_ln + xi + sum.max(1.0e-300).ln()
        } else {
            base_ln - std::f64::consts::LN_2 - xi + sum.max(1.0e-300).ln()
        };
        return f256_exp_to_f128(F256::from_f128(ln_mag as f128), compute_y ^ neg_result);
    }

    // Oscillatory Airy regime t < -6.0 (DLMF 9.7.9 / 9.7.11).
    let s = -t;
    let xi = (2.0 / 3.0) * s * s.sqrt();
    let phi = xi - std::f64::consts::FRAC_PI_4;
    let (sp, cp) = phi.sin_cos();
    let mut p_sum = 1.0;
    let mut q_sum = 0.0;
    let mut uk = 1.0;
    let mut inv_xi_k = 1.0;
    let inv_xi = 1.0 / xi;
    let mut prev_term = f64::INFINITY;
    for k in 1..=12 {
        let kf = k as f64;
        uk *= (6.0 * kf - 5.0) * (6.0 * kf - 3.0) * (6.0 * kf - 1.0)
            / (216.0 * kf * (2.0 * kf - 1.0));
        inv_xi_k *= inv_xi;
        let term = uk * inv_xi_k;
        if term > prev_term {
            break;
        }
        prev_term = term;
        if (k & 1) == 0 {
            if ((k / 2) & 1) == 0 {
                p_sum += term;
            } else {
                p_sum -= term;
            }
        } else if (((k - 1) / 2) & 1) == 0 {
            q_sum += term;
        } else {
            q_sum -= term;
        }
    }
    let amp = pref * INV_SQRT_PI / s.powf(0.25);
    let raw = if compute_y {
        -(amp * (-sp * p_sum + cp * q_sum))
    } else {
        amp * (cp * p_sum + sp * q_sum)
    };
    if neg_result {
        (-raw) as f128
    } else {
        raw as f128
    }
}

fn f256_debye_osc_jn_yn(n_abs: u32, ax: f128) -> (f128, f128) {
    let nf = F256::from_f128(n_abs as f128);
    let xf = F256::from_f128(ax);
    let r = nf.div(xf); // cos(beta) = n / x in (0, 0.5)
    let s = F256::ONE.sub(r.mul(r)).sqrt(); // sin(beta) = sqrt(1 - r^2)
    let q = r.div(s); // cot(beta) = n / sqrt(x^2 - n^2)
    // Exact arcsin(r) in F256 via 1 Newton step from f128 `asinf128(r)`:
    let alpha0 = F256::from_f128(unsafe { asinf128(r.to_f128()) });
    let (sa0, ca0) = f256_sin_cos_small(alpha0);
    let alpha = alpha0.add(r.sub(sa0).div(ca0));
    // Phase decomposition:
    //   psi = sqrt(x^2 - n^2) - n * (pi/2 - alpha) - pi/4
    //       = (x - pi/4) - n*(pi/2) + delta
    // where delta = -n^2 / (x + sqrt(x^2 - n^2)) + n * alpha = O(n^2 / x).
    let pi = F256::from_pair_bits(PI_F256);
    let pi_2 = pi.ldexp(-1);
    let pi_4 = pi.ldexp(-2);
    let (qx, yx_hi, yx_lo) = rem_pio2l_f128(ax);
    let delta = nf.mul(alpha).sub(nf.mul(r).div(F256::ONE.add(s)));
    let (qd, yd) = if delta.hi.abs() > 1.0e6f128 {
        let (q_hi, d_hi, d_lo) = rem_pio2l_f128(delta.hi);
        (
            q_hi,
            F256 { hi: d_hi, lo: d_lo }.add(F256::from_f128(delta.lo)),
        )
    } else {
        let k_d = finite_roundevenf128(delta.div(pi_2).to_f128()) as i64;
        (
            k_d as i32,
            delta.sub(F256::from_f128(k_d as f128).mul(pi_2)),
        )
    };
    let mut u = F256 {
        hi: yx_hi,
        lo: yx_lo,
    }
    .sub(pi_4)
    .add(yd);
    let mut quad = qx.wrapping_add(qd).wrapping_sub((n_abs & 3) as i32);
    while u.hi > pi_4.hi {
        u = u.sub(pi_2);
        quad = quad.wrapping_add(1);
    }
    while u.hi < -pi_4.hi {
        u = u.add(pi_2);
        quad = quad.wrapping_sub(1);
    }
    let (su, cu) = f256_sin_cos_small(u);
    let (sin_p, cos_p) = match quad & 3 {
        0 => (su, cu),
        1 => (cu, su.neg()),
        2 => (su.neg(), cu.neg()),
        _ => (cu.neg(), su),
    };
    // Exact Debye polynomials v1..v7 (DLMF 10.41.10) evaluated at t = -i * q:
    // H_n^(1) ~ amp * exp(i*psi) * (1 - v2/n^2 + v4/n^4 - v6/n^6 + i*(-v1/n + v3/n^3 - v5/n^5 + v7/n^7))
    let q2 = q.mul(q);
    let q3 = q.mul(q2);
    let q4 = q2.mul(q2);
    let q5 = q.mul(q4);
    let q6 = q2.mul(q4);
    let q7 = q.mul(q6);
    let inv_n = F256::ONE.div(nf);
    let inv_n2 = inv_n.mul(inv_n);
    let inv_n3 = inv_n.mul(inv_n2);
    let inv_n4 = inv_n2.mul(inv_n2);
    let inv_n5 = inv_n.mul(inv_n4);
    let inv_n6 = inv_n2.mul(inv_n4);
    let inv_n7 = inv_n.mul(inv_n6);

    let v1 = q.mul(f256_eval_poly_even(q2, &[3, 5], 24));
    let v2 = q2.mul(f256_eval_poly_even(q2, &[81, 462, 385], 1152));
    let v3 = q3.mul(f256_eval_poly_even(
        q2,
        &[30_375, 369_603, 765_765, 425_425],
        414_720,
    ));
    let v4 = q4.mul(f256_eval_poly_even(
        q2,
        &[4_465_125, 94_121_676, 349_922_430, 446_185_740, 185_910_725],
        39_813_120,
    ));
    let v5 = q5.mul(f256_eval_poly_even(
        q2,
        &[
            1_519_035_525,
            49_286_948_607,
            284_499_769_554,
            614_135_872_350,
            566_098_157_625,
            188_699_385_875,
        ],
        6_688_604_160,
    ));
    let v6 = q6.mul(f256_eval_poly_even(
        q2,
        &[
            2_757_049_477_875,
            127_577_298_354_750,
            1_050_760_774_457_901,
            3_369_032_068_261_860,
            5_104_696_716_244_125,
            3_685_299_006_138_750,
            1_023_694_168_371_875,
        ],
        4_815_794_995_200,
    ));
    let v7 = q7.mul(f256_eval_poly_even(
        q2,
        &[
            199_689_155_040_375,
            12_493_049_053_044_375,
            138_799_253_740_521_843,
            613_221_795_981_706_275,
            1_347_119_637_570_231_525,
            1_570_320_948_552_481_125,
            931_766_432_052_080_625,
            221_849_150_488_590_625,
        ],
        115_579_079_884_800,
    ));
    let re = F256::ONE
        .sub(v2.mul(inv_n2))
        .add(v4.mul(inv_n4))
        .sub(v6.mul(inv_n6));
    let im = v1
        .neg()
        .mul(inv_n)
        .add(v3.mul(inv_n3))
        .sub(v5.mul(inv_n5))
        .add(v7.mul(inv_n7));
    // Avoid `pi * x` overflow for x near FLT128_MAX: sqrt(2/pi) / (sqrt(x) * sqrt(sin(beta))).
    let amp = F256::TWO.div(pi).sqrt().div(xf.sqrt().mul(s.sqrt()));
    let j = amp.mul(cos_p.mul(re).sub(sin_p.mul(im))).to_f128();
    let y = amp.mul(sin_p.mul(re).add(cos_p.mul(im))).to_f128();
    (j, y)
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn jnf128(n: c_int, x: f128) -> f128 {
    if x.is_nan() {
        return quiet_nan_f128_with_invalid(x);
    }
    let n_abs = n.unsigned_abs();
    if n_abs == 0 {
        return unsafe { j0f128(x) };
    }
    if n_abs == 1 {
        return unsafe { j1f128(if n < 0 { -x } else { x }) };
    }
    let odd_n = (n_abs & 1) != 0;
    let sign_flip = (n < 0 && odd_n) ^ (x.is_sign_negative() && odd_n);
    let ax = x.abs();
    if ax == 0.0f128 {
        return if sign_flip { -0.0f128 } else { 0.0f128 };
    }
    if ax.is_infinite() {
        return if sign_flip { -0.0f128 } else { 0.0f128 };
    }
    let nf = n_abs as f128;
    // Small-argument power series: for ax <= 4*sqrt(n+1), peak term <= e^4 (~55),
    // giving >220 bits of accuracy in F256 with exact log-space underflow handling.
    if ax <= 4.0f128 * finite_sqrtf128(nf + 1.0f128) {
        let ln_half_x = f256_ln(F256::from_f128(ax)).sub(F256::from_pair_bits(LN2_F256));
        let log_pref = F256::from_f128(nf)
            .mul(ln_half_x)
            .sub(lgamma_pos_f256(F256::from_f128((n_abs as u64 + 1) as f128)));
        if log_pref.hi < -11_500.0f128 {
            set_range_errno();
            raise_underflow_fp();
            return f128_underflow_for_rm(sign_flip);
        }
        let z = F256::from_f128(ax).ldexp(-1);
        let neg_z2 = z.mul(z).neg();
        let mut term = F256::ONE;
        let mut sum = F256::ONE;
        let eps = f128::from_bits((16_383u128 - 250) << 112);
        let mut k = 1u64;
        while k <= 200 {
            let denom = F256::from_f128(k as f128).mul(F256::from_f128((n_abs as u64 + k) as f128));
            term = term.mul(neg_z2).div(denom);
            sum = sum.add(term);
            if term.hi.abs() <= sum.hi.abs() * eps {
                break;
            }
            k += 1;
        }
        let sum_neg = sum.hi < 0.0f128;
        let abs_sum = if sum_neg { sum.neg() } else { sum };
        if abs_sum.hi == 0.0f128 {
            return if sign_flip ^ sum_neg {
                -0.0f128
            } else {
                0.0f128
            };
        }
        let total_log = log_pref.add(f256_ln(abs_sum));
        return f256_exp_to_f128(total_log, sign_flip ^ sum_neg);
    }
    // O(1) Kapteyn/Debye underflow cutoff for 0 < ax < nf: eliminates O(n) DoS
    // and scale overflow on huge-n / moderate-x inputs where |J_n(x)| << f128::MIN_SUBNORMAL.
    if ax < nf && bessel_kapteyn_log_bound(n_abs, ax) < -11_500.0 {
        set_range_errno();
        raise_underflow_fp();
        return f128_underflow_for_rm(sign_flip);
    }
    // O(1) Debye oscillatory expansion for huge n whenever the omitted 8th-term
    // bound `20204.3 / (n * (1 - (n/x)^2)^(3/2))^8 < 2^-120` (`> 120_000`, <0.003 f128 ULP).
    if n_abs > 100_000 && ax > nf {
        let r_f64 = (n_abs as f64) / (ax as f64);
        let s2 = 1.0 - r_f64 * r_f64;
        if s2 > 0.0 && (n_abs as f64) * s2 * s2.sqrt() > 120_000.0 {
            let (v, _) = f256_debye_osc_jn_yn(n_abs, ax);
            return if sign_flip { -v } else { v };
        }
    }
    // O(1) Olver uniform Airy turning-point fallback for huge n > 200_000 right
    // around `x ≈ n` so no `(n, x)` input can trigger an O(n) recurrence hang.
    if n_abs > 200_000 {
        return bessel_olver_turning_point(n_abs, ax, false, sign_flip);
    }
    let (j0, _) = f256_j0_y0_pos(ax);
    let (j1, _) = f256_j1_y1_pos(ax);
    let inv_x = F256::ONE.div(F256::from_f128(ax));
    // Oscillatory region (ax > 2*n): forward recurrence in F256 is stable and O(n).
    if ax > 2.0f128 * nf {
        let mut prev = j0;
        let mut curr = j1;
        let mut k = 1u32;
        while k < n_abs {
            let factor = F256::from_f128((2u64 * (k as u64)) as f128).mul(inv_x);
            let next = factor.mul(curr).sub(prev);
            prev = curr;
            curr = next;
            k += 1;
        }
        let v = curr.to_f128();
        return if sign_flip { -v } else { v };
    }
    // Transition region (4*sqrt(n+1) < ax <= 2*n): Miller's backward recurrence in F256
    // normalized against whichever of |J_0(ax)|, |J_1(ax)| is larger (zeros strictly interlace).
    let base = (n_abs as f64).max(ax as f64);
    let m = (base as u64) + 128 + (4.0 * base.sqrt()) as u64;
    let rescale_thresh = f128::from_bits((16_383u128 + 2048) << 112);
    let mut a = F256::ZERO;
    let mut b = F256::ONE;
    let mut saved = F256::ZERO;
    let mut saved_scale: i64 = 0;
    let mut total_scale: i64 = 0;
    let mut c1 = F256::ZERO;
    let mut c1_scale: i64 = 0;
    let mut k = m;
    while k >= 1 {
        let factor = F256::from_f128((2u64 * k) as f128).mul(inv_x);
        let c = factor.mul(b).sub(a);
        a = b;
        b = c;
        if b.hi.abs() > rescale_thresh {
            a = a.ldexp(-2048);
            b = b.ldexp(-2048);
            total_scale += 2048;
        }
        let idx = k - 1;
        if idx == n_abs as u64 {
            saved = b;
            saved_scale = total_scale;
        }
        if idx == 1 {
            c1 = b;
            c1_scale = total_scale;
        }
        k -= 1;
    }
    let (val_f256, exp_diff) = if j0.hi.abs() >= j1.hi.abs() {
        (saved.mul(j0).div(b), saved_scale - total_scale)
    } else {
        (saved.mul(j1).div(c1), saved_scale - c1_scale)
    };
    let eff_exp = if val_f256.hi == 0.0f128 {
        i64::MIN
    } else {
        i64::from(f128_unbiased_exp(val_f256.hi.to_bits())) + exp_diff
    };
    if eff_exp < -16_500 {
        set_range_errno();
        raise_underflow_fp();
        return f128_underflow_for_rm(sign_flip ^ val_f256.hi.is_sign_negative());
    }
    let v = val_f256.ldexp(exp_diff as i32).to_f128();
    if v == 0.0f128 && val_f256.hi != 0.0f128 {
        set_range_errno();
        raise_underflow_fp();
        return f128_underflow_for_rm(sign_flip ^ val_f256.hi.is_sign_negative());
    } else if v != 0.0f128 && (v.to_bits() & !(1u128 << 127)) < (1u128 << 112) {
        raise_underflow_fp();
    }
    if sign_flip { -v } else { v }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ynf32(n: c_int, x: f32) -> f32 {
    unsafe { ynf(n, x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ynf32x(n: c_int, x: f64) -> f64 {
    unsafe { yn(n, x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ynf64(n: c_int, x: f64) -> f64 {
    unsafe { yn(n, x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ynf64x(n: c_int, x: f64) -> f64 {
    unsafe { yn(n, x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ynf128(n: c_int, x: f128) -> f128 {
    if x.is_nan() {
        return quiet_nan_f128_with_invalid(x);
    }
    if x < 0.0f128 {
        set_domain_errno();
        raise_invalid_fp();
        return f128::from_bits(0xffff_8000_0000_0000_0000_0000_0000_0000);
    }
    let n_abs = n.unsigned_abs();
    let neg = n < 0 && (n_abs & 1) != 0;
    if x == 0.0f128 {
        set_range_errno();
        raise_divbyzero_fp();
        return if neg {
            f128::INFINITY
        } else {
            f128::NEG_INFINITY
        };
    }
    if n_abs == 0 {
        return unsafe { y0f128(x) };
    }
    if n_abs == 1 {
        let v = unsafe { y1f128(x) };
        return if neg { -v } else { v };
    }
    if x.is_infinite() {
        return 0.0f128;
    }
    let nf = n_abs as f128;
    // O(1) Debye overflow bound for 0 < x < nf where |Y_n(x)| >> f128::MAX.
    if x < nf && -bessel_kapteyn_log_bound(n_abs, x) > 11_450.0 {
        set_range_errno();
        raise_overflow_fp();
        return f128_overflow_for_rm(!neg);
    }
    // O(1) Debye oscillatory expansion for huge n whenever `n * (1 - (n/x)^2)^(3/2) > 120_000`.
    if n_abs > 100_000 && x > nf {
        let r_f64 = (n_abs as f64) / (x as f64);
        let s2 = 1.0 - r_f64 * r_f64;
        if s2 > 0.0 && (n_abs as f64) * s2 * s2.sqrt() > 120_000.0 {
            let (_, v) = f256_debye_osc_jn_yn(n_abs, x);
            return if neg { -v } else { v };
        }
    }
    // O(1) Olver uniform Airy turning-point fallback for huge n > 200_000 near `x ≈ n`.
    if n_abs > 200_000 {
        return bessel_olver_turning_point(n_abs, x, true, neg);
    }
    let (_, y0) = f256_j0_y0_pos(x);
    let (_, y1) = f256_j1_y1_pos(x);
    if !y1.hi.is_finite() {
        set_range_errno();
        raise_overflow_fp();
        return f128_overflow_for_rm(!neg);
    }
    let inv_x = F256::ONE.div(F256::from_f128(x));
    let mut prev = y0;
    let mut curr = y1;
    let mut k = 1u32;
    while k < n_abs {
        let factor = F256::from_f128((2u64 * (k as u64)) as f128).mul(inv_x);
        let next = factor.mul(curr).sub(prev);
        if !next.hi.is_finite() {
            set_range_errno();
            raise_overflow_fp();
            return if neg {
                f128::INFINITY
            } else {
                f128::NEG_INFINITY
            };
        }
        prev = curr;
        curr = next;
        k += 1;
    }
    let v = curr.to_f128();
    if !v.is_finite() {
        set_range_errno();
        raise_overflow_fp();
    }
    if neg { -v } else { v }
}

// --- Bessel no-int (f64→f64, f32→f32) ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j0f32(x: f32) -> f32 {
    unsafe { j0f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j0f32x(x: f64) -> f64 {
    unsafe { j0(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j0f64(x: f64) -> f64 {
    unsafe { j0(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn j0f64x(x: f64) -> f64 {
    unsafe { j0(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j0f128(x: f128) -> f128 {
    if x.is_nan() {
        return quiet_nan_f128_with_invalid(x);
    }
    let ax = x.abs();
    if ax == 0.0f128 {
        return 1.0f128;
    }
    if ax.is_infinite() {
        return 0.0f128;
    }
    let (j0, _) = f256_j0_y0_pos(ax);
    j0.to_f128()
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j1f32(x: f32) -> f32 {
    unsafe { j1f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j1f32x(x: f64) -> f64 {
    unsafe { j1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j1f64(x: f64) -> f64 {
    unsafe { j1(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn j1f64x(x: f64) -> f64 {
    unsafe { j1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn j1f128(x: f128) -> f128 {
    if x.is_nan() {
        return quiet_nan_f128_with_invalid(x);
    }
    let ax = x.abs();
    if ax == 0.0f128 {
        return x;
    }
    if ax.is_infinite() {
        // glibc float128 `e_j1f128.c` returns `1.0 / (x * x) = +0.0` for both ±Inf.
        return 0.0f128;
    }
    if ax < f128::from_bits((16_383u128 - 130) << 112) {
        let v = x * 0.5f128;
        if v == 0.0f128 {
            set_range_errno();
            raise_underflow_fp();
        } else if (v.to_bits() & !(1u128 << 127)) < (1u128 << 112) {
            raise_underflow_fp();
        }
        return v;
    }
    let (j1, _) = f256_j1_y1_pos(ax);
    let v = j1.to_f128();
    if x.is_sign_negative() { -v } else { v }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y0f32(x: f32) -> f32 {
    unsafe { y0f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y0f32x(x: f64) -> f64 {
    unsafe { y0(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y0f64(x: f64) -> f64 {
    unsafe { y0(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn y0f64x(x: f64) -> f64 {
    unsafe { y0(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y0f128(x: f128) -> f128 {
    if x.is_nan() {
        return quiet_nan_f128_with_invalid(x);
    }
    if x < 0.0f128 {
        set_domain_errno();
        raise_invalid_fp();
        return f128::from_bits(0xffff_8000_0000_0000_0000_0000_0000_0000);
    }
    if x == 0.0f128 {
        set_range_errno();
        raise_divbyzero_fp();
        return f128::NEG_INFINITY;
    }
    if x.is_infinite() {
        return 0.0f128;
    }
    let (_, y0) = f256_j0_y0_pos(x);
    y0.to_f128()
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y1f32(x: f32) -> f32 {
    unsafe { y1f(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y1f32x(x: f64) -> f64 {
    unsafe { y1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y1f64(x: f64) -> f64 {
    unsafe { y1(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn y1f64x(x: f64) -> f64 {
    unsafe { y1(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn y1f128(x: f128) -> f128 {
    if x.is_nan() {
        return quiet_nan_f128_with_invalid(x);
    }
    if x < 0.0f128 {
        set_domain_errno();
        raise_invalid_fp();
        return f128::from_bits(0xffff_8000_0000_0000_0000_0000_0000_0000);
    }
    if x == 0.0f128 {
        set_range_errno();
        raise_divbyzero_fp();
        return f128::NEG_INFINITY;
    }
    if x.is_infinite() {
        return 0.0f128;
    }
    let (_, y1) = f256_j1_y1_pos(x);
    let v = y1.to_f128();
    if !v.is_finite() {
        set_range_errno();
        raise_overflow_fp();
    }
    v
}

// --- complex → real ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cabsf32(z: CFloatComplex) -> f32 {
    unsafe { cabsf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cabsf32x(z: CDoubleComplex) -> f64 {
    unsafe { cabs(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cabsf64(z: CDoubleComplex) -> f64 {
    unsafe { cabs(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cabsf64x(z: CDoubleComplex) -> f64 {
    unsafe { cabs(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cabsf128(z: CFloat128Complex) -> f128 {
    // cabs delegates to the finite hypot alias (no errno).
    hypot_f128(z.re, z.im)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cargf32(z: CFloatComplex) -> f32 {
    unsafe { cargf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cargf32x(z: CDoubleComplex) -> f64 {
    unsafe { carg(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cargf64(z: CDoubleComplex) -> f64 {
    unsafe { carg(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cargf64x(z: CDoubleComplex) -> f64 {
    unsafe { carg(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cargf128(z: CFloat128Complex) -> f128 {
    // carg(z) = atan2(cimag(z), creal(z)) — glibc's cargl.
    atan2_f128(z.im, z.re)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cimagf32(z: CFloatComplex) -> f32 {
    unsafe { cimagf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cimagf32x(z: CDoubleComplex) -> f64 {
    unsafe { cimag(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cimagf64(z: CDoubleComplex) -> f64 {
    unsafe { cimag(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cimagf64x(z: CDoubleComplex) -> f64 {
    unsafe { cimag(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cimagf128(z: CFloat128Complex) -> f128 {
    z.im
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn crealf32(z: CFloatComplex) -> f32 {
    unsafe { crealf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn crealf32x(z: CDoubleComplex) -> f64 {
    unsafe { creal(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn crealf64(z: CDoubleComplex) -> f64 {
    unsafe { creal(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn crealf64x(z: CDoubleComplex) -> f64 {
    unsafe { creal(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn crealf128(z: CFloat128Complex) -> f128 {
    z.re
}

// --- complex → complex ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacosf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { cacosf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacosf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cacos(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacosf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cacos(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cacosf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cacos(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacosf128(z: CFloat128Complex) -> CFloat128Complex {
    cacos_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacoshf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { cacoshf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacoshf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cacosh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacoshf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cacosh(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cacoshf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cacosh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cacoshf128(z: CFloat128Complex) -> CFloat128Complex {
    cacosh_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casinf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { casinf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casinf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { casin(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casinf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { casin(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn casinf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { casin(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casinf128(z: CFloat128Complex) -> CFloat128Complex {
    casin_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casinhf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { casinhf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casinhf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { casinh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casinhf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { casinh(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn casinhf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { casinh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn casinhf128(z: CFloat128Complex) -> CFloat128Complex {
    casinh_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catanf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { catanf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catanf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { catan(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catanf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { catan(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn catanf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { catan(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catanf128(z: CFloat128Complex) -> CFloat128Complex {
    catan_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catanhf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { catanhf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catanhf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { catanh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catanhf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { catanh(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn catanhf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { catanh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn catanhf128(z: CFloat128Complex) -> CFloat128Complex {
    catanh_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccosf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { ccosf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccosf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ccos(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccosf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ccos(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ccosf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ccos(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccosf128(z: CFloat128Complex) -> CFloat128Complex {
    ccos_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccoshf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { ccoshf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccoshf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ccosh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccoshf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ccosh(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ccoshf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ccosh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ccoshf128(z: CFloat128Complex) -> CFloat128Complex {
    ccosh_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cexpf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { cexpf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cexpf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cexp(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cexpf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cexp(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cexpf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cexp(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cexpf128(z: CFloat128Complex) -> CFloat128Complex {
    cexp_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clogf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { clogf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clogf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { clog(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clogf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { clog(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn clogf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { clog(z) }
}

/// x²+y²-1 for binary128 in extended precision — port of glibc `__x2y2m1l`
/// (compensated sum of the split products and -1). Same machinery as compoundn.
#[allow(clippy::excessive_precision)]
fn x2y2m1_f128(x: f128, y: f128) -> f128 {
    fn add_split(a: f128, b: f128) -> (f128, f128) {
        let hi = a + b;
        (hi, (a - hi) + b)
    }
    let cmp_abs = |p: &f128, q: &f128| p.abs().partial_cmp(&q.abs()).unwrap();
    let mut vals = [0.0f128; 5];
    vals[1] = x * x;
    vals[0] = x.mul_add(x, -vals[1]);
    vals[3] = y * y;
    vals[2] = y.mul_add(y, -vals[3]);
    vals[4] = -1.0;
    vals.sort_by(cmp_abs);
    for i in 0..=3 {
        let (hi, lo) = add_split(vals[i + 1], vals[i]);
        vals[i + 1] = hi;
        vals[i] = lo;
        vals[i + 1..5].sort_by(cmp_abs);
    }
    vals[4] + vals[3] + vals[2] + vals[1] + vals[0]
}

/// Complex natural log for binary128 — port of glibc's s_clog template:
/// Re = log|z| via range-split log1p/log (with the x2y2m1 and scaling tricks),
/// Im = atan2(im, re). Built on byte-exact log1pl/logl/hypot/atan2/scalbn →
/// byte-exact.
#[allow(clippy::excessive_precision)]
fn clog_f128(z: CFloat128Complex) -> CFloat128Complex {
    const PI: f128 = 3.141592653589793238462643383279502884f128;
    const LN2: f128 = 6.931471805599453094172321214581765680755e-1f128;
    const EPS: f128 = f128::from_bits(16271u128 << 112); // 2^-112
    const EPS_HALF: f128 = f128::from_bits(16270u128 << 112); // 2^-113
    let rx = z.re;
    let ix = z.im;
    let sb = |v: f128| (v.to_bits() >> 127) != 0;

    if rx == 0.0 && ix == 0.0 {
        let mut imag = if sb(rx) { PI } else { 0.0 };
        imag = imag.copysign(ix);
        return CFloat128Complex {
            re: -1.0 / rx.abs(),
            im: imag,
        };
    }
    if !rx.is_nan() && !ix.is_nan() {
        let mut absx = rx.abs();
        let mut absy = ix.abs();
        let mut scale = 0i32;
        if absx < absy {
            core::mem::swap(&mut absx, &mut absy);
        }
        if absx > f128::MAX / 2.0 {
            scale = -1;
            absx = scalbn_f128(absx, -1);
            absy = if absy >= f128::MIN_POSITIVE * 2.0 {
                scalbn_f128(absy, -1)
            } else {
                0.0
            };
        } else if absx < f128::MIN_POSITIVE && absy < f128::MIN_POSITIVE {
            scale = 113;
            absx = scalbn_f128(absx, 113);
            absy = scalbn_f128(absy, 113);
        }
        let real = if absx == 1.0 && scale == 0 {
            log1pl_f128(absy * absy) / 2.0
        } else if absx > 1.0 && absx < 2.0 && absy < 1.0 && scale == 0 {
            let mut d2m1 = (absx - 1.0) * (absx + 1.0);
            if absy >= EPS {
                d2m1 += absy * absy;
            }
            log1pl_f128(d2m1) / 2.0
        } else if absx < 1.0 && absx >= 0.5 && absy < EPS_HALF && scale == 0 {
            let d2m1 = (absx - 1.0) * (absx + 1.0);
            log1pl_f128(d2m1) / 2.0
        } else if absx < 1.0 && absx >= 0.5 && scale == 0 && absx * absx + absy * absy >= 0.5 {
            let d2m1 = x2y2m1_f128(absx, absy);
            log1pl_f128(d2m1) / 2.0
        } else {
            let d = hypot_f128(absx, absy);
            logl_f128(d) - (scale as f128) * LN2
        };
        return CFloat128Complex {
            re: real,
            im: atan2_f128(ix, rx),
        };
    }
    // NaN somewhere (not the both-zero / both-finite cases).
    let real = if rx.is_infinite() || ix.is_infinite() {
        f128::INFINITY
    } else {
        f128::NAN
    };
    CFloat128Complex {
        re: real,
        im: f128::NAN,
    }
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn clogf128(z: CFloat128Complex) -> CFloat128Complex {
    clog_f128(z)
}

/// Complex square root for binary128 — port of glibc's s_csqrt template:
/// scale to avoid over/underflow, d = hypot(re,im), then r,s from
/// sqrt(0.5·(d±re)) using the identity 2·Re·Im = Im x to dodge cancellation.
/// Built on byte-exact hypot/sqrt/scalbn → byte-exact.
#[allow(clippy::excessive_precision)]
fn csqrt_f128(z: CFloat128Complex) -> CFloat128Complex {
    let rx = z.re;
    let ix = z.im;
    if rx.is_nan() || rx.is_infinite() || ix.is_nan() || ix.is_infinite() {
        let (re, im);
        if ix.is_infinite() {
            re = f128::INFINITY;
            im = ix;
        } else if rx.is_infinite() {
            if rx < 0.0 {
                re = if ix.is_nan() { f128::NAN } else { 0.0 };
                im = f128::INFINITY.copysign(ix);
            } else {
                re = rx;
                im = if ix.is_nan() {
                    f128::NAN
                } else {
                    (0.0f128).copysign(ix)
                };
            }
        } else {
            re = f128::NAN;
            im = f128::NAN;
        }
        return CFloat128Complex { re, im };
    }

    let (re, im);
    if ix == 0.0 {
        if rx < 0.0 {
            re = 0.0;
            im = (-rx).sqrt().copysign(ix);
        } else {
            re = rx.sqrt().abs();
            im = (0.0f128).copysign(ix);
        }
    } else if rx == 0.0 {
        let r = if ix.abs() >= 2.0 * f128::MIN_POSITIVE {
            (0.5 * ix.abs()).sqrt()
        } else {
            0.5 * (2.0 * ix.abs()).sqrt()
        };
        re = r;
        im = r.copysign(ix);
    } else {
        let mut xr = rx;
        let mut xi = ix;
        let mut scale = 0i32;
        if rx.abs() > f128::MAX / 4.0 {
            scale = 1;
            xr = scalbn_f128(rx, -2);
            xi = scalbn_f128(ix, -2);
        } else if ix.abs() > f128::MAX / 4.0 {
            scale = 1;
            xr = if rx.abs() >= 4.0 * f128::MIN_POSITIVE {
                scalbn_f128(rx, -2)
            } else {
                0.0
            };
            xi = scalbn_f128(ix, -2);
        } else if rx.abs() < 2.0 * f128::MIN_POSITIVE && ix.abs() < 2.0 * f128::MIN_POSITIVE {
            scale = -57; // -((MANT_DIG+1)/2) = -(114/2)
            xr = scalbn_f128(rx, 114); // -2*scale
            xi = scalbn_f128(ix, 114);
        }
        let d = hypot_f128(xr, xi);
        let mut r;
        let mut s;
        if xr > 0.0 {
            r = (0.5 * (d + xr)).sqrt();
            if scale == 1 && xi.abs() < 1.0 {
                s = xi / r;
                r = scalbn_f128(r, scale as i64);
                scale = 0;
            } else {
                s = 0.5 * (xi / r);
            }
        } else {
            s = (0.5 * (d - xr)).sqrt();
            if scale == 1 && xi.abs() < 1.0 {
                r = (xi / s).abs();
                s = scalbn_f128(s, scale as i64);
                scale = 0;
            } else {
                r = (0.5 * (xi / s)).abs();
            }
        }
        if scale != 0 {
            r = scalbn_f128(r, scale as i64);
            s = scalbn_f128(s, scale as i64);
        }
        re = r;
        im = s.copysign(ix);
    }
    CFloat128Complex { re, im }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn conjf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { conjf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn conjf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { conj(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn conjf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { conj(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn conjf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { conj(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn conjf128(z: CFloat128Complex) -> CFloat128Complex {
    // Negate the imaginary part (flip its sign bit, so NaN/inf signs flip too).
    CFloat128Complex {
        re: z.re,
        im: f128::from_bits(z.im.to_bits() ^ (1u128 << 127)),
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cprojf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { cprojf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cprojf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cproj(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cprojf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cproj(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cprojf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { cproj(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cprojf128(z: CFloat128Complex) -> CFloat128Complex {
    // Projection onto the Riemann sphere: if either part is infinite, the result
    // is (+inf, copysign(0, im)); otherwise z is unchanged.
    if z.re.is_infinite() || z.im.is_infinite() {
        let im0 = f128::from_bits(z.im.to_bits() & (1u128 << 127)); // signed zero
        CFloat128Complex {
            re: f128::from_bits(0x7fff_u128 << 112),
            im: im0,
        }
    } else {
        z
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csinf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { csinf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csinf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { csin(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csinf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { csin(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn csinf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { csin(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csinf128(z: CFloat128Complex) -> CFloat128Complex {
    csin_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csinhf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { csinhf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csinhf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { csinh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csinhf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { csinh(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn csinhf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { csinh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csinhf128(z: CFloat128Complex) -> CFloat128Complex {
    csinh_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csqrtf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { csqrtf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csqrtf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { csqrt(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csqrtf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { csqrt(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn csqrtf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { csqrt(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn csqrtf128(z: CFloat128Complex) -> CFloat128Complex {
    csqrt_f128(z)
}

/// Complex inverse hyperbolic tangent for binary128 — port of glibc's s_catanh
/// template. Self-contained on byte-exact log/log1p/hypot/atan2/x2y2m1 →
/// byte-exact, including the full inf/NaN/zero lattice and the large-operand and
/// near-unit-circle precision branches.
#[allow(clippy::excessive_precision)]
fn catanh_f128(z: CFloat128Complex) -> CFloat128Complex {
    const PI_2: f128 = 1.5707963267948966192313216916397514420986f128;
    const LN2: f128 = 6.931471805599453094172321214581765680755e-1f128;
    const INV16EPS: f128 = f128::from_bits(16499u128 << 112); // 16/EPS = 2^116
    const EPS2: f128 = f128::from_bits(16159u128 << 112); // EPS*EPS = 2^-224
    const EPS_HALF: f128 = f128::from_bits(16270u128 << 112); // EPS/2 = 2^-113
    let rx = z.re;
    let ix = z.im;

    if rx.is_nan() || rx.is_infinite() || ix.is_nan() || ix.is_infinite() {
        let (re, im);
        if ix.is_infinite() {
            re = (0.0f128).copysign(rx);
            im = PI_2.copysign(ix);
        } else if rx.is_infinite() || rx == 0.0 {
            re = (0.0f128).copysign(rx);
            im = if !ix.is_nan() {
                PI_2.copysign(ix)
            } else {
                f128::NAN
            };
        } else {
            re = f128::NAN;
            im = f128::NAN;
        }
        return CFloat128Complex { re, im };
    }
    if rx == 0.0 && ix == 0.0 {
        return z;
    }

    let re;
    let im;
    if rx.abs() >= INV16EPS || ix.abs() >= INV16EPS {
        im = PI_2.copysign(ix);
        re = if ix.abs() <= 1.0 {
            1.0 / rx
        } else if rx.abs() <= 1.0 {
            rx / ix / ix
        } else {
            let h = hypot_f128(rx / 2.0, ix / 2.0);
            rx / h / h / 4.0
        };
    } else {
        if rx.abs() == 1.0 && ix.abs() < EPS2 {
            re = (0.5f128).copysign(rx) * (LN2 - logl_f128(ix.abs()));
        } else {
            let i2 = if ix.abs() >= EPS2 { ix * ix } else { 0.0 };
            let mut num = 1.0 + rx;
            num = i2 + num * num;
            let den = 1.0 - rx;
            let den = i2 + den * den;
            let f = num / den;
            if f < 0.5 {
                re = 0.25 * logl_f128(f);
            } else {
                let num4 = 4.0 * rx;
                re = 0.25 * log1pl_f128(num4 / den);
            }
        }
        let mut absx = rx.abs();
        let mut absy = ix.abs();
        if absx < absy {
            core::mem::swap(&mut absx, &mut absy);
        }
        let den_i = if absy < EPS_HALF {
            let d = (1.0 - absx) * (1.0 + absx);
            if d == 0.0 { 0.0 } else { d } // glibc canonicalizes -0 → +0 here only
        } else if absx >= 1.0 {
            (1.0 - absx) * (1.0 + absx) - absy * absy
        } else if absx >= 0.75 || absy >= 0.5 {
            -x2y2m1_f128(absx, absy)
        } else {
            (1.0 - absx) * (1.0 + absx) - absy * absy
        };
        im = 0.5 * atan2_f128(2.0 * ix, den_i);
    }
    CFloat128Complex { re, im }
}

/// Shared kernel for complex inverse sine/cosine (binary128) — verbatim port of
/// glibc's `__kernel_casinh` (k_casinh_template.c): reduce to the first quadrant
/// and compute casinh via many precision-preserving branches built on
/// log/log1p/hypot/sqrt/atan2/clog/csqrt (all byte-exact). `adj` selects the
/// real-axis-adjusted variant used by casin/cacos/cacosh. Byte-exact.
#[allow(clippy::excessive_precision)]
fn kernel_casinh_f128(x: CFloat128Complex, adj: bool) -> CFloat128Complex {
    const LN2: f128 = 6.931471805599453094172321214581765680755e-1f128;
    const EPS: f128 = f128::from_bits(16271u128 << 112); // 2^-112
    const INV_EPS: f128 = f128::from_bits(16495u128 << 112); // 1/EPS = 2^112
    const EPS_8: f128 = f128::from_bits(16268u128 << 112); // EPS/8 = 2^-115
    const EPS2: f128 = f128::from_bits(16159u128 << 112); // EPS² = 2^-224
    let imx = x.im; // original signed imaginary part
    let rx = x.re.abs();
    let ix = x.im.abs();
    let rre: f128;
    let rim: f128;

    if rx >= INV_EPS || ix >= INV_EPS {
        let (mut yre, mut yim) = (rx, ix);
        if adj {
            let t = yre;
            yre = yim.copysign(imx);
            yim = t;
        }
        let r = clog_f128(CFloat128Complex { re: yre, im: yim });
        rre = r.re + LN2;
        rim = r.im;
    } else if rx >= 0.5 && ix < EPS_8 {
        let s = hypot_f128(1.0, rx);
        rre = logl_f128(rx + s);
        rim = if adj {
            atan2_f128(s, imx)
        } else {
            atan2_f128(ix, s)
        };
    } else if rx < EPS_8 && ix >= 1.5 {
        let s = ((ix + 1.0) * (ix - 1.0)).sqrt();
        rre = logl_f128(ix + s);
        rim = if adj {
            atan2_f128(rx, s.copysign(imx))
        } else {
            atan2_f128(s, rx)
        };
    } else if ix > 1.0 && ix < 1.5 && rx < 0.5 {
        if rx < EPS2 {
            let ix2m1 = (ix + 1.0) * (ix - 1.0);
            let s = ix2m1.sqrt();
            rre = log1pl_f128(2.0 * (ix2m1 + ix * s)) / 2.0;
            rim = if adj {
                atan2_f128(rx, s.copysign(imx))
            } else {
                atan2_f128(s, rx)
            };
        } else {
            let ix2m1 = (ix + 1.0) * (ix - 1.0);
            let rx2 = rx * rx;
            let f = rx2 * (2.0 + rx2 + 2.0 * ix * ix);
            let d = (ix2m1 * ix2m1 + f).sqrt();
            let dp = d + ix2m1;
            let dm = f / dp;
            let r1 = ((dm + rx2) / 2.0).sqrt();
            let r2 = rx * ix / r1;
            rre = log1pl_f128(rx2 + dp + 2.0 * (rx * r1 + ix * r2)) / 2.0;
            rim = if adj {
                atan2_f128(rx + r1, (ix + r2).copysign(imx))
            } else {
                atan2_f128(ix + r2, rx + r1)
            };
        }
    } else if ix == 1.0 && rx < 0.5 {
        if rx < EPS_8 {
            rre = log1pl_f128(2.0 * (rx + rx.sqrt())) / 2.0;
            rim = if adj {
                atan2_f128(rx.sqrt(), (1.0f128).copysign(imx))
            } else {
                atan2_f128(1.0, rx.sqrt())
            };
        } else {
            let d = rx * (4.0 + rx * rx).sqrt();
            let s1 = ((d + rx * rx) / 2.0).sqrt();
            let s2 = ((d - rx * rx) / 2.0).sqrt();
            rre = log1pl_f128(rx * rx + d + 2.0 * (rx * s1 + s2)) / 2.0;
            rim = if adj {
                atan2_f128(rx + s1, (1.0 + s2).copysign(imx))
            } else {
                atan2_f128(1.0 + s2, rx + s1)
            };
        }
    } else if ix < 1.0 && rx < 0.5 {
        if ix >= EPS {
            if rx < EPS2 {
                let onemix2 = (1.0 + ix) * (1.0 - ix);
                let s = onemix2.sqrt();
                rre = log1pl_f128(2.0 * rx / s) / 2.0;
                rim = if adj {
                    atan2_f128(s, imx)
                } else {
                    atan2_f128(ix, s)
                };
            } else {
                let onemix2 = (1.0 + ix) * (1.0 - ix);
                let rx2 = rx * rx;
                let f = rx2 * (2.0 + rx2 + 2.0 * ix * ix);
                let d = (onemix2 * onemix2 + f).sqrt();
                let dp = d + onemix2;
                let dm = f / dp;
                let r1 = ((dp + rx2) / 2.0).sqrt();
                let r2 = rx * ix / r1;
                rre = log1pl_f128(rx2 + dm + 2.0 * (rx * r1 + ix * r2)) / 2.0;
                rim = if adj {
                    atan2_f128(rx + r1, (ix + r2).copysign(imx))
                } else {
                    atan2_f128(ix + r2, rx + r1)
                };
            }
        } else {
            let s = hypot_f128(1.0, rx);
            rre = log1pl_f128(2.0 * rx * (rx + s)) / 2.0;
            rim = if adj {
                atan2_f128(s, imx)
            } else {
                atan2_f128(ix, s)
            };
        }
    } else {
        let yre0 = (rx - ix) * (rx + ix) + 1.0;
        let yim0 = 2.0 * rx * ix;
        let ys = csqrt_f128(CFloat128Complex { re: yre0, im: yim0 });
        let (mut yre, mut yim) = (ys.re + rx, ys.im + ix);
        if adj {
            let t = yre;
            yre = yim.copysign(imx);
            yim = t;
        }
        let r = clog_f128(CFloat128Complex { re: yre, im: yim });
        rre = r.re;
        rim = r.im;
    }

    CFloat128Complex {
        re: rre.copysign(x.re),
        im: rim.copysign(if adj { 1.0 } else { imx }),
    }
}

/// Complex inverse hyperbolic sine — glibc s_casinh dispatcher over the kernel.
#[allow(clippy::excessive_precision)]
fn casinh_f128(x: CFloat128Complex) -> CFloat128Complex {
    const PI_2: f128 = 1.5707963267948966192313216916397514420986f128;
    const PI_4: f128 = 0.785398163397448309615660845819875721049f128;
    let rx = x.re;
    let ix = x.im;
    if rx.is_nan() || rx.is_infinite() || ix.is_nan() || ix.is_infinite() {
        let (re, im);
        if ix.is_infinite() {
            re = f128::INFINITY.copysign(rx);
            im = if rx.is_nan() {
                f128::NAN
            } else {
                (if rx.is_infinite() { PI_4 } else { PI_2 }).copysign(ix)
            };
        } else if rx.is_nan() || rx.is_infinite() {
            re = rx;
            im = if (rx.is_infinite() && !ix.is_nan() && !ix.is_infinite())
                || (rx.is_nan() && ix == 0.0)
            {
                (0.0f128).copysign(ix)
            } else {
                f128::NAN
            };
        } else {
            re = f128::NAN;
            im = f128::NAN;
        }
        return CFloat128Complex { re, im };
    }
    if rx == 0.0 && ix == 0.0 {
        return x;
    }
    kernel_casinh_f128(x, false)
}

/// Complex inverse sine — glibc s_casin: casin(z) = via casinh(-i z) rotated.
#[allow(clippy::excessive_precision)]
fn casin_f128(x: CFloat128Complex) -> CFloat128Complex {
    let rx = x.re;
    let ix = x.im;
    if rx.is_nan() || ix.is_nan() {
        if rx == 0.0 {
            return x;
        } else if rx.is_infinite() || ix.is_infinite() {
            return CFloat128Complex {
                re: f128::NAN,
                im: f128::INFINITY.copysign(ix),
            };
        } else {
            return CFloat128Complex {
                re: f128::NAN,
                im: f128::NAN,
            };
        }
    }
    let y = casinh_f128(CFloat128Complex { re: -ix, im: rx });
    CFloat128Complex {
        re: y.im,
        im: -y.re,
    }
}

/// Complex inverse hyperbolic cosine — glibc s_cacosh dispatcher over the kernel.
#[allow(clippy::excessive_precision)]
fn cacosh_f128(x: CFloat128Complex) -> CFloat128Complex {
    const PI: f128 = 3.141592653589793238462643383279502884f128;
    const PI_2: f128 = 1.5707963267948966192313216916397514420986f128;
    const PI_4: f128 = 0.785398163397448309615660845819875721049f128;
    let rx = x.re;
    let ix = x.im;
    let sb = |v: f128| (v.to_bits() >> 127) != 0;
    if rx.is_nan() || rx.is_infinite() || ix.is_nan() || ix.is_infinite() {
        let (re, im);
        if ix.is_infinite() {
            re = f128::INFINITY;
            im = if rx.is_nan() {
                f128::NAN
            } else if rx.is_infinite() {
                (if rx < 0.0 { PI - PI_4 } else { PI_4 }).copysign(ix)
            } else {
                PI_2.copysign(ix)
            };
        } else if rx.is_infinite() {
            re = f128::INFINITY;
            im = if !ix.is_nan() && !ix.is_infinite() {
                (if sb(rx) { PI } else { 0.0 }).copysign(ix)
            } else {
                f128::NAN
            };
        } else {
            re = f128::NAN;
            im = if rx == 0.0 { PI_2 } else { f128::NAN };
        }
        return CFloat128Complex { re, im };
    }
    if rx == 0.0 && ix == 0.0 {
        return CFloat128Complex {
            re: 0.0,
            im: PI_2.copysign(ix),
        };
    }
    let y = kernel_casinh_f128(CFloat128Complex { re: -ix, im: rx }, true);
    if sb(ix) {
        CFloat128Complex {
            re: y.re,
            im: -y.im,
        }
    } else {
        CFloat128Complex {
            re: -y.re,
            im: y.im,
        }
    }
}

/// Complex inverse cosine — glibc s_cacos: PI/2 - casin(z) on the special path,
/// else via the kernel.
#[allow(clippy::excessive_precision)]
fn cacos_f128(x: CFloat128Complex) -> CFloat128Complex {
    const PI_2: f128 = 1.5707963267948966192313216916397514420986f128;
    let rx = x.re;
    let ix = x.im;
    let nan_or_inf = rx.is_nan() || rx.is_infinite() || ix.is_nan() || ix.is_infinite();
    if nan_or_inf || (rx == 0.0 && ix == 0.0) {
        let y = casin_f128(x);
        let mut re = PI_2 - y.re;
        if re == 0.0 {
            re = 0.0;
        }
        return CFloat128Complex { re, im: -y.im };
    }
    let y = kernel_casinh_f128(CFloat128Complex { re: -ix, im: rx }, true);
    CFloat128Complex { re: y.im, im: y.re }
}

/// Complex inverse tangent for binary128 — port of glibc's s_catan template
/// (the re↔im mirror of catanh). Self-contained on byte-exact
/// log/log1p/hypot/atan2/x2y2m1 → byte-exact.
#[allow(clippy::excessive_precision)]
fn catan_f128(z: CFloat128Complex) -> CFloat128Complex {
    const PI_2: f128 = 1.5707963267948966192313216916397514420986f128;
    const LN2: f128 = 6.931471805599453094172321214581765680755e-1f128;
    const INV16EPS: f128 = f128::from_bits(16499u128 << 112); // 16/EPS
    const EPS2: f128 = f128::from_bits(16159u128 << 112); // EPS²
    const EPS_HALF: f128 = f128::from_bits(16270u128 << 112); // EPS/2
    let rx = z.re;
    let ix = z.im;

    if rx.is_nan() || rx.is_infinite() || ix.is_nan() || ix.is_infinite() {
        let (re, im);
        if rx.is_infinite() {
            re = PI_2.copysign(rx);
            im = (0.0f128).copysign(ix);
        } else if ix.is_infinite() {
            re = if !rx.is_nan() {
                PI_2.copysign(rx)
            } else {
                f128::NAN
            };
            im = (0.0f128).copysign(ix);
        } else if ix == 0.0 {
            re = f128::NAN;
            im = (0.0f128).copysign(ix);
        } else {
            re = f128::NAN;
            im = f128::NAN;
        }
        return CFloat128Complex { re, im };
    }
    if rx == 0.0 && ix == 0.0 {
        return z;
    }

    let re;
    let im;
    if rx.abs() >= INV16EPS || ix.abs() >= INV16EPS {
        re = PI_2.copysign(rx);
        im = if rx.abs() <= 1.0 {
            1.0 / ix
        } else if ix.abs() <= 1.0 {
            ix / rx / rx
        } else {
            let h = hypot_f128(rx / 2.0, ix / 2.0);
            ix / h / h / 4.0
        };
    } else {
        let mut absx = rx.abs();
        let mut absy = ix.abs();
        if absx < absy {
            core::mem::swap(&mut absx, &mut absy);
        }
        let den_a = if absy < EPS_HALF {
            let d = (1.0 - absx) * (1.0 + absx);
            if d == 0.0 { 0.0 } else { d }
        } else if absx >= 1.0 {
            (1.0 - absx) * (1.0 + absx) - absy * absy
        } else if absx >= 0.75 || absy >= 0.5 {
            -x2y2m1_f128(absx, absy)
        } else {
            (1.0 - absx) * (1.0 + absx) - absy * absy
        };
        re = 0.5 * atan2_f128(2.0 * rx, den_a);

        if ix.abs() == 1.0 && rx.abs() < EPS2 {
            im = (0.5f128).copysign(ix) * (LN2 - logl_f128(rx.abs()));
        } else {
            let r2 = if rx.abs() >= EPS2 { rx * rx } else { 0.0 };
            let mut num = ix + 1.0;
            num = r2 + num * num;
            let den = ix - 1.0;
            let den = r2 + den * den;
            let f = num / den;
            if f < 0.5 {
                im = 0.25 * logl_f128(f);
            } else {
                let num4 = 4.0 * ix;
                im = 0.25 * log1pl_f128(num4 / den);
            }
        }
    }
    CFloat128Complex { re, im }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctanf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { ctanf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctanf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ctan(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctanf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ctan(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ctanf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ctan(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctanf128(z: CFloat128Complex) -> CFloat128Complex {
    ctan_f128(z)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctanhf32(z: CFloatComplex) -> CFloatComplex {
    unsafe { ctanhf(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctanhf32x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ctanh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctanhf64(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ctanh(z) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn ctanhf64x(z: CDoubleComplex) -> CDoubleComplex {
    unsafe { ctanh(z) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn ctanhf128(z: CFloat128Complex) -> CFloat128Complex {
    ctanh_f128(z)
}

// --- complex binary → complex ---
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cpowf32(a: CFloatComplex, b: CFloatComplex) -> CFloatComplex {
    unsafe { cpowf(a, b) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cpowf32x(a: CDoubleComplex, b: CDoubleComplex) -> CDoubleComplex {
    unsafe { cpow(a, b) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cpowf64(a: CDoubleComplex, b: CDoubleComplex) -> CDoubleComplex {
    unsafe { cpow(a, b) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn cpowf64x(a: CDoubleComplex, b: CDoubleComplex) -> CDoubleComplex {
    unsafe { cpow(a, b) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn cpowf128(a: CFloat128Complex, b: CFloat128Complex) -> CFloat128Complex {
    // glibc s_cpow: cpow(x,c) = cexp(c * clog(x)). The complex product matches
    // GCC's __multc3 (C99 Annex G inf/NaN recovery).
    cexp_f128(cmul_multc3_f128(b, clog_f128(a)))
}

/// Complex multiply with C99 Annex G semantics (libgcc `__multc3`), so it is
/// bit-identical to GCC's compiled `_Complex _Float128 *`.
#[allow(clippy::excessive_precision)]
fn cmul_multc3_f128(z: CFloat128Complex, w: CFloat128Complex) -> CFloat128Complex {
    // x86 multiply: 0·inf yields the canonical negative qNaN (Rust gives +qNaN).
    fn fmul(a: f128, b: f128) -> f128 {
        if (a == 0.0 && b.is_infinite()) || (a.is_infinite() && b == 0.0) {
            f128::from_bits((0xffff_u128 << 112) | (1u128 << 111))
        } else {
            a * b
        }
    }
    let mut a = z.re;
    let mut b = z.im;
    let mut c = w.re;
    let mut d = w.im;
    // NaN-sign-preserving combine: libgcc soft-float returns the NaN operand
    // with its sign; Rust's f128 +/- canonicalizes to +qNaN, so do it by hand.
    let neg_qnan = f128::from_bits((0xffff_u128 << 112) | (1u128 << 111));
    let sgn = |v: f128| (v.to_bits() >> 127) != 0;
    let sub_pres = |p: f128, q: f128| -> f128 {
        if p.is_nan() {
            p
        } else if q.is_nan() {
            q
        } else if p.is_infinite() && q.is_infinite() && sgn(p) == sgn(q) {
            neg_qnan // inf - inf
        } else {
            p - q
        }
    };
    let add_pres = |p: f128, q: f128| -> f128 {
        if p.is_nan() {
            p
        } else if q.is_nan() {
            q
        } else if p.is_infinite() && q.is_infinite() && sgn(p) != sgn(q) {
            neg_qnan // inf + (-inf)
        } else {
            p + q
        }
    };
    let ac = fmul(a, c);
    let bd = fmul(b, d);
    let ad = fmul(a, d);
    let bc = fmul(b, c);
    let mut x = sub_pres(ac, bd);
    let mut y = add_pres(ad, bc);
    if x.is_nan() && y.is_nan() {
        let mut recalc = false;
        if a.is_infinite() || b.is_infinite() {
            a = (if a.is_infinite() { 1.0f128 } else { 0.0f128 }).copysign(a);
            b = (if b.is_infinite() { 1.0f128 } else { 0.0f128 }).copysign(b);
            if c.is_nan() {
                c = (0.0f128).copysign(c);
            }
            if d.is_nan() {
                d = (0.0f128).copysign(d);
            }
            recalc = true;
        }
        if c.is_infinite() || d.is_infinite() {
            c = (if c.is_infinite() { 1.0f128 } else { 0.0f128 }).copysign(c);
            d = (if d.is_infinite() { 1.0f128 } else { 0.0f128 }).copysign(d);
            if a.is_nan() {
                a = (0.0f128).copysign(a);
            }
            if b.is_nan() {
                b = (0.0f128).copysign(b);
            }
            recalc = true;
        }
        if !recalc && (ac.is_infinite() || bd.is_infinite() || ad.is_infinite() || bc.is_infinite())
        {
            if a.is_nan() {
                a = (0.0f128).copysign(a);
            }
            if b.is_nan() {
                b = (0.0f128).copysign(b);
            }
            if c.is_nan() {
                c = (0.0f128).copysign(c);
            }
            if d.is_nan() {
                d = (0.0f128).copysign(d);
            }
            recalc = true;
        }
        if recalc {
            x = fmul(f128::INFINITY, a * c - b * d);
            y = fmul(f128::INFINITY, a * d + b * c);
        }
    }
    CFloat128Complex { re: x, im: y }
}

// =========================================================================
// glibc __*_finite math aliases
// =========================================================================
//
// glibc exports __func_finite variants that assume finite input (gcc -ffinite-math-only).
// They forward to the regular math function since our implementations handle all cases.

macro_rules! finite_unary_f64 {
    ($name:ident, $target:path) => {
        #[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
        pub unsafe extern "C" fn $name(x: f64) -> f64 {
            $target(x)
        }
    };
}

macro_rules! finite_unary_f32 {
    ($name:ident, $target:path) => {
        #[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
        pub unsafe extern "C" fn $name(x: f32) -> f32 {
            $target(x)
        }
    };
}

macro_rules! finite_unary_f128 {
    ($name:ident, $target:path) => {
        #[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
        pub unsafe extern "C" fn $name(x: f128) -> f128 {
            unsafe { $target(x) }
        }
    };
}

macro_rules! finite_unary_ld_fallback {
    ($name:ident, $target:path) => {
        #[cfg_attr(
            all(not(debug_assertions), not(target_arch = "x86_64")),
            unsafe(no_mangle)
        )]
        pub unsafe extern "C" fn $name(x: f64) -> f64 {
            $target(x)
        }
    };
}

macro_rules! finite_binary_f64 {
    ($name:ident, $target:path) => {
        #[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
        pub unsafe extern "C" fn $name(x: f64, y: f64) -> f64 {
            $target(x, y)
        }
    };
}

macro_rules! finite_binary_f128 {
    ($name:ident, $target:path) => {
        #[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
        pub unsafe extern "C" fn $name(x: f128, y: f128) -> f128 {
            unsafe { $target(x, y) }
        }
    };
}

macro_rules! finite_binary_ld_fallback {
    ($name:ident, $target:path) => {
        #[cfg_attr(
            all(not(debug_assertions), not(target_arch = "x86_64")),
            unsafe(no_mangle)
        )]
        pub unsafe extern "C" fn $name(x: f64, y: f64) -> f64 {
            $target(x, y)
        }
    };
}

macro_rules! finite_binary_f32 {
    ($name:ident, $target:path) => {
        #[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
        pub unsafe extern "C" fn $name(x: f32, y: f32) -> f32 {
            $target(x, y)
        }
    };
}

// Unary f64 (double) _finite aliases
// The double-precision GLIBC_2.15 hyperbolic entries report domain and
// pole errors even on finite input. Retain the direct calculation here.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __acosh_finite(x: f64) -> f64 {
    let out = frankenlibc_core::math::acosh(x);
    report_acosh_errors(x);
    out
}

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __atanh_finite(x: f64) -> f64 {
    let out = frankenlibc_core::math::atanh(x);
    report_atanh_errors(x);
    out
}

finite_unary_f64!(__acos_finite, frankenlibc_core::math::acos);
finite_unary_f64!(__asin_finite, frankenlibc_core::math::asin);
finite_unary_f64!(__cosh_finite, frankenlibc_core::math::cosh);
finite_unary_f64!(__exp_finite, frankenlibc_core::math::exp);
finite_unary_f64!(__exp2_finite, frankenlibc_core::math::exp2);
finite_unary_f64!(__exp10_finite, frankenlibc_core::math::exp10);
finite_unary_f64!(__log_finite, frankenlibc_core::math::log);
finite_unary_f64!(__log2_finite, frankenlibc_core::math::log2);
finite_unary_f64!(__log10_finite, frankenlibc_core::math::log10);
finite_unary_f64!(__sinh_finite, frankenlibc_core::math::sinh);
finite_unary_f64!(__sqrt_finite, frankenlibc_core::math::sqrt);
finite_unary_f64!(__j0_finite, frankenlibc_core::math::j0);
finite_unary_f64!(__j1_finite, frankenlibc_core::math::j1);
finite_unary_f64!(__y0_finite, frankenlibc_core::math::y0);
finite_unary_f64!(__y1_finite, frankenlibc_core::math::y1);

// Unary f32 (float) _finite aliases
finite_unary_f32!(__acosf_finite, frankenlibc_core::math::acosf);
finite_unary_f32!(__acoshf_finite, frankenlibc_core::math::acoshf);
finite_unary_f32!(__asinf_finite, frankenlibc_core::math::asinf);
finite_unary_f32!(__atanhf_finite, frankenlibc_core::math::atanhf);
finite_unary_f32!(__coshf_finite, frankenlibc_core::math::coshf);
finite_unary_f32!(__expf_finite, frankenlibc_core::math::expf);
finite_unary_f32!(__exp2f_finite, frankenlibc_core::math::exp2f);
finite_unary_f32!(__exp10f_finite, frankenlibc_core::math::exp10f);
finite_unary_f32!(__logf_finite, frankenlibc_core::math::logf);
finite_unary_f32!(__log2f_finite, frankenlibc_core::math::log2f);
finite_unary_f32!(__log10f_finite, frankenlibc_core::math::log10f);
finite_unary_f32!(__sinhf_finite, frankenlibc_core::math::sinhf);
finite_unary_f32!(__sqrtf_finite, frankenlibc_core::math::sqrtf);
finite_unary_f32!(__j0f_finite, frankenlibc_core::math::j0f);
finite_unary_f32!(__j1f_finite, frankenlibc_core::math::j1f);
finite_unary_f32!(__y0f_finite, frankenlibc_core::math::y0f);
finite_unary_f32!(__y1f_finite, frankenlibc_core::math::y1f);

// Long double _finite aliases (x86_64 release builds export true x87 shims via `x87_math_entry`)
finite_unary_ld_fallback!(__acosl_finite, frankenlibc_core::math::acos);
finite_unary_ld_fallback!(__acoshl_finite, frankenlibc_core::math::acosh);
finite_unary_ld_fallback!(__asinl_finite, frankenlibc_core::math::asin);
finite_unary_ld_fallback!(__atanhl_finite, frankenlibc_core::math::atanh);
finite_unary_ld_fallback!(__coshl_finite, frankenlibc_core::math::cosh);
finite_unary_ld_fallback!(__expl_finite, frankenlibc_core::math::exp);
finite_unary_ld_fallback!(__exp2l_finite, frankenlibc_core::math::exp2);
finite_unary_ld_fallback!(__exp10l_finite, frankenlibc_core::math::exp10);
finite_unary_ld_fallback!(__logl_finite, frankenlibc_core::math::log);
finite_unary_ld_fallback!(__log2l_finite, frankenlibc_core::math::log2);
finite_unary_ld_fallback!(__log10l_finite, frankenlibc_core::math::log10);
finite_unary_ld_fallback!(__sinhl_finite, frankenlibc_core::math::sinh);
finite_unary_ld_fallback!(__sqrtl_finite, frankenlibc_core::math::sqrt);
finite_unary_ld_fallback!(__j0l_finite, frankenlibc_core::math::j0);
finite_unary_ld_fallback!(__j1l_finite, frankenlibc_core::math::j1);
finite_unary_ld_fallback!(__y0l_finite, frankenlibc_core::math::y0);
finite_unary_ld_fallback!(__y1l_finite, frankenlibc_core::math::y1);

// f128 _finite aliases (true binary128 ABI)
finite_unary_f128!(__acosf128_finite, crate::math_abi::acosf128);
finite_unary_f128!(__acoshf128_finite, crate::math_abi::acoshf128);
finite_unary_f128!(__asinf128_finite, crate::math_abi::asinf128);
finite_unary_f128!(__atanhf128_finite, crate::math_abi::atanhf128);
finite_unary_f128!(__coshf128_finite, crate::math_abi::coshf128);
finite_unary_f128!(__expf128_finite, crate::math_abi::expf128);
finite_unary_f128!(__exp2f128_finite, crate::math_abi::exp2f128);
finite_unary_f128!(__exp10f128_finite, crate::math_abi::exp10f128);
finite_unary_f128!(__logf128_finite, crate::math_abi::logf128);
finite_unary_f128!(__log2f128_finite, crate::math_abi::log2f128);
finite_unary_f128!(__log10f128_finite, crate::math_abi::log10f128);
finite_unary_f128!(__sinhf128_finite, crate::math_abi::sinhf128);
finite_unary_f128!(__sqrtf128_finite, crate::math_abi::sqrtf128);
finite_unary_f128!(__j0f128_finite, crate::math_abi::j0f128);
finite_unary_f128!(__j1f128_finite, crate::math_abi::j1f128);
finite_unary_f128!(__y0f128_finite, crate::math_abi::y0f128);
finite_unary_f128!(__y1f128_finite, crate::math_abi::y1f128);

// Binary f64 _finite aliases
finite_binary_f64!(__atan2_finite, frankenlibc_core::math::atan2);
finite_binary_f64!(__fmod_finite, frankenlibc_core::math::fmod);
finite_binary_f64!(__hypot_finite, frankenlibc_core::math::hypot);
finite_binary_f64!(__pow_finite, frankenlibc_core::math::pow);
finite_binary_f64!(__remainder_finite, frankenlibc_core::math::remainder);
// glibc's `__scalb_finite` IS `__ieee754_scalb` — the same kernel the public
// `scalb` wraps, minus the errno layer. It therefore owes the same non-integral
// domain error, which `scalbn(x, y as i32)` silently skipped.
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __scalb_finite(x: f64, y: f64) -> f64 {
    ieee754_scalb_f64(x, y)
}

// Binary f32 _finite aliases
finite_binary_f32!(__atan2f_finite, frankenlibc_core::math::atan2f);
finite_binary_f32!(__fmodf_finite, frankenlibc_core::math::fmodf);
finite_binary_f32!(__hypotf_finite, frankenlibc_core::math::hypotf);
finite_binary_f32!(__powf_finite, frankenlibc_core::math::powf);
finite_binary_f32!(__remainderf_finite, frankenlibc_core::math::remainderf);
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __scalbf_finite(x: f32, y: f32) -> f32 {
    ieee754_scalb_f32(x, y)
}

// Binary long double _finite aliases (x86_64 release builds export true x87 shims via `x87_math_entry`)
finite_binary_ld_fallback!(__atan2l_finite, frankenlibc_core::math::atan2);
finite_binary_ld_fallback!(__fmodl_finite, frankenlibc_core::math::fmod);
finite_binary_ld_fallback!(__hypotl_finite, frankenlibc_core::math::hypot);
finite_binary_ld_fallback!(__powl_finite, frankenlibc_core::math::pow);
finite_binary_ld_fallback!(__remainderl_finite, frankenlibc_core::math::remainder);
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __scalbl_finite(x: f64, y: f64) -> f64 {
    ieee754_scalb_f64(x, y)
}

// Binary f128 _finite aliases (true binary128 ABI)
finite_binary_f128!(__atan2f128_finite, crate::math_abi::atan2f128);
finite_binary_f128!(__fmodf128_finite, crate::math_abi::fmodf128);
finite_binary_f128!(__hypotf128_finite, crate::math_abi::hypotf128);
finite_binary_f128!(__powf128_finite, crate::math_abi::powf128);
finite_binary_f128!(__remainderf128_finite, crate::math_abi::remainderf128);

// jn/yn take (int, float/double/long double/f128) signature
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __jn_finite(n: c_int, x: f64) -> f64 {
    frankenlibc_core::math::jn(n, x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __jnf_finite(n: c_int, x: f32) -> f32 {
    frankenlibc_core::math::jnf(n, x)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __jnl_finite(n: c_int, x: f64) -> f64 {
    frankenlibc_core::math::jn(n, x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __jnf128_finite(n: c_int, x: f128) -> f128 {
    unsafe { crate::math_abi::jnf128(n, x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __yn_finite(n: c_int, x: f64) -> f64 {
    frankenlibc_core::math::yn(n, x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ynf_finite(n: c_int, x: f32) -> f32 {
    frankenlibc_core::math::ynf(n, x)
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __ynl_finite(n: c_int, x: f64) -> f64 {
    frankenlibc_core::math::yn(n, x)
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __ynf128_finite(n: c_int, x: f128) -> f128 {
    unsafe { crate::math_abi::ynf128(n, x) }
}

// lgamma_r/gamma_r _finite aliases
#[inline]
unsafe fn gammaf128_r_finite_impl(x: f128, signgamp: *mut c_int, tiny_thresh: f128) -> f128 {
    // Host glibc `ldbl-96/e_gammal_r.c` & `float128/e_gammaf128_r.c`:
    // for x < -tiny_thresh with finite non-integer x (reflection region),
    // sets `*signgamp = ±1` (the sign of Gamma(x)) and returns `|Gamma(x)|`;
    // for x >= -tiny_thresh, negative integer poles, or ±Inf/NaN, sets
    // `*signgamp = 0` and returns `Gamma(x)` directly.
    let v = unsafe { crate::math_abi::tgammaf128(x) };
    if x < -tiny_thresh && x.is_finite() && finite_truncf128(x) != x {
        if !signgamp.is_null() {
            unsafe { *signgamp = if v.is_sign_negative() { -1 } else { 1 } };
        }
        v.abs()
    } else {
        if !signgamp.is_null() {
            unsafe { *signgamp = 0 };
        }
        v
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __lgamma_r_finite(x: f64, signgamp: *mut c_int) -> f64 {
    unsafe { crate::math_abi::lgamma_r(x, signgamp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __lgammaf_r_finite(x: f32, signgamp: *mut c_int) -> f32 {
    unsafe { crate::math_abi::lgammaf_r(x, signgamp) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __lgammal_r_finite(x: f64, signgamp: *mut c_int) -> f64 {
    unsafe { crate::math_abi::lgamma_r(x, signgamp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __lgammaf128_r_finite(x: f128, signgamp: *mut c_int) -> f128 {
    unsafe { crate::math_abi::lgammaf128_r(x, signgamp) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gamma_r_finite(x: f64, signgamp: *mut c_int) -> f64 {
    if !signgamp.is_null() {
        // SAFETY: host glibc `__gamma_r_finite` zeroes `*signgamp` and returns signed Gamma(x).
        unsafe { *signgamp = 0 };
    }
    unsafe { crate::math_abi::tgamma(x) }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gammaf_r_finite(x: f32, _signgamp: *mut c_int) -> f32 {
    unsafe { crate::math_abi::tgammaf(x) }
}
#[cfg_attr(
    all(not(debug_assertions), not(target_arch = "x86_64")),
    unsafe(no_mangle)
)]
pub unsafe extern "C" fn __gammal_r_finite(x: f64, signgamp: *mut c_int) -> f64 {
    unsafe {
        gammaf128_r_finite_impl(
            x as f128,
            signgamp,
            f128::from_bits((16_383u128 - 65) << 112),
        ) as f64
    }
}
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __gammaf128_r_finite(x: f128, signgamp: *mut c_int) -> f128 {
    unsafe { gammaf128_r_finite_impl(x, signgamp, f128::from_bits((16_383u128 - 114) << 112)) }
}

// __finite classification variants (f128)
#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub unsafe extern "C" fn __finitef128(x: f128) -> c_int {
    (((x.to_bits() >> 112) & 0x7fff) != 0x7fff) as c_int
}

#[cfg(test)]
mod tests {
    use super::*;

    const X87_INTEGER_BIT: u64 = 1u64 << 63;
    const X87_EXP_BIAS: u16 = 16_383;

    fn x87_pack(negative: bool, exponent_bits: u16, significand: u64) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        let sign_exp = exponent_bits | if negative { 0x8000 } else { 0 };
        bytes[..8].copy_from_slice(&significand.to_le_bytes());
        bytes[8..10].copy_from_slice(&sign_exp.to_le_bytes());
        bytes
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn call_nexttoward_symbol_with_x87_arg(x: f64, y: [u8; 16]) -> f64 {
        let out: f64;
        // SAFETY: The inline call builds the x86_64 SysV stack slot expected
        // for a `long double` second argument, calls the exported assembly
        // shim, and restores the stack pointer before returning to Rust.
        unsafe {
            std::arch::asm!(
                "sub rsp, 16",
                "mov rax, qword ptr [{y_ptr}]",
                "mov qword ptr [rsp], rax",
                "mov rax, qword ptr [{y_ptr} + 8]",
                "mov qword ptr [rsp + 8], rax",
                "call nexttoward",
                "add rsp, 16",
                y_ptr = in(reg) y.as_ptr(),
                inout("xmm0") x => out,
                clobber_abi("C"),
            );
        }
        out
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn call_nexttowardf_symbol_with_x87_arg(x: f32, y: [u8; 16]) -> f32 {
        let out: f32;
        // SAFETY: The inline call builds the x86_64 SysV stack slot expected
        // for a `long double` second argument, calls the exported assembly
        // shim, and restores the stack pointer before returning to Rust.
        unsafe {
            std::arch::asm!(
                "sub rsp, 16",
                "mov rax, qword ptr [{y_ptr}]",
                "mov qword ptr [rsp], rax",
                "mov rax, qword ptr [{y_ptr} + 8]",
                "mov qword ptr [rsp + 8], rax",
                "call nexttowardf",
                "add rsp, 16",
                y_ptr = in(reg) y.as_ptr(),
                inout("xmm0") x => out,
                clobber_abi("C"),
            );
        }
        out
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn call_nexttowardl_symbol_with_x87_args(x: [u8; 16], y: [u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        // SAFETY: The inline call builds the two x86_64 SysV stack slots
        // expected for `long double` arguments, calls the exported assembly
        // shim, stores the x87 `st(0)` result into `out`, and restores the
        // stack pointer before returning to Rust.
        unsafe {
            std::arch::asm!(
                "sub rsp, 48",
                "mov qword ptr [rsp + 32], rdx",
                "mov rax, qword ptr [rdi]",
                "mov qword ptr [rsp], rax",
                "mov rax, qword ptr [rdi + 8]",
                "mov qword ptr [rsp + 8], rax",
                "mov rax, qword ptr [rsi]",
                "mov qword ptr [rsp + 16], rax",
                "mov rax, qword ptr [rsi + 8]",
                "mov qword ptr [rsp + 24], rax",
                "call nexttowardl",
                "mov rax, qword ptr [rsp + 32]",
                "fstp tbyte ptr [rax]",
                "add rsp, 48",
                in("rdi") x.as_ptr(),
                in("rsi") y.as_ptr(),
                in("rdx") out.as_mut_ptr(),
                clobber_abi("C"),
            );
        }
        out
    }

    fn abi_errno() -> i32 {
        // SAFETY: `__errno_location` returns valid thread-local storage for this thread.
        // Use volatile read to match the volatile write in set_abi_errno,
        // preventing the LTO optimizer from reordering or eliminating accesses.
        unsafe { std::ptr::read_volatile(crate::errno_abi::__errno_location()) }
    }

    fn set_errno_for_test(val: i32) {
        // SAFETY: test helper writes this thread's errno slot directly.
        unsafe { std::ptr::write_volatile(crate::errno_abi::__errno_location(), val) };
    }

    #[test]
    fn heal_non_finite_sanity() {
        assert_eq!(heal_non_finite(f64::NAN), 0.0);
        assert_eq!(heal_non_finite(f64::INFINITY), f64::MAX);
        assert_eq!(heal_non_finite(f64::NEG_INFINITY), f64::MIN);
        assert_eq!(heal_non_finite(3.0), 3.0);
    }

    #[test]
    fn asin_domain_sets_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { asin(2.0) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn acosh_less_than_one_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { acosh(0.5) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn atanh_out_of_domain_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { atanh(2.0) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn atanh_unity_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { atanh(1.0) };
        assert!(out.is_infinite() && out.is_sign_positive());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn sinh_overflow_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { sinh(1000.0) };
        assert!(out.is_infinite() && out.is_sign_positive());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn cosh_overflow_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { cosh(1000.0) };
        assert!(out.is_infinite() && out.is_sign_positive());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn tanh_finite_value_leaves_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { tanh(2.0) };
        assert!(out.is_finite());
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn asinh_finite_value_leaves_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { asinh(-2.0) };
        assert!(out.is_finite());
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn acoshf_less_than_one_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { acoshf(0.5f32) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn atanhf_out_of_domain_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { atanhf(2.0f32) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn atanhf_unity_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { atanhf(1.0f32) };
        assert!(out.is_infinite() && out.is_sign_positive());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn tanhf_finite_value_leaves_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { tanhf(2.0f32) };
        assert!(out.is_finite());
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn asinhf_finite_value_leaves_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { asinhf(-2.0f32) };
        assert!(out.is_finite());
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn log_negative_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { log(-1.0) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn log_zero_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { log(0.0) };
        assert!(out.is_infinite() && out.is_sign_negative());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn log2_negative_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { log2(-1.0) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn log2_zero_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { log2(0.0) };
        assert!(out.is_infinite() && out.is_sign_negative());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn log1p_less_than_negative_one_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { log1p(-2.0) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn log1p_negative_one_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { log1p(-1.0) };
        assert!(out.is_infinite() && out.is_sign_negative());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn log1pf_less_than_negative_one_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { log1pf(-2.0f32) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn log1pf_negative_one_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { log1pf(-1.0f32) };
        assert!(out.is_infinite() && out.is_sign_negative());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn exp_overflow_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { exp(1000.0) };
        assert!(out.is_infinite() && out.is_sign_positive());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn exp_underflow_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { exp(-1000.0) };
        assert_eq!(out, 0.0);
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn exp2_overflow_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { exp2(1024.0) };
        assert!(out.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn exp2_underflow_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { exp2(-1075.0) };
        assert_eq!(out, 0.0);
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn exp2f_overflow_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { exp2f(200.0f32) };
        assert!(out.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn exp2f_underflow_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { exp2f(-200.0f32) };
        assert_eq!(out, 0.0);
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn expm1_overflow_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { expm1(1000.0) };
        assert!(out.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn expm1_regular_value_leaves_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { expm1(-1.0e-10) };
        assert!(out.is_finite());
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn fmod_divide_by_zero_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { fmod(1.0, 0.0) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn fmod_infinite_dividend_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { fmod(f64::INFINITY, 2.0) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn pow_negative_fractional_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { pow(-2.0, 0.5) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn pow_zero_negative_sets_range_errno() {
        set_errno_for_test(0);
        let x = std::hint::black_box(0.0_f64);
        let y = std::hint::black_box(-1.0_f64);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { pow(x, y) };
        std::hint::black_box(out);
        assert!(out.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn pow_overflow_sets_range_errno() {
        set_errno_for_test(0);
        // Use black_box to prevent the optimizer from constant-folding the
        // pow call or eliminating the errno side effect.
        let x = std::hint::black_box(1.0e308_f64);
        let y = std::hint::black_box(2.0_f64);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { pow(x, y) };
        std::hint::black_box(out);
        assert!(out.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn pow_underflow_sets_range_errno() {
        set_errno_for_test(0);
        let x = std::hint::black_box(1.0e-308_f64);
        let y = std::hint::black_box(2.0_f64);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { pow(x, y) };
        std::hint::black_box(out);
        assert_eq!(out, 0.0);
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn sqrt_negative_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { sqrt(-1.0) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn sqrt_negative_zero_preserves_sign_and_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { sqrt(-0.0) };
        assert_eq!(out, -0.0);
        assert!(out.is_sign_negative());
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn cbrt_negative_value_no_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { cbrt(-8.0) };
        assert_eq!(out, -2.0);
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn cbrtf_negative_value_no_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { cbrtf(-8.0f32) };
        assert_eq!(out, -2.0f32);
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn copysign_applies_sign_and_leaves_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { copysign(3.0, -0.0) };
        assert_eq!(out, -3.0);
        assert!(out.is_sign_negative());
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn copysignf_applies_sign_and_leaves_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { copysignf(3.0f32, -0.0f32) };
        assert_eq!(out, -3.0f32);
        assert!(out.is_sign_negative());
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn trunc_finite_value_leaves_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { trunc(-2.9) };
        assert_eq!(out, -2.0);
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn rint_finite_value_leaves_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { rint(2.0) };
        assert_eq!(out, 2.0);
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn rintf_finite_value_leaves_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { rintf(2.0f32) };
        assert_eq!(out, 2.0f32);
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn frexp_writes_exponent_and_accepts_null_pointer() {
        set_errno_for_test(0);
        let mut exp: c_int = 0;
        // SAFETY: valid exponent output pointer.
        let mantissa = unsafe { frexp(12.0, &mut exp as *mut c_int) };
        assert!((mantissa - 0.75).abs() < 1e-12);
        assert_eq!(exp, 4);
        assert_eq!(abi_errno(), 0);

        set_errno_for_test(0);
        // SAFETY: null pointer is tolerated by ABI wrapper.
        let mantissa_null = unsafe { frexp(12.0, std::ptr::null_mut()) };
        assert!((mantissa_null - 0.75).abs() < 1e-12);
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn modf_writes_integer_part_and_accepts_null_pointer() {
        set_errno_for_test(0);
        let mut ipart: f64 = 0.0;
        // SAFETY: valid integer-part output pointer.
        let frac = unsafe { modf(3.75, &mut ipart as *mut f64) };
        assert!((frac - 0.75).abs() < 1e-12);
        assert!((ipart - 3.0).abs() < 1e-12);
        assert_eq!(abi_errno(), 0);

        set_errno_for_test(0);
        // SAFETY: null pointer is tolerated by ABI wrapper.
        let frac_null = unsafe { modf(3.75, std::ptr::null_mut()) };
        assert!((frac_null - 0.75).abs() < 1e-12);
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn ldexp_range_behavior_sets_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 inputs.
        let overflow = unsafe { ldexp(1.0, 4096) };
        assert!(overflow.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);

        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 inputs.
        let underflow = unsafe { ldexp(1.0, -4096) };
        assert_eq!(underflow, 0.0);
        assert_eq!(abi_errno(), libc::ERANGE);

        set_errno_for_test(0);
        // SAFETY: zero input is valid and should not trigger ERANGE.
        let zero = unsafe { ldexp(0.0, 4096) };
        assert_eq!(zero, 0.0);
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn scalbn_and_scalbln_range_behavior_sets_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 inputs.
        let overflow = unsafe { scalbn(1.0, 4096) };
        assert!(overflow.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);

        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 inputs.
        let underflow = unsafe { scalbln(1.0, -4096) };
        assert_eq!(underflow, 0.0);
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn f32_scaling_range_behavior_sets_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 inputs.
        let overflow = unsafe { ldexpf(1.0, 1024) };
        assert!(overflow.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);

        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 inputs.
        let underflow = unsafe { scalbnf(1.0, -1024) };
        assert_eq!(underflow, 0.0);
        assert_eq!(abi_errno(), libc::ERANGE);

        set_errno_for_test(0);
        // SAFETY: zero input is valid and should not trigger ERANGE.
        let zero = unsafe { scalblnf(0.0, 1024 as c_long) };
        assert_eq!(zero, 0.0);
        assert_eq!(abi_errno(), 0);
    }

    #[test]
    fn remainder_divide_by_zero_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { remainder(1.0, 0.0) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn remainder_infinite_dividend_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { remainder(f64::INFINITY, 2.0) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn remainderf_divide_by_zero_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { remainderf(1.0f32, 0.0f32) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn remainderf_infinite_dividend_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { remainderf(f32::INFINITY, 2.0f32) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn hypot_finite_overflow_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { hypot(1.6e308, 1.6e308) };
        assert!(out.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn hypotf_finite_overflow_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { hypotf(f32::MAX, f32::MAX) };
        assert!(out.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn tgamma_zero_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { tgamma(0.0) };
        assert!(out.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn tgamma_negative_integer_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { tgamma(-1.0) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn tgammaf_negative_integer_sets_domain_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { tgammaf(-1.0f32) };
        assert!(out.is_nan());
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn lgamma_zero_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { lgamma(0.0) };
        assert!(out.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn lgamma_negative_integer_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let out = unsafe { lgamma(-1.0) };
        assert!(out.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn lgammaf_negative_integer_sets_range_errno() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let out = unsafe { lgammaf(-1.0f32) };
        assert!(out.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    // --- New math ABI tests ---

    #[test]
    fn remquo_basic_and_domain_error() {
        set_errno_for_test(0);
        let mut quo: c_int = 0;
        // SAFETY: ABI entrypoint with valid pointer to writable int.
        let rem = unsafe { remquo(10.0, 3.0, &mut quo as *mut c_int) };
        assert!((rem - 1.0).abs() < 1e-12);
        assert_eq!(quo & 0x7, 3 & 0x7);
        assert_eq!(abi_errno(), 0);

        // y == 0 is NOT an errno-reporting domain error in glibc.
        //
        // Measured on the live incumbent (glibc 2.42, libm.so.6, via ctypes):
        //     remquo(1.0, 0.0) -> nan, errno 0 (unset)
        // C99 calls this a domain error, but glibc reports it through the
        // FE_INVALID flag rather than errno, and math_errhandling on this
        // platform does not promise errno for it. fl already agreed; this
        // assertion pinned EDOM, which fl has never set here, so the arm has
        // been red for as long as it has been able to run.
        set_errno_for_test(0);
        let rem_zero = unsafe { remquo(1.0, 0.0, std::ptr::null_mut()) };
        assert!(rem_zero.is_nan(), "remquo(x, 0) returns NaN");
        assert_eq!(
            abi_errno(),
            0,
            "glibc leaves errno untouched for remquo(x, 0) — it signals via FE_INVALID"
        );
    }

    #[test]
    fn sincos_basic() {
        let mut s: f64 = 0.0;
        let mut c: f64 = 0.0;
        // SAFETY: ABI entrypoint with valid pointers.
        unsafe { sincos(0.0, &mut s as *mut f64, &mut c as *mut f64) };
        assert!((s - 0.0).abs() < 1e-12);
        assert!((c - 1.0).abs() < 1e-12);
    }

    #[test]
    fn nan_returns_nan() {
        // SAFETY: null tagp is valid for nan().
        let v = unsafe { nan(std::ptr::null()) };
        assert!(v.is_nan());
    }

    #[test]
    fn j0_bessel_basic() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let v = unsafe { j0(0.0) };
        assert!((v - 1.0).abs() < 1e-12);
        assert_eq!(abi_errno(), 0);
    }

    /// `y0(0)` is a POLE error, not a domain error.
    ///
    /// Measured on the live incumbent (glibc 2.42, libm.so.6, via ctypes):
    ///     y0( 0.0) -> -inf, errno 34 (ERANGE)
    ///     y0(-1.0) ->  nan, errno 33 (EDOM)
    ///     y1( 0.0) -> -inf, errno 34 (ERANGE)
    /// Zero is IN the domain of y0; the function is simply unbounded there, so
    /// the result is a pole (ERANGE) rather than an invalid argument (EDOM).
    /// The sibling arm `y0_domain_error_negative` covers the genuine EDOM case
    /// and passes, which is why only this one was red.
    ///
    /// fl already returned ERANGE; the assertion was wrong, not the code.
    #[test]
    fn y0_pole_error_at_zero() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let v = unsafe { y0(0.0) };
        assert!(v.is_infinite() && v.is_sign_negative(), "y0(0) is -inf");
        assert_eq!(
            abi_errno(),
            libc::ERANGE,
            "y0(0) is a pole error (ERANGE) like glibc, not EDOM"
        );
    }

    #[test]
    fn y0_domain_error_negative() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let _v = unsafe { y0(-1.0) };
        assert_eq!(abi_errno(), libc::EDOM);
    }

    #[test]
    fn finite_returns_correct_values() {
        // SAFETY: ABI entrypoint accepts plain f64 input.
        assert_eq!(unsafe { finite(1.0) }, 1);
        assert_eq!(unsafe { finite(f64::INFINITY) }, 0);
        assert_eq!(unsafe { finite(f64::NAN) }, 0);
    }

    #[test]
    fn drem_matches_remainder() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let d = unsafe { drem(5.3, 2.0) };
        let r = unsafe { remainder(5.3, 2.0) };
        assert_eq!(d, r);
    }

    #[test]
    fn exp10_basic_and_overflow() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let v = unsafe { exp10(1.0) };
        assert!((v - 10.0).abs() < 1e-10);
        assert_eq!(abi_errno(), 0);

        set_errno_for_test(0);
        let v2 = unsafe { exp10(1000.0) };
        assert!(v2.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn significand_basic() {
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let s = unsafe { significand(12.0) };
        assert!((s - 1.5).abs() < 1e-12);
    }

    #[test]
    fn gamma_matches_lgamma() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let g = unsafe { gamma(5.0) };
        let lg = unsafe { lgamma(5.0) };
        assert!((g - lg).abs() < 1e-12);
    }

    #[test]
    fn pow10_matches_exp10() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f64 input.
        let p = unsafe { pow10(2.0) };
        let e = unsafe { exp10(2.0) };
        assert!((p - e).abs() < 1e-12);
        assert!((p - 100.0).abs() < 1e-10);
    }

    #[test]
    fn pow10f_matches_exp10f() {
        set_errno_for_test(0);
        // SAFETY: ABI entrypoint accepts plain f32 input.
        let p = unsafe { pow10f(2.0f32) };
        let e = unsafe { exp10f(2.0f32) };
        assert!((p - e).abs() < 1e-4);
        assert!((p - 100.0f32).abs() < 1e-2);
    }

    // -----------------------------------------------------------------------
    // lgamma_r / lgammaf_r tests
    // -----------------------------------------------------------------------

    #[test]
    fn lgamma_r_positive_sign_and_value() {
        set_errno_for_test(0);
        let mut sign: c_int = 0;
        // SAFETY: `sign` is valid writable int.
        let val = unsafe { lgamma_r(5.0, &mut sign as *mut c_int) };
        assert!((val - 24.0_f64.ln()).abs() < 1e-8);
        assert_eq!(sign, 1);
    }

    #[test]
    fn lgamma_r_negative_sign() {
        set_errno_for_test(0);
        let mut sign: c_int = 0;
        // SAFETY: `sign` is valid writable int.
        let _ = unsafe { lgamma_r(-0.5, &mut sign as *mut c_int) };
        assert_eq!(sign, -1);
    }

    #[test]
    fn lgamma_r_null_signgam_accepted() {
        set_errno_for_test(0);
        // SAFETY: null pointer should be tolerated.
        let val = unsafe { lgamma_r(5.0, std::ptr::null_mut()) };
        assert!((val - 24.0_f64.ln()).abs() < 1e-8);
    }

    #[test]
    fn lgamma_r_pole_sets_errno() {
        set_errno_for_test(0);
        // SAFETY: lgamma_r at zero should set ERANGE.
        let val = unsafe { lgamma_r(0.0, std::ptr::null_mut()) };
        assert!(val.is_infinite());
        assert_eq!(abi_errno(), libc::ERANGE);
    }

    #[test]
    fn lgammaf_r_positive_sign_and_value() {
        set_errno_for_test(0);
        let mut sign: c_int = 0;
        // SAFETY: `sign` is valid writable int.
        let val = unsafe { lgammaf_r(5.0f32, &mut sign as *mut c_int) };
        assert!((val - (24.0_f32).ln()).abs() < 1e-3);
        assert_eq!(sign, 1);
    }

    // -----------------------------------------------------------------------
    // nexttoward / nexttowardf tests
    // -----------------------------------------------------------------------

    #[test]
    fn nexttoward_steps_toward_target() {
        // SAFETY: ABI entrypoints accept plain float inputs.
        let up = unsafe { nexttoward(1.0, 2.0) };
        assert!(up > 1.0);
        assert!(up < 1.0 + 1e-15);
        let down = unsafe { nexttoward(1.0, 0.0) };
        assert!(down < 1.0);
        // Equal: returns x
        assert_eq!(unsafe { nexttoward(1.0, 1.0) }, 1.0);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn nexttoward_x86_64_symbol_reads_stack_long_double_direction() {
        let one_plus_tiny = x87_pack(false, X87_EXP_BIAS, X87_INTEGER_BIT | 1);
        let one_minus_tiny = x87_pack(false, X87_EXP_BIAS - 1, u64::MAX);

        // SAFETY: The helper constructs the C ABI long-double stack slot.
        let up = unsafe { call_nexttoward_symbol_with_x87_arg(1.0, one_plus_tiny) };
        // SAFETY: The helper constructs the C ABI long-double stack slot.
        let down = unsafe { call_nexttoward_symbol_with_x87_arg(1.0, one_minus_tiny) };

        assert_eq!(up, frankenlibc_core::math::nextafter(1.0, f64::INFINITY));
        assert_eq!(
            down,
            frankenlibc_core::math::nextafter(1.0, f64::NEG_INFINITY)
        );
    }

    #[test]
    fn nexttowardf_steps_and_propagates_nan() {
        // SAFETY: ABI entrypoints accept plain float inputs.
        let up = unsafe { nexttowardf(1.0f32, 2.0f64) };
        assert!(up > 1.0f32);
        assert!(unsafe { nexttowardf(f32::NAN, 1.0f64) }.is_nan());
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn nexttowardf_x86_64_symbol_reads_stack_long_double_direction() {
        let one_plus_tiny = x87_pack(false, X87_EXP_BIAS, X87_INTEGER_BIT | 1);

        // SAFETY: The helper constructs the C ABI long-double stack slot.
        let up = unsafe { call_nexttowardf_symbol_with_x87_arg(1.0, one_plus_tiny) };

        assert_eq!(up, frankenlibc_core::math::nextafterf(1.0, f32::INFINITY));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn nexttowardl_x86_64_symbol_returns_x87_long_double_result() {
        let one = x87_pack(false, X87_EXP_BIAS, X87_INTEGER_BIT);
        let one_plus_one_ulp = x87_pack(false, X87_EXP_BIAS, X87_INTEGER_BIT | 1);
        let one_plus_two_ulps = x87_pack(false, X87_EXP_BIAS, X87_INTEGER_BIT | 2);

        // SAFETY: The helper constructs the C ABI long-double stack slots and
        // stores the x87 long-double return value.
        let up = unsafe { call_nexttowardl_symbol_with_x87_args(one, one_plus_two_ulps) };
        // SAFETY: The helper constructs the C ABI long-double stack slots and
        // stores the x87 long-double return value.
        let down = unsafe { call_nexttowardl_symbol_with_x87_args(one_plus_one_ulp, one) };

        assert_eq!(up, one_plus_one_ulp);
        assert_eq!(down, one);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn nexttowardl_x86_64_symbol_preserves_zero_sign_direction() {
        let positive_zero = x87_pack(false, 0, 0);
        let negative_zero = x87_pack(true, 0, 0);
        let negative_min = x87_pack(true, 0, 1);

        // SAFETY: The helper constructs the C ABI long-double stack slots and
        // stores the x87 long-double return value.
        let toward_negative =
            unsafe { call_nexttowardl_symbol_with_x87_args(positive_zero, negative_min) };
        // SAFETY: The helper constructs the C ABI long-double stack slots and
        // stores the x87 long-double return value.
        let equal_negative_zero =
            unsafe { call_nexttowardl_symbol_with_x87_args(positive_zero, negative_zero) };

        assert_eq!(toward_negative, negative_min);
        assert_eq!(equal_negative_zero, negative_zero);
    }

    // -----------------------------------------------------------------------
    // glibc classification internals tests
    // -----------------------------------------------------------------------

    #[test]
    fn fpclassify_classifies_all_categories() {
        // SAFETY: classification functions accept any float.
        unsafe {
            assert_eq!(__fpclassify(1.0), 4); // FP_NORMAL
            assert_eq!(__fpclassify(0.0), 2); // FP_ZERO
            assert_eq!(__fpclassify(f64::NAN), 0); // FP_NAN
            assert_eq!(__fpclassify(f64::INFINITY), 1); // FP_INFINITE
            assert_eq!(__fpclassify(5e-324), 3); // FP_SUBNORMAL
        }
    }

    #[test]
    fn fpclassifyf_classifies_all_categories() {
        // SAFETY: classification functions accept any float.
        unsafe {
            assert_eq!(__fpclassifyf(1.0f32), 4);
            assert_eq!(__fpclassifyf(0.0f32), 2);
            assert_eq!(__fpclassifyf(f32::NAN), 0);
            assert_eq!(__fpclassifyf(f32::INFINITY), 1);
            assert_eq!(__fpclassifyf(1e-45f32), 3);
        }
    }

    #[test]
    fn signbit_detects_sign() {
        // SAFETY: sign bit check accepts any float.
        unsafe {
            assert_eq!(__signbit(1.0), 0);
            assert_eq!(__signbit(-1.0), 1);
            assert_eq!(__signbit(-0.0), 1);
            assert_eq!(__signbitf(1.0f32), 0);
            assert_eq!(__signbitf(-1.0f32), 1);
        }
    }

    #[test]
    fn isinf_isnan_finite_checks() {
        // SAFETY: classification functions accept any float.
        unsafe {
            assert_eq!(__isinf(f64::INFINITY), 1);
            assert_eq!(__isinf(f64::NEG_INFINITY), -1);
            assert_eq!(__isinf(1.0), 0);
            assert_eq!(__isnan(f64::NAN), 1);
            assert_eq!(__isnan(1.0), 0);
            assert_eq!(__finite(1.0), 1);
            assert_eq!(__finite(f64::INFINITY), 0);
            assert_eq!(__finite(f64::NAN), 0);
        }
    }

    #[test]
    fn isinff_isnanf_finitef_checks() {
        // SAFETY: classification functions accept any float.
        unsafe {
            assert_eq!(__isinff(f32::INFINITY), 1);
            assert_eq!(__isinff(f32::NEG_INFINITY), -1);
            assert_eq!(__isinff(1.0f32), 0);
            assert_eq!(__isnanf(f32::NAN), 1);
            assert_eq!(__isnanf(1.0f32), 0);
            assert_eq!(__finitef(1.0f32), 1);
            assert_eq!(__finitef(f32::INFINITY), 0);
        }
    }

    // -----------------------------------------------------------------------
    // C99 complex math tests
    // -----------------------------------------------------------------------

    fn approx(a: f64, b: f64, tol: f64) -> bool {
        (a - b).abs() < tol || (a.is_nan() && b.is_nan())
    }

    #[test]
    fn creal_cimag_conj_basics() {
        unsafe {
            let z = CDoubleComplex { re: 3.0, im: 4.0 };
            assert_eq!(creal(z), 3.0);
            assert_eq!(cimag(z), 4.0);
            let c = conj(z);
            assert_eq!(c.re, 3.0);
            assert_eq!(c.im, -4.0);
        }
    }

    #[test]
    fn cabs_pythagorean() {
        unsafe {
            let z = CDoubleComplex { re: 3.0, im: 4.0 };
            assert!(approx(cabs(z), 5.0, 1e-10));
        }
    }

    #[test]
    fn carg_quadrants() {
        unsafe {
            let z1 = CDoubleComplex { re: 1.0, im: 0.0 };
            assert!(approx(carg(z1), 0.0, 1e-10));
            let z2 = CDoubleComplex { re: 0.0, im: 1.0 };
            assert!(approx(carg(z2), std::f64::consts::FRAC_PI_2, 1e-10));
        }
    }

    #[test]
    fn cexp_euler() {
        // e^(i*pi) = -1 + 0i
        unsafe {
            let z = CDoubleComplex {
                re: 0.0,
                im: std::f64::consts::PI,
            };
            let r = cexp(z);
            assert!(approx(r.re, -1.0, 1e-10));
            assert!(approx(r.im, 0.0, 1e-10));
        }
    }

    #[test]
    fn clog_inverse_of_exp() {
        unsafe {
            let z = CDoubleComplex { re: 1.0, im: 2.0 };
            let e = cexp(z);
            let l = clog(e);
            assert!(approx(l.re, z.re, 1e-10));
            assert!(approx(l.im, z.im, 1e-10));
        }
    }

    #[test]
    fn csqrt_squares_back() {
        unsafe {
            let z = CDoubleComplex { re: -4.0, im: 0.0 };
            let s = csqrt(z);
            // sqrt(-4) = 2i
            assert!(approx(s.re, 0.0, 1e-10));
            assert!(approx(s.im, 2.0, 1e-10));
        }
    }

    #[test]
    fn cpow_integer_power() {
        unsafe {
            // (1+i)^2 = 2i
            let base = CDoubleComplex { re: 1.0, im: 1.0 };
            let exp = CDoubleComplex { re: 2.0, im: 0.0 };
            let r = cpow(base, exp);
            assert!(approx(r.re, 0.0, 1e-8));
            assert!(approx(r.im, 2.0, 1e-8));
        }
    }

    #[test]
    fn csin_ccos_pythagorean_identity() {
        // sin^2(z) + cos^2(z) = 1
        unsafe {
            let z = CDoubleComplex { re: 1.5, im: 0.75 };
            let s = csin(z);
            let c = ccos(z);
            let s2 = c_mul((s.re, s.im), (s.re, s.im));
            let c2 = c_mul((c.re, c.im), (c.re, c.im));
            assert!(approx(s2.0 + c2.0, 1.0, 1e-10));
            assert!(approx(s2.1 + c2.1, 0.0, 1e-10));
        }
    }

    #[test]
    fn ctan_equals_sin_over_cos() {
        unsafe {
            let z = CDoubleComplex { re: 0.5, im: 0.3 };
            let t = ctan(z);
            let s = csin(z);
            let c = ccos(z);
            let ratio = c_div((s.re, s.im), (c.re, c.im));
            assert!(approx(t.re, ratio.0, 1e-10));
            assert!(approx(t.im, ratio.1, 1e-10));
        }
    }

    #[test]
    fn csinh_ccosh_identity() {
        // cosh^2(z) - sinh^2(z) = 1
        unsafe {
            let z = CDoubleComplex { re: 1.0, im: 0.5 };
            let sh = csinh(z);
            let ch = ccosh(z);
            let sh2 = c_mul((sh.re, sh.im), (sh.re, sh.im));
            let ch2 = c_mul((ch.re, ch.im), (ch.re, ch.im));
            assert!(approx(ch2.0 - sh2.0, 1.0, 1e-10));
            assert!(approx(ch2.1 - sh2.1, 0.0, 1e-10));
        }
    }

    #[test]
    fn casin_cacos_sum_is_pi_over_2() {
        // asin(z) + acos(z) = pi/2
        unsafe {
            let z = CDoubleComplex { re: 0.5, im: 0.3 };
            let as_ = casin(z);
            let ac = cacos(z);
            assert!(approx(as_.re + ac.re, std::f64::consts::FRAC_PI_2, 1e-10));
            assert!(approx(as_.im + ac.im, 0.0, 1e-10));
        }
    }

    #[test]
    fn cproj_maps_infinity() {
        unsafe {
            let z = CDoubleComplex {
                re: f64::INFINITY,
                im: -3.0,
            };
            let p = cproj(z);
            assert_eq!(p.re, f64::INFINITY);
            assert!(p.im == 0.0 && p.im.is_sign_negative()); // -0.0
        }
    }

    #[test]
    fn complex_float_variants_consistent() {
        unsafe {
            let zd = CDoubleComplex { re: 1.0, im: 2.0 };
            let zf = CFloatComplex {
                re: 1.0f32,
                im: 2.0f32,
            };
            assert!(approx(cabsf(zf) as f64, cabs(zd), 1e-4));
            let sd = csin(zd);
            let sf = csinf(zf);
            assert!(approx(sf.re as f64, sd.re, 1e-4));
            assert!(approx(sf.im as f64, sd.im, 1e-4));
        }
    }

    #[test]
    fn casinh_cacosh_catanh_roundtrip() {
        unsafe {
            // asinh(sinh(z)) ~ z  for small z
            let z = CDoubleComplex { re: 0.5, im: 0.3 };
            let sh = csinh(z);
            let ash = casinh(sh);
            assert!(approx(ash.re, z.re, 1e-10));
            assert!(approx(ash.im, z.im, 1e-10));
        }
    }

    // -----------------------------------------------------------------------
    // C23 fmaximum / fminimum tests
    // -----------------------------------------------------------------------

    #[test]
    fn fmaximum_basic_ordering() {
        unsafe {
            assert_eq!(fmaximum(3.0, 5.0), 5.0);
            assert_eq!(fmaximum(-1.0, -2.0), -1.0);
            assert!(fmaximum(f64::NAN, 1.0).is_nan()); // NaN propagates
            assert!(fmaximum(1.0, f64::NAN).is_nan());
        }
    }

    #[test]
    fn fmaximum_signed_zero() {
        unsafe {
            // -0 < +0 per IEEE 754-2019
            let r = fmaximum(0.0, -0.0);
            assert_eq!(r, 0.0);
            assert!(!r.is_sign_negative());
            let r2 = fmaximum(-0.0, 0.0);
            assert_eq!(r2, 0.0);
            assert!(!r2.is_sign_negative());
        }
    }

    #[test]
    fn fmaximum_num_nan_handling() {
        unsafe {
            assert_eq!(fmaximum_num(f64::NAN, 1.0), 1.0);
            assert_eq!(fmaximum_num(1.0, f64::NAN), 1.0);
            assert!(fmaximum_num(f64::NAN, f64::NAN).is_nan());
        }
    }

    #[test]
    fn fmaximum_mag_by_absolute_value() {
        unsafe {
            assert_eq!(fmaximum_mag(3.0, -5.0), -5.0); // |-5| > |3|
            assert_eq!(fmaximum_mag(-1.0, 0.5), -1.0); // |-1| > |0.5|
        }
    }

    #[test]
    fn fminimum_basic_ordering() {
        unsafe {
            assert_eq!(fminimum(3.0, 5.0), 3.0);
            assert_eq!(fminimum(-1.0, -2.0), -2.0);
            assert!(fminimum(f64::NAN, 1.0).is_nan());
        }
    }

    #[test]
    fn fminimum_signed_zero() {
        unsafe {
            // -0 < +0 per IEEE 754-2019
            let r = fminimum(0.0, -0.0);
            assert_eq!(r, 0.0);
            assert!(r.is_sign_negative());
            let r2 = fminimum(-0.0, 0.0);
            assert_eq!(r2, 0.0);
            assert!(r2.is_sign_negative());
        }
    }

    #[test]
    fn fminimum_num_nan_handling() {
        unsafe {
            assert_eq!(fminimum_num(f64::NAN, 1.0), 1.0);
            assert_eq!(fminimum_num(1.0, f64::NAN), 1.0);
            assert!(fminimum_num(f64::NAN, f64::NAN).is_nan());
        }
    }

    #[test]
    fn fminimum_mag_by_absolute_value() {
        unsafe {
            assert_eq!(fminimum_mag(3.0, -5.0), 3.0); // |3| < |-5|
            assert_eq!(fminimum_mag(-1.0, 0.5), 0.5); // |0.5| < |-1|
        }
    }

    #[test]
    fn fmaximum_f32_variants_consistent() {
        unsafe {
            assert_eq!(fmaximumf(3.0f32, 5.0f32), 5.0f32);
            assert_eq!(fmaximumf32(3.0f32, 5.0f32), 5.0f32);
            assert!(fmaximumf(f32::NAN, 1.0f32).is_nan());
        }
    }

    #[test]
    fn is_integral_bit_tests_match_fract() {
        // The bit tests replace `x.is_finite() && x.fract() == 0.0` (a `trunc`
        // libcall in the baseline x86-64 build); they must agree on every class
        // of input: specials, both zeros, subnormals, every exponent around the
        // 1 and 2^52 (2^23) edges, near-integers, and random bit patterns.
        let mut f64s = vec![
            0.0,
            -0.0,
            1.0,
            -1.0,
            0.5,
            -0.5,
            1.5,
            -2.5,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::NAN,
            -f64::NAN,
            f64::MIN_POSITIVE,
            f64::from_bits(1),
            f64::MAX,
            -f64::MAX,
            f64::EPSILON,
        ];
        let mut f32s = vec![
            0.0f32,
            -0.0,
            1.0,
            -1.0,
            0.5,
            -2.5,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NAN,
            f32::MIN_POSITIVE,
            f32::from_bits(1),
            f32::MAX,
            -f32::MAX,
        ];
        for e in -4..60 {
            let p = 2f64.powi(e);
            f64s.extend([p, -p, p + 1.0, p - 1.0, p + 0.5, p - 0.5]);
            f64s.extend([
                f64::from_bits(p.to_bits() + 1),
                f64::from_bits(p.to_bits() - 1),
            ]);
        }
        for e in -4..30 {
            let p = 2f32.powi(e);
            f32s.extend([p, -p, p + 1.0, p - 1.0, p + 0.5, p - 0.5]);
            f32s.extend([
                f32::from_bits(p.to_bits() + 1),
                f32::from_bits(p.to_bits() - 1),
            ]);
        }
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..200_000 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            f64s.push(f64::from_bits(state));
            f32s.push(f32::from_bits(state as u32));
            // Integers and half-integers of every magnitude up to 2^63.
            let k = (state >> (state & 63)) as i64;
            f64s.extend([k as f64, k as f64 + 0.5]);
            f32s.extend([k as f32, (k >> 40) as f32 + 0.5]);
        }
        for x in f64s {
            assert_eq!(
                is_integral_f64(x),
                x.is_finite() && x.fract() == 0.0,
                "is_integral_f64({x:e} / {:#x})",
                x.to_bits()
            );
        }
        for x in f32s {
            assert_eq!(
                is_integral_f32(x),
                x.is_finite() && x.fract() == 0.0,
                "is_integral_f32({x:e} / {:#x})",
                x.to_bits()
            );
        }
    }

    #[test]
    fn test_f128_finite_rounding_and_sqrt() {
        assert_eq!(finite_truncf128(1.75f128), 1.0f128);
        assert_eq!(finite_truncf128(-1.75f128), -1.0f128);
        assert_eq!(finite_truncf128(0.5f128), 0.0f128);
        assert_eq!(finite_truncf128(-0.5f128), -0.0f128);
        assert!(finite_truncf128(-0.5f128).is_sign_negative());

        assert_eq!(finite_floorf128(1.75f128), 1.0f128);
        assert_eq!(finite_floorf128(-1.75f128), -2.0f128);
        assert_eq!(finite_floorf128(-0.5f128), -1.0f128);
        assert_eq!(finite_floorf128(0.5f128), 0.0f128);
        assert_eq!(finite_floorf128(-0.0f128), -0.0f128);
        assert!(finite_floorf128(-0.0f128).is_sign_negative());

        assert_eq!(finite_ceilf128(1.25f128), 2.0f128);
        assert_eq!(finite_ceilf128(-1.25f128), -1.0f128);
        assert_eq!(finite_ceilf128(0.5f128), 1.0f128);
        assert_eq!(finite_ceilf128(-0.5f128), -0.0f128);
        assert!(finite_ceilf128(-0.5f128).is_sign_negative());

        // round: half away from zero
        assert_eq!(finite_roundf128(0.5f128), 1.0f128);
        assert_eq!(finite_roundf128(-0.5f128), -1.0f128);
        assert_eq!(finite_roundf128(1.5f128), 2.0f128);
        assert_eq!(finite_roundf128(2.5f128), 3.0f128);
        assert_eq!(finite_roundf128(-2.5f128), -3.0f128);

        // roundeven: ties to even
        assert_eq!(finite_roundevenf128(0.5f128), 0.0f128);
        assert_eq!(finite_roundevenf128(-0.5f128), -0.0f128);
        assert!(finite_roundevenf128(-0.5f128).is_sign_negative());
        assert_eq!(finite_roundevenf128(1.5f128), 2.0f128);
        assert_eq!(finite_roundevenf128(2.5f128), 2.0f128);
        assert_eq!(finite_roundevenf128(3.5f128), 4.0f128);

        // sqrt
        assert_eq!(finite_sqrtf128(0.0f128), 0.0f128);
        assert_eq!(finite_sqrtf128(-0.0f128), -0.0f128);
        assert!(finite_sqrtf128(-0.0f128).is_sign_negative());
        assert_eq!(finite_sqrtf128(1.0f128), 1.0f128);
        assert_eq!(finite_sqrtf128(4.0f128), 2.0f128);
        assert_eq!(finite_sqrtf128(16.0f128), 4.0f128);
    }
}
