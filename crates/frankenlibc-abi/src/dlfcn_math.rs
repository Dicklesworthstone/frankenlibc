//! Scalar floating-point, C99 complex, and environment entry points for native DSOs.
//!
//! Bind numerical work to the same ABI implementations, errno and hardware
//! floating-point environment that the rest of the native runtime uses.
//! On x86-64 the release runtime binds extended precision imports directly to
//! the x87 entry points that implement the C stack and return-register ABI.

use crate::{
    fenv_abi as environment, glibc_internal_abi as internal, legacy_math_abi as legacy_math,
    math_abi as math, unistd_abi as unistd,
};

#[cfg(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
))]
use crate::fromfp_abi as c23_fromfp;

#[cfg(not(all(
    target_os = "linux",
    target_arch = "x86_64",
    not(debug_assertions),
    not(test)
)))]
mod c23_fromfp {
    use frankenlibc_core::math::fromfp::{Format, Rounded, round_to_width};

    const FE_INVALID: std::ffi::c_int = 0x01;
    #[cfg(target_arch = "aarch64")]
    const FE_INEXACT: std::ffi::c_int = 0x10;
    #[cfg(not(target_arch = "aarch64"))]
    const FE_INEXACT: std::ffi::c_int = 0x20;

    fn finish(result: Rounded, signal_inexact: bool) -> u128 {
        if result.invalid {
            // SAFETY: scalar fenv/errno entry points.
            unsafe {
                crate::fenv_abi::feraiseexcept(FE_INVALID);
                crate::errno_abi::set_abi_errno(libc::EDOM);
            }
        } else if signal_inexact && result.inexact {
            // SAFETY: scalar fenv entry point.
            unsafe { crate::fenv_abi::feraiseexcept(FE_INEXACT) };
        }
        result.bits
    }

    macro_rules! floating {
        ($name:ident, $ty:ty, $bits:ty, $format:ident, $unsigned:expr, $inexact:expr) => {
            pub extern "C" fn $name(x: $ty, direction: i32, width: u32) -> $ty {
                let rounded = round_to_width(
                    x.to_bits() as u128,
                    Format::$format,
                    direction,
                    width,
                    $unsigned,
                );
                <$ty>::from_bits(finish(rounded, $inexact) as $bits)
            }
        };
    }
    macro_rules! family {
        ($ty:ty, $bits:ty, $format:ident, $s:ident, $sx:ident, $u:ident, $ux:ident) => {
            floating!($s, $ty, $bits, $format, false, false);
            floating!($sx, $ty, $bits, $format, false, true);
            floating!($u, $ty, $bits, $format, true, false);
            floating!($ux, $ty, $bits, $format, true, true);
        };
    }
    family!(f64, u64, Binary64, fromfp, fromfpx, ufromfp, ufromfpx);
    family!(f32, u32, Binary32, fromfpf, fromfpxf, ufromfpf, ufromfpxf);
    family!(
        f32,
        u32,
        Binary32,
        fromfpf32,
        fromfpxf32,
        ufromfpf32,
        ufromfpxf32
    );
    family!(
        f64,
        u64,
        Binary64,
        fromfpf64,
        fromfpxf64,
        ufromfpf64,
        ufromfpxf64
    );
    family!(
        f64,
        u64,
        Binary64,
        fromfpf32x,
        fromfpxf32x,
        ufromfpf32x,
        ufromfpxf32x
    );
}

// The scalar Rust wrappers use binary64 arguments. Only these release shims
// read the x87 stack slots and return long double or complex long double in ST.
#[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
fn x87_address(name: &str, version: Option<&str>) -> Option<u64> {
    use legacy_math::x87_math_entry as x87;

    macro_rules! entries {
        ($($node:literal => [$($symbol:ident),+ $(,)?]),+ $(,)?) => {
            match name {
                $($(stringify!($symbol) => ($node, x87::$symbol as *const ()),)+)+
                _ => return None,
            }
        };
    }
    // Default version nodes from the x86-64 GNU libm symbol table.
    let (node, address) = entries! {
        "GLIBC_2.2.5" => [
            acoshl, acosl, asinhl, asinl, atan2l, atanhl, atanl, cabsl, cacoshl, cacosl, cargl,
            casinhl, casinl, catanhl, catanl, cbrtl, ccoshl, ccosl, ceill, cexpl, cimagl, clogl,
            conjl, copysignl, coshl, cosl, cpowl, cprojl, creall, csinhl, csinl, csqrtl, ctanhl,
            ctanl, erfcl, erfl, exp10l, exp2l, expl, expm1l, fabsl, fdiml, floorl, fmal, fmaxl,
            fminl, fmodl, frexpl, hypotl, ilogbl, j0l, j1l, jnl, ldexpl, llrintl, llroundl,
            log10l, log1pl, log2l, logbl, logl, lrintl, lroundl, modfl, nanl, nearbyintl,
            nextafterl, powl, remainderl, remquol, rintl, roundl, scalblnl, scalbnl, sincosl,
            sinhl, sinl, sqrtl, tanhl, tanl, tgammal, truncl, y0l, y1l, ynl,
        ],
        "GLIBC_2.24" => [
            nextdownl, nextupl,
        ],
        "GLIBC_2.25" => [
            roundevenl,
        ],
        "GLIBC_2.27" => [
            acosf64x, acoshf64x, asinf64x, asinhf64x, atan2f64x, atanf64x, atanhf64x, cabsf64x,
            cacosf64x, cacoshf64x, cargf64x, casinf64x, casinhf64x, catanf64x, catanhf64x,
            cbrtf64x, ccosf64x, ccoshf64x, ceilf64x, cexpf64x, cimagf64x, clogf64x, conjf64x,
            copysignf64x, cosf64x, coshf64x, cpowf64x, cprojf64x, crealf64x, csinf64x,
            csinhf64x, csqrtf64x, ctanf64x, ctanhf64x, erfcf64x, erff64x, exp10f64x, exp2f64x,
            expf64x, expm1f64x, fabsf64x, fdimf64x, floorf64x, fmaf64x, fmaxf64x, fminf64x,
            fmodf64x, frexpf64x, hypotf64x, ilogbf64x, j0f64x, j1f64x, jnf64x, ldexpf64x,
            llrintf64x, llroundf64x, log10f64x, log1pf64x, log2f64x, logbf64x, logf64x,
            lrintf64x, lroundf64x, modff64x, nanf64x, nearbyintf64x, nextafterf64x,
            nextdownf64x, nextupf64x, powf64x, remainderf64x, remquof64x, rintf64x,
            roundevenf64x, roundf64x, scalblnf64x, scalbnf64x, sincosf64x, sinf64x, sinhf64x,
            sqrtf64x, tanf64x, tanhf64x, tgammaf64x, truncf64x, y0f64x, y1f64x, ynf64x,
        ],
    };
    version.is_none_or(|v| v == node).then_some(address as usize as u64)
}

pub(super) fn address(name: &str, version: Option<&str>) -> Option<u64> {
    #[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
    if let Some(address) = x87_address(name, version) {
        return Some(address);
    }

    // Dual-ABI C23 `fromfp*` family: legacy `@GLIBC_2.25`/`@GLIBC_2.27` returns
    // `intmax_t`/`uintmax_t` in GPRs, whereas default `@@GLIBC_2.43` (and
    // unversioned `dlsym`) returns the floating-point type in XMM/V0.
    let fromfp_dual: Option<(*const (), *const (), &'static str)> = match name {
        "fromfp" => Some((
            c23_fromfp::fromfp as *const (),
            legacy_math::fromfp as *const (),
            "GLIBC_2.25",
        )),
        "fromfpf" => Some((
            c23_fromfp::fromfpf as *const (),
            legacy_math::fromfpf as *const (),
            "GLIBC_2.25",
        )),
        "fromfpx" => Some((
            c23_fromfp::fromfpx as *const (),
            legacy_math::fromfpx as *const (),
            "GLIBC_2.25",
        )),
        "fromfpxf" => Some((
            c23_fromfp::fromfpxf as *const (),
            legacy_math::fromfpxf as *const (),
            "GLIBC_2.25",
        )),
        "ufromfp" => Some((
            c23_fromfp::ufromfp as *const (),
            legacy_math::ufromfp as *const (),
            "GLIBC_2.25",
        )),
        "ufromfpf" => Some((
            c23_fromfp::ufromfpf as *const (),
            legacy_math::ufromfpf as *const (),
            "GLIBC_2.25",
        )),
        "ufromfpx" => Some((
            c23_fromfp::ufromfpx as *const (),
            legacy_math::ufromfpx as *const (),
            "GLIBC_2.25",
        )),
        "ufromfpxf" => Some((
            c23_fromfp::ufromfpxf as *const (),
            legacy_math::ufromfpxf as *const (),
            "GLIBC_2.25",
        )),
        "fromfpf32" => Some((
            c23_fromfp::fromfpf32 as *const (),
            legacy_math::fromfpf32 as *const (),
            "GLIBC_2.27",
        )),
        "fromfpxf32" => Some((
            c23_fromfp::fromfpxf32 as *const (),
            legacy_math::fromfpxf32 as *const (),
            "GLIBC_2.27",
        )),
        "ufromfpf32" => Some((
            c23_fromfp::ufromfpf32 as *const (),
            legacy_math::ufromfpf32 as *const (),
            "GLIBC_2.27",
        )),
        "ufromfpxf32" => Some((
            c23_fromfp::ufromfpxf32 as *const (),
            legacy_math::ufromfpxf32 as *const (),
            "GLIBC_2.27",
        )),
        "fromfpf64" => Some((
            c23_fromfp::fromfpf64 as *const (),
            legacy_math::fromfpf64 as *const (),
            "GLIBC_2.27",
        )),
        "fromfpxf64" => Some((
            c23_fromfp::fromfpxf64 as *const (),
            legacy_math::fromfpxf64 as *const (),
            "GLIBC_2.27",
        )),
        "ufromfpf64" => Some((
            c23_fromfp::ufromfpf64 as *const (),
            legacy_math::ufromfpf64 as *const (),
            "GLIBC_2.27",
        )),
        "ufromfpxf64" => Some((
            c23_fromfp::ufromfpxf64 as *const (),
            legacy_math::ufromfpxf64 as *const (),
            "GLIBC_2.27",
        )),
        "fromfpf32x" => Some((
            c23_fromfp::fromfpf32x as *const (),
            legacy_math::fromfpf32x as *const (),
            "GLIBC_2.27",
        )),
        "fromfpxf32x" => Some((
            c23_fromfp::fromfpxf32x as *const (),
            legacy_math::fromfpxf32x as *const (),
            "GLIBC_2.27",
        )),
        "ufromfpf32x" => Some((
            c23_fromfp::ufromfpf32x as *const (),
            legacy_math::ufromfpf32x as *const (),
            "GLIBC_2.27",
        )),
        "ufromfpxf32x" => Some((
            c23_fromfp::ufromfpxf32x as *const (),
            legacy_math::ufromfpxf32x as *const (),
            "GLIBC_2.27",
        )),
        _ => None,
    };
    if let Some((c23_fn, legacy_fn, legacy_ver)) = fromfp_dual {
        return match version {
            None | Some("GLIBC_2.43") => Some(c23_fn as usize as u64),
            Some(v) if v == legacy_ver => Some(legacy_fn as usize as u64),
            _ => None,
        };
    }
    let baseline = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.17"
    } else {
        "GLIBC_2.2.5"
    };
    // These versions are verified against GNU libm 2.41 on both supported
    // targets. A newer host default is not automatically a supported contract.
    // Earlier compatibility versions of the re-versioned functions may have
    // different error handling; do not silently alias them to this ABI.
    let version_ok = match name {
        "exp" | "exp2" | "log" | "log2" | "pow" => version.is_none_or(|v| v == "GLIBC_2.29"),
        "expf" | "exp2f" | "logf" | "log2f" | "powf" => version.is_none_or(|v| v == "GLIBC_2.27"),
        "hypot" | "hypotf" => version.is_none_or(|v| v == "GLIBC_2.35"),
        "fmod" | "fmodf" => version.is_none_or(|v| v == "GLIBC_2.38"),
        "fegetmode" | "fesetmode" | "fesetexcept" | "fetestexceptflag" => {
            version.is_none_or(|v| v == "GLIBC_2.25")
        }
        "lgamma" => version.is_none_or(|v| v == "GLIBC_2.23" || v == baseline),
        "lgammaf" => {
            version.is_none_or(|v| v == "GLIBC_2.43" || v == "GLIBC_2.23" || v == baseline)
        }
        "lgammaf_r" | "j0f" | "j1f" | "jnf" | "y0f" | "y1f" | "ynf" | "sqrtf" | "atan2f"
        | "asinf" | "acosf" | "sinhf" | "coshf" | "acoshf" | "atanhf" | "log10f" | "remainder"
        | "remainderf" | "tgammaf" => version.is_none_or(|v| v == "GLIBC_2.43" || v == baseline),
        "exp10" => version.is_none_or(|v| v == "GLIBC_2.39" || v == baseline),
        "exp10f" => version.is_none_or(|v| v == "GLIBC_2.32" || v == baseline),
        "__issignaling" | "__issignalingf" => version.is_none_or(|v| v == "GLIBC_2.18"),
        "nextup" | "nextupf" | "nextdown" | "nextdownf" => {
            version.is_none_or(|v| v == "GLIBC_2.24")
        }
        "canonicalize" | "canonicalizef" | "fmaxmag" | "fmaxmagf" | "fminmag" | "fminmagf"
        | "getpayload" | "getpayloadf" | "llogb" | "llogbf" | "roundeven" | "roundevenf"
        | "setpayload" | "setpayloadf" | "setpayloadsig" | "setpayloadsigf" | "__iseqsig"
        | "__iseqsigf" => version.is_none_or(|v| v == "GLIBC_2.25"),
        "fadd" | "fsub" | "fdiv" => version.is_none_or(|v| v == "GLIBC_2.28"),
        // GLIBC_2.31 switched totalorder* to take pointers (C23/TS 18661-1).
        // Never alias GLIBC_2.25's incompatible by-value ABI to this signature.
        "totalorder" | "totalorderf" | "totalordermag" | "totalordermagf" => {
            version.is_none_or(|v| v == "GLIBC_2.31")
        }
        "fmaximum" | "fmaximumf" | "fmaximum_mag" | "fmaximum_magf" | "fmaximum_num"
        | "fmaximum_numf" | "fmaximum_mag_num" | "fmaximum_mag_numf" | "fminimum" | "fminimumf"
        | "fminimum_mag" | "fminimum_magf" | "fminimum_num" | "fminimum_numf"
        | "fminimum_mag_num" | "fminimum_mag_numf" | "ffma" | "fsqrt" => {
            version.is_none_or(|v| v == "GLIBC_2.35")
        }
        "exp2m1" | "exp2m1f" | "exp10m1" | "exp10m1f" | "log2p1" | "log2p1f" | "log10p1"
        | "log10p1f" | "logp1" | "logp1f" => version.is_none_or(|v| v == "GLIBC_2.40"),
        "acospi" | "acospif" | "asinpi" | "asinpif" | "atanpi" | "atanpif" | "atan2pi"
        | "atan2pif" | "cospi" | "cospif" | "sinpi" | "sinpif" | "tanpi" | "tanpif" => {
            version.is_none_or(|v| v == "GLIBC_2.41")
        }
        "compoundn" | "compoundnf" | "pown" | "pownf" | "powr" | "powrf" | "rootn" | "rootnf"
        | "rsqrt" | "rsqrtf" => version.is_none_or(|v| v == "GLIBC_2.42"),
        _ => version.is_none_or(|v| v == baseline),
    };
    if !version_ok {
        return None;
    }
    let function = match name {
        "sin" => math::sin as *const (),
        "sinf" => math::sinf as *const (),
        "cos" => math::cos as *const (),
        "cosf" => math::cosf as *const (),
        "tan" => math::tan as *const (),
        "tanf" => math::tanf as *const (),
        "asin" => math::asin as *const (),
        "asinf" => math::asinf as *const (),
        "acos" => math::acos as *const (),
        "acosf" => math::acosf as *const (),
        "atan" => math::atan as *const (),
        "atanf" => math::atanf as *const (),
        "atan2" => math::atan2 as *const (),
        "atan2f" => math::atan2f as *const (),
        "sinh" => math::sinh as *const (),
        "sinhf" => math::sinhf as *const (),
        "cosh" => math::cosh as *const (),
        "coshf" => math::coshf as *const (),
        "tanh" => math::tanh as *const (),
        "tanhf" => math::tanhf as *const (),
        "asinh" => math::asinh as *const (),
        "asinhf" => math::asinhf as *const (),
        "acosh" => math::acosh as *const (),
        "acoshf" => math::acoshf as *const (),
        "atanh" => math::atanh as *const (),
        "atanhf" => math::atanhf as *const (),
        "exp" => math::exp as *const (),
        "expf" => math::expf as *const (),
        "exp2" => math::exp2 as *const (),
        "exp2f" => math::exp2f as *const (),
        "expm1" => math::expm1 as *const (),
        "expm1f" => math::expm1f as *const (),
        "log" => math::log as *const (),
        "logf" => math::logf as *const (),
        "log2" => math::log2 as *const (),
        "log2f" => math::log2f as *const (),
        "log10" => math::log10 as *const (),
        "log10f" => math::log10f as *const (),
        "log1p" => math::log1p as *const (),
        "log1pf" => math::log1pf as *const (),
        "pow" => math::pow as *const (),
        "powf" => math::powf as *const (),
        "sqrt" => math::sqrt as *const (),
        "sqrtf" => math::sqrtf as *const (),
        "cbrt" => math::cbrt as *const (),
        "cbrtf" => math::cbrtf as *const (),
        "hypot" => math::hypot as *const (),
        "hypotf" => math::hypotf as *const (),
        "fabs" => math::fabs as *const (),
        "fabsf" => math::fabsf as *const (),
        "copysign" => math::copysign as *const (),
        "copysignf" => math::copysignf as *const (),
        "ceil" => math::ceil as *const (),
        "ceilf" => math::ceilf as *const (),
        "floor" => math::floor as *const (),
        "floorf" => math::floorf as *const (),
        "trunc" => math::trunc as *const (),
        "truncf" => math::truncf as *const (),
        "round" => math::round as *const (),
        "roundf" => math::roundf as *const (),
        "rint" => math::rint as *const (),
        "rintf" => math::rintf as *const (),
        "nearbyint" => math::nearbyint as *const (),
        "nearbyintf" => math::nearbyintf as *const (),
        "fmod" => math::fmod as *const (),
        "fmodf" => math::fmodf as *const (),
        "remainder" => math::remainder as *const (),
        "remainderf" => math::remainderf as *const (),
        "remquo" => math::remquo as *const (),
        "remquof" => math::remquof as *const (),
        "fma" => math::fma as *const (),
        "fmaf" => math::fmaf as *const (),
        "fdim" => math::fdim as *const (),
        "fdimf" => math::fdimf as *const (),
        "fmin" => math::fmin as *const (),
        "fminf" => math::fminf as *const (),
        "fmax" => math::fmax as *const (),
        "fmaxf" => math::fmaxf as *const (),
        "frexp" => math::frexp as *const (),
        "frexpf" => math::frexpf as *const (),
        "ldexp" => math::ldexp as *const (),
        "ldexpf" => math::ldexpf as *const (),
        "modf" => math::modf as *const (),
        "modff" => math::modff as *const (),
        "scalbn" => math::scalbn as *const (),
        "scalbnf" => math::scalbnf as *const (),
        "scalbln" => math::scalbln as *const (),
        "scalblnf" => math::scalblnf as *const (),
        "ilogb" => math::ilogb as *const (),
        "ilogbf" => math::ilogbf as *const (),
        "logb" => math::logb as *const (),
        "logbf" => math::logbf as *const (),
        "nextafter" => math::nextafter as *const (),
        "nextafterf" => math::nextafterf as *const (),
        "lround" => math::lround as *const (),
        "lroundf" => math::lroundf as *const (),
        "llround" => math::llround as *const (),
        "llroundf" => math::llroundf as *const (),
        "lrint" => math::lrint as *const (),
        "lrintf" => math::lrintf as *const (),
        "llrint" => math::llrint as *const (),
        "llrintf" => math::llrintf as *const (),
        "erf" => math::erf as *const (),
        "erff" => math::erff as *const (),
        "erfc" => math::erfc as *const (),
        "erfcf" => math::erfcf as *const (),
        "tgamma" => math::tgamma as *const (),
        "tgammaf" => math::tgammaf as *const (),
        "sincos" => math::sincos as *const (),
        "sincosf" => math::sincosf as *const (),
        "nan" => math::nan as *const (),
        "nanf" => math::nanf as *const (),
        "lgamma" => math::lgamma as *const (),
        "lgammaf" => math::lgammaf as *const (),
        "lgamma_r" => math::lgamma_r as *const (),
        "lgammaf_r" => math::lgammaf_r as *const (),
        "gamma" => math::gamma as *const (),
        "gammaf" => math::gammaf as *const (),
        "j0" => math::j0 as *const (),
        "j0f" => math::j0f as *const (),
        "j1" => math::j1 as *const (),
        "j1f" => math::j1f as *const (),
        "jn" => math::jn as *const (),
        "jnf" => math::jnf as *const (),
        "y0" => math::y0 as *const (),
        "y0f" => math::y0f as *const (),
        "y1" => math::y1 as *const (),
        "y1f" => math::y1f as *const (),
        "yn" => math::yn as *const (),
        "ynf" => math::ynf as *const (),
        "exp10" => math::exp10 as *const (),
        "exp10f" => math::exp10f as *const (),
        "drem" => math::drem as *const (),
        "dremf" => math::dremf as *const (),
        "scalb" => unistd::scalb as *const (),
        "scalbf" => unistd::scalbf as *const (),
        "significand" => math::significand as *const (),
        "significandf" => math::significandf as *const (),
        "finite" => math::finite as *const (),
        "finitef" => math::finitef as *const (),
        "isinf" => unistd::isinf as *const (),
        "isinff" => internal::isinff as *const (),
        "isnan" => unistd::isnan as *const (),
        "isnanf" => internal::isnanf as *const (),
        "__fpclassify" => math::__fpclassify as *const (),
        "__fpclassifyf" => math::__fpclassifyf as *const (),
        "__signbit" => math::__signbit as *const (),
        "__signbitf" => math::__signbitf as *const (),
        "__isinf" => math::__isinf as *const (),
        "__isinff" => math::__isinff as *const (),
        "__isnan" => math::__isnan as *const (),
        "__isnanf" => math::__isnanf as *const (),
        "__finite" => math::__finite as *const (),
        "__finitef" => math::__finitef as *const (),
        // C99 double/float complex math (`CDoubleComplex` / `CFloatComplex`
        // match SysV ABI register passing for `_Complex double`/`float`).
        "cabs" => math::cabs as *const (),
        "cabsf" => math::cabsf as *const (),
        "carg" => math::carg as *const (),
        "cargf" => math::cargf as *const (),
        "cexp" => math::cexp as *const (),
        "cexpf" => math::cexpf as *const (),
        "clog" => math::clog as *const (),
        "clogf" => math::clogf as *const (),
        "csin" => math::csin as *const (),
        "csinf" => math::csinf as *const (),
        "ccos" => math::ccos as *const (),
        "ccosf" => math::ccosf as *const (),
        "ctan" => math::ctan as *const (),
        "ctanf" => math::ctanf as *const (),
        "csinh" => math::csinh as *const (),
        "csinhf" => math::csinhf as *const (),
        "ccosh" => math::ccosh as *const (),
        "ccoshf" => math::ccoshf as *const (),
        "ctanh" => math::ctanh as *const (),
        "ctanhf" => math::ctanhf as *const (),
        "casin" => math::casin as *const (),
        "casinf" => math::casinf as *const (),
        "cacos" => math::cacos as *const (),
        "cacosf" => math::cacosf as *const (),
        "catan" => math::catan as *const (),
        "catanf" => math::catanf as *const (),
        "casinh" => math::casinh as *const (),
        "casinhf" => math::casinhf as *const (),
        "cacosh" => math::cacosh as *const (),
        "cacoshf" => math::cacoshf as *const (),
        "catanh" => math::catanh as *const (),
        "catanhf" => math::catanhf as *const (),
        "csqrt" => math::csqrt as *const (),
        "csqrtf" => math::csqrtf as *const (),
        "cpow" => math::cpow as *const (),
        "cpowf" => math::cpowf as *const (),
        "conj" => math::conj as *const (),
        "conjf" => math::conjf as *const (),
        "cproj" => math::cproj as *const (),
        "cprojf" => math::cprojf as *const (),
        "creal" => math::creal as *const (),
        "crealf" => math::crealf as *const (),
        "cimag" => math::cimag as *const (),
        "cimagf" => math::cimagf as *const (),
        "clog10" => math::clog10 as *const (),
        "clog10f" => math::clog10f as *const (),
        "__clog10" => math::__clog10 as *const (),
        "__clog10f" => math::__clog10f as *const (),
        // IEEE-754 / C23 double and float math entrypoints (GLIBC_2.18..=2.42).
        "__issignaling" => math::__issignaling as *const (),
        "__issignalingf" => math::__issignalingf as *const (),
        "nextup" => math::nextup as *const (),
        "nextupf" => math::nextupf as *const (),
        "nextdown" => math::nextdown as *const (),
        "nextdownf" => math::nextdownf as *const (),
        "canonicalize" => math::canonicalize as *const (),
        "canonicalizef" => math::canonicalizef as *const (),
        "fmaxmag" => math::fmaxmag as *const (),
        "fmaxmagf" => math::fmaxmagf as *const (),
        "fminmag" => math::fminmag as *const (),
        "fminmagf" => math::fminmagf as *const (),
        "getpayload" => math::getpayload as *const (),
        "getpayloadf" => math::getpayloadf as *const (),
        "llogb" => math::llogb as *const (),
        "llogbf" => math::llogbf as *const (),
        "roundeven" => math::roundeven as *const (),
        "roundevenf" => math::roundevenf as *const (),
        "setpayload" => math::setpayload as *const (),
        "setpayloadf" => math::setpayloadf as *const (),
        "setpayloadsig" => math::setpayloadsig as *const (),
        "setpayloadsigf" => math::setpayloadsigf as *const (),
        "__iseqsig" => math::__iseqsig as *const (),
        "__iseqsigf" => math::__iseqsigf as *const (),
        "fadd" => math::fadd as *const (),
        "fsub" => math::fsub as *const (),
        "fdiv" => math::fdiv as *const (),
        "ffma" => math::ffma as *const (),
        "fsqrt" => math::fsqrt as *const (),
        "totalorder" => math::totalorder as *const (),
        "totalorderf" => math::totalorderf as *const (),
        "totalordermag" => math::totalordermag as *const (),
        "totalordermagf" => math::totalordermagf as *const (),
        "fmaximum" => math::fmaximum as *const (),
        "fmaximumf" => math::fmaximumf as *const (),
        "fmaximum_mag" => math::fmaximum_mag as *const (),
        "fmaximum_magf" => math::fmaximum_magf as *const (),
        "fmaximum_num" => math::fmaximum_num as *const (),
        "fmaximum_numf" => math::fmaximum_numf as *const (),
        "fmaximum_mag_num" => math::fmaximum_mag_num as *const (),
        "fmaximum_mag_numf" => math::fmaximum_mag_numf as *const (),
        "fminimum" => math::fminimum as *const (),
        "fminimumf" => math::fminimumf as *const (),
        "fminimum_mag" => math::fminimum_mag as *const (),
        "fminimum_magf" => math::fminimum_magf as *const (),
        "fminimum_num" => math::fminimum_num as *const (),
        "fminimum_numf" => math::fminimum_numf as *const (),
        "fminimum_mag_num" => math::fminimum_mag_num as *const (),
        "fminimum_mag_numf" => math::fminimum_mag_numf as *const (),
        "exp2m1" => math::exp2m1 as *const (),
        "exp2m1f" => math::exp2m1f as *const (),
        "exp10m1" => math::exp10m1 as *const (),
        "exp10m1f" => math::exp10m1f as *const (),
        "log2p1" => math::log2p1 as *const (),
        "log2p1f" => math::log2p1f as *const (),
        "log10p1" => math::log10p1 as *const (),
        "log10p1f" => math::log10p1f as *const (),
        "logp1" => math::logp1 as *const (),
        "logp1f" => math::logp1f as *const (),
        "acospi" => math::acospi as *const (),
        "acospif" => math::acospif as *const (),
        "asinpi" => math::asinpi as *const (),
        "asinpif" => math::asinpif as *const (),
        "atanpi" => math::atanpi as *const (),
        "atanpif" => math::atanpif as *const (),
        "atan2pi" => math::atan2pi as *const (),
        "atan2pif" => math::atan2pif as *const (),
        "cospi" => math::cospi as *const (),
        "cospif" => math::cospif as *const (),
        "sinpi" => math::sinpi as *const (),
        "sinpif" => math::sinpif as *const (),
        "tanpi" => math::tanpi as *const (),
        "tanpif" => math::tanpif as *const (),
        "compoundn" => math::compoundn as *const (),
        "compoundnf" => math::compoundnf as *const (),
        "pown" => math::pown as *const (),
        "pownf" => math::pownf as *const (),
        "powr" => math::powr as *const (),
        "powrf" => math::powrf as *const (),
        "rootn" => math::rootn as *const (),
        "rootnf" => math::rootnf as *const (),
        "rsqrt" => math::rsqrt as *const (),
        "rsqrtf" => math::rsqrtf as *const (),
        "fegetround" => environment::fegetround as *const (),
        "fesetround" => environment::fesetround as *const (),
        "feclearexcept" => environment::feclearexcept as *const (),
        "fetestexcept" => environment::fetestexcept as *const (),
        "feraiseexcept" => environment::feraiseexcept as *const (),
        "fegetexceptflag" => environment::fegetexceptflag as *const (),
        "fesetexceptflag" => environment::fesetexceptflag as *const (),
        "fesetexcept" => environment::fesetexcept as *const (),
        "fetestexceptflag" => environment::fetestexceptflag as *const (),
        "fegetexcept" => environment::fegetexcept as *const (),
        "feenableexcept" => environment::feenableexcept as *const (),
        "fedisableexcept" => environment::fedisableexcept as *const (),
        "fegetmode" => environment::fegetmode as *const (),
        "fesetmode" => environment::fesetmode as *const (),
        "fegetenv" => environment::fegetenv as *const (),
        "fesetenv" => environment::fesetenv as *const (),
        "feholdexcept" => environment::feholdexcept as *const (),
        "feupdateenv" => environment::feupdateenv as *const (),
        #[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
        "nexttoward" => legacy_math::long_double_entry::nexttoward as *const (),
        #[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
        "nexttowardf" => legacy_math::long_double_entry::nexttowardf as *const (),
        #[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
        "nexttowardl" => legacy_math::long_double_entry::nexttowardl as *const (),
        _ => return None,
    };
    Some(function as usize as u64)
}
