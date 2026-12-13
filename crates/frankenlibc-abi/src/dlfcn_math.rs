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
    family!(
        f128,
        u128,
        Binary128,
        fromfpf128,
        fromfpxf128,
        ufromfpf128,
        ufromfpxf128
    );
}

// The scalar Rust wrappers use binary64 arguments. Only these release shims
// read the x87 stack slots and return long double or complex long double in ST.
#[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
fn x87_address(name: &str, version: Option<&str>) -> Option<Option<u64>> {
    use legacy_math::x87_math_entry as x87;

    // Special version contracts on x86-64: `pow10l` is compat-only (`@GLIBC_2.2.5`,
    // no default `@@`); `lgammal` carries both `@@GLIBC_2.23` and `@GLIBC_2.2.5`.
    if name == "pow10l" {
        return Some(
            (version == Some("GLIBC_2.2.5")).then_some(x87::pow10l as *const () as usize as u64),
        );
    }
    if name == "lgammal" {
        return Some(
            version
                .is_none_or(|v| v == "GLIBC_2.23" || v == "GLIBC_2.2.5")
                .then_some(x87::lgammal as *const () as usize as u64),
        );
    }

    macro_rules! entries {
        ($($node:literal => [$($symbol:ident),+ $(,)?]),+ $(,)?) => {
            match name {
                $($(stringify!($symbol) => ($node, x87::$symbol as *const ()),)+)+
                _ => return None,
            }
        };
    }
    // Default version nodes from the x86-64 GNU libm/libc symbol tables.
    // `totalorder*` are strictly pinned to GLIBC_2.31 (pointer ABI; never alias
    // the incompatible by-value GLIBC_2.25/GLIBC_2.27 ABI).
    let (node, address) = entries! {
        "GLIBC_2.2.5" => [
            __finitel, __fpclassifyl, __isinfl, __isnanl, __signbitl, acoshl, acosl, asinhl,
            asinl, atan2l, atanhl, atanl, cabsl, cacoshl, cacosl, cargl, casinhl, casinl, catanhl,
            catanl, cbrtl, ccoshl, ccosl, ceill, cexpl, cimagl, clog10l, clogl, conjl, copysignl,
            coshl, cosl, cpowl, cprojl, creall, csinhl, csinl, csqrtl, ctanhl, ctanl, dreml, erfcl,
            erfl, exp10l, exp2l, expl, expm1l, fabsl, fdiml, finitel, floorl, fmal, fmaxl, fminl,
            fmodl, frexpl, gammal, hypotl, ilogbl, isinfl, isnanl, j0l, j1l, jnl, ldexpl,
            lgammal_r, llrintl, llroundl, log10l, log1pl, log2l, logbl, logl, lrintl, lroundl,
            modfl, nanl, nearbyintl, nextafterl, powl, remainderl, remquol, rintl, roundl, scalbl,
            scalblnl, scalbnl, significandl, sincosl, sinhl, sinl, sqrtl, tanhl, tanl, tgammal,
            truncl, y0l, y1l, ynl,
        ],
        "GLIBC_2.18" => [
            __issignalingl,
        ],
        "GLIBC_2.24" => [
            nextdownl, nextupl,
        ],
        "GLIBC_2.25" => [
            __iscanonicall, __iseqsigl, canonicalizel, fmaxmagl, fminmagl, getpayloadl, llogbl,
            roundevenl, setpayloadl, setpayloadsigl,
        ],
        "GLIBC_2.27" => [
            acosf64x, acoshf64x, asinf64x, asinhf64x, atan2f64x, atanf64x, atanhf64x, cabsf64x,
            cacosf64x, cacoshf64x, canonicalizef64x, cargf64x, casinf64x, casinhf64x, catanf64x,
            catanhf64x, cbrtf64x, ccosf64x, ccoshf64x, ceilf64x, cexpf64x, cimagf64x, clog10f64x,
            clogf64x, conjf64x, copysignf64x, cosf64x, coshf64x, cpowf64x, cprojf64x, crealf64x,
            csinf64x, csinhf64x, csqrtf64x, ctanf64x, ctanhf64x, erfcf64x, erff64x, exp10f64x,
            exp2f64x, expf64x, expm1f64x, fabsf64x, fdimf64x, floorf64x, fmaf64x, fmaxf64x,
            fmaxmagf64x, fminf64x, fminmagf64x, fmodf64x, frexpf64x, getpayloadf64x, hypotf64x,
            ilogbf64x, j0f64x, j1f64x, jnf64x, ldexpf64x, lgammaf64x, lgammaf64x_r, llogbf64x,
            llrintf64x, llroundf64x, log10f64x, log1pf64x, log2f64x, logbf64x, logf64x, lrintf64x,
            lroundf64x, modff64x, nanf64x, nearbyintf64x, nextafterf64x, nextdownf64x, nextupf64x,
            powf64x, remainderf64x, remquof64x, rintf64x, roundevenf64x, roundf64x, scalblnf64x,
            scalbnf64x, setpayloadf64x, setpayloadsigf64x, sincosf64x, sinf64x, sinhf64x,
            sqrtf64x, tanf64x, tanhf64x, tgammaf64x, truncf64x, y0f64x, y1f64x, ynf64x,
        ],
        "GLIBC_2.28" => [
            daddl, ddivl, dmull, dsubl, f32addf64x, f32divf64x, f32mulf64x, f32subf64x,
            f32xaddf64x, f32xdivf64x, f32xmulf64x, f32xsubf64x, f64addf64x, f64divf64x,
            f64mulf64x, f64subf64x, f64xaddf128, f64xdivf128, f64xmulf128, f64xsubf128, faddl,
            fdivl, fmull, fsubl,
        ],
        "GLIBC_2.31" => [
            totalorderf64x, totalorderl, totalordermagf64x, totalordermagl,
        ],
        "GLIBC_2.35" => [
            dfmal, dsqrtl, f32fmaf64x, f32sqrtf64x, f32xfmaf64x, f32xsqrtf64x, f64fmaf64x,
            f64sqrtf64x, f64xfmaf128, f64xsqrtf128, ffmal, fmaximum_mag_numf64x, fmaximum_mag_numl,
            fmaximum_magf64x, fmaximum_magl, fmaximum_numf64x, fmaximum_numl, fmaximumf64x,
            fmaximuml, fminimum_mag_numf64x, fminimum_mag_numl, fminimum_magf64x, fminimum_magl,
            fminimum_numf64x, fminimum_numl, fminimumf64x, fminimuml, fsqrtl,
        ],
        "GLIBC_2.40" => [
            exp10m1f64x, exp10m1l, exp2m1f64x, exp2m1l, log10p1f64x, log10p1l, log2p1f64x,
            log2p1l, logp1f64x, logp1l,
        ],
        "GLIBC_2.41" => [
            acospif64x, acospil, asinpif64x, asinpil, atan2pif64x, atan2pil, atanpif64x, atanpil,
            cospif64x, cospil, sinpif64x, sinpil, tanpif64x, tanpil,
        ],
        "GLIBC_2.42" => [
            compoundnf64x, compoundnl, pownf64x, pownl, powrf64x, powrl, rootnf64x, rootnl,
            rsqrtf64x, rsqrtl,
        ],
    };
    Some(
        version
            .is_none_or(|v| v == node)
            .then_some(address as usize as u64),
    )
}

/// IEEE binary128 (`_Float128`) scalar, complex, and classification entrypoints.
///
/// Rust's `f128` and `CFloat128Complex` match the SysV x86-64 and AArch64 ABI
/// directly in XMM/V registers across both debug and release builds.
fn f128_address(name: &str, version: Option<&str>) -> Option<Option<u64>> {
    let f128_base = if cfg!(target_arch = "aarch64") {
        "GLIBC_2.27"
    } else {
        "GLIBC_2.26"
    };
    // These internal `*f128` classifiers exist only on x86-64 (AArch64 uses `*l`).
    #[cfg(not(target_arch = "aarch64"))]
    {
        // `__isnanf128` carries both `@@GLIBC_2.34` and `@GLIBC_2.26` in libc.
        if name == "__isnanf128" {
            return Some(
                version
                    .is_none_or(|v| v == "GLIBC_2.34" || v == "GLIBC_2.26")
                    .then_some(internal::__isnanf128 as *const () as usize as u64),
            );
        }
        if let Some(addr) = match name {
            "__fpclassifyf128" => Some(internal::__fpclassifyf128 as *const ()),
            "__isinff128" => Some(internal::__isinff128 as *const ()),
            "__signbitf128" => Some(internal::__signbitf128 as *const ()),
            "__finitef128" => Some(legacy_math::__finitef128 as *const ()),
            "__iseqsigf128" => Some(legacy_math::__iseqsigf128 as *const ()),
            "__issignalingf128" => Some(legacy_math::__issignalingf128 as *const ()),
            _ => None,
        } {
            return Some(
                version
                    .is_none_or(|v| v == "GLIBC_2.26")
                    .then_some(addr as usize as u64),
            );
        }
    }

    macro_rules! entries {
        ($($node:expr => [$($symbol:ident),+ $(,)?]),+ $(,)?) => {
            match name {
                $($(stringify!($symbol) => ($node, legacy_math::$symbol as *const ()),)+)+
                _ => return None,
            }
        };
    }
    let (node, address) = entries! {
        f128_base => [
            acosf128, acoshf128, asinf128, asinhf128, atan2f128, atanf128, atanhf128, cabsf128,
            cacosf128, cacoshf128, canonicalizef128, cargf128, casinf128, casinhf128, catanf128,
            catanhf128, cbrtf128, ccosf128, ccoshf128, ceilf128, cexpf128, cimagf128, clog10f128,
            clogf128, conjf128, copysignf128, cosf128, coshf128, cpowf128, cprojf128, crealf128,
            csinf128, csinhf128, csqrtf128, ctanf128, ctanhf128, erfcf128, erff128, exp10f128,
            exp2f128, expf128, expm1f128, fabsf128, fdimf128, floorf128, fmaf128, fmaxf128,
            fmaxmagf128, fminf128, fminmagf128, fmodf128, frexpf128, getpayloadf128, hypotf128,
            ilogbf128, j0f128, j1f128, jnf128, ldexpf128, lgammaf128, lgammaf128_r, llogbf128,
            llrintf128, llroundf128, log10f128, log1pf128, log2f128, logbf128, logf128, lrintf128,
            lroundf128, modff128, nanf128, nearbyintf128, nextafterf128, nextdownf128, nextupf128,
            powf128, remainderf128, remquof128, rintf128, roundevenf128, roundf128, scalblnf128,
            scalbnf128, setpayloadf128, setpayloadsigf128, sincosf128, sinf128, sinhf128, sqrtf128,
            tanf128, tanhf128, tgammaf128, truncf128, y0f128, y1f128, ynf128,
        ],
        "GLIBC_2.28" => [
            f32addf128, f32divf128, f32mulf128, f32subf128, f32xaddf128, f32xdivf128, f32xmulf128,
            f32xsubf128, f64addf128, f64divf128, f64mulf128, f64subf128,
        ],
        "GLIBC_2.31" => [
            totalorderf128, totalordermagf128,
        ],
        "GLIBC_2.35" => [
            f32fmaf128, f32sqrtf128, f32xfmaf128, f32xsqrtf128, f64fmaf128, f64sqrtf128,
            fmaximum_mag_numf128, fmaximum_magf128, fmaximum_numf128, fmaximumf128,
            fminimum_mag_numf128, fminimum_magf128, fminimum_numf128, fminimumf128,
        ],
        "GLIBC_2.40" => [
            exp10m1f128, exp2m1f128, log10p1f128, log2p1f128, logp1f128,
        ],
        "GLIBC_2.41" => [
            acospif128, asinpif128, atan2pif128, atanpif128, cospif128, sinpif128, tanpif128,
        ],
        "GLIBC_2.42" => [
            compoundnf128, pownf128, powrf128, rootnf128, rsqrtf128,
        ],
    };
    Some(
        version
            .is_none_or(|v| v == node)
            .then_some(address as usize as u64),
    )
}

/// Baseline SSE2 (`_ZGVbN*`) vector math wrappers matching glibc `libmvec.so.1`'s
/// x86-64 System V Vector ABI. Each wrapper uses exclusively baseline SSE2 load/store
/// instructions (zero AVX/AVX2/FMA) and delegates per-lane to `crate::math_abi`,
/// matching `libmvec.so.1`'s own SSE2 fallback behavior while staying internal to
/// the native loader (`dlfcn_math`) with zero extra exported C symbols.
#[cfg(target_arch = "x86_64")]
#[allow(improper_ctypes_definitions)]
mod libmvec_sse2 {
    use core::arch::x86_64::{
        __m128, __m128d, __m128i, _mm_loadu_pd, _mm_loadu_ps, _mm_storeu_pd, _mm_storeu_ps,
        _mm_storeu_si128,
    };

    use crate::math_abi as math;

    macro_rules! f64x2_unary {
        ($($fn_name:ident => $scalar:ident),* $(,)?) => {
            $(
                unsafe extern "C" fn $fn_name(x: __m128d) -> __m128d {
                    let mut lanes = [0.0f64; 2];
                    // SAFETY: SSE2 is baseline on x86_64; `lanes` is 16 bytes.
                    unsafe {
                        _mm_storeu_pd(lanes.as_mut_ptr(), x);
                        lanes[0] = math::$scalar(lanes[0]);
                        lanes[1] = math::$scalar(lanes[1]);
                        _mm_loadu_pd(lanes.as_ptr())
                    }
                }
            )*
        };
    }

    macro_rules! f32x4_unary {
        ($($fn_name:ident => $scalar:ident),* $(,)?) => {
            $(
                unsafe extern "C" fn $fn_name(x: __m128) -> __m128 {
                    let mut lanes = [0.0f32; 4];
                    // SAFETY: SSE2 is baseline on x86_64; `lanes` is 16 bytes.
                    unsafe {
                        _mm_storeu_ps(lanes.as_mut_ptr(), x);
                        lanes[0] = math::$scalar(lanes[0]);
                        lanes[1] = math::$scalar(lanes[1]);
                        lanes[2] = math::$scalar(lanes[2]);
                        lanes[3] = math::$scalar(lanes[3]);
                        _mm_loadu_ps(lanes.as_ptr())
                    }
                }
            )*
        };
    }

    macro_rules! f64x2_binary {
        ($($fn_name:ident => $scalar:ident),* $(,)?) => {
            $(
                unsafe extern "C" fn $fn_name(x: __m128d, y: __m128d) -> __m128d {
                    let mut lx = [0.0f64; 2];
                    let mut ly = [0.0f64; 2];
                    // SAFETY: SSE2 is baseline on x86_64; arrays are 16 bytes each.
                    unsafe {
                        _mm_storeu_pd(lx.as_mut_ptr(), x);
                        _mm_storeu_pd(ly.as_mut_ptr(), y);
                        lx[0] = math::$scalar(lx[0], ly[0]);
                        lx[1] = math::$scalar(lx[1], ly[1]);
                        _mm_loadu_pd(lx.as_ptr())
                    }
                }
            )*
        };
    }

    macro_rules! f32x4_binary {
        ($($fn_name:ident => $scalar:ident),* $(,)?) => {
            $(
                unsafe extern "C" fn $fn_name(x: __m128, y: __m128) -> __m128 {
                    let mut lx = [0.0f32; 4];
                    let mut ly = [0.0f32; 4];
                    // SAFETY: SSE2 is baseline on x86_64; arrays are 16 bytes each.
                    unsafe {
                        _mm_storeu_ps(lx.as_mut_ptr(), x);
                        _mm_storeu_ps(ly.as_mut_ptr(), y);
                        lx[0] = math::$scalar(lx[0], ly[0]);
                        lx[1] = math::$scalar(lx[1], ly[1]);
                        lx[2] = math::$scalar(lx[2], ly[2]);
                        lx[3] = math::$scalar(lx[3], ly[3]);
                        _mm_loadu_ps(lx.as_ptr())
                    }
                }
            )*
        };
    }

    f64x2_unary!(
        v2_acos => acos,
        v2_acosh => acosh,
        v2_asin => asin,
        v2_asinh => asinh,
        v2_atan => atan,
        v2_atanh => atanh,
        v2_cbrt => cbrt,
        v2_cos => cos,
        v2_cosh => cosh,
        v2_erf => erf,
        v2_erfc => erfc,
        v2_exp => exp,
        v2_exp10 => exp10,
        v2_exp2 => exp2,
        v2_expm1 => expm1,
        v2_log => log,
        v2_log10 => log10,
        v2_log1p => log1p,
        v2_log2 => log2,
        v2_sin => sin,
        v2_sinh => sinh,
        v2_tan => tan,
        v2_tanh => tanh,
    );

    f32x4_unary!(
        v4_acosf => acosf,
        v4_acoshf => acoshf,
        v4_asinf => asinf,
        v4_asinhf => asinhf,
        v4_atanf => atanf,
        v4_atanhf => atanhf,
        v4_cbrtf => cbrtf,
        v4_cosf => cosf,
        v4_coshf => coshf,
        v4_erff => erff,
        v4_erfcf => erfcf,
        v4_expf => expf,
        v4_exp10f => exp10f,
        v4_exp2f => exp2f,
        v4_expm1f => expm1f,
        v4_logf => logf,
        v4_log10f => log10f,
        v4_log1pf => log1pf,
        v4_log2f => log2f,
        v4_sinf => sinf,
        v4_sinhf => sinhf,
        v4_tanf => tanf,
        v4_tanhf => tanhf,
    );

    f64x2_binary!(
        v2_atan2 => atan2,
        v2_hypot => hypot,
        v2_pow => pow,
    );

    f32x4_binary!(
        v4_atan2f => atan2f,
        v4_hypotf => hypotf,
        v4_powf => powf,
    );

    unsafe extern "C" fn v2_sincos(x: __m128d, sinp: __m128i, cosp: __m128i) {
        let mut lx = [0.0f64; 2];
        let mut sp = [0usize; 2];
        let mut cp = [0usize; 2];
        // SAFETY: SSE2 is baseline on x86_64; caller supplies valid output pointers
        // in `xmm1`/`xmm2` per the x86-64 Vector Function ABI (`_ZGVbN2vvv_sincos`).
        unsafe {
            _mm_storeu_pd(lx.as_mut_ptr(), x);
            _mm_storeu_si128(sp.as_mut_ptr().cast::<__m128i>(), sinp);
            _mm_storeu_si128(cp.as_mut_ptr().cast::<__m128i>(), cosp);
            math::sincos(lx[0], sp[0] as *mut f64, cp[0] as *mut f64);
            math::sincos(lx[1], sp[1] as *mut f64, cp[1] as *mut f64);
        }
    }

    unsafe extern "C" fn v4_sincosf(
        x: __m128,
        sinp_lo: __m128i,
        sinp_hi: __m128i,
        cosp_lo: __m128i,
        cosp_hi: __m128i,
    ) {
        let mut lx = [0.0f32; 4];
        let mut sp = [0usize; 4];
        let mut cp = [0usize; 4];
        // SAFETY: SSE2 is baseline on x86_64; caller supplies valid output pointers
        // in `xmm1..=xmm4` per the x86-64 Vector Function ABI (`_ZGVbN4vvv_sincosf`).
        unsafe {
            _mm_storeu_ps(lx.as_mut_ptr(), x);
            _mm_storeu_si128(sp.as_mut_ptr().cast::<__m128i>(), sinp_lo);
            _mm_storeu_si128(sp.as_mut_ptr().add(2).cast::<__m128i>(), sinp_hi);
            _mm_storeu_si128(cp.as_mut_ptr().cast::<__m128i>(), cosp_lo);
            _mm_storeu_si128(cp.as_mut_ptr().add(2).cast::<__m128i>(), cosp_hi);
            for i in 0..4 {
                math::sincosf(lx[i], sp[i] as *mut f32, cp[i] as *mut f32);
            }
        }
    }

    pub(super) fn address(name: &str, version: Option<&str>) -> Option<Option<u64>> {
        if !name.starts_with("_ZGVbN") {
            return None;
        }
        let (node, func): (&str, *const ()) = match name {
            "_ZGVbN2v_cos" => ("GLIBC_2.22", v2_cos as *const ()),
            "_ZGVbN2v_exp" => ("GLIBC_2.22", v2_exp as *const ()),
            "_ZGVbN2v_log" => ("GLIBC_2.22", v2_log as *const ()),
            "_ZGVbN2v_sin" => ("GLIBC_2.22", v2_sin as *const ()),
            "_ZGVbN2vv_pow" => ("GLIBC_2.22", v2_pow as *const ()),
            "_ZGVbN2vvv_sincos" => ("GLIBC_2.22", v2_sincos as *const ()),
            "_ZGVbN4v_cosf" => ("GLIBC_2.22", v4_cosf as *const ()),
            "_ZGVbN4v_expf" => ("GLIBC_2.22", v4_expf as *const ()),
            "_ZGVbN4v_logf" => ("GLIBC_2.22", v4_logf as *const ()),
            "_ZGVbN4v_sinf" => ("GLIBC_2.22", v4_sinf as *const ()),
            "_ZGVbN4vv_powf" => ("GLIBC_2.22", v4_powf as *const ()),
            "_ZGVbN4vvv_sincosf" => ("GLIBC_2.22", v4_sincosf as *const ()),
            "_ZGVbN2v_acos" => ("GLIBC_2.35", v2_acos as *const ()),
            "_ZGVbN2v_acosh" => ("GLIBC_2.35", v2_acosh as *const ()),
            "_ZGVbN2v_asin" => ("GLIBC_2.35", v2_asin as *const ()),
            "_ZGVbN2v_asinh" => ("GLIBC_2.35", v2_asinh as *const ()),
            "_ZGVbN2v_atan" => ("GLIBC_2.35", v2_atan as *const ()),
            "_ZGVbN2v_atanh" => ("GLIBC_2.35", v2_atanh as *const ()),
            "_ZGVbN2v_cbrt" => ("GLIBC_2.35", v2_cbrt as *const ()),
            "_ZGVbN2v_cosh" => ("GLIBC_2.35", v2_cosh as *const ()),
            "_ZGVbN2v_erf" => ("GLIBC_2.35", v2_erf as *const ()),
            "_ZGVbN2v_erfc" => ("GLIBC_2.35", v2_erfc as *const ()),
            "_ZGVbN2v_exp10" => ("GLIBC_2.35", v2_exp10 as *const ()),
            "_ZGVbN2v_exp2" => ("GLIBC_2.35", v2_exp2 as *const ()),
            "_ZGVbN2v_expm1" => ("GLIBC_2.35", v2_expm1 as *const ()),
            "_ZGVbN2v_log10" => ("GLIBC_2.35", v2_log10 as *const ()),
            "_ZGVbN2v_log1p" => ("GLIBC_2.35", v2_log1p as *const ()),
            "_ZGVbN2v_log2" => ("GLIBC_2.35", v2_log2 as *const ()),
            "_ZGVbN2v_sinh" => ("GLIBC_2.35", v2_sinh as *const ()),
            "_ZGVbN2v_tan" => ("GLIBC_2.35", v2_tan as *const ()),
            "_ZGVbN2v_tanh" => ("GLIBC_2.35", v2_tanh as *const ()),
            "_ZGVbN2vv_atan2" => ("GLIBC_2.35", v2_atan2 as *const ()),
            "_ZGVbN2vv_hypot" => ("GLIBC_2.35", v2_hypot as *const ()),
            "_ZGVbN4v_acosf" => ("GLIBC_2.35", v4_acosf as *const ()),
            "_ZGVbN4v_acoshf" => ("GLIBC_2.35", v4_acoshf as *const ()),
            "_ZGVbN4v_asinf" => ("GLIBC_2.35", v4_asinf as *const ()),
            "_ZGVbN4v_asinhf" => ("GLIBC_2.35", v4_asinhf as *const ()),
            "_ZGVbN4v_atanf" => ("GLIBC_2.35", v4_atanf as *const ()),
            "_ZGVbN4v_atanhf" => ("GLIBC_2.35", v4_atanhf as *const ()),
            "_ZGVbN4v_cbrtf" => ("GLIBC_2.35", v4_cbrtf as *const ()),
            "_ZGVbN4v_coshf" => ("GLIBC_2.35", v4_coshf as *const ()),
            "_ZGVbN4v_erff" => ("GLIBC_2.35", v4_erff as *const ()),
            "_ZGVbN4v_erfcf" => ("GLIBC_2.35", v4_erfcf as *const ()),
            "_ZGVbN4v_exp10f" => ("GLIBC_2.35", v4_exp10f as *const ()),
            "_ZGVbN4v_exp2f" => ("GLIBC_2.35", v4_exp2f as *const ()),
            "_ZGVbN4v_expm1f" => ("GLIBC_2.35", v4_expm1f as *const ()),
            "_ZGVbN4v_log10f" => ("GLIBC_2.35", v4_log10f as *const ()),
            "_ZGVbN4v_log1pf" => ("GLIBC_2.35", v4_log1pf as *const ()),
            "_ZGVbN4v_log2f" => ("GLIBC_2.35", v4_log2f as *const ()),
            "_ZGVbN4v_sinhf" => ("GLIBC_2.35", v4_sinhf as *const ()),
            "_ZGVbN4v_tanf" => ("GLIBC_2.35", v4_tanf as *const ()),
            "_ZGVbN4v_tanhf" => ("GLIBC_2.35", v4_tanhf as *const ()),
            "_ZGVbN4vv_atan2f" => ("GLIBC_2.35", v4_atan2f as *const ()),
            "_ZGVbN4vv_hypotf" => ("GLIBC_2.35", v4_hypotf as *const ()),
            _ => return None,
        };
        Some(
            version
                .is_none_or(|v| v == node)
                .then_some(func as usize as u64),
        )
    }
}

/// Runtime-CPU-dispatched AVX (`_ZGVcN*`) and AVX2 (`_ZGVdN*`) 256-bit YMM vector
/// math wrappers matching glibc `libmvec.so.1`'s x86-64 System V Vector ABI.
/// Only returned after `is_x86_feature_detected!("avx")` / `is_x86_feature_detected!("avx2")`
/// succeeds so baseline x86-64 CPUs never execute VEX instructions.
#[cfg(target_arch = "x86_64")]
#[allow(improper_ctypes_definitions)]
mod libmvec_avx {
    use core::arch::x86_64::{
        __m256, __m256d, __m256i, _mm256_loadu_pd, _mm256_loadu_ps, _mm256_storeu_pd,
        _mm256_storeu_ps, _mm256_storeu_si256,
    };

    use crate::math_abi as math;

    macro_rules! f64x4_unary {
        ($($fn_name:ident => $scalar:ident),* $(,)?) => {
            $(
                #[target_feature(enable = "avx")]
                unsafe extern "C" fn $fn_name(x: __m256d) -> __m256d {
                    let mut lanes = [0.0f64; 4];
                    // SAFETY: caller only resolves this symbol after verifying AVX support;
                    // `lanes` is 32 bytes.
                    unsafe {
                        _mm256_storeu_pd(lanes.as_mut_ptr(), x);
                        lanes[0] = math::$scalar(lanes[0]);
                        lanes[1] = math::$scalar(lanes[1]);
                        lanes[2] = math::$scalar(lanes[2]);
                        lanes[3] = math::$scalar(lanes[3]);
                        _mm256_loadu_pd(lanes.as_ptr())
                    }
                }
            )*
        };
    }

    macro_rules! f32x8_unary {
        ($($fn_name:ident => $scalar:ident),* $(,)?) => {
            $(
                #[target_feature(enable = "avx")]
                unsafe extern "C" fn $fn_name(x: __m256) -> __m256 {
                    let mut lanes = [0.0f32; 8];
                    // SAFETY: caller only resolves this symbol after verifying AVX support;
                    // `lanes` is 32 bytes.
                    unsafe {
                        _mm256_storeu_ps(lanes.as_mut_ptr(), x);
                        for slot in &mut lanes {
                            *slot = math::$scalar(*slot);
                        }
                        _mm256_loadu_ps(lanes.as_ptr())
                    }
                }
            )*
        };
    }

    macro_rules! f64x4_binary {
        ($($fn_name:ident => $scalar:ident),* $(,)?) => {
            $(
                #[target_feature(enable = "avx")]
                unsafe extern "C" fn $fn_name(x: __m256d, y: __m256d) -> __m256d {
                    let mut lx = [0.0f64; 4];
                    let mut ly = [0.0f64; 4];
                    // SAFETY: caller only resolves this symbol after verifying AVX support;
                    // arrays are 32 bytes each.
                    unsafe {
                        _mm256_storeu_pd(lx.as_mut_ptr(), x);
                        _mm256_storeu_pd(ly.as_mut_ptr(), y);
                        for i in 0..4 {
                            lx[i] = math::$scalar(lx[i], ly[i]);
                        }
                        _mm256_loadu_pd(lx.as_ptr())
                    }
                }
            )*
        };
    }

    macro_rules! f32x8_binary {
        ($($fn_name:ident => $scalar:ident),* $(,)?) => {
            $(
                #[target_feature(enable = "avx")]
                unsafe extern "C" fn $fn_name(x: __m256, y: __m256) -> __m256 {
                    let mut lx = [0.0f32; 8];
                    let mut ly = [0.0f32; 8];
                    // SAFETY: caller only resolves this symbol after verifying AVX support;
                    // arrays are 32 bytes each.
                    unsafe {
                        _mm256_storeu_ps(lx.as_mut_ptr(), x);
                        _mm256_storeu_ps(ly.as_mut_ptr(), y);
                        for i in 0..8 {
                            lx[i] = math::$scalar(lx[i], ly[i]);
                        }
                        _mm256_loadu_ps(lx.as_ptr())
                    }
                }
            )*
        };
    }

    f64x4_unary!(
        v4_acos => acos,
        v4_acosh => acosh,
        v4_asin => asin,
        v4_asinh => asinh,
        v4_atan => atan,
        v4_atanh => atanh,
        v4_cbrt => cbrt,
        v4_cos => cos,
        v4_cosh => cosh,
        v4_erf => erf,
        v4_erfc => erfc,
        v4_exp => exp,
        v4_exp10 => exp10,
        v4_exp2 => exp2,
        v4_expm1 => expm1,
        v4_log => log,
        v4_log10 => log10,
        v4_log1p => log1p,
        v4_log2 => log2,
        v4_sin => sin,
        v4_sinh => sinh,
        v4_tan => tan,
        v4_tanh => tanh,
    );

    f32x8_unary!(
        v8_acosf => acosf,
        v8_acoshf => acoshf,
        v8_asinf => asinf,
        v8_asinhf => asinhf,
        v8_atanf => atanf,
        v8_atanhf => atanhf,
        v8_cbrtf => cbrtf,
        v8_cosf => cosf,
        v8_coshf => coshf,
        v8_erff => erff,
        v8_erfcf => erfcf,
        v8_expf => expf,
        v8_exp10f => exp10f,
        v8_exp2f => exp2f,
        v8_expm1f => expm1f,
        v8_logf => logf,
        v8_log10f => log10f,
        v8_log1pf => log1pf,
        v8_log2f => log2f,
        v8_sinf => sinf,
        v8_sinhf => sinhf,
        v8_tanf => tanf,
        v8_tanhf => tanhf,
    );

    f64x4_binary!(
        v4_atan2 => atan2,
        v4_hypot => hypot,
        v4_pow => pow,
    );

    f32x8_binary!(
        v8_atan2f => atan2f,
        v8_hypotf => hypotf,
        v8_powf => powf,
    );

    #[target_feature(enable = "avx")]
    unsafe extern "C" fn v4_sincos(x: __m256d, sinp: __m256i, cosp: __m256i) {
        let mut lx = [0.0f64; 4];
        let mut sp = [0usize; 4];
        let mut cp = [0usize; 4];
        // SAFETY: caller supplies 4 writable `f64` sin pointers in `ymm1` and 4 cos
        // pointers in `ymm2` per the x86-64 Vector Function ABI (`_ZGV{c,d}N4vvv_sincos`).
        unsafe {
            _mm256_storeu_pd(lx.as_mut_ptr(), x);
            _mm256_storeu_si256(sp.as_mut_ptr().cast::<__m256i>(), sinp);
            _mm256_storeu_si256(cp.as_mut_ptr().cast::<__m256i>(), cosp);
            for i in 0..4 {
                math::sincos(lx[i], sp[i] as *mut f64, cp[i] as *mut f64);
            }
        }
    }

    #[target_feature(enable = "avx")]
    unsafe extern "C" fn v8_sincosf(
        x: __m256,
        sinp_lo: __m256i,
        sinp_hi: __m256i,
        cosp_lo: __m256i,
        cosp_hi: __m256i,
    ) {
        let mut lx = [0.0f32; 8];
        let mut sp = [0usize; 8];
        let mut cp = [0usize; 8];
        // SAFETY: caller supplies 8 writable `f32` sin/cos pointers packed across
        // `ymm1..=ymm4` per the x86-64 Vector Function ABI (`_ZGV{c,d}N8vvv_sincosf`).
        unsafe {
            _mm256_storeu_ps(lx.as_mut_ptr(), x);
            _mm256_storeu_si256(sp.as_mut_ptr().cast::<__m256i>(), sinp_lo);
            _mm256_storeu_si256(sp.as_mut_ptr().add(4).cast::<__m256i>(), sinp_hi);
            _mm256_storeu_si256(cp.as_mut_ptr().cast::<__m256i>(), cosp_lo);
            _mm256_storeu_si256(cp.as_mut_ptr().add(4).cast::<__m256i>(), cosp_hi);
            for i in 0..8 {
                math::sincosf(lx[i], sp[i] as *mut f32, cp[i] as *mut f32);
            }
        }
    }

    pub(super) fn address(name: &str, version: Option<&str>) -> Option<Option<u64>> {
        let suffix = if let Some(rest) = name.strip_prefix("_ZGVcN") {
            if !std::arch::is_x86_feature_detected!("avx") {
                return None;
            }
            rest
        } else {
            let rest = name.strip_prefix("_ZGVdN")?;
            if !std::arch::is_x86_feature_detected!("avx2") {
                return None;
            }
            rest
        };

        let (node, func): (&str, *const ()) = match suffix {
            "4v_cos" => ("GLIBC_2.22", v4_cos as *const ()),
            "4v_exp" => ("GLIBC_2.22", v4_exp as *const ()),
            "4v_log" => ("GLIBC_2.22", v4_log as *const ()),
            "4v_sin" => ("GLIBC_2.22", v4_sin as *const ()),
            "4vv_pow" => ("GLIBC_2.22", v4_pow as *const ()),
            "4vvv_sincos" => ("GLIBC_2.22", v4_sincos as *const ()),
            "8v_cosf" => ("GLIBC_2.22", v8_cosf as *const ()),
            "8v_expf" => ("GLIBC_2.22", v8_expf as *const ()),
            "8v_logf" => ("GLIBC_2.22", v8_logf as *const ()),
            "8v_sinf" => ("GLIBC_2.22", v8_sinf as *const ()),
            "8vv_powf" => ("GLIBC_2.22", v8_powf as *const ()),
            "8vvv_sincosf" => ("GLIBC_2.22", v8_sincosf as *const ()),
            "4v_acos" => ("GLIBC_2.35", v4_acos as *const ()),
            "4v_acosh" => ("GLIBC_2.35", v4_acosh as *const ()),
            "4v_asin" => ("GLIBC_2.35", v4_asin as *const ()),
            "4v_asinh" => ("GLIBC_2.35", v4_asinh as *const ()),
            "4v_atan" => ("GLIBC_2.35", v4_atan as *const ()),
            "4v_atanh" => ("GLIBC_2.35", v4_atanh as *const ()),
            "4v_cbrt" => ("GLIBC_2.35", v4_cbrt as *const ()),
            "4v_cosh" => ("GLIBC_2.35", v4_cosh as *const ()),
            "4v_erf" => ("GLIBC_2.35", v4_erf as *const ()),
            "4v_erfc" => ("GLIBC_2.35", v4_erfc as *const ()),
            "4v_exp10" => ("GLIBC_2.35", v4_exp10 as *const ()),
            "4v_exp2" => ("GLIBC_2.35", v4_exp2 as *const ()),
            "4v_expm1" => ("GLIBC_2.35", v4_expm1 as *const ()),
            "4v_log10" => ("GLIBC_2.35", v4_log10 as *const ()),
            "4v_log1p" => ("GLIBC_2.35", v4_log1p as *const ()),
            "4v_log2" => ("GLIBC_2.35", v4_log2 as *const ()),
            "4v_sinh" => ("GLIBC_2.35", v4_sinh as *const ()),
            "4v_tan" => ("GLIBC_2.35", v4_tan as *const ()),
            "4v_tanh" => ("GLIBC_2.35", v4_tanh as *const ()),
            "4vv_atan2" => ("GLIBC_2.35", v4_atan2 as *const ()),
            "4vv_hypot" => ("GLIBC_2.35", v4_hypot as *const ()),
            "8v_acosf" => ("GLIBC_2.35", v8_acosf as *const ()),
            "8v_acoshf" => ("GLIBC_2.35", v8_acoshf as *const ()),
            "8v_asinf" => ("GLIBC_2.35", v8_asinf as *const ()),
            "8v_asinhf" => ("GLIBC_2.35", v8_asinhf as *const ()),
            "8v_atanf" => ("GLIBC_2.35", v8_atanf as *const ()),
            "8v_atanhf" => ("GLIBC_2.35", v8_atanhf as *const ()),
            "8v_cbrtf" => ("GLIBC_2.35", v8_cbrtf as *const ()),
            "8v_coshf" => ("GLIBC_2.35", v8_coshf as *const ()),
            "8v_erff" => ("GLIBC_2.35", v8_erff as *const ()),
            "8v_erfcf" => ("GLIBC_2.35", v8_erfcf as *const ()),
            "8v_exp10f" => ("GLIBC_2.35", v8_exp10f as *const ()),
            "8v_exp2f" => ("GLIBC_2.35", v8_exp2f as *const ()),
            "8v_expm1f" => ("GLIBC_2.35", v8_expm1f as *const ()),
            "8v_log10f" => ("GLIBC_2.35", v8_log10f as *const ()),
            "8v_log1pf" => ("GLIBC_2.35", v8_log1pf as *const ()),
            "8v_log2f" => ("GLIBC_2.35", v8_log2f as *const ()),
            "8v_sinhf" => ("GLIBC_2.35", v8_sinhf as *const ()),
            "8v_tanf" => ("GLIBC_2.35", v8_tanf as *const ()),
            "8v_tanhf" => ("GLIBC_2.35", v8_tanhf as *const ()),
            "8vv_atan2f" => ("GLIBC_2.35", v8_atan2f as *const ()),
            "8vv_hypotf" => ("GLIBC_2.35", v8_hypotf as *const ()),
            _ => return None,
        };
        Some(
            version
                .is_none_or(|v| v == node)
                .then_some(func as usize as u64),
        )
    }
}

/// Baseline ARMv8.0-A AdvSIMD (`_ZGVnN2v_*`, `_ZGVnN4v_*`) 128-bit vector math
/// wrappers matching glibc AArch64 `libmvec.so.1`'s Vector PCS (`v0`/`v1`, with
/// full 128-bit `q8..q23` preserved across calls via `__frankenlibc_vpcs_common`).
/// AdvSIMD/NEON is mandatory on baseline ARMv8.0-A (`aarch64`), so no runtime
/// feature gate is required.
#[cfg(target_arch = "aarch64")]
#[allow(improper_ctypes_definitions)]
mod libmvec_advsimd {
    use core::arch::aarch64::{
        float32x4_t, float64x2_t, vld1q_f32, vld1q_f64, vst1q_f32, vst1q_f64,
    };

    use crate::math_abi as math;

    core::arch::global_asm!(
        ".text",
        ".p2align 4",
        ".hidden __frankenlibc_vpcs_common",
        ".type __frankenlibc_vpcs_common, %function",
        "__frankenlibc_vpcs_common:",
        "  .cfi_startproc",
        "  sub sp, sp, #272",
        "  .cfi_def_cfa_offset 272",
        "  stp x29, x30, [sp, #0]",
        "  .cfi_offset x29, -272",
        "  .cfi_offset x30, -264",
        "  mov x29, sp",
        "  stp q8, q9, [sp, #16]",
        "  stp q10, q11, [sp, #48]",
        "  stp q12, q13, [sp, #80]",
        "  stp q14, q15, [sp, #112]",
        "  stp q16, q17, [sp, #144]",
        "  stp q18, q19, [sp, #176]",
        "  stp q20, q21, [sp, #208]",
        "  stp q22, q23, [sp, #240]",
        "  blr x16",
        "  ldp q8, q9, [sp, #16]",
        "  ldp q10, q11, [sp, #48]",
        "  ldp q12, q13, [sp, #80]",
        "  ldp q14, q15, [sp, #112]",
        "  ldp q16, q17, [sp, #144]",
        "  ldp q18, q19, [sp, #176]",
        "  ldp q20, q21, [sp, #208]",
        "  ldp q22, q23, [sp, #240]",
        "  ldp x29, x30, [sp, #0]",
        "  add sp, sp, #272",
        "  .cfi_def_cfa sp, 0",
        "  .cfi_restore x29",
        "  .cfi_restore x30",
        "  ret",
        "  .cfi_endproc",
        ".size __frankenlibc_vpcs_common, . - __frankenlibc_vpcs_common",
    );

    macro_rules! vpcs_trampolines {
        ($($fn_name:ident),* $(,)?) => {
            $(
                #[unsafe(naked)]
                unsafe extern "C" fn $fn_name() {
                    core::arch::naked_asm!(
                        "hint #34",
                        "adrp x16, :got:{target}",
                        "ldr x16, [x16, #:got_lo12:{target}]",
                        "b __frankenlibc_vpcs_common",
                        target = sym inner::$fn_name,
                    );
                }
            )*
        };
    }

    mod inner {
        use super::{float32x4_t, float64x2_t, math, vld1q_f32, vld1q_f64, vst1q_f32, vst1q_f64};

        macro_rules! f64x2_unary {
            ($($fn_name:ident => $scalar:ident),* $(,)?) => {
                $(
                    pub(super) unsafe extern "C" fn $fn_name(x: float64x2_t) -> float64x2_t {
                        let mut lanes = [0.0f64; 2];
                        // SAFETY: AdvSIMD is mandatory baseline on aarch64; `lanes` is 16 bytes.
                        unsafe {
                            vst1q_f64(lanes.as_mut_ptr(), x);
                            lanes[0] = math::$scalar(lanes[0]);
                            lanes[1] = math::$scalar(lanes[1]);
                            vld1q_f64(lanes.as_ptr())
                        }
                    }
                )*
            };
        }

        macro_rules! f32x4_unary {
            ($($fn_name:ident => $scalar:ident),* $(,)?) => {
                $(
                    pub(super) unsafe extern "C" fn $fn_name(x: float32x4_t) -> float32x4_t {
                        let mut lanes = [0.0f32; 4];
                        // SAFETY: AdvSIMD is mandatory baseline on aarch64; `lanes` is 16 bytes.
                        unsafe {
                            vst1q_f32(lanes.as_mut_ptr(), x);
                            lanes[0] = math::$scalar(lanes[0]);
                            lanes[1] = math::$scalar(lanes[1]);
                            lanes[2] = math::$scalar(lanes[2]);
                            lanes[3] = math::$scalar(lanes[3]);
                            vld1q_f32(lanes.as_ptr())
                        }
                    }
                )*
            };
        }

        macro_rules! f64x2_binary {
            ($($fn_name:ident => $scalar:ident),* $(,)?) => {
                $(
                    pub(super) unsafe extern "C" fn $fn_name(
                        x: float64x2_t,
                        y: float64x2_t,
                    ) -> float64x2_t {
                        let mut lx = [0.0f64; 2];
                        let mut ly = [0.0f64; 2];
                        // SAFETY: AdvSIMD is mandatory baseline on aarch64; arrays are 16 bytes each.
                        unsafe {
                            vst1q_f64(lx.as_mut_ptr(), x);
                            vst1q_f64(ly.as_mut_ptr(), y);
                            lx[0] = math::$scalar(lx[0], ly[0]);
                            lx[1] = math::$scalar(lx[1], ly[1]);
                            vld1q_f64(lx.as_ptr())
                        }
                    }
                )*
            };
        }

        macro_rules! f32x4_binary {
            ($($fn_name:ident => $scalar:ident),* $(,)?) => {
                $(
                    pub(super) unsafe extern "C" fn $fn_name(
                        x: float32x4_t,
                        y: float32x4_t,
                    ) -> float32x4_t {
                        let mut lx = [0.0f32; 4];
                        let mut ly = [0.0f32; 4];
                        // SAFETY: AdvSIMD is mandatory baseline on aarch64; arrays are 16 bytes each.
                        unsafe {
                            vst1q_f32(lx.as_mut_ptr(), x);
                            vst1q_f32(ly.as_mut_ptr(), y);
                            lx[0] = math::$scalar(lx[0], ly[0]);
                            lx[1] = math::$scalar(lx[1], ly[1]);
                            lx[2] = math::$scalar(lx[2], ly[2]);
                            lx[3] = math::$scalar(lx[3], ly[3]);
                            vld1q_f32(lx.as_ptr())
                        }
                    }
                )*
            };
        }

        f64x2_unary! {
            v2_acos => acos,
            v2_acosh => acosh,
            v2_asin => asin,
            v2_asinh => asinh,
            v2_atan => atan,
            v2_atanh => atanh,
            v2_cbrt => cbrt,
            v2_cos => cos,
            v2_cosh => cosh,
            v2_erf => erf,
            v2_erfc => erfc,
            v2_exp => exp,
            v2_exp10 => exp10,
            v2_exp2 => exp2,
            v2_expm1 => expm1,
            v2_log => log,
            v2_log10 => log10,
            v2_log1p => log1p,
            v2_log2 => log2,
            v2_sin => sin,
            v2_sinh => sinh,
            v2_tan => tan,
            v2_tanh => tanh,
        }

        f64x2_binary! {
            v2_atan2 => atan2,
            v2_hypot => hypot,
            v2_pow => pow,
        }

        f32x4_unary! {
            v4_acosf => acosf,
            v4_acoshf => acoshf,
            v4_asinf => asinf,
            v4_asinhf => asinhf,
            v4_atanf => atanf,
            v4_atanhf => atanhf,
            v4_cbrtf => cbrtf,
            v4_cosf => cosf,
            v4_coshf => coshf,
            v4_erff => erff,
            v4_erfcf => erfcf,
            v4_expf => expf,
            v4_exp10f => exp10f,
            v4_exp2f => exp2f,
            v4_expm1f => expm1f,
            v4_logf => logf,
            v4_log10f => log10f,
            v4_log1pf => log1pf,
            v4_log2f => log2f,
            v4_sinf => sinf,
            v4_sinhf => sinhf,
            v4_tanf => tanf,
            v4_tanhf => tanhf,
        }

        f32x4_binary! {
            v4_atan2f => atan2f,
            v4_hypotf => hypotf,
            v4_powf => powf,
        }
    }

    vpcs_trampolines! {
        v2_acos, v2_acosh, v2_asin, v2_asinh, v2_atan, v2_atanh, v2_cbrt,
        v2_cos, v2_cosh, v2_erf, v2_erfc, v2_exp, v2_exp10, v2_exp2, v2_expm1,
        v2_log, v2_log10, v2_log1p, v2_log2, v2_sin, v2_sinh, v2_tan, v2_tanh,
        v2_atan2, v2_hypot, v2_pow,
        v4_acosf, v4_acoshf, v4_asinf, v4_asinhf, v4_atanf, v4_atanhf, v4_cbrtf,
        v4_cosf, v4_coshf, v4_erff, v4_erfcf, v4_expf, v4_exp10f, v4_exp2f, v4_expm1f,
        v4_logf, v4_log10f, v4_log1pf, v4_log2f, v4_sinf, v4_sinhf, v4_tanf, v4_tanhf,
        v4_atan2f, v4_hypotf, v4_powf,
    }

    pub(super) fn address(name: &str, version: Option<&str>) -> Option<Option<u64>> {
        let suffix = name.strip_prefix("_ZGVnN")?;
        let (node, func): (&str, *const ()) = match suffix {
            "2v_cos" => ("GLIBC_2.38", v2_cos as *const ()),
            "2v_exp" => ("GLIBC_2.38", v2_exp as *const ()),
            "2v_log" => ("GLIBC_2.38", v2_log as *const ()),
            "2v_sin" => ("GLIBC_2.38", v2_sin as *const ()),
            "4v_cosf" => ("GLIBC_2.38", v4_cosf as *const ()),
            "4v_expf" => ("GLIBC_2.38", v4_expf as *const ()),
            "4v_logf" => ("GLIBC_2.38", v4_logf as *const ()),
            "4v_sinf" => ("GLIBC_2.38", v4_sinf as *const ()),
            "2v_acos" => ("GLIBC_2.39", v2_acos as *const ()),
            "2v_asin" => ("GLIBC_2.39", v2_asin as *const ()),
            "2v_atan" => ("GLIBC_2.39", v2_atan as *const ()),
            "2v_exp10" => ("GLIBC_2.39", v2_exp10 as *const ()),
            "2v_exp2" => ("GLIBC_2.39", v2_exp2 as *const ()),
            "2v_expm1" => ("GLIBC_2.39", v2_expm1 as *const ()),
            "2v_log10" => ("GLIBC_2.39", v2_log10 as *const ()),
            "2v_log1p" => ("GLIBC_2.39", v2_log1p as *const ()),
            "2v_log2" => ("GLIBC_2.39", v2_log2 as *const ()),
            "2v_tan" => ("GLIBC_2.39", v2_tan as *const ()),
            "2vv_atan2" => ("GLIBC_2.39", v2_atan2 as *const ()),
            "4v_acosf" => ("GLIBC_2.39", v4_acosf as *const ()),
            "4v_asinf" => ("GLIBC_2.39", v4_asinf as *const ()),
            "4v_atanf" => ("GLIBC_2.39", v4_atanf as *const ()),
            "4v_exp10f" => ("GLIBC_2.39", v4_exp10f as *const ()),
            "4v_exp2f" => ("GLIBC_2.39", v4_exp2f as *const ()),
            "4v_expm1f" => ("GLIBC_2.39", v4_expm1f as *const ()),
            "4v_log10f" => ("GLIBC_2.39", v4_log10f as *const ()),
            "4v_log1pf" => ("GLIBC_2.39", v4_log1pf as *const ()),
            "4v_log2f" => ("GLIBC_2.39", v4_log2f as *const ()),
            "4v_tanf" => ("GLIBC_2.39", v4_tanf as *const ()),
            "4vv_atan2f" => ("GLIBC_2.39", v4_atan2f as *const ()),
            "2v_acosh" => ("GLIBC_2.40", v2_acosh as *const ()),
            "2v_asinh" => ("GLIBC_2.40", v2_asinh as *const ()),
            "2v_atanh" => ("GLIBC_2.40", v2_atanh as *const ()),
            "2v_cbrt" => ("GLIBC_2.40", v2_cbrt as *const ()),
            "2v_cosh" => ("GLIBC_2.40", v2_cosh as *const ()),
            "2v_erf" => ("GLIBC_2.40", v2_erf as *const ()),
            "2v_erfc" => ("GLIBC_2.40", v2_erfc as *const ()),
            "2v_sinh" => ("GLIBC_2.40", v2_sinh as *const ()),
            "2v_tanh" => ("GLIBC_2.40", v2_tanh as *const ()),
            "2vv_hypot" => ("GLIBC_2.40", v2_hypot as *const ()),
            "2vv_pow" => ("GLIBC_2.40", v2_pow as *const ()),
            "4v_acoshf" => ("GLIBC_2.40", v4_acoshf as *const ()),
            "4v_asinhf" => ("GLIBC_2.40", v4_asinhf as *const ()),
            "4v_atanhf" => ("GLIBC_2.40", v4_atanhf as *const ()),
            "4v_cbrtf" => ("GLIBC_2.40", v4_cbrtf as *const ()),
            "4v_coshf" => ("GLIBC_2.40", v4_coshf as *const ()),
            "4v_erff" => ("GLIBC_2.40", v4_erff as *const ()),
            "4v_erfcf" => ("GLIBC_2.40", v4_erfcf as *const ()),
            "4v_sinhf" => ("GLIBC_2.40", v4_sinhf as *const ()),
            "4v_tanhf" => ("GLIBC_2.40", v4_tanhf as *const ()),
            "4vv_hypotf" => ("GLIBC_2.40", v4_hypotf as *const ()),
            "4vv_powf" => ("GLIBC_2.40", v4_powf as *const ()),
            _ => return None,
        };
        Some(
            version
                .is_none_or(|v| v == node)
                .then_some(func as usize as u64),
        )
    }
}

pub(super) fn address(name: &str, version: Option<&str>) -> Option<u64> {
    #[cfg(target_arch = "x86_64")]
    if let Some(resolved) = libmvec_sse2::address(name, version) {
        return resolved;
    }
    #[cfg(target_arch = "x86_64")]
    if let Some(resolved) = libmvec_avx::address(name, version) {
        return resolved;
    }
    #[cfg(target_arch = "aarch64")]
    if let Some(resolved) = libmvec_advsimd::address(name, version) {
        return resolved;
    }
    #[cfg(all(target_arch = "x86_64", not(debug_assertions), not(test)))]
    if let Some(resolved) = x87_address(name, version) {
        return resolved;
    }
    if let Some(resolved) = f128_address(name, version) {
        return resolved;
    }

    // Dual-ABI C23 `fromfp*` family: legacy `@GLIBC_2.25`/`@GLIBC_2.26`/`@GLIBC_2.27`
    // returns `intmax_t`/`uintmax_t` in GPRs, whereas default `@@GLIBC_2.43` (and
    // unversioned `dlsym`) returns the floating-point type in XMM/ST(0)/V0.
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
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            not(debug_assertions),
            not(test)
        ))]
        "fromfpl" => Some((
            c23_fromfp::fromfpl as *const (),
            legacy_math::x87_math_entry::fromfpl as *const (),
            "GLIBC_2.25",
        )),
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            not(debug_assertions),
            not(test)
        ))]
        "fromfpxl" => Some((
            c23_fromfp::fromfpxl as *const (),
            legacy_math::x87_math_entry::fromfpxl as *const (),
            "GLIBC_2.25",
        )),
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            not(debug_assertions),
            not(test)
        ))]
        "ufromfpl" => Some((
            c23_fromfp::ufromfpl as *const (),
            legacy_math::x87_math_entry::ufromfpl as *const (),
            "GLIBC_2.25",
        )),
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            not(debug_assertions),
            not(test)
        ))]
        "ufromfpxl" => Some((
            c23_fromfp::ufromfpxl as *const (),
            legacy_math::x87_math_entry::ufromfpxl as *const (),
            "GLIBC_2.25",
        )),
        "fromfpf128" => Some((
            c23_fromfp::fromfpf128 as *const (),
            legacy_math::fromfpf128 as *const (),
            if cfg!(target_arch = "aarch64") {
                "GLIBC_2.27"
            } else {
                "GLIBC_2.26"
            },
        )),
        "fromfpxf128" => Some((
            c23_fromfp::fromfpxf128 as *const (),
            legacy_math::fromfpxf128 as *const (),
            if cfg!(target_arch = "aarch64") {
                "GLIBC_2.27"
            } else {
                "GLIBC_2.26"
            },
        )),
        "ufromfpf128" => Some((
            c23_fromfp::ufromfpf128 as *const (),
            legacy_math::ufromfpf128 as *const (),
            if cfg!(target_arch = "aarch64") {
                "GLIBC_2.27"
            } else {
                "GLIBC_2.26"
            },
        )),
        "ufromfpxf128" => Some((
            c23_fromfp::ufromfpxf128 as *const (),
            legacy_math::ufromfpxf128 as *const (),
            if cfg!(target_arch = "aarch64") {
                "GLIBC_2.27"
            } else {
                "GLIBC_2.26"
            },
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
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            not(debug_assertions),
            not(test)
        ))]
        "fromfpf64x" => Some((
            c23_fromfp::fromfpf64x as *const (),
            legacy_math::x87_math_entry::fromfpf64x as *const (),
            "GLIBC_2.27",
        )),
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            not(debug_assertions),
            not(test)
        ))]
        "fromfpxf64x" => Some((
            c23_fromfp::fromfpxf64x as *const (),
            legacy_math::x87_math_entry::fromfpxf64x as *const (),
            "GLIBC_2.27",
        )),
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            not(debug_assertions),
            not(test)
        ))]
        "ufromfpf64x" => Some((
            c23_fromfp::ufromfpf64x as *const (),
            legacy_math::x87_math_entry::ufromfpf64x as *const (),
            "GLIBC_2.27",
        )),
        #[cfg(all(
            target_os = "linux",
            target_arch = "x86_64",
            not(debug_assertions),
            not(test)
        ))]
        "ufromfpxf64x" => Some((
            c23_fromfp::ufromfpxf64x as *const (),
            legacy_math::x87_math_entry::ufromfpxf64x as *const (),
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
