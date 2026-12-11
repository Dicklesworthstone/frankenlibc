//! Actual C numerical plugins must share the native runtime's math, errno and fenv.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use frankenlibc_abi::{dlfcn_abi as dl, fenv_abi as fenv, math_abi as math};
use frankenlibc_core::elf::ElfLoader;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[path = "common/dlsym_oracle.rs"]
mod dlsym_oracle;

const SOURCE: &str = r#"
#define _GNU_SOURCE
#include <math.h>
#include <fenv.h>
#include <errno.h>
#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#pragma STDC FENV_ACCESS ON
#define CHECK(c) do { if (!(c)) return __LINE__; } while (0)

struct entry { const char *name; void *address; };
#define ENTRY(n) {#n, (void *)n}
#define PAIR(n) ENTRY(n), {#n "f", (void *)n##f}
static const struct entry imports[] = {
    PAIR(sin), PAIR(cos), PAIR(tan), PAIR(asin), PAIR(acos), PAIR(atan), PAIR(atan2),
    PAIR(sinh), PAIR(cosh), PAIR(tanh), PAIR(asinh), PAIR(acosh), PAIR(atanh),
    PAIR(exp), PAIR(exp2), PAIR(expm1), PAIR(log), PAIR(log2), PAIR(log10), PAIR(log1p),
    PAIR(pow), PAIR(sqrt), PAIR(cbrt), PAIR(hypot), PAIR(fabs), PAIR(copysign),
    PAIR(ceil), PAIR(floor), PAIR(trunc), PAIR(round), PAIR(rint), PAIR(nearbyint),
    PAIR(fmod), PAIR(remainder), PAIR(remquo), PAIR(fma), PAIR(fdim), PAIR(fmin), PAIR(fmax),
    PAIR(frexp), PAIR(ldexp), PAIR(modf), PAIR(scalbn), PAIR(scalbln), PAIR(ilogb), PAIR(logb),
    PAIR(nextafter), PAIR(lround), PAIR(llround), PAIR(lrint), PAIR(llrint),
    PAIR(erf), PAIR(erfc), PAIR(tgamma), PAIR(sincos), PAIR(nan),
    ENTRY(fegetround), ENTRY(fesetround), ENTRY(feclearexcept), ENTRY(fetestexcept),
    ENTRY(feraiseexcept), ENTRY(fegetexceptflag), ENTRY(fesetexceptflag),
    ENTRY(fesetexcept), ENTRY(fetestexceptflag), ENTRY(fegetexcept),
    ENTRY(feenableexcept), ENTRY(fedisableexcept), ENTRY(fegetmode), ENTRY(fesetmode),
    ENTRY(fegetenv), ENTRY(fesetenv), ENTRY(feholdexcept), ENTRY(feupdateenv)
};
#undef PAIR
#undef ENTRY

size_t import_count(void) { return sizeof(imports) / sizeof(imports[0]); }
void *direct(const char *name) {
    for (size_t i = 0; i < import_count(); ++i)
        if (!strcmp(name, imports[i].name)) return imports[i].address;
    return 0;
}
void *dynamic(const char *name, const char *version, int *error) {
    dlerror();
    void *result = version ? dlvsym(RTLD_DEFAULT, name, version) : dlsym(RTLD_DEFAULT, name);
    *error = dlerror() != 0;
    return result;
}

/* Every scalar family executes from C, with real float, integer and output-pointer ABIs. */
size_t numerical_values(double x, double *d, float *f) {
    size_t n = 0;
#define ONE(name, a) do { d[n] = name(a); f[n++] = name##f((float)(a)); } while (0)
#define TWO(name, a, b) do { d[n] = name(a, b); f[n++] = name##f((float)(a), (float)(b)); } while (0)
    ONE(sin, x); ONE(cos, x); ONE(tan, x); ONE(asin, x); ONE(acos, x); ONE(atan, x);
    TWO(atan2, -x, x + 1.0);
    ONE(sinh, x); ONE(cosh, x); ONE(tanh, x); ONE(asinh, x); ONE(acosh, x + 1.0); ONE(atanh, x);
    ONE(exp, x); ONE(exp2, x); ONE(expm1, x);
    ONE(log, x + 1.0); ONE(log2, x + 1.0); ONE(log10, x + 1.0); ONE(log1p, x);
    TWO(pow, x + 1.0, 2.25); ONE(sqrt, x); ONE(cbrt, -x); TWO(hypot, x, 1.5);
    ONE(fabs, -x); TWO(copysign, x, -1.0);
    ONE(ceil, -x); ONE(floor, -x); ONE(trunc, -x - 1.0); ONE(round, -x - 1.0);
    ONE(rint, x + 0.5); ONE(nearbyint, x + 0.5);
    TWO(fmod, x + 3.0, 1.25); TWO(remainder, x + 3.0, 1.25);
    int quotient, quotient_f;
    d[n] = remquo(x + 3.0, 1.25, &quotient);
    f[n++] = remquof((float)x + 3.0f, 1.25f, &quotient_f);
    d[n] = quotient; f[n++] = quotient_f;
    d[n] = fma(x, 1.5, -0.125); f[n++] = fmaf((float)x, 1.5f, -0.125f);
    TWO(fdim, x + 1.0, x); TWO(fmin, -x, x); TWO(fmax, -x, x);
    int exponent, exponent_f;
    d[n] = frexp(x, &exponent); f[n++] = frexpf((float)x, &exponent_f);
    d[n] = exponent; f[n++] = exponent_f;
    d[n] = ldexp(x, 13); f[n++] = ldexpf((float)x, 13);
    double integral; float integral_f;
    d[n] = modf(-x - 2.0, &integral); f[n++] = modff(-(float)x - 2.0f, &integral_f);
    d[n] = integral; f[n++] = integral_f;
    d[n] = scalbn(x, 10); f[n++] = scalbnf((float)x, 10);
    d[n] = scalbln(x, -7L); f[n++] = scalblnf((float)x, -7L);
    ONE(ilogb, x); ONE(logb, x); TWO(nextafter, x, 2.0);
    ONE(lround, x + 3.0); ONE(llround, -x - 3.0);
    ONE(lrint, x + 3.0); ONE(llrint, -x - 3.0);
    ONE(erf, x); ONE(erfc, x); ONE(tgamma, x + 2.0);
    sincos(x, &d[n], &d[n + 1]); sincosf((float)x, &f[n], &f[n + 1]); n += 2;
#undef ONE
#undef TWO
    return n;
}

int signed_zero_nan_and_domain_errors(void) {
    fenv_t saved;
    CHECK(!fegetenv(&saved));
    CHECK(!fesetenv(FE_DFL_ENV));
    CHECK(signbit(sqrt(-0.0)) && signbit(sqrtf(-0.0f)));
    CHECK(!signbit(fabs(-0.0)) && !signbit(fabsf(-0.0f)));
    CHECK(signbit(copysign(0.0, -1.0)) && signbit(copysignf(0.0f, -1.0f)));
    CHECK(isnan(nan("17")) && isnan(nanf("17")));
    CHECK(fmin(nan(""), 3.0) == 3.0 && fmax(3.0, nan("")) == 3.0);
    CHECK(fminf(nanf(""), 3.0f) == 3.0f && fmaxf(3.0f, nanf("")) == 3.0f);
    CHECK(nextafter(1.0, 2.0) == 0x1.0000000000001p0);
    CHECK(nextafterf(1.0f, 2.0f) == 0x1.000002p0f);
    CHECK(fma(0x1.0000000000001p0, 0x1.ffffffffffffep-1, -1.0) == -0x1p-104);
    CHECK(fmaf(0x1.000002p0f, 0x1.fffffcp-1f, -1.0f) == -0x1p-46f);
    CHECK(!feclearexcept(FE_ALL_EXCEPT));
    errno = 0;
    CHECK(isnan(sqrt(-1.0)) && errno == EDOM);
    CHECK(fetestexcept(FE_INVALID) == FE_INVALID);
    CHECK(!feclearexcept(FE_ALL_EXCEPT));
    errno = 0;
    CHECK(isnan(sqrtf(-1.0f)) && errno == EDOM);
    CHECK(fetestexcept(FE_INVALID) == FE_INVALID);
    CHECK(!feclearexcept(FE_ALL_EXCEPT));
    errno = 0;
    double pole = log(0.0);
    CHECK(isinf(pole) && signbit(pole) && errno == ERANGE);
    CHECK(fetestexcept(FE_DIVBYZERO) == FE_DIVBYZERO);
    CHECK(!feclearexcept(FE_ALL_EXCEPT));
    errno = 0;
    CHECK(isnan(fmod(1.0, 0.0)) && errno == EDOM);
    CHECK(fetestexcept(FE_INVALID) == FE_INVALID);
    CHECK(!fesetenv(&saved));
    return 0;
}

int rounding_and_environment(void) {
    fenv_t original, held;
    fexcept_t flags;
    femode_t mode;
    CHECK(!fegetenv(&original));
    CHECK(!fesetenv(FE_DFL_ENV));
    const int modes[] = {FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO};
    const double positive[] = {1.0, 1.0, 2.0, 1.0}, negative[] = {-1.0, -2.0, -1.0, -1.0};
    for (int i = 0; i < 4; ++i) {
        CHECK(!fesetround(modes[i]) && fegetround() == modes[i]);
        CHECK(rint(1.25) == positive[i] && rint(-1.25) == negative[i]);
        CHECK(rintf(1.25f) == positive[i] && rintf(-1.25f) == negative[i]);
        CHECK(lrint(1.25) == positive[i] && llrint(-1.25) == negative[i]);
        CHECK(lrintf(1.25f) == positive[i] && llrintf(-1.25f) == negative[i]);
        CHECK(!feclearexcept(FE_ALL_EXCEPT));
        CHECK(nearbyint(1.25) == positive[i] && nearbyintf(-1.25f) == negative[i]);
        CHECK(!fetestexcept(FE_INEXACT));
        CHECK(round(1.5) == 2.0 && roundf(-1.5f) == -2.0f);
    }
    CHECK(!fesetround(FE_TONEAREST));
    CHECK(!feclearexcept(FE_ALL_EXCEPT));
    CHECK(!feraiseexcept(FE_INVALID | FE_DIVBYZERO));
    CHECK(!fegetexceptflag(&flags, FE_ALL_EXCEPT));
    CHECK(!feclearexcept(FE_ALL_EXCEPT));
    CHECK(fetestexceptflag(&flags, FE_ALL_EXCEPT) == (FE_INVALID | FE_DIVBYZERO));
    CHECK(!fesetexceptflag(&flags, FE_INVALID));
    CHECK(fetestexcept(FE_ALL_EXCEPT) == FE_INVALID);
    CHECK(!feholdexcept(&held));
    CHECK(!fetestexcept(FE_ALL_EXCEPT) && !fegetexcept());
    CHECK(!fesetround(FE_UPWARD));
    CHECK(!fesetexcept(FE_DIVBYZERO));
    CHECK(!feupdateenv(&held));
    CHECK(fegetround() == FE_TONEAREST);
    CHECK(fetestexcept(FE_ALL_EXCEPT) == (FE_INVALID | FE_DIVBYZERO));
    CHECK(!feclearexcept(FE_ALL_EXCEPT));
    CHECK(feenableexcept(FE_DIVBYZERO) == 0);
    CHECK(fegetexcept() == FE_DIVBYZERO);
    CHECK(fedisableexcept(FE_DIVBYZERO) == FE_DIVBYZERO);
    CHECK(!fegetexcept());
    CHECK(!fesetround(FE_DOWNWARD));
    CHECK(!fegetmode(&mode));
    CHECK(!fesetround(FE_UPWARD));
    CHECK(!fesetexcept(FE_DIVBYZERO));
    CHECK(!fesetmode(&mode));
    CHECK(fegetround() == FE_DOWNWARD && fetestexcept(FE_DIVBYZERO) == FE_DIVBYZERO);
    CHECK(!fesetmode(FE_DFL_MODE));
    CHECK(fegetround() == FE_TONEAREST && fetestexcept(FE_DIVBYZERO) == FE_DIVBYZERO);
    CHECK(!fesetenv(&original));
    return 0;
}
"#;

fn exports() -> Vec<(&'static CStr, &'static CStr, *const ())> {
    let mut out = Vec::new();
    macro_rules! add {
        ($module:ident, $version:expr; $($name:ident),+ $(,)?) => {
            $(out.push((
                CStr::from_bytes_with_nul(concat!(stringify!($name), "\0").as_bytes()).unwrap(),
                $version,
                $module::$name as *const (),
            ));)+
        };
    }
    add!(math, c"GLIBC_2.2.5";
        sin, sinf, cos, cosf, tan, tanf, asin, asinf, acos, acosf, atan, atanf, atan2, atan2f,
        sinh, sinhf, cosh, coshf, tanh, tanhf, asinh, asinhf, acosh, acoshf, atanh, atanhf,
        expm1, expm1f, log10, log10f, log1p, log1pf, sqrt, sqrtf, cbrt, cbrtf,
        fabs, fabsf, copysign, copysignf, ceil, ceilf, floor, floorf, trunc, truncf,
        round, roundf, rint, rintf, nearbyint, nearbyintf,
        remainder, remainderf, remquo, remquof, fma, fmaf, fdim, fdimf, fmin, fminf, fmax, fmaxf,
        frexp, frexpf, ldexp, ldexpf, modf, modff, scalbn, scalbnf, scalbln, scalblnf,
        ilogb, ilogbf, logb, logbf, nextafter, nextafterf, lround, lroundf, llround, llroundf,
        lrint, lrintf, llrint, llrintf, erf, erff, erfc, erfcf, tgamma, tgammaf,
        sincos, sincosf, nan, nanf
    );
    add!(math, c"GLIBC_2.29"; exp, exp2, log, log2, pow);
    add!(math, c"GLIBC_2.27"; expf, exp2f, logf, log2f, powf);
    add!(math, c"GLIBC_2.35"; hypot, hypotf);
    add!(math, c"GLIBC_2.38"; fmod, fmodf);
    add!(fenv, c"GLIBC_2.2.5";
        fegetround, fesetround, feclearexcept, fetestexcept, feraiseexcept,
        fegetexceptflag, fesetexceptflag, fegetexcept, feenableexcept, fedisableexcept,
        fegetenv, fesetenv, feholdexcept, feupdateenv
    );
    add!(fenv, c"GLIBC_2.25"; fegetmode, fesetmode, fesetexcept, fetestexceptflag);
    out
}

struct Library {
    handle: *mut c_void,
    native: bool,
}

impl Library {
    fn new(native: bool, got: bool, extended: bool) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("fl-math-{}-{stamp}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let source = dir.join("math.c");
        let path = dir.join("math.so");
        let mut c_source = String::from(SOURCE);
        if extended {
            c_source.push_str(include_str!("fixtures/dlfcn_x87_plugin.c"));
        }
        std::fs::write(&source, c_source).unwrap();
        let mut cc = Command::new("cc");
        cc.args([
            "-shared",
            "-fPIC",
            "-O2",
            "-fno-builtin",
            "-frounding-math",
            "-U_FORTIFY_SOURCE",
            "-D_FORTIFY_SOURCE=0",
        ]);
        if native {
            cc.arg("-nostdlib");
        }
        if got {
            cc.arg("-fno-plt");
        }
        cc.arg(&source).arg("-o").arg(&path);
        if !native {
            cc.arg("-lm");
        }
        let output = cc.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let object = ElfLoader::new(0)
            .parse(&std::fs::read(&path).unwrap())
            .unwrap();
        if native {
            assert!(
                object.needed_libraries.is_empty(),
                "the native fixture must not pull in host libm/libc"
            );
        }
        for (name, _, _) in exports() {
            assert!(
                object
                    .undefined_symbols()
                    .any(|(_, symbol)| object.symbol_name(symbol) == name.to_str().ok()),
                "C compiler omitted math import {name:?}"
            );
        }
        let path = CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a terminated path and the exact dlopen ABI. DEEPBIND ensures
        // the independent host DSO uses its own GNU libm/libc dependencies.
        let handle = unsafe {
            if native {
                dl::dlopen(path.as_ptr(), libc::RTLD_NOW)
            } else {
                let open: unsafe extern "C" fn(*const c_char, c_int) -> *mut c_void =
                    dlsym_oracle::host_fn(c"dlopen", dl::dlopen as *const ());
                open(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_DEEPBIND)
            }
        };
        assert!(
            !handle.is_null(),
            "native={native}, got={got}: math plugin admission failed"
        );
        if native {
            assert!(dl::native_dso_handle_for_tests(handle), "host fallback");
        }
        let library = Self { handle, native };
        library.assert_providers();
        library
    }

    fn symbol(&self, name: &CStr) -> *mut c_void {
        // SAFETY: the handle and NUL-terminated name remain live.
        let address = unsafe {
            if self.native {
                dl::dlsym(self.handle, name.as_ptr())
            } else {
                let find: unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void =
                    dlsym_oracle::host_fn(c"dlsym", dl::dlsym as *const ());
                find(self.handle, name.as_ptr())
            }
        };
        assert!(!address.is_null(), "missing protocol {name:?}");
        address
    }

    fn assert_providers(&self) {
        // SAFETY: the two generated functions have these exact C prototypes.
        let direct: unsafe extern "C" fn(*const c_char) -> *mut c_void =
            unsafe { std::mem::transmute(self.symbol(c"direct")) };
        let count: unsafe extern "C" fn() -> usize =
            unsafe { std::mem::transmute(self.symbol(c"import_count")) };
        assert_eq!(unsafe { count() }, 130);
        let expected = exports();
        assert_eq!(expected.len(), 130);
        for (name, _, native) in expected {
            // SAFETY: this only resolves addresses, and the native definition
            // is supplied to reject a GNU oracle captured by our own exports.
            let provider = if self.native {
                native.cast_mut().cast::<c_void>()
            } else {
                // `math.so` links `-lm` (`DT_NEEDED: [libm.so.6, libc.so.6]`)
                // and opens with `RTLD_DEEPBIND`, so dual-exported symbols like
                // `copysign` bind to `libm.so.6` before `libc.so.6`.
                unsafe { dlsym_oracle::host_math_addr(name, native) }
            };
            assert_eq!(
                unsafe { direct(name.as_ptr()) },
                provider,
                "native={}, {name:?}",
                self.native
            );
        }
    }

    fn protocol(&self, name: &CStr) {
        // SAFETY: these generated protocols all export int(void).
        let run: unsafe extern "C" fn() -> c_int =
            unsafe { std::mem::transmute(self.symbol(name)) };
        assert_eq!(
            unsafe { run() },
            0,
            "C assertion line in {name:?}, native={}",
            self.native
        );
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: no protocol function or data pointer escapes its live DSO.
        let result = unsafe {
            if self.native {
                dl::dlclose(self.handle)
            } else {
                let close: unsafe extern "C" fn(*mut c_void) -> c_int =
                    dlsym_oracle::host_fn(c"dlclose", dl::dlclose as *const ());
                close(self.handle)
            }
        };
        assert_eq!(result, 0);
    }
}

fn isolated(name: &str, body: fn()) {
    if std::env::var_os("FRANKENLIBC_NATIVE_MATH_CHILD").is_some() {
        body();
        return;
    }
    for mode in ["strict", "hardened"] {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env("FRANKENLIBC_NATIVE_MATH_CHILD", "1")
            .env("FRANKENLIBC_MODE", mode)
            .env_remove("LD_PRELOAD")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if child.try_wait().unwrap().is_some() {
                let output = child.wait_with_output().unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                // A misspelled --exact filter exits successfully with zero
                // tests. Require the intended child test to actually pass.
                let one_passed = stdout
                    .lines()
                    .any(|line| line.starts_with("test result: ok. 1 passed; 0 failed;"));
                assert!(
                    output.status.success() && one_passed,
                    "{name}/{mode}: {}\nstdout:\n{stdout}\nstderr:\n{stderr}",
                    output.status
                );
                break;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                let output = child.wait_with_output().unwrap();
                panic!(
                    "{name}/{mode}: timed out\nstdout:\n{}\nstderr:\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

#[test]
fn native_math_plugins_match_independent_gnu_numerical_results() {
    isolated(
        "native_math_plugins_match_independent_gnu_numerical_results",
        || {
            type Values = unsafe extern "C" fn(f64, *mut f64, *mut f32) -> usize;
            for got in [false, true] {
                let host = Library::new(false, got, false);
                let native = Library::new(true, got, false);
                // SAFETY: exact generated prototype; 80 output elements exceed
                // the fixture's bounded set of scalar and output-pointer results.
                let oracle: Values =
                    unsafe { std::mem::transmute(host.symbol(c"numerical_values")) };
                let run: Values =
                    unsafe { std::mem::transmute(native.symbol(c"numerical_values")) };
                for input in [0.125, 0.375, 0.625, 0.875] {
                    let (mut expected64, mut expected32) = ([0.0_f64; 80], [0.0_f32; 80]);
                    let (mut actual64, mut actual32) = ([0.0_f64; 80], [0.0_f32; 80]);
                    let count =
                        unsafe { oracle(input, expected64.as_mut_ptr(), expected32.as_mut_ptr()) };
                    let actual_count =
                        unsafe { run(input, actual64.as_mut_ptr(), actual32.as_mut_ptr()) };
                    assert_eq!(actual_count, count);
                    assert_eq!(count, 59);
                    for i in 0..count {
                        assert!(
                            actual64[i].is_finite()
                                && (actual64[i] - expected64[i]).abs()
                                    <= 2e-12 * expected64[i].abs().max(1.0),
                            "double[{i}] input={input}, got={got}: native={} GNU={}",
                            actual64[i],
                            expected64[i]
                        );
                        assert!(
                            actual32[i].is_finite()
                                && (actual32[i] - expected32[i]).abs()
                                    <= 8e-6 * expected32[i].abs().max(1.0),
                            "float[{i}] input={input}, got={got}: native={} GNU={}",
                            actual32[i],
                            expected32[i]
                        );
                    }
                }
            }
        },
    );
}

#[test]
fn native_math_plugins_share_errno_rounding_and_exception_state() {
    isolated(
        "native_math_plugins_share_errno_rounding_and_exception_state",
        || {
            for got in [false, true] {
                for native in [false, true] {
                    let library = Library::new(native, got, false);
                    library.protocol(c"signed_zero_nan_and_domain_errors");
                    library.protocol(c"rounding_and_environment");
                }
            }
        },
    );
}

#[test]
fn native_math_imports_and_dynamic_lookup_use_exact_supported_versions() {
    isolated(
        "native_math_imports_and_dynamic_lookup_use_exact_supported_versions",
        || {
            type Dynamic =
                unsafe extern "C" fn(*const c_char, *const c_char, *mut c_int) -> *mut c_void;
            for got in [false, true] {
                for native in [false, true] {
                    let library = Library::new(native, got, false);
                    // SAFETY: exact C prototype, with a live error output for each call.
                    let lookup: Dynamic =
                        unsafe { std::mem::transmute(library.symbol(c"dynamic")) };
                    for (name, version, address) in exports() {
                        for requested in [None, Some(version)] {
                            // Newer GNU releases may change the default while
                            // retaining our supported version as compatibility.
                            let expected = if native {
                                address.cast_mut().cast::<c_void>()
                            } else if let Some(version) = requested {
                                unsafe {
                                    dlsym_oracle::host_math_addr_versioned(name, version, address)
                                }
                            } else {
                                unsafe { dlsym_oracle::host_math_addr(name, address) }
                            };
                            let requested = requested.map_or(std::ptr::null(), CStr::as_ptr);
                            let mut error = -1;
                            assert_eq!(
                                unsafe { lookup(name.as_ptr(), requested, &mut error) },
                                expected,
                                "{name:?}/{version:?}, native={native}"
                            );
                            assert_eq!(error, 0);
                        }
                        for unsupported in [c"GLIBC_PRIVATE", c"GLIBC_999.0"] {
                            let mut error = -1;
                            assert!(
                                unsafe { lookup(name.as_ptr(), unsupported.as_ptr(), &mut error) }
                                    .is_null(),
                                "{name:?}/{unsupported:?}"
                            );
                            assert_eq!(error, 1);
                        }
                        if native && version != c"GLIBC_2.2.5" {
                            let mut error = -1;
                            assert!(
                                unsafe {
                                    lookup(name.as_ptr(), c"GLIBC_2.2.5".as_ptr(), &mut error)
                                }
                                .is_null(),
                                "unsupported historical {name:?}"
                            );
                            assert_eq!(error, 1);
                        }
                    }
                }
            }
        },
    );
}

// The C x87 entry points are provided by the release ABI.
#[test]
#[cfg(not(debug_assertions))]
fn native_math_plugins_preserve_x87_precision_and_symbol_versions() {
    isolated(
        "native_math_plugins_preserve_x87_precision_and_symbol_versions",
        || {
            for got in [false, true] {
                for native in [false, true] {
                    Library::new(native, got, true).protocol(c"extended_precision");
                }
            }
        },
    );
}
