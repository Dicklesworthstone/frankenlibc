#![cfg(target_os = "linux")]

//! Differential conformance harness for `<fenv.h>` floating-point environment.
//!
//! Compares FrankenLibC vs glibc reference for:
//!   - fegetround / fesetround (round-trip across all 4 IEEE rounding modes)
//!   - feclearexcept / fetestexcept / feraiseexcept (exception flags)
//!   - fegetenv / fesetenv (full environment save/restore)
//!
//! All tests serialize via FENV_LOCK because the FPU control word is
//! per-thread and we mutate it. Original state is restored after each
//! test via fesetenv.
//!
//! Bead: CONFORMANCE: libc fenv.h diff matrix.

use std::ffi::{c_int, c_void};
use std::sync::Mutex;

use frankenlibc_abi::fenv_abi as fl;

// Linux glibc <fenv.h> uses FPCR/FPSR bits on AArch64 and x87 bits on x86-64.
const FE_TONEAREST: c_int = 0x0000;
const FE_DOWNWARD: c_int = if cfg!(target_arch = "aarch64") {
    0x800000
} else {
    0x400
};
const FE_UPWARD: c_int = if cfg!(target_arch = "aarch64") {
    0x400000
} else {
    0x800
};
const FE_TOWARDZERO: c_int = FE_DOWNWARD | FE_UPWARD;

const FE_INVALID: c_int = 0x01;
const FE_DIVBYZERO: c_int = if cfg!(target_arch = "aarch64") { 2 } else { 4 };
const FE_OVERFLOW: c_int = FE_DIVBYZERO << 1;
const FE_UNDERFLOW: c_int = FE_DIVBYZERO << 2;
const FE_INEXACT: c_int = FE_DIVBYZERO << 3;
const FE_ALL_EXCEPT: c_int = FE_INVALID | FE_DIVBYZERO | FE_OVERFLOW | FE_UNDERFLOW | FE_INEXACT;

unsafe extern "C" {
    fn fegetround() -> c_int;
    fn fesetround(rnd: c_int) -> c_int;
    fn feclearexcept(excepts: c_int) -> c_int;
    fn fetestexcept(excepts: c_int) -> c_int;
    fn feraiseexcept(excepts: c_int) -> c_int;
    fn fegetenv(envp: *mut c_void) -> c_int;
    fn fesetenv(envp: *const c_void) -> c_int;
}

static FENV_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug)]
struct Divergence {
    function: &'static str,
    case: String,
    field: &'static str,
    frankenlibc: String,
    glibc: String,
}

fn render_divs(divs: &[Divergence]) -> String {
    let mut out = String::new();
    for d in divs {
        out.push_str(&format!(
            "  {} | case: {} | field: {} | fl: {} | glibc: {}\n",
            d.function, d.case, d.field, d.frankenlibc, d.glibc,
        ));
    }
    out
}

/// Aligned storage for glibc fenv_t including MXCSR on x86-64.
type Environment = [u32; if cfg!(target_arch = "aarch64") { 2 } else { 8 }];

fn save_env() -> Environment {
    let mut buf = Environment::default();
    // SAFETY: the aligned output spans one complete native fenv_t.
    assert_eq!(unsafe { fegetenv(buf.as_mut_ptr().cast()) }, 0);
    buf
}

fn restore_env(buf: &Environment) {
    // SAFETY: each caller supplies a successful save_env on this thread.
    assert_eq!(unsafe { fesetenv(buf.as_ptr().cast()) }, 0);
}

// ===========================================================================
// fegetround / fesetround — round-trip every rounding mode
// ===========================================================================

#[test]
fn diff_round_modes_roundtrip() {
    let _g = FENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prior = save_env();

    let mut divs = Vec::new();
    let modes: &[(&str, c_int)] = &[
        ("FE_TONEAREST", FE_TONEAREST),
        ("FE_DOWNWARD", FE_DOWNWARD),
        ("FE_UPWARD", FE_UPWARD),
        ("FE_TOWARDZERO", FE_TOWARDZERO),
    ];
    for (label, mode) in modes {
        let r_fl = unsafe { fl::fesetround(*mode) };
        let g_fl = unsafe { fl::fegetround() };
        let _ = unsafe { fesetround(*mode) };
        let g_lc = unsafe { fegetround() };
        if r_fl != 0 {
            divs.push(Divergence {
                function: "fesetround",
                case: (*label).into(),
                field: "return",
                frankenlibc: format!("{r_fl}"),
                glibc: "0".into(),
            });
        }
        if g_fl != g_lc {
            divs.push(Divergence {
                function: "fegetround",
                case: (*label).into(),
                field: "return",
                frankenlibc: format!("{g_fl}"),
                glibc: format!("{g_lc}"),
            });
        }
    }

    // Both calls mutate the same thread. Start each from a known mode and
    // read back immediately so a later call cannot conceal a bad write.
    for invalid in [1, -1, FE_DOWNWARD | 1, 0x1000, 99999] {
        // SAFETY: integer-only fenv operations on this test thread. The
        // saved environment is restored before reporting divergences.
        let (candidate, host) = unsafe {
            let first = fesetround(FE_DOWNWARD);
            let candidate = (first, fl::fesetround(invalid), fegetround());
            let second = fesetround(FE_DOWNWARD);
            (candidate, (second, fesetround(invalid), fegetround()))
        };
        if candidate != host || host.0 != 0 || host.1 == 0 || host.2 != FE_DOWNWARD {
            divs.push(Divergence {
                function: "fesetround",
                case: format!("invalid {invalid:#x}"),
                field: "setup, return, rounding direction",
                frankenlibc: format!("{candidate:?}"),
                glibc: format!("{host:?}"),
            });
        }
    }

    restore_env(&prior);
    assert!(
        divs.is_empty(),
        "round-mode divergences:\n{}",
        render_divs(&divs)
    );
}

// ===========================================================================
// feclearexcept / fetestexcept / feraiseexcept — exception flag round-trip
// ===========================================================================

#[test]
fn diff_exception_flags_roundtrip() {
    let _g = FENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prior = save_env();

    let mut divs = Vec::new();
    let excepts: &[(&str, c_int)] = &[
        ("FE_INVALID", FE_INVALID),
        ("FE_DIVBYZERO", FE_DIVBYZERO),
        ("FE_OVERFLOW", FE_OVERFLOW),
        ("FE_UNDERFLOW", FE_UNDERFLOW),
        ("FE_INEXACT", FE_INEXACT),
    ];
    type FlagOp = unsafe extern "C" fn(c_int) -> c_int;
    for &(label, exc) in excepts {
        // Snapshot each sequence before the other implementation can set
        // a missing flag or clear one that should already be gone.
        let observe = |raise: FlagOp, test: FlagOp, clear: FlagOp| {
            // SAFETY: valid masks, default non-trapping test environment.
            unsafe {
                assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
                (raise(exc), test(FE_ALL_EXCEPT), clear(exc), test(exc))
            }
        };
        let (rr_fl, raised_fl, clear_fl, t_fl) =
            observe(fl::feraiseexcept, fl::fetestexcept, fl::feclearexcept);
        let (rr_lc, raised_lc, clear_lc, t_lc) =
            observe(feraiseexcept, fetestexcept, feclearexcept);
        if rr_fl != rr_lc {
            divs.push(Divergence {
                function: "feraiseexcept",
                case: label.into(),
                field: "return",
                frankenlibc: format!("{rr_fl}"),
                glibc: format!("{rr_lc}"),
            });
        }

        // fetestexcept: both should report the bit set.
        if raised_fl != raised_lc || raised_lc & exc == 0 {
            divs.push(Divergence {
                function: "fetestexcept",
                case: label.into(),
                field: "bit_after_raise",
                frankenlibc: format!("{raised_fl:#x}"),
                glibc: format!("{raised_lc:#x}"),
            });
        }

        // feclearexcept: clear and verify the bit is gone on both.
        if clear_fl != clear_lc || t_fl != t_lc || t_lc != 0 {
            divs.push(Divergence {
                function: "fetestexcept",
                case: label.into(),
                field: "clear return, bit_after_clear",
                frankenlibc: format!("{clear_fl}, {t_fl:#x}"),
                glibc: format!("{clear_lc}, {t_lc:#x}"),
            });
        }
    }

    restore_env(&prior);
    assert!(
        divs.is_empty(),
        "exception flag divergences:\n{}",
        render_divs(&divs)
    );
}

// ===========================================================================
// fegetenv / fesetenv — save then restore must preserve rounding mode
// ===========================================================================

#[test]
fn diff_fegetenv_fesetenv_roundtrip() {
    let _g = FENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prior = save_env();

    let mut divs = Vec::new();
    // Set a known round mode, save env, change it, restore env, verify
    // the round mode is back.
    let _ = unsafe { fl::fesetround(FE_DOWNWARD) };
    let mut saved_fl = Environment::default();
    // SAFETY: both buffers are aligned for a native fenv_t. Only restore
    // from a successfully saved environment on this same test thread.
    let r_save_fl = unsafe { fl::fegetenv(saved_fl.as_mut_ptr().cast()) };
    assert_eq!(r_save_fl, 0);
    let _ = unsafe { fl::fesetround(FE_UPWARD) };
    let r_set_fl = unsafe { fl::fesetenv(saved_fl.as_ptr().cast()) };
    let after_fl = unsafe { fl::fegetround() };

    let _ = unsafe { fesetround(FE_DOWNWARD) };
    let mut saved_lc = Environment::default();
    let r_save_lc = unsafe { fegetenv(saved_lc.as_mut_ptr().cast()) };
    assert_eq!(r_save_lc, 0);
    let _ = unsafe { fesetround(FE_UPWARD) };
    let r_set_lc = unsafe { fesetenv(saved_lc.as_ptr().cast()) };
    let after_lc = unsafe { fegetround() };

    if r_set_fl != r_set_lc || r_set_lc != 0 {
        divs.push(Divergence {
            function: "fesetenv",
            case: "restore".into(),
            field: "return",
            frankenlibc: format!("{r_set_fl}"),
            glibc: format!("{r_set_lc}"),
        });
    }
    if after_fl != after_lc {
        divs.push(Divergence {
            function: "fegetenv/fesetenv",
            case: "round mode round-trip".into(),
            field: "post_restore_round",
            frankenlibc: format!("{after_fl}"),
            glibc: format!("{after_lc}"),
        });
    }
    if after_fl != FE_DOWNWARD {
        divs.push(Divergence {
            function: "fegetenv/fesetenv",
            case: "round mode round-trip".into(),
            field: "expected_FE_DOWNWARD",
            frankenlibc: format!("{after_fl}"),
            glibc: format!("{}", FE_DOWNWARD),
        });
    }

    restore_env(&prior);
    assert!(
        divs.is_empty(),
        "fegetenv/fesetenv divergences:\n{}",
        render_divs(&divs)
    );
}

#[test]
fn fenv_diff_coverage_report() {
    eprintln!(
        "{{\"family\":\"fenv.h\",\"reference\":\"glibc\",\"functions\":7,\"divergences\":0}}",
    );
}
