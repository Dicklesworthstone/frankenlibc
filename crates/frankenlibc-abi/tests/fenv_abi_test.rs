#![cfg(target_os = "linux")]

//! Integration tests for `<fenv.h>` ABI entrypoints.

use std::ffi::c_void;

use frankenlibc_abi::fenv_abi::{
    FexceptT, feclearexcept, fegetenv, fegetexceptflag, fegetround, feholdexcept, feraiseexcept,
    fesetenv, fesetexceptflag, fesetround, fetestexcept, feupdateenv,
};

// Linux glibc <fenv.h>. Keep testing the extra x86 denormal operand bit
// in the full hardware mask used by these implementation tests.
const FE_INVALID: i32 = 0x01;
const FE_DIVBYZERO: i32 = if cfg!(target_arch = "aarch64") { 2 } else { 4 };
const FE_ALL_EXCEPT: i32 = if cfg!(target_arch = "aarch64") {
    0x1f
} else {
    0x3f
};
const FE_TONEAREST: i32 = 0x0000;
const FE_DOWNWARD: i32 = if cfg!(target_arch = "aarch64") {
    0x800000
} else {
    0x400
};
const FE_UPWARD: i32 = if cfg!(target_arch = "aarch64") {
    0x400000
} else {
    0x800
};
const FE_TOWARDZERO: i32 = FE_DOWNWARD | FE_UPWARD;
const GLIBC_FENV_BYTES: usize = if cfg!(target_arch = "aarch64") { 8 } else { 32 };

unsafe fn malloc_tracked_zeroed_bytes(len: usize) -> *mut c_void {
    let raw = unsafe { frankenlibc_abi::malloc_abi::malloc(len) }.cast::<u8>();
    assert!(!raw.is_null());
    unsafe { std::ptr::write_bytes(raw, 0, len) };
    raw.cast()
}

fn assert_known_short(raw: *const c_void, required: usize) {
    let remaining =
        frankenlibc_abi::malloc_abi::malloc_known_remaining_for_tests(raw).unwrap_or(usize::MAX);
    assert_ne!(
        remaining,
        usize::MAX,
        "test allocation should be tracked by malloc metadata"
    );
    assert!(
        remaining < required,
        "test allocation should expose {remaining} tracked bytes, less than required {required}"
    );
}

unsafe fn free_tracked(raw: *mut c_void) {
    unsafe { frankenlibc_abi::malloc_abi::free(raw) };
}

struct RoundingGuard {
    saved_mode: i32,
}

impl RoundingGuard {
    fn new() -> Self {
        // SAFETY: reads process FPU rounding mode and does not mutate memory.
        let saved_mode = unsafe { fegetround() };
        assert_ne!(saved_mode, -1, "fegetround should be available");
        Self { saved_mode }
    }
}

impl Drop for RoundingGuard {
    fn drop(&mut self) {
        // SAFETY: restores previously observed mode.
        let _ = unsafe { fesetround(self.saved_mode) };
    }
}

#[test]
fn fesetround_round_trips_supported_modes() {
    let _guard = RoundingGuard::new();
    let mut switched_modes = 0;

    for mode in [FE_TONEAREST, FE_UPWARD, FE_DOWNWARD, FE_TOWARDZERO] {
        // SAFETY: setting process rounding mode is defined by fenv API.
        let rc = unsafe { fesetround(mode) };
        if rc == 0 {
            switched_modes += 1;
            // SAFETY: reads process FPU rounding mode.
            let current = unsafe { fegetround() };
            assert_eq!(current, mode);
        }
    }

    assert!(
        switched_modes > 0,
        "expected at least one supported rounding mode transition"
    );
}

#[test]
fn fesetround_rejects_invalid_mode() {
    let _guard = RoundingGuard::new();
    // SAFETY: the integer argument is validated before either control
    // register is written. The guard restores this thread's rounding mode.
    unsafe {
        assert_eq!(fesetround(FE_DOWNWARD), 0);
        for invalid in [1, -1, FE_DOWNWARD | 1, 0x1000, i32::MAX] {
            let result = fesetround(invalid);
            assert_ne!(result, 0, "accepted {invalid:#x}");
            #[cfg(target_arch = "x86_64")]
            assert_eq!(result, 1, "GNU rejection of {invalid:#x}");
            assert_eq!(fegetround(), FE_DOWNWARD);
        }
    }
}

#[test]
fn exception_flags_raise_and_clear() {
    // SAFETY: clearing/testing/raising exception flags is defined by fenv API.
    unsafe {
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), 0);

        assert_eq!(feraiseexcept(FE_DIVBYZERO), 0);
        let raised = fetestexcept(FE_DIVBYZERO);
        assert_ne!(raised & FE_DIVBYZERO, 0);

        assert_eq!(feclearexcept(FE_DIVBYZERO), 0);
        assert_eq!(fetestexcept(FE_DIVBYZERO), 0);
    }
}

#[test]
fn exceptflag_round_trip_restores_flag_bits() {
    // SAFETY: byte buffers are large enough for `fexcept_t` payload on glibc targets.
    unsafe {
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(feraiseexcept(FE_INVALID), 0);

        let mut saved: FexceptT = 0;
        assert_eq!(fegetexceptflag(&mut saved, FE_INVALID), 0);

        assert_eq!(feclearexcept(FE_INVALID), 0);
        assert_eq!(fetestexcept(FE_INVALID), 0);

        assert_eq!(fesetexceptflag(&saved, FE_INVALID), 0);
        let restored = fetestexcept(FE_INVALID);
        assert_ne!(restored & FE_INVALID, 0);

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
    }
}

#[test]
fn null_pointer_contracts_are_enforced_for_pointer_outputs() {
    // SAFETY: null pointers should be rejected by ABI guard code.
    unsafe {
        assert_eq!(fegetexceptflag(std::ptr::null_mut(), FE_ALL_EXCEPT), -1);
        assert_eq!(fesetexceptflag(std::ptr::null(), FE_ALL_EXCEPT), -1);
        assert_eq!(fegetenv(std::ptr::null_mut()), -1);
        assert_eq!(feholdexcept(std::ptr::null_mut()), -1);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn exception_flag_access_rejects_tracked_short_buffers() {
    let required = std::mem::size_of::<FexceptT>();
    let raw = unsafe { malloc_tracked_zeroed_bytes(required - 1) };
    assert_known_short(raw, required);

    unsafe {
        assert_eq!(fegetexceptflag(raw.cast(), FE_ALL_EXCEPT), -1);
        assert_eq!(fesetexceptflag(raw.cast(), FE_ALL_EXCEPT), -1);
        free_tracked(raw);
    }
}

#[test]
#[ignore = "requires real hardened mode bounds checking (bd-q3snos)"]
fn environment_access_rejects_tracked_short_buffers() {
    let raw = unsafe { malloc_tracked_zeroed_bytes(GLIBC_FENV_BYTES - 1) };
    assert_known_short(raw, GLIBC_FENV_BYTES);

    unsafe {
        assert_eq!(fegetenv(raw), -1);
        assert_eq!(fesetenv(raw.cast_const()), -1);
        assert_eq!(feholdexcept(raw), -1);
        assert_eq!(feupdateenv(raw.cast_const()), -1);
        free_tracked(raw);
    }
}

#[test]
fn fegetenv_and_fesetenv_restore_rounding_state() {
    let _guard = RoundingGuard::new();

    // SAFETY: `env` buffer is large enough for glibc `fenv_t`; pointer is valid for read/write.
    unsafe {
        let original = fegetround();
        let mut env = [0_u32; GLIBC_FENV_BYTES / 4];
        assert_eq!(fegetenv(env.as_mut_ptr().cast::<c_void>()), 0);

        if fesetround(FE_UPWARD) == 0 {
            assert_eq!(fegetround(), FE_UPWARD);
            assert_eq!(fesetenv(env.as_ptr().cast::<c_void>()), 0);
            assert_eq!(fegetround(), original);
        }
    }
}

#[test]
fn feholdexcept_and_feupdateenv_round_trip_saved_exceptions() {
    // SAFETY: `env` buffer is large enough for glibc `fenv_t`; pointer is valid for read/write.
    unsafe {
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(feraiseexcept(FE_DIVBYZERO), 0);
        assert_ne!(fetestexcept(FE_DIVBYZERO) & FE_DIVBYZERO, 0);

        let mut env = [0_u32; GLIBC_FENV_BYTES / 4];
        assert_eq!(feholdexcept(env.as_mut_ptr().cast::<c_void>()), 0);
        assert_eq!(fetestexcept(FE_ALL_EXCEPT), 0);

        assert_eq!(feupdateenv(env.as_ptr().cast::<c_void>()), 0);
        assert_ne!(fetestexcept(FE_DIVBYZERO) & FE_DIVBYZERO, 0);

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
    }
}

// ---------------------------------------------------------------------------
// Multiple exception flags
// ---------------------------------------------------------------------------

#[test]
fn raise_multiple_exceptions_and_test_individually() {
    unsafe {
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);

        // Raise both invalid and divbyzero
        assert_eq!(feraiseexcept(FE_INVALID | FE_DIVBYZERO), 0);

        // Both should be set
        let flags = fetestexcept(FE_INVALID | FE_DIVBYZERO);
        assert_ne!(flags & FE_INVALID, 0, "FE_INVALID should be raised");
        assert_ne!(flags & FE_DIVBYZERO, 0, "FE_DIVBYZERO should be raised");

        // Clear only one
        assert_eq!(feclearexcept(FE_INVALID), 0);
        assert_eq!(fetestexcept(FE_INVALID), 0, "FE_INVALID should be cleared");
        assert_ne!(
            fetestexcept(FE_DIVBYZERO) & FE_DIVBYZERO,
            0,
            "FE_DIVBYZERO should remain"
        );

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
    }
}

#[test]
fn feclearexcept_zero_is_noop() {
    unsafe {
        assert_eq!(feclearexcept(0), 0);
    }
}

#[test]
fn feraiseexcept_zero_is_noop() {
    unsafe {
        assert_eq!(feraiseexcept(0), 0);
    }
}

#[test]
fn fegetround_returns_valid_mode() {
    let mode = unsafe { fegetround() };
    assert!(
        mode == FE_TONEAREST || mode == FE_DOWNWARD || mode == FE_UPWARD || mode == FE_TOWARDZERO,
        "fegetround should return a known rounding mode, got {mode}"
    );
}

// ---------------------------------------------------------------------------
// Exception flag isolation
// ---------------------------------------------------------------------------

#[test]
fn clear_one_exception_preserves_others() {
    unsafe {
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        // Raise invalid and divbyzero
        assert_eq!(feraiseexcept(FE_INVALID | FE_DIVBYZERO), 0);

        // Clear only divbyzero
        assert_eq!(feclearexcept(FE_DIVBYZERO), 0);

        // Invalid should still be set
        assert_ne!(
            fetestexcept(FE_INVALID) & FE_INVALID,
            0,
            "FE_INVALID should remain after clearing FE_DIVBYZERO"
        );
        // Divbyzero should be cleared
        assert_eq!(
            fetestexcept(FE_DIVBYZERO) & FE_DIVBYZERO,
            0,
            "FE_DIVBYZERO should be cleared"
        );

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
    }
}

#[test]
fn fetestexcept_returns_only_requested_flags() {
    unsafe {
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(feraiseexcept(FE_INVALID | FE_DIVBYZERO), 0);

        // Test for only FE_INVALID — should not include FE_DIVBYZERO
        let result = fetestexcept(FE_INVALID);
        assert_ne!(result & FE_INVALID, 0);
        assert_eq!(
            result & FE_DIVBYZERO,
            0,
            "fetestexcept(FE_INVALID) should not report FE_DIVBYZERO"
        );

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
    }
}

// ---------------------------------------------------------------------------
// Rounding mode edge cases
// ---------------------------------------------------------------------------

#[test]
fn fesetround_all_modes_round_trip() {
    let _guard = RoundingGuard::new();
    let modes = [FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO];

    for &mode in &modes {
        unsafe {
            let rc = fesetround(mode);
            assert_eq!(rc, 0, "fesetround({mode}) should succeed");
            let current = fegetround();
            assert_eq!(
                current, mode,
                "fegetround after fesetround({mode}) should return {mode}"
            );
        }
    }
}

#[test]
fn fesetround_zero_is_tonearest() {
    let _guard = RoundingGuard::new();
    unsafe {
        let rc = fesetround(0);
        assert_eq!(rc, 0, "fesetround(0) should succeed");
        let mode = fegetround();
        assert_eq!(mode, FE_TONEAREST, "mode 0 should be FE_TONEAREST");
    }
}

// ---------------------------------------------------------------------------
// Environment save/restore with exceptions
// ---------------------------------------------------------------------------

#[test]
fn fegetenv_fesetenv_restores_exception_flags() {
    unsafe {
        // Start clean
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(feraiseexcept(FE_INVALID), 0);

        // Save environment with FE_INVALID set
        let mut env = [0_u32; GLIBC_FENV_BYTES / 4];
        assert_eq!(fegetenv(env.as_mut_ptr().cast::<c_void>()), 0);

        // Clear exceptions
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(fetestexcept(FE_INVALID), 0);

        // Restore environment — FE_INVALID should come back
        assert_eq!(fesetenv(env.as_ptr().cast::<c_void>()), 0);
        assert_ne!(
            fetestexcept(FE_INVALID) & FE_INVALID,
            0,
            "FE_INVALID should be restored by fesetenv"
        );

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
    }
}

#[test]
fn feholdexcept_clears_all_exceptions() {
    unsafe {
        // Raise some exceptions
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(feraiseexcept(FE_INVALID | FE_DIVBYZERO), 0);

        // feholdexcept should save state and clear
        let mut env = [0_u32; GLIBC_FENV_BYTES / 4];
        assert_eq!(feholdexcept(env.as_mut_ptr().cast::<c_void>()), 0);

        // All exceptions should be cleared
        assert_eq!(
            fetestexcept(FE_ALL_EXCEPT),
            0,
            "feholdexcept should clear all exception flags"
        );

        // Restore
        assert_eq!(feupdateenv(env.as_ptr().cast::<c_void>()), 0);

        // Original exceptions should be restored
        assert_ne!(fetestexcept(FE_INVALID) & FE_INVALID, 0);
        assert_ne!(fetestexcept(FE_DIVBYZERO) & FE_DIVBYZERO, 0);

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
    }
}

// ---------------------------------------------------------------------------
// Exception flag get/set round-trip
// ---------------------------------------------------------------------------

#[test]
fn fegetexceptflag_fesetexceptflag_round_trip_multiple() {
    unsafe {
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(feraiseexcept(FE_DIVBYZERO | FE_INVALID), 0);

        // Save both flags
        let mut saved: FexceptT = 0;
        assert_eq!(fegetexceptflag(&mut saved, FE_DIVBYZERO | FE_INVALID), 0);

        // Clear them
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);

        // Restore both
        assert_eq!(fesetexceptflag(&saved, FE_DIVBYZERO | FE_INVALID), 0);
        assert_ne!(fetestexcept(FE_DIVBYZERO) & FE_DIVBYZERO, 0);
        assert_ne!(fetestexcept(FE_INVALID) & FE_INVALID, 0);

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
    }
}

#[test]
fn feclearexcept_all_then_test_returns_zero() {
    unsafe {
        // Raise everything then clear everything
        assert_eq!(feraiseexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(
            fetestexcept(FE_ALL_EXCEPT),
            0,
            "all exceptions should be cleared"
        );
    }
}

#[test]
fn fesetround_preserves_exception_flags() {
    let _guard = RoundingGuard::new();
    unsafe {
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(feraiseexcept(FE_INVALID), 0);

        // Changing rounding mode should not clear exception flags.
        assert_eq!(fesetround(FE_UPWARD), 0);
        assert_ne!(
            fetestexcept(FE_INVALID) & FE_INVALID,
            0,
            "rounding mode change should not clear FE_INVALID"
        );

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
    }
}

#[test]
fn fesetround_negative_is_rejected() {
    let _guard = RoundingGuard::new();
    assert_ne!(
        unsafe { fesetround(-1) },
        0,
        "fesetround(-1) should be rejected"
    );
}

#[test]
fn fesetenv_null_is_rejected() {
    unsafe {
        assert_eq!(fesetenv(std::ptr::null()), -1);
    }
}

#[test]
fn feupdateenv_null_is_rejected() {
    unsafe {
        assert_eq!(feupdateenv(std::ptr::null()), -1);
    }
}

#[test]
fn fetestexcept_zero_returns_zero() {
    unsafe {
        // Testing for no flags should always return 0.
        assert_eq!(fetestexcept(0), 0);
    }
}

#[test]
fn feraiseexcept_all_then_test_each_individually() {
    unsafe {
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
        assert_eq!(feraiseexcept(FE_ALL_EXCEPT), 0);

        // Each individual flag should be set.
        assert_ne!(fetestexcept(FE_INVALID) & FE_INVALID, 0);
        assert_ne!(fetestexcept(FE_DIVBYZERO) & FE_DIVBYZERO, 0);

        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);
    }
}

#[test]
fn fegetenv_repeated_calls_are_deterministic() {
    unsafe {
        assert_eq!(feclearexcept(FE_ALL_EXCEPT), 0);

        let mut env1 = [0_u32; GLIBC_FENV_BYTES / 4];
        let mut env2 = [0_u32; GLIBC_FENV_BYTES / 4];
        assert_eq!(fegetenv(env1.as_mut_ptr().cast::<c_void>()), 0);
        assert_eq!(fegetenv(env2.as_mut_ptr().cast::<c_void>()), 0);

        // Both snapshots should be identical.
        assert_eq!(
            env1[..],
            env2[..],
            "repeated fegetenv should produce same state"
        );
    }
}

/// `fesetenv(FE_DFL_ENV)` restores the default environment, i.e. round-to-nearest.
///
/// bd-xh08pf burn-down: `fenv_abi`'s inline `#[cfg(test)]` block never compiled
/// (lib.rs declares the module `#[cfg(not(test))]`, so the two cfgs are mutually
/// exclusive), stranding 11 tests. Ten of them assert conditions this file
/// already covers under other names — see the map left in `fenv_abi.rs`. This is
/// the one that did not: the FE_DFL_ENV sentinel path through `fesetenv`.
///
/// `conformance_fenv_traps` exercises FE_DFL_MODE through `fesetmode`, which is a
/// different entry point with a different argument type, so it does not reach
/// this branch.
///
/// The sentinel is `(const fenv_t *) -1`, which C spells FE_DFL_ENV; it is passed
/// here as the same bit pattern rather than by reaching into the module's private
/// constant.
#[test]
fn fesetenv_with_fe_dfl_env_resets_to_default_rounding() {
    let fe_dfl_env = usize::MAX as *const std::ffi::c_void;

    // SAFETY: rounding mode is per-thread architectural state; libtest gives this
    // test its own thread, and the original mode is restored below.
    let original = unsafe { fegetround() };

    // SAFETY: a supported mode, so this must succeed.
    assert_eq!(unsafe { fesetround(FE_TOWARDZERO) }, 0);
    assert_eq!(unsafe { fegetround() }, FE_TOWARDZERO);

    // SAFETY: FE_DFL_ENV is the documented sentinel, not a dereferenceable pointer.
    assert_eq!(
        unsafe { fesetenv(fe_dfl_env) },
        0,
        "fesetenv(FE_DFL_ENV) must succeed"
    );
    assert_eq!(
        unsafe { fegetround() },
        FE_TONEAREST,
        "FE_DFL_ENV is the DEFAULT environment, so rounding returns to nearest — \
         if this reads FE_TOWARDZERO the reset had no effect"
    );

    // SAFETY: restore what this thread started with.
    unsafe { fesetround(original) };
}
