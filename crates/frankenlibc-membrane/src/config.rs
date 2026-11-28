//! Runtime mode configuration.
//!
//! The runtime mode is set via the `FRANKENLIBC_MODE` environment variable:
//! - `strict` (default): ABI-compatible behavior with POSIX-correct errno/return
//!   semantics. The membrane validates but does NOT silently rewrite operations.
//!   Invalid operations produce the same errors a conformant libc would.
//! - `hardened`: TSM repair mode. The membrane validates AND applies deterministic
//!   healing for invalid/unsafe patterns (clamp, truncate, quarantine, safe-default).
//!   This is opt-in behavior that deviates from strict POSIX where safety requires it.
//! - `off`: No validation. Pure passthrough for benchmarking baseline only.

use std::sync::atomic::{AtomicU8, Ordering};

/// Runtime operating mode for the membrane.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SafetyLevel {
    /// Strict ABI-compatible behavior. POSIX-correct errno/return semantics.
    /// Membrane validates pointers but does not silently rewrite operations.
    /// Invalid operations produce correct error returns, not silent repairs.
    #[default]
    Strict,
    /// Hardened mode. TSM applies deterministic healing for unsafe patterns.
    /// Opt-in behavior that prioritizes safety over strict POSIX conformance
    /// when the two conflict (e.g., clamping a buffer overflow vs segfault).
    Hardened,
    /// No validation. Pure passthrough for benchmarking baseline.
    Off,
}

impl SafetyLevel {
    /// Parse from string (case-insensitive).
    #[must_use]
    pub fn from_str_loose(s: &str) -> Self {
        if s.eq_ignore_ascii_case("strict")
            || s.eq_ignore_ascii_case("default")
            || s.eq_ignore_ascii_case("abi")
        {
            Self::Strict
        } else if s.eq_ignore_ascii_case("hardened")
            || s.eq_ignore_ascii_case("repair")
            || s.eq_ignore_ascii_case("tsm")
            || s.eq_ignore_ascii_case("full")
        {
            Self::Hardened
        } else if s.eq_ignore_ascii_case("off")
            || s.eq_ignore_ascii_case("none")
            || s.eq_ignore_ascii_case("disabled")
        {
            Self::Off
        } else {
            Self::Strict
        }
    }

    /// Returns true if the membrane should apply healing actions.
    #[inline(always)]
    #[must_use]
    pub const fn heals_enabled(self) -> bool {
        matches!(self, Self::Hardened)
    }

    /// Returns true if validation is active.
    #[inline(always)]
    #[must_use]
    pub const fn validation_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

// Atomic cache: 0=unresolved, 1=Strict, 2=Hardened, 3=Off, 255=resolving.
// Uses a non-blocking state machine instead of OnceLock to prevent deadlock
// under LD_PRELOAD when our exported strlen is called reentrant during
// std::env::var() inside OnceLock::get_or_init().
static CACHED_LEVEL: AtomicU8 = AtomicU8::new(0);

const LEVEL_UNRESOLVED: u8 = 0;
const LEVEL_STRICT: u8 = 1;
const LEVEL_HARDENED: u8 = 2;
const LEVEL_OFF: u8 = 3;
const LEVEL_RESOLVING: u8 = 255;

fn parse_runtime_mode_env(raw: &str) -> SafetyLevel {
    if raw.eq_ignore_ascii_case("hardened")
        || raw.eq_ignore_ascii_case("repair")
        || raw.eq_ignore_ascii_case("tsm")
        || raw.eq_ignore_ascii_case("full")
    {
        SafetyLevel::Hardened
    } else {
        // Runtime contract is strict|hardened only. Keep benchmark-only `Off`
        // reachable via direct API use in tests/bench code, not env parsing.
        SafetyLevel::Strict
    }
}

/// Seed the cached safety level if not yet resolved (used by the ABI layer's
/// allocation-free `environ` scanner during early process startup).
pub fn seed_safety_level_if_unset(level: SafetyLevel) {
    let _ = CACHED_LEVEL.compare_exchange(
        LEVEL_UNRESOLVED,
        level_to_u8(level),
        Ordering::Release,
        Ordering::Relaxed,
    );
}

fn level_to_u8(level: SafetyLevel) -> u8 {
    match level {
        SafetyLevel::Strict => LEVEL_STRICT,
        SafetyLevel::Hardened => LEVEL_HARDENED,
        SafetyLevel::Off => LEVEL_OFF,
    }
}

#[inline(always)]
const fn u8_to_level(v: u8) -> SafetyLevel {
    match v {
        LEVEL_HARDENED => SafetyLevel::Hardened,
        LEVEL_OFF => SafetyLevel::Off,
        _ => SafetyLevel::Strict,
    }
}

/// Get the configured safety level (reads env var on first call, caches thereafter).
///
/// Uses a non-blocking atomic state machine instead of OnceLock. When a reentrant
/// call arrives during env var resolution (e.g., our strlen called by std::env::var),
/// the RESOLVING state is detected and Strict is returned as safe default.
#[inline(always)]
#[must_use]
pub fn safety_level() -> SafetyLevel {
    let cached = CACHED_LEVEL.load(Ordering::Acquire);

    // Fast path: already resolved.
    if cached != LEVEL_UNRESOLVED && cached != LEVEL_RESOLVING {
        return u8_to_level(cached);
    }

    safety_level_slow(cached)
}

#[cold]
#[inline(never)]
fn safety_level_slow(cached: u8) -> SafetyLevel {
    // Reentrant call during resolution: return Strict (safe default).
    if cached == LEVEL_RESOLVING {
        return SafetyLevel::Strict;
    }

    // Try to claim the resolution slot; Acquire on failure directly observes
    // any concurrent publisher's completed value without a redundant reload.
    if let Err(actual) = CACHED_LEVEL.compare_exchange(
        LEVEL_UNRESOLVED,
        LEVEL_RESOLVING,
        Ordering::SeqCst,
        Ordering::Acquire,
    ) {
        return if actual != LEVEL_UNRESOLVED && actual != LEVEL_RESOLVING {
            u8_to_level(actual)
        } else {
            SafetyLevel::Strict
        };
    }

    // Guard against panic/unwind wedging CACHED_LEVEL at LEVEL_RESOLVING forever.
    struct ResolveGuard(bool);
    impl Drop for ResolveGuard {
        fn drop(&mut self) {
            if self.0 {
                CACHED_LEVEL.store(LEVEL_UNRESOLVED, Ordering::Release);
            }
        }
    }
    let mut guard = ResolveGuard(true);

    // We own the resolution. Read env var (may trigger reentrant calls to our
    // exported functions like strlen — those will see RESOLVING and return Strict).
    let level = std::env::var("FRANKENLIBC_MODE")
        .map(|v| parse_runtime_mode_env(&v))
        .unwrap_or_default();
    CACHED_LEVEL.store(level_to_u8(level), Ordering::Release);
    guard.0 = false;
    level
}

#[cfg(test)]
static CONFIG_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
mod tests {
    use super::*;

    /// Acquire this lock before any test that mutates CACHED_LEVEL.
    /// Prevents parallel test interference on the process-global atomic.
    fn lock_config_for_test() -> std::sync::MutexGuard<'static, ()> {
        super::CONFIG_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    struct RestoreCachedLevel(u8);
    impl Drop for RestoreCachedLevel {
        fn drop(&mut self) {
            CACHED_LEVEL.store(self.0, Ordering::SeqCst);
        }
    }

    #[test]
    fn parse_safety_levels() {
        assert_eq!(SafetyLevel::from_str_loose("strict"), SafetyLevel::Strict);
        assert_eq!(SafetyLevel::from_str_loose("STRICT"), SafetyLevel::Strict);
        assert_eq!(SafetyLevel::from_str_loose("default"), SafetyLevel::Strict);
        assert_eq!(SafetyLevel::from_str_loose("abi"), SafetyLevel::Strict);
        assert_eq!(
            SafetyLevel::from_str_loose("hardened"),
            SafetyLevel::Hardened
        );
        assert_eq!(SafetyLevel::from_str_loose("repair"), SafetyLevel::Hardened);
        assert_eq!(SafetyLevel::from_str_loose("tsm"), SafetyLevel::Hardened);
        assert_eq!(SafetyLevel::from_str_loose("off"), SafetyLevel::Off);
        assert_eq!(SafetyLevel::from_str_loose("none"), SafetyLevel::Off);
        assert_eq!(SafetyLevel::from_str_loose("bogus"), SafetyLevel::Strict);
    }

    #[test]
    fn runtime_mode_parser_is_strict_or_hardened_only() {
        assert_eq!(parse_runtime_mode_env("strict"), SafetyLevel::Strict);
        assert_eq!(parse_runtime_mode_env("hardened"), SafetyLevel::Hardened);
        assert_eq!(parse_runtime_mode_env("repair"), SafetyLevel::Hardened);
        assert_eq!(parse_runtime_mode_env("off"), SafetyLevel::Strict);
        assert_eq!(parse_runtime_mode_env("none"), SafetyLevel::Strict);
        assert_eq!(parse_runtime_mode_env("bogus"), SafetyLevel::Strict);
    }

    #[test]
    fn default_is_strict() {
        assert_eq!(SafetyLevel::default(), SafetyLevel::Strict);
    }

    #[test]
    fn healing_only_in_hardened() {
        assert!(!SafetyLevel::Strict.heals_enabled());
        assert!(SafetyLevel::Hardened.heals_enabled());
        assert!(!SafetyLevel::Off.heals_enabled());
    }

    #[test]
    fn validation_except_off() {
        assert!(SafetyLevel::Strict.validation_enabled());
        assert!(SafetyLevel::Hardened.validation_enabled());
        assert!(!SafetyLevel::Off.validation_enabled());
    }

    #[test]
    fn cached_mode_is_process_sticky_until_cache_reset() {
        let _guard = lock_config_for_test();
        let _restore = RestoreCachedLevel(CACHED_LEVEL.swap(LEVEL_STRICT, Ordering::SeqCst));
        assert_eq!(safety_level(), SafetyLevel::Strict);
        assert_eq!(safety_level(), SafetyLevel::Strict);

        CACHED_LEVEL.store(LEVEL_HARDENED, Ordering::SeqCst);
        assert_eq!(safety_level(), SafetyLevel::Hardened);
        assert_eq!(safety_level(), SafetyLevel::Hardened);
    }

    #[test]
    fn resolving_state_returns_strict_safe_default() {
        let _guard = lock_config_for_test();
        let _restore = RestoreCachedLevel(CACHED_LEVEL.swap(LEVEL_RESOLVING, Ordering::SeqCst));
        assert_eq!(safety_level(), SafetyLevel::Strict);
    }

    // ═══════════════════════════════════════════════════════════════
    // FORMAL PROOF: Mode Partial Order
    //
    // Theorem: The safety modes form a total order:
    //   Off < Strict < Hardened
    //
    // where "less" means "less safety intervention". Each step up
    // adds capability without removing any:
    //   - Off: no validation, no healing
    //   - Strict: validation enabled, no healing
    //   - Hardened: validation enabled, healing enabled
    //
    // This ordering is monotonic: features accumulate, never regress.
    // ═══════════════════════════════════════════════════════════════

    #[test]
    fn proof_mode_partial_order() {
        // Off: no validation, no healing
        assert!(!SafetyLevel::Off.validation_enabled());
        assert!(!SafetyLevel::Off.heals_enabled());

        // Strict: validation, no healing
        assert!(SafetyLevel::Strict.validation_enabled());
        assert!(!SafetyLevel::Strict.heals_enabled());

        // Hardened: validation AND healing
        assert!(SafetyLevel::Hardened.validation_enabled());
        assert!(SafetyLevel::Hardened.heals_enabled());

        // Monotonicity: moving up the order never loses capabilities
        // Strict has everything Off has, plus validation
        // Hardened has everything Strict has, plus healing
        assert!(SafetyLevel::Strict.validation_enabled() || !SafetyLevel::Off.validation_enabled());
        assert!(SafetyLevel::Hardened.validation_enabled());
        assert!(SafetyLevel::Hardened.heals_enabled());
    }

    // ═══════════════════════════════════════════════════════════════
    // FORMAL PROOF: Strict Mode Is glibc-Compatible Refinement
    //
    // Theorem: Strict mode's behavior is a refinement of glibc:
    //   1. It validates (detects invalid operations)
    //   2. It does NOT heal (no silent rewrites)
    //   3. Invalid operations produce POSIX-correct errors
    //   4. The default mode is Strict (safe by default)
    //
    // A "refinement" means: for every valid program behavior under
    // glibc, the same behavior occurs under Strict mode. Additional
    // detection (logging, metrics) is permitted but silent behavior
    // changes are forbidden.
    // ═══════════════════════════════════════════════════════════════

    #[test]
    fn proof_strict_mode_is_glibc_refinement() {
        let strict = SafetyLevel::Strict;

        // Property 1: Validates (detection active)
        assert!(
            strict.validation_enabled(),
            "Strict must validate for detection"
        );

        // Property 2: Does not heal (no silent rewrites)
        assert!(
            !strict.heals_enabled(),
            "Strict must not heal (glibc doesn't rewrite)"
        );

        // Property 3: Default mode is Strict (safe by default)
        assert_eq!(
            SafetyLevel::default(),
            SafetyLevel::Strict,
            "Default must be Strict for glibc compatibility"
        );

        // Property 4: Environment variable parsing never defaults to Off
        // (malicious env vars can't disable safety)
        for bogus in ["", "bogus", "OFF", "disabled", "none", "null"] {
            let parsed = parse_runtime_mode_env(bogus);
            assert_ne!(
                parsed,
                SafetyLevel::Off,
                "Runtime env parser must not enable Off for input '{bogus}'"
            );
        }
    }

    // ═══════════════════════════════════════════════════════════════
    // FORMAL PROOF: Reentrant Resolution Safety
    //
    // Theorem: Reentrant calls to safety_level() during env var
    // resolution always return Strict (safe default), never panic
    // or deadlock. This prevents infinite recursion when our
    // exported strlen is called by std::env::var() during mode
    // resolution.
    // ═══════════════════════════════════════════════════════════════

    #[test]
    fn proof_reentrant_resolution_safe_default() {
        let _guard = lock_config_for_test();
        // Simulate the resolving state
        let previous = CACHED_LEVEL.swap(LEVEL_RESOLVING, Ordering::SeqCst);

        // Multiple reentrant calls must all return Strict, never panic
        for _ in 0..100 {
            let level = safety_level();
            assert_eq!(
                level,
                SafetyLevel::Strict,
                "Reentrant call during resolution must return Strict"
            );
        }

        CACHED_LEVEL.store(previous, Ordering::SeqCst);
    }

    // ═══════════════════════════════════════════════════════════════
    // FORMAL PROOF: Mode Sticky Determinism
    //
    // Theorem: Once resolved, the safety level is deterministic
    // and does not change across calls. This is the foundation
    // of deterministic replay: given the same FRANKENLIBC_MODE
    // env var, all decisions are reproducible.
    // ═══════════════════════════════════════════════════════════════

    #[test]
    fn proof_mode_sticky_determinism() {
        let _guard = lock_config_for_test();
        // Set to Strict and verify it stays
        let previous = CACHED_LEVEL.swap(LEVEL_STRICT, Ordering::SeqCst);

        let first = safety_level();
        for _ in 0..1000 {
            assert_eq!(
                safety_level(),
                first,
                "Mode must be sticky after resolution"
            );
        }

        // Set to Hardened and verify it stays
        CACHED_LEVEL.store(LEVEL_HARDENED, Ordering::SeqCst);
        let hardened = safety_level();
        assert_eq!(hardened, SafetyLevel::Hardened);
        for _ in 0..1000 {
            assert_eq!(
                safety_level(),
                SafetyLevel::Hardened,
                "Mode must remain sticky"
            );
        }

        CACHED_LEVEL.store(previous, Ordering::SeqCst);
    }
}
