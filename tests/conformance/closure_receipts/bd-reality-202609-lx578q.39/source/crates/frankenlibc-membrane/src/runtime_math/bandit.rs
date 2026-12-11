//! Constrained bandit router for validation depth selection.

use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU64, Ordering};

use crate::config::SafetyLevel;

use super::{ApiFamily, ValidationProfile};

const ARM_COUNT: usize = 2;
const ARM_FAST: usize = 0;
const ARM_FULL: usize = 1;

// `profile_state` encodes both initial exploration and the warmed UCB choice so
// `select_profile` needs one atomic load in every non-gated state. Values 0/1
// deliberately match the arm indices returned by `compute_ucb_profile`.
const STATE_CACHED_FAST: u8 = ARM_FAST as u8;
const STATE_CACHED_FULL: u8 = ARM_FULL as u8;
const STATE_EXPLORE_NONE: u8 = 2;
const STATE_EXPLORE_FAST_ONLY: u8 = 3;
const STATE_EXPLORE_FULL_ONLY: u8 = 4;

/// Cadence at which UCB scores are recomputed per family.
/// Every 64 observations per family, the expensive ln+sqrt computation
/// runs once and the preferred profile is cached for the hot path.
const UCB_RECOMPUTE_CADENCE: u64 = 64;

/// Online router selecting `Fast` vs `Full` validation profiles.
///
/// **Hot-path discipline:** `select_profile()` reads only from a per-family
/// atomic cache (single load, ~1-2ns) after hard safety gates. The expensive
/// UCB computation (ln + 2×sqrt + 2×f64 divisions) runs on cadence inside
/// `observe()` every 64 calls per family.
pub struct ConstrainedBanditRouter {
    pulls: [AtomicU64; ApiFamily::COUNT * ARM_COUNT],
    utility_milli: [AtomicI64; ApiFamily::COUNT * ARM_COUNT],
    /// Total pulls per family (sum of fast + full), for cadenced recomputation.
    family_pulls: [AtomicU64; ApiFamily::COUNT],
    /// Exploration state or cached UCB-preferred profile per family.
    /// Updated during initial exploration and on cadence in `observe()`.
    profile_state: [AtomicU8; ApiFamily::COUNT],
}

impl ConstrainedBanditRouter {
    /// Mandatory depth gates shared by the initial route and final policy merge.
    /// Soft latency preferences must never undo these risk/contention limits.
    #[inline]
    pub(super) fn requires_full_profile(
        mode: SafetyLevel,
        risk_upper_bound_ppm: u32,
        contention_hint: u16,
    ) -> bool {
        (mode.heals_enabled() && (risk_upper_bound_ppm >= 100_000 || contention_hint >= 96))
            || risk_upper_bound_ppm >= 300_000
    }
    #[must_use]
    pub fn new() -> Self {
        Self {
            pulls: std::array::from_fn(|_| AtomicU64::new(0)),
            utility_milli: std::array::from_fn(|_| AtomicI64::new(0)),
            family_pulls: std::array::from_fn(|_| AtomicU64::new(0)),
            profile_state: std::array::from_fn(|_| AtomicU8::new(STATE_EXPLORE_NONE)),
        }
    }

    /// Select a validation profile using cached UCB with hard safety constraints.
    ///
    /// **Hot-path safe:** hard safety gates are integer comparisons; UCB
    /// preference is a single atomic load (~1-2ns). The expensive ln+sqrt
    /// computation is amortized in `observe()`.
    #[must_use]
    pub fn select_profile(
        &self,
        family: ApiFamily,
        mode: SafetyLevel,
        risk_upper_bound_ppm: u32,
        contention_hint: u16,
    ) -> ValidationProfile {
        // Hard safety/robustness gates first.
        if Self::requires_full_profile(mode, risk_upper_bound_ppm, contention_hint) {
            return ValidationProfile::Full;
        }

        // The state byte includes initial exploration, so both cold and warmed
        // selection require one atomic load. Unknown states fail conservatively.
        match self.profile_state[usize::from(family as u8)].load(Ordering::Relaxed) {
            STATE_CACHED_FAST | STATE_EXPLORE_NONE | STATE_EXPLORE_FULL_ONLY => {
                ValidationProfile::Fast
            }
            _ => ValidationProfile::Full,
        }
    }

    /// Record realized utility for the selected profile.
    ///
    /// Utility is higher for lower latency and no adverse outcome.
    /// On cadence (every 64 calls per family), recomputes UCB scores
    /// and caches the preferred profile for the hot path.
    pub fn observe(
        &self,
        family: ApiFamily,
        profile: ValidationProfile,
        estimated_cost_ns: u64,
        adverse: bool,
    ) {
        let family_idx = usize::from(family as u8);
        let arm = match profile {
            ValidationProfile::Fast => ARM_FAST,
            ValidationProfile::Full => ARM_FULL,
        };
        let slot = idx(family_idx, arm);

        self.pulls[slot].fetch_add(1, Ordering::Relaxed);
        let total = self.family_pulls[family_idx].fetch_add(1, Ordering::Relaxed) + 1;

        self.record_exploration(family_idx, arm);

        // Utility model:
        // - latency penalty in milli-units
        // - heavy penalty for adverse outcomes
        let clamped_cost_ns = estimated_cost_ns.min(i64::MAX as u64) as i64;
        let latency_penalty = clamped_cost_ns.saturating_mul(8);
        let adverse_penalty = if adverse { 20_000 } else { 0 };
        let utility = 100_000_i64
            .saturating_sub(latency_penalty)
            .saturating_sub(adverse_penalty);
        self.utility_milli[slot].fetch_add(utility, Ordering::Relaxed);

        // Cadenced UCB recomputation.
        if total >= 2 && total.is_multiple_of(UCB_RECOMPUTE_CADENCE) {
            let ucb_profile = self.compute_ucb_profile(family_idx);
            // A cadence containing only one arm must not skip exploration of
            // the missing arm. Once both have been seen, the state is cached.
            let state = self.profile_state[family_idx].load(Ordering::Relaxed);
            if state <= STATE_CACHED_FULL {
                self.profile_state[family_idx].store(ucb_profile, Ordering::Relaxed);
            }
        }
    }

    /// Core-causal observation variant that converges immediately after both
    /// arms have been explored once (`total == 2`) instead of holding
    /// `STATE_CACHED_FULL` for the first 64 calls per family.
    pub fn observe_fast_converge(
        &self,
        family: ApiFamily,
        profile: ValidationProfile,
        estimated_cost_ns: u64,
        adverse: bool,
    ) {
        let family_idx = usize::from(family as u8);
        let arm = match profile {
            ValidationProfile::Fast => ARM_FAST,
            ValidationProfile::Full => ARM_FULL,
        };
        let slot = idx(family_idx, arm);

        self.pulls[slot].fetch_add(1, Ordering::Relaxed);
        let total = self.family_pulls[family_idx].fetch_add(1, Ordering::Relaxed) + 1;

        self.record_exploration(family_idx, arm);

        let clamped_cost_ns = estimated_cost_ns.min(i64::MAX as u64) as i64;
        let latency_penalty = clamped_cost_ns.saturating_mul(8);
        let adverse_penalty = if adverse { 20_000 } else { 0 };
        let utility = 100_000_i64
            .saturating_sub(latency_penalty)
            .saturating_sub(adverse_penalty);
        self.utility_milli[slot].fetch_add(utility, Ordering::Relaxed);

        if total == 2
            || (total > 2 && (arm == ARM_FULL || total.is_multiple_of(UCB_RECOMPUTE_CADENCE)))
        {
            let ucb_profile = self.compute_core_causal_ucb_profile(family_idx);
            let state = self.profile_state[family_idx].load(Ordering::Relaxed);
            if state <= STATE_CACHED_FULL {
                self.profile_state[family_idx].store(ucb_profile, Ordering::Relaxed);
            }
        }
    }

    /// Advance the one-byte exploration automaton after observing `arm`.
    ///
    /// The first observation of each arm is order-independent. Once both arms
    /// have appeared, the conservative cached default is Full until the next
    /// UCB cadence recomputes a preference. As with the incumbent's separate
    /// relaxed pull counters, a concurrent select/observe race does not promise
    /// a transactionally identical intermediate exploration choice; the state
    /// converges after both first observations and hard gates always run first.
    fn record_exploration(&self, family_idx: usize, arm: usize) {
        let state = &self.profile_state[family_idx];
        let mut current = state.load(Ordering::Relaxed);
        loop {
            let next = match (current, arm) {
                (STATE_EXPLORE_NONE, ARM_FAST) => STATE_EXPLORE_FAST_ONLY,
                (STATE_EXPLORE_NONE, ARM_FULL) => STATE_EXPLORE_FULL_ONLY,
                (STATE_EXPLORE_FAST_ONLY, ARM_FULL) | (STATE_EXPLORE_FULL_ONLY, ARM_FAST) => {
                    STATE_CACHED_FULL
                }
                (STATE_EXPLORE_FAST_ONLY, ARM_FAST)
                | (STATE_EXPLORE_FULL_ONLY, ARM_FULL)
                | (STATE_CACHED_FAST | STATE_CACHED_FULL, _) => return,
                // No valid transition emits another value. Repair unexpected
                // state conservatively rather than selecting Fast from it.
                _ => STATE_CACHED_FULL,
            };

            match state.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return,
                Err(observed) => current = observed,
            }
        }
    }

    /// Expensive UCB computation (ln + 2×sqrt + 2×f64 divisions).
    /// Called only on cadence from `observe()`, never on the hot path.
    fn compute_ucb_profile(&self, family_idx: usize) -> u8 {
        let fast_idx = idx(family_idx, ARM_FAST);
        let full_idx = idx(family_idx, ARM_FULL);

        let fast_pulls = self.pulls[fast_idx].load(Ordering::Relaxed);
        let full_pulls = self.pulls[full_idx].load(Ordering::Relaxed);

        if fast_pulls == 0 || full_pulls == 0 {
            // Still exploring: default to Full (conservative).
            return 1;
        }

        let total = (fast_pulls + full_pulls) as f64;
        let log_total = crate::util::ln_f64(total).max(1.0);
        let mode = crate::config::safety_level();
        // Utility values are around 100,000, so scale c accordingly.
        let c = if mode.heals_enabled() {
            55_000.0
        } else {
            35_000.0
        };

        let fast_mean =
            self.utility_milli[fast_idx].load(Ordering::Relaxed) as f64 / fast_pulls as f64;
        let full_mean =
            self.utility_milli[full_idx].load(Ordering::Relaxed) as f64 / full_pulls as f64;

        let fast_ucb = fast_mean + c * (2.0 * log_total / fast_pulls as f64).sqrt();
        let full_ucb = full_mean + c * (2.0 * log_total / full_pulls as f64).sqrt();

        if full_ucb > fast_ucb { 1 } else { 0 }
    }

    /// Core-causal UCB recomputation calibrated to the latency-utility scale
    /// (`8 * delta_ns`, ~500 milli-units between Fast and Full) rather than the
    /// legacy `35_000` exploration bonus that caused 50% Fast/Full oscillation
    /// on zero-adverse steady-state workloads. High risk (`>= 100k` hardened /
    /// `>= 300k` strict) and adverse outcomes (`-20_000` penalty) still escalate
    /// immediately to `Full`.
    fn compute_core_causal_ucb_profile(&self, family_idx: usize) -> u8 {
        let _floating_environment = super::floating_environment::Guard::enter();
        let fast_idx = idx(family_idx, ARM_FAST);
        let full_idx = idx(family_idx, ARM_FULL);

        let fast_pulls = self.pulls[fast_idx].load(Ordering::Relaxed);
        let full_pulls = self.pulls[full_idx].load(Ordering::Relaxed);

        if fast_pulls == 0 || full_pulls == 0 {
            return 1;
        }

        let total = (fast_pulls + full_pulls) as f64;
        let log_total = crate::util::ln_f64(total).max(1.0);
        let c = 400.0;

        const FULL_PROFILE_STRUCTURAL_OVERHEAD_MILLI: f64 = 600.0;
        let fast_mean =
            self.utility_milli[fast_idx].load(Ordering::Relaxed) as f64 / fast_pulls as f64;
        let full_mean = self.utility_milli[full_idx].load(Ordering::Relaxed) as f64
            / full_pulls as f64
            - FULL_PROFILE_STRUCTURAL_OVERHEAD_MILLI;

        let fast_ucb = fast_mean + c * (2.0 * log_total / fast_pulls as f64).sqrt();
        let full_ucb = full_mean + c * (2.0 * log_total / full_pulls as f64).sqrt();

        if full_ucb > fast_ucb { 1 } else { 0 }
    }
}

impl Default for ConstrainedBanditRouter {
    fn default() -> Self {
        Self::new()
    }
}

#[inline]
const fn idx(family_idx: usize, arm: usize) -> usize {
    family_idx * ARM_COUNT + arm
}

#[cfg(test)]
mod tests {
    use super::*;

    fn incumbent_select_profile(
        router: &ConstrainedBanditRouter,
        family: ApiFamily,
        mode: SafetyLevel,
        risk_upper_bound_ppm: u32,
        contention_hint: u16,
    ) -> ValidationProfile {
        if mode.heals_enabled() && (risk_upper_bound_ppm >= 100_000 || contention_hint >= 96) {
            return ValidationProfile::Full;
        }
        if risk_upper_bound_ppm >= 300_000 {
            return ValidationProfile::Full;
        }

        let family_idx = usize::from(family as u8);
        if router.pulls[idx(family_idx, ARM_FAST)].load(Ordering::Relaxed) == 0 {
            return ValidationProfile::Fast;
        }
        if router.pulls[idx(family_idx, ARM_FULL)].load(Ordering::Relaxed) == 0 {
            return ValidationProfile::Full;
        }
        match router.profile_state[family_idx].load(Ordering::Relaxed) {
            STATE_CACHED_FAST => ValidationProfile::Fast,
            _ => ValidationProfile::Full,
        }
    }

    fn assert_matches_incumbent(router: &ConstrainedBanditRouter, family: ApiFamily) {
        for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
            for risk in [99_999, 100_000, 299_999, 300_000] {
                for contention in [95, 96] {
                    assert_eq!(
                        router.select_profile(family, mode, risk, contention),
                        incumbent_select_profile(router, family, mode, risk, contention),
                        "selection drifted for mode={mode:?} risk={risk} contention={contention}"
                    );
                }
            }
        }
    }

    #[test]
    fn high_risk_prefers_full() {
        let router = ConstrainedBanditRouter::new();
        let profile =
            router.select_profile(ApiFamily::Allocator, SafetyLevel::Hardened, 350_000, 0);
        assert_eq!(profile, ValidationProfile::Full);
    }

    #[test]
    fn hardened_contention_gate_prefers_full() {
        let router = ConstrainedBanditRouter::new();
        let profile =
            router.select_profile(ApiFamily::Allocator, SafetyLevel::Hardened, 10_000, 128);
        assert_eq!(profile, ValidationProfile::Full);
    }

    #[test]
    fn strict_mode_high_contention_still_allows_exploration() {
        let router = ConstrainedBanditRouter::new();
        let profile = router.select_profile(ApiFamily::Allocator, SafetyLevel::Strict, 10_000, 128);
        assert_eq!(
            profile,
            ValidationProfile::Fast,
            "strict mode should not force full validation from hardened-only contention gate"
        );
    }

    #[test]
    fn observes_utilities() {
        let router = ConstrainedBanditRouter::new();
        router.observe(ApiFamily::StringMemory, ValidationProfile::Fast, 9, false);
        router.observe(ApiFamily::StringMemory, ValidationProfile::Full, 45, true);
        // Should not panic and should still return a valid profile.
        let _ = router.select_profile(ApiFamily::StringMemory, SafetyLevel::Hardened, 50_000, 8);
    }

    #[test]
    fn explores_both_arms_before_cached_ucb_takes_over() {
        let router = ConstrainedBanditRouter::new();

        // First selection: explore Fast arm.
        let p1 = router.select_profile(ApiFamily::Allocator, SafetyLevel::Strict, 10_000, 0);
        assert_eq!(p1, ValidationProfile::Fast);
        router.observe(ApiFamily::Allocator, p1, 10, false);

        // Second selection: explore Full arm.
        let p2 = router.select_profile(ApiFamily::Allocator, SafetyLevel::Strict, 10_000, 0);
        assert_eq!(p2, ValidationProfile::Full);
        router.observe(ApiFamily::Allocator, p2, 120, false);

        // After both arms observed at least once, selection should be based on the cached value
        // (default Full until cadence recompute).
        let p3 = router.select_profile(ApiFamily::Allocator, SafetyLevel::Strict, 10_000, 0);
        assert_eq!(p3, ValidationProfile::Full);
    }

    #[test]
    fn encoded_state_matches_incumbent_for_both_orders_and_cadence_boundaries() {
        let family = ApiFamily::Allocator;

        for first in [ValidationProfile::Fast, ValidationProfile::Full] {
            let router = ConstrainedBanditRouter::new();
            assert_matches_incumbent(&router, family);

            router.observe(family, first, 10, false);
            assert_matches_incumbent(&router, family);

            // A repeated first-arm observation must not suppress exploration
            // of the other arm.
            router.observe(family, first, 11, false);
            assert_matches_incumbent(&router, family);

            let other = match first {
                ValidationProfile::Fast => ValidationProfile::Full,
                ValidationProfile::Full => ValidationProfile::Fast,
            };
            router.observe(family, other, 120, false);
            assert_matches_incumbent(&router, family);

            for total in 4..=128 {
                let profile = if total % 2 == 0 {
                    ValidationProfile::Fast
                } else {
                    ValidationProfile::Full
                };
                router.observe(family, profile, 20 + total, total % 17 == 0);
                if matches!(total, 63 | 64 | 127 | 128) {
                    assert_matches_incumbent(&router, family);
                }
            }
        }
    }

    #[test]
    fn one_arm_only_past_cadence_still_explores_the_missing_arm() {
        let family = ApiFamily::Allocator;

        let full_only = ConstrainedBanditRouter::new();
        for _ in 0..UCB_RECOMPUTE_CADENCE {
            full_only.observe(family, ValidationProfile::Full, 100, false);
        }
        assert_eq!(
            full_only.profile_state[usize::from(family as u8)].load(Ordering::Relaxed),
            STATE_EXPLORE_FULL_ONLY
        );
        assert_matches_incumbent(&full_only, family);
        assert_eq!(
            full_only.select_profile(family, SafetyLevel::Strict, 0, 0),
            ValidationProfile::Fast
        );

        let fast_only = ConstrainedBanditRouter::new();
        for _ in 0..UCB_RECOMPUTE_CADENCE {
            fast_only.observe(family, ValidationProfile::Fast, 10, false);
        }
        assert_eq!(
            fast_only.profile_state[usize::from(family as u8)].load(Ordering::Relaxed),
            STATE_EXPLORE_FAST_ONLY
        );
        assert_matches_incumbent(&fast_only, family);
        assert_eq!(
            fast_only.select_profile(family, SafetyLevel::Strict, 0, 0),
            ValidationProfile::Full
        );
    }

    #[test]
    fn concurrent_first_observations_reach_a_cached_safe_state() {
        use std::sync::{Arc, Barrier};

        let family = ApiFamily::Allocator;
        let router = Arc::new(ConstrainedBanditRouter::new());
        let start = Arc::new(Barrier::new(3));
        let mut threads = Vec::new();

        for profile in [ValidationProfile::Fast, ValidationProfile::Full] {
            let router = Arc::clone(&router);
            let start = Arc::clone(&start);
            threads.push(std::thread::spawn(move || {
                start.wait();
                router.observe(family, profile, 20, false);
            }));
        }
        start.wait();
        for thread in threads {
            thread.join().expect("observation thread panicked");
        }

        assert_eq!(
            router.profile_state[usize::from(family as u8)].load(Ordering::Relaxed),
            STATE_CACHED_FULL
        );
        assert_eq!(
            router.select_profile(family, SafetyLevel::Strict, 0, 0),
            ValidationProfile::Full
        );
    }

    #[test]
    fn unknown_state_fails_full_and_is_repaired_on_observation() {
        let router = ConstrainedBanditRouter::new();
        let family = ApiFamily::Allocator;
        let family_idx = usize::from(family as u8);
        router.profile_state[family_idx].store(u8::MAX, Ordering::Relaxed);

        assert_eq!(
            router.select_profile(family, SafetyLevel::Strict, 0, 0),
            ValidationProfile::Full
        );
        router.observe(family, ValidationProfile::Fast, 10, false);
        assert_eq!(
            router.profile_state[family_idx].load(Ordering::Relaxed),
            STATE_CACHED_FULL
        );
    }

    #[test]
    fn extreme_cost_does_not_wrap_to_positive_utility() {
        let router = ConstrainedBanditRouter::new();
        let family = ApiFamily::Allocator;
        let family_idx = usize::from(family as u8);
        let fast_slot = idx(family_idx, ARM_FAST);

        router.observe(family, ValidationProfile::Fast, u64::MAX, false);
        let utility = router.utility_milli[fast_slot].load(Ordering::Relaxed);

        // Extreme latency should never become a wrapped positive utility.
        assert!(
            utility <= 0,
            "expected non-positive utility for extreme cost, got {utility}"
        );
    }

    #[test]
    fn cadence_recompute_prefers_fast_when_fast_utility_dominates() {
        let router = ConstrainedBanditRouter::new();
        let family = ApiFamily::Allocator;

        // Ensure both arms are observed at least once so cached UCB is consulted.
        router.observe(family, ValidationProfile::Fast, 4, false);
        router.observe(family, ValidationProfile::Full, 180, false);

        // Complete one recompute window (total pulls = 64) with Fast clearly dominant.
        for _ in 0..31 {
            router.observe(family, ValidationProfile::Fast, 4, false);
            router.observe(family, ValidationProfile::Full, 220, true);
        }

        let family_idx = usize::from(family as u8);
        assert_eq!(
            router.profile_state[family_idx].load(Ordering::Relaxed),
            ARM_FAST as u8,
            "cadenced UCB recompute should cache Fast when its utility dominates"
        );

        let selected = router.select_profile(family, SafetyLevel::Strict, 10_000, 0);
        assert_eq!(selected, ValidationProfile::Fast);
    }

    #[test]
    fn cached_profile_does_not_change_before_recompute_boundary() {
        let router = ConstrainedBanditRouter::new();
        let family = ApiFamily::Allocator;
        let family_idx = usize::from(family as u8);

        // Explore both arms so selection consults the cached value.
        router.observe(family, ValidationProfile::Fast, 8, false);
        router.observe(family, ValidationProfile::Full, 180, false);
        assert_eq!(
            router.profile_state[family_idx].load(Ordering::Relaxed),
            ARM_FULL as u8
        );

        // Feed strong Fast outcomes, but stop one pull short of the 64-total cadence.
        for _ in 0..30 {
            router.observe(family, ValidationProfile::Fast, 4, false);
            router.observe(family, ValidationProfile::Full, 220, true);
        }

        assert_eq!(
            router.family_pulls[family_idx].load(Ordering::Relaxed),
            UCB_RECOMPUTE_CADENCE - 2
        );
        assert_eq!(
            router.profile_state[family_idx].load(Ordering::Relaxed),
            ARM_FULL as u8,
            "cached UCB choice should remain frozen until the cadence boundary is reached"
        );
        assert_eq!(
            router.select_profile(family, SafetyLevel::Strict, 10_000, 0),
            ValidationProfile::Full
        );
    }

    #[test]
    fn ucb_cache_isolated_per_family() {
        let router = ConstrainedBanditRouter::new();
        let fast_family = ApiFamily::Allocator;
        let untouched_family = ApiFamily::Resolver;

        router.observe(fast_family, ValidationProfile::Fast, 4, false);
        router.observe(fast_family, ValidationProfile::Full, 180, false);
        for _ in 0..31 {
            router.observe(fast_family, ValidationProfile::Fast, 4, false);
            router.observe(fast_family, ValidationProfile::Full, 220, true);
        }

        let fast_idx = usize::from(fast_family as u8);
        let untouched_idx = usize::from(untouched_family as u8);
        assert_eq!(
            router.profile_state[fast_idx].load(Ordering::Relaxed),
            ARM_FAST as u8
        );
        assert_eq!(
            router.profile_state[untouched_idx].load(Ordering::Relaxed),
            STATE_EXPLORE_NONE,
            "families that were never observed should retain the initial exploration state"
        );
        assert_eq!(
            router.select_profile(untouched_family, SafetyLevel::Strict, 10_000, 0),
            ValidationProfile::Fast,
            "an untouched family should still follow the exploration path rather than another family's cached choice"
        );
    }
}
