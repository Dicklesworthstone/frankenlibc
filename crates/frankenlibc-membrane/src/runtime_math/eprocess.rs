//! Anytime-valid e-process monitor for online drift alarms.
//!
//! This kernel runs directly on the runtime path as a compact sequential test:
//! for each API family it maintains a likelihood-ratio-style e-process under
//! a null adverse-rate budget `p0`. When evidence accumulates that adverse
//! outcomes exceed the budget, it raises a warning/alarm state used by the
//! decision controller.

use std::sync::atomic::{AtomicI64, AtomicU8, AtomicU64, Ordering};

use super::ApiFamily;

const SCALE: f64 = 1_000_000.0;
const LOG_E_FLOOR: i64 = (-20.0 * SCALE) as i64;
const LOG_E_CAP: i64 = (50.0 * SCALE) as i64;

/// Default scaled integer capital S for the formally certified first-crossing lane.
pub const EXACT_CAPITAL_INITIAL: u64 = 1_000;
/// Default finite state cap C (1,000,001 states 0..=C, exhaustively checkable).
pub const EXACT_CAPITAL_DEFAULT_CAP: u64 = 1_000_000;
/// Declared null upper bound numerator/denominator (`p0 <= 1/50 = 0.02`).
pub const EXACT_NULL_P0_NUM: u128 = 1;
pub const EXACT_NULL_P0_DEN: u128 = 50;
/// Clean multiplier numerator/denominator (`(1 - 0.20) / (1 - 0.02) = 40/49`).
pub const EXACT_CLEAN_NUM: u128 = 40;
pub const EXACT_CLEAN_DEN: u128 = 49;
/// Adverse multiplier (`0.20 / 0.02 = 10`).
pub const EXACT_ADVERSE_MUL: u128 = 10;

/// Sequential alert state for one API family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SequentialState {
    Calibrating,
    Normal,
    Warning,
    Alarm,
}

/// Point-in-time summary for one family.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FamilyEProcessSummary {
    pub calls: u64,
    pub adverse: u64,
    pub e_value: f64,
    pub state: SequentialState,
}

/// Lightweight anytime-valid monitor.
///
/// Internally stores `log(e)` in fixed-point for lock-free updates.
pub struct AnytimeEProcessMonitor {
    calls: [AtomicU64; ApiFamily::COUNT],
    adverse: [AtomicU64; ApiFamily::COUNT],
    log_e_scaled: [AtomicI64; ApiFamily::COUNT],
    warmup_calls: u64,
    warning_log_e_scaled: i64,
    alarm_log_e_scaled: i64,
    adverse_delta_scaled: i64,
    clean_delta_scaled: i64,
}

impl AnytimeEProcessMonitor {
    /// Construct with pragmatic defaults tuned for membrane telemetry.
    #[must_use]
    pub fn new() -> Self {
        // Null budget p0: expected adverse rate <= 2%.
        // Alternative q1: elevated adverse regime around 20%.
        Self::new_with_params(0.02, 0.20, 64, 100.0, 10_000.0)
    }

    /// Construct with explicit parameters.
    #[must_use]
    pub fn new_with_params(
        p0: f64,
        q1: f64,
        warmup_calls: u64,
        warning_e: f64,
        alarm_e: f64,
    ) -> Self {
        let p0 = p0.clamp(1e-6, 1.0 - 1e-6);
        // A well-formed e-process needs q1 > p0, but when p0 is pinned at its
        // own ceiling there is no headroom left below `1 - 1e-6`. Cap the
        // lower bound at the upper bound so `f64::clamp` never sees
        // `min > max` (which panics). At that degenerate extreme q1 collapses
        // onto p0, leaving both log-likelihood deltas at 0 — the monitor
        // simply never accumulates evidence rather than crashing.
        let q1_hi = 1.0 - 1e-6;
        let q1 = q1.clamp((p0 + 1e-6).min(q1_hi), q1_hi);
        let warning_e = warning_e.max(1.0);
        let alarm_e = alarm_e.max(warning_e);

        let adverse_delta = crate::util::ln_f64(q1 / p0);
        let clean_delta = crate::util::ln_f64((1.0 - q1) / (1.0 - p0));

        Self {
            calls: std::array::from_fn(|_| AtomicU64::new(0)),
            adverse: std::array::from_fn(|_| AtomicU64::new(0)),
            log_e_scaled: std::array::from_fn(|_| AtomicI64::new(0)),
            warmup_calls,
            warning_log_e_scaled: crate::util::round_f64(crate::util::ln_f64(warning_e) * SCALE)
                as i64,
            alarm_log_e_scaled: crate::util::round_f64(crate::util::ln_f64(alarm_e) * SCALE) as i64,
            adverse_delta_scaled: crate::util::round_f64(adverse_delta * SCALE) as i64,
            clean_delta_scaled: crate::util::round_f64(clean_delta * SCALE) as i64,
        }
    }

    /// Observe one runtime outcome.
    pub fn observe(&self, family: ApiFamily, adverse: bool) {
        let idx = usize::from(family as u8);
        self.calls[idx].fetch_add(1, Ordering::Relaxed);
        if adverse {
            self.adverse[idx].fetch_add(1, Ordering::Relaxed);
        }

        let delta = if adverse {
            self.adverse_delta_scaled
        } else {
            self.clean_delta_scaled
        };

        let slot = &self.log_e_scaled[idx];
        let mut current = slot.load(Ordering::Relaxed);
        loop {
            let next = current.saturating_add(delta).clamp(LOG_E_FLOOR, LOG_E_CAP);
            match slot.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(observed) => current = observed,
            }
        }
    }

    /// Current sequential state for a family.
    #[must_use]
    pub fn state(&self, family: ApiFamily) -> SequentialState {
        let idx = usize::from(family as u8);
        let calls = self.calls[idx].load(Ordering::Relaxed);
        if calls < self.warmup_calls {
            return SequentialState::Calibrating;
        }

        let log_e = self.log_e_scaled[idx].load(Ordering::Relaxed);
        if log_e >= self.alarm_log_e_scaled {
            SequentialState::Alarm
        } else if log_e >= self.warning_log_e_scaled {
            SequentialState::Warning
        } else {
            SequentialState::Normal
        }
    }

    /// Current scaled fixed-point `log(e)` value for a family.
    #[must_use]
    pub fn log_e_scaled(&self, family: ApiFamily) -> i64 {
        let idx = usize::from(family as u8);
        self.log_e_scaled[idx].load(Ordering::Relaxed)
    }

    /// Returns true if the family is currently sitting at the reflected lower clamp (`LOG_E_FLOOR`).
    ///
    /// At `LOG_E_FLOOR`, clean observations leave `log(e)` unchanged while adverse
    /// observations multiply `e` by `q1/p0` (10x under defaults), giving conditional
    /// mean ratio `0.98 * 1 + 0.02 * 10 = 1.18 > 1`. Consequently this clamped online
    /// monitor is bounded operational telemetry, NOT a formally certified supermartingale.
    #[must_use]
    pub fn is_at_reflected_floor(&self, family: ApiFamily) -> bool {
        self.log_e_scaled(family) <= LOG_E_FLOOR
    }

    /// Explicitly reports whether this reflected-floor telemetry lane carries a formal
    /// anytime supermartingale certificate (always `false`; use `ExactFirstCrossingStream`
    /// for certified first-crossing control under absorbing zero).
    #[must_use]
    pub const fn formal_supermartingale_certified() -> bool {
        false
    }

    /// Current e-value for a family.
    #[must_use]
    pub fn e_value(&self, family: ApiFamily) -> f64 {
        let idx = usize::from(family as u8);
        let log_e = self.log_e_scaled[idx].load(Ordering::Relaxed) as f64 / SCALE;
        crate::util::exp_f64(log_e)
    }

    /// Family summary.
    #[must_use]
    pub fn summary(&self, family: ApiFamily) -> FamilyEProcessSummary {
        let idx = usize::from(family as u8);
        FamilyEProcessSummary {
            calls: self.calls[idx].load(Ordering::Relaxed),
            adverse: self.adverse[idx].load(Ordering::Relaxed),
            e_value: self.e_value(family),
            state: self.state(family),
        }
    }

    /// Max e-value across all families.
    #[must_use]
    pub fn max_e_value(&self) -> f64 {
        let mut max_e = 1.0_f64;
        for family in all_families() {
            max_e = max_e.max(self.e_value(family));
        }
        max_e
    }

    /// Number of families in alarm state.
    #[must_use]
    pub fn alarmed_family_count(&self) -> u32 {
        let mut count = 0u32;
        for family in all_families() {
            if matches!(self.state(family), SequentialState::Alarm) {
                count += 1;
            }
        }
        count
    }
}

impl Default for AnytimeEProcessMonitor {
    fn default() -> Self {
        Self::new()
    }
}

/// Finite witness showing why the reflected-floor operational monitor fails
/// the local supermartingale inequality once clean traffic reaches `LOG_E_FLOOR`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReflectedFloorWitness {
    pub clean_steps_to_floor: u64,
    pub floor_log_e_scaled: i64,
    pub clean_next_log_e_scaled: i64,
    pub adverse_next_log_e_scaled: i64,
    pub conditional_mean_ratio_at_floor: f64,
    pub violates_supermartingale: bool,
}

/// Execute the actual `AnytimeEProcessMonitor` transition to witness the reflected-floor
/// supermartingale failure under default `p0 = 0.02, q1 = 0.20`.
#[must_use]
pub fn witness_reflected_floor_supermartingale_violation() -> ReflectedFloorWitness {
    let mon = AnytimeEProcessMonitor::new();
    let fam = ApiFamily::PointerValidation;
    let mut steps = 0u64;
    while !mon.is_at_reflected_floor(fam) && steps < 10_000 {
        mon.observe(fam, false);
        steps += 1;
    }
    let floor_log = mon.log_e_scaled(fam);
    // Clean step at the reflected floor leaves log_e unchanged (ratio = 1.0).
    let clean_mon = AnytimeEProcessMonitor::new();
    for _ in 0..steps {
        clean_mon.observe(fam, false);
    }
    clean_mon.observe(fam, false);
    let clean_next = clean_mon.log_e_scaled(fam);

    // Adverse step at the reflected floor jumps by +adverse_delta_scaled (ratio ~= 10.0).
    let adv_mon = AnytimeEProcessMonitor::new();
    for _ in 0..steps {
        adv_mon.observe(fam, false);
    }
    adv_mon.observe(fam, true);
    let adv_next = adv_mon.log_e_scaled(fam);

    let clean_ratio = crate::util::exp_f64((clean_next - floor_log) as f64 / SCALE);
    let adv_ratio = crate::util::exp_f64((adv_next - floor_log) as f64 / SCALE);
    let cond_mean = 0.98 * clean_ratio + 0.02 * adv_ratio;
    ReflectedFloorWitness {
        clean_steps_to_floor: steps,
        floor_log_e_scaled: floor_log,
        clean_next_log_e_scaled: clean_next,
        adverse_next_log_e_scaled: adv_next,
        conditional_mean_ratio_at_floor: cond_mean,
        violates_supermartingale: cond_mean > 1.0,
    }
}

/// Certification & lifecycle status for the exact integer-capital first-crossing stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExactCapitalStatus {
    /// Actively observing under declared null assumption `P(adverse_t | F_{t-1}) <= 1/50`.
    Active = 0,
    /// First-crossing stopping time reached (`K_t >= threshold`); certification terminal.
    FirstCrossed = 1,
    /// Capital reached absorbing `0`; statistical evidence exhausted without disabling safety checks.
    Exhausted = 2,
    /// Declared null assumptions, calibration, or initial capital invalid/unknown.
    Uncalibrated = 3,
    /// Required crossing threshold `ceil(S / alpha_i)` exceeds state cap `C` (unreachable).
    UnreachableThreshold = 4,
    /// Unbudgeted reset occurred; formal statistical certification revoked permanently.
    UnbudgetedReset = 5,
}

impl ExactCapitalStatus {
    #[must_use]
    const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Active,
            1 => Self::FirstCrossed,
            2 => Self::Exhausted,
            3 => Self::Uncalibrated,
            4 => Self::UnreachableThreshold,
            _ => Self::UnbudgetedReset,
        }
    }
}

/// Per-step audit record for an exact integer-capital transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactCapitalTransitionReport {
    pub pre_capital: u64,
    pub post_capital: u64,
    pub adverse: bool,
    pub cap: u64,
    pub threshold: u64,
    pub status_after: ExactCapitalStatus,
    pub local_supermartingale_holds: bool,
}

/// Summary produced by exhaustive integer verification over `0..=cap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactSupermartingaleProofSummary {
    pub cap: u64,
    pub states_checked: u64,
    pub absorbing_zero_verified: bool,
    pub monotone_in_p_verified: bool,
    pub max_lhs_minus_rhs: i128,
}

/// Exact widened-integer capital transition under declared null `p <= 1/50`, alternative `q = 1/5`:
/// - `K == 0` is absorbing (`0 -> 0`).
/// - Clean (`adverse = false`) maps `K -> floor(40 * K / 49)`.
/// - Adverse (`adverse = true`) maps `K -> min(cap, 10 * K)`.
#[must_use]
#[inline]
pub const fn step_exact_capital(k: u64, adverse: bool, cap: u64) -> u64 {
    if k == 0 {
        return 0;
    }
    let ku = k as u128;
    let cap_u = cap as u128;
    if adverse {
        let next = ku.saturating_mul(EXACT_ADVERSE_MUL);
        if next > cap_u { cap } else { next as u64 }
    } else {
        let next = (ku.saturating_mul(EXACT_CLEAN_NUM)) / EXACT_CLEAN_DEN;
        if next > cap_u { cap } else { next as u64 }
    }
}

/// Exact local supermartingale check at integer capital `k` under `p <= 1/50`:
/// checks `49 * floor(40K/49) + min(cap, 10K) <= 50 * K`, `K_clean <= K_adv`, and `0 -> 0`.
#[must_use]
#[inline]
pub const fn check_exact_supermartingale_state(k: u64, cap: u64) -> bool {
    let clean = step_exact_capital(k, false, cap) as u128;
    let adv = step_exact_capital(k, true, cap) as u128;
    if k == 0 {
        return clean == 0 && adv == 0;
    }
    if clean > adv {
        return false;
    }
    let lhs = EXACT_CLEAN_DEN.saturating_mul(clean).saturating_add(adv);
    let rhs = EXACT_NULL_P0_DEN.saturating_mul(k as u128);
    lhs <= rhs
}

/// Exhaustively verify the exact integer supermartingale inequality over EVERY state `0..=cap`.
///
/// For `cap = 1_000_000`, this inspects all `1,000,001` states in widened `u128` arithmetic.
pub fn verify_exact_supermartingale_all_states(
    cap: u64,
) -> Result<ExactSupermartingaleProofSummary, u64> {
    let mut max_diff = i128::MIN;
    let mut k = 0u64;
    loop {
        let clean = step_exact_capital(k, false, cap) as u128;
        let adv = step_exact_capital(k, true, cap) as u128;
        if k == 0 && (clean != 0 || adv != 0) {
            return Err(0);
        }
        if clean > adv {
            return Err(k);
        }
        let lhs = EXACT_CLEAN_DEN * clean + adv;
        let rhs = EXACT_NULL_P0_DEN * (k as u128);
        if lhs > rhs {
            return Err(k);
        }
        let diff = (lhs as i128) - (rhs as i128);
        if diff > max_diff {
            max_diff = diff;
        }
        if k == cap {
            break;
        }
        k += 1;
    }
    Ok(ExactSupermartingaleProofSummary {
        cap,
        states_checked: cap.saturating_add(1),
        absorbing_zero_verified: true,
        monotone_in_p_verified: true,
        max_lhs_minus_rhs: max_diff,
    })
}

/// Compute exact integer first-crossing threshold `ceil(S * alpha_den / alpha_num)`.
/// Returns `None` on zero/invalid budget or overflow past `u64::MAX`.
#[must_use]
pub const fn exact_crossing_threshold(
    initial_capital: u64,
    alpha_num: u64,
    alpha_den: u64,
) -> Option<u64> {
    if initial_capital == 0 || alpha_num == 0 || alpha_den == 0 || alpha_num > alpha_den {
        return None;
    }
    let Some(prod) = (initial_capital as u128).checked_mul(alpha_den as u128) else {
        return None;
    };
    let Some(num) = prod.checked_add((alpha_num as u128) - 1) else {
        return None;
    };
    let ceil_val = num / (alpha_num as u128);
    if ceil_val == 0 || ceil_val > (u64::MAX as u128) {
        None
    } else {
        Some(ceil_val as u64)
    }
}

/// Lock-free, exact integer-capital first-crossing e-process stream.
///
/// Separate from bounded operational telemetry (`AnytimeEProcessMonitor`):
/// - Zero is absorbing (never reflects or restores capital).
/// - Uses exact widened integer arithmetic (`floor(40K/49)` on clean, `min(cap, 10K)` on adverse).
/// - Validates threshold reachability (`ceil(S / alpha_i) <= cap`) at construction.
/// - Latches first crossing as a stopping time; unbudgeted resets revoke certification.
/// - Never claims mFDR; controls only first-crossing probability `<= alpha_i` under
///   `P(adverse_t | F_{t-1}) <= 1/50`.
pub struct ExactFirstCrossingStream {
    capital: AtomicU64,
    status: AtomicU8,
    observations: AtomicU64,
    initial_capital: u64,
    cap: u64,
    alpha_num: u64,
    alpha_den: u64,
    threshold: u64,
}

impl ExactFirstCrossingStream {
    /// Construct a stream with fixed pre-specified budget `alpha_num / alpha_den`.
    ///
    /// Invalid parameters, zero capital, or an unreachable threshold (`ceil(S/alpha) > cap`)
    /// fail certification cleanly without panicking.
    #[must_use]
    pub const fn new(initial_capital: u64, cap: u64, alpha_num: u64, alpha_den: u64) -> Self {
        if initial_capital == 0 || cap == 0 || initial_capital > cap {
            return Self {
                capital: AtomicU64::new(0),
                status: AtomicU8::new(ExactCapitalStatus::Uncalibrated as u8),
                observations: AtomicU64::new(0),
                initial_capital,
                cap,
                alpha_num,
                alpha_den,
                threshold: 0,
            };
        }
        let Some(threshold) = exact_crossing_threshold(initial_capital, alpha_num, alpha_den)
        else {
            return Self {
                capital: AtomicU64::new(0),
                status: AtomicU8::new(ExactCapitalStatus::Uncalibrated as u8),
                observations: AtomicU64::new(0),
                initial_capital,
                cap,
                alpha_num,
                alpha_den,
                threshold: 0,
            };
        };
        if threshold > cap {
            return Self {
                capital: AtomicU64::new(initial_capital),
                status: AtomicU8::new(ExactCapitalStatus::UnreachableThreshold as u8),
                observations: AtomicU64::new(0),
                initial_capital,
                cap,
                alpha_num,
                alpha_den,
                threshold,
            };
        }
        let init_status = if initial_capital >= threshold {
            ExactCapitalStatus::FirstCrossed as u8
        } else {
            ExactCapitalStatus::Active as u8
        };
        Self {
            capital: AtomicU64::new(initial_capital),
            status: AtomicU8::new(init_status),
            observations: AtomicU64::new(0),
            initial_capital,
            cap,
            alpha_num,
            alpha_den,
            threshold,
        }
    }

    /// Observe one sequential outcome with lock-free CAS update.
    pub fn observe(&self, adverse: bool) -> ExactCapitalTransitionReport {
        self.observations.fetch_add(1, Ordering::Relaxed);
        let cur_status = self.status();
        if !matches!(cur_status, ExactCapitalStatus::Active) {
            let cap_now = self.capital.load(Ordering::Relaxed);
            return ExactCapitalTransitionReport {
                pre_capital: cap_now,
                post_capital: cap_now,
                adverse,
                cap: self.cap,
                threshold: self.threshold,
                status_after: cur_status,
                local_supermartingale_holds: check_exact_supermartingale_state(cap_now, self.cap),
            };
        }

        let mut pre = self.capital.load(Ordering::Relaxed);
        let post = loop {
            let next = step_exact_capital(pre, adverse, self.cap);
            match self
                .capital
                .compare_exchange_weak(pre, next, Ordering::AcqRel, Ordering::Relaxed)
            {
                Ok(_) => break next,
                Err(obs) => pre = obs,
            }
        };

        let next_status = if post >= self.threshold {
            let _ = self.status.compare_exchange(
                ExactCapitalStatus::Active as u8,
                ExactCapitalStatus::FirstCrossed as u8,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            self.status()
        } else if post == 0 {
            let _ = self.status.compare_exchange(
                ExactCapitalStatus::Active as u8,
                ExactCapitalStatus::Exhausted as u8,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
            self.status()
        } else {
            self.status()
        };

        ExactCapitalTransitionReport {
            pre_capital: pre,
            post_capital: post,
            adverse,
            cap: self.cap,
            threshold: self.threshold,
            status_after: next_status,
            local_supermartingale_holds: check_exact_supermartingale_state(pre, self.cap),
        }
    }

    /// Mark an unbudgeted reset, permanently revoking statistical certification
    /// for this stream while leaving mandatory safety checks intact.
    pub fn mark_unbudgeted_reset(&self) {
        self.capital.store(self.initial_capital, Ordering::Release);
        self.status
            .store(ExactCapitalStatus::UnbudgetedReset as u8, Ordering::Release);
    }

    /// Mark missing calibration / unsupported dependency so certification fails closed.
    pub fn mark_uncalibrated(&self) {
        self.status
            .store(ExactCapitalStatus::Uncalibrated as u8, Ordering::Release);
    }

    #[must_use]
    pub fn capital(&self) -> u64 {
        self.capital.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn status(&self) -> ExactCapitalStatus {
        ExactCapitalStatus::from_u8(self.status.load(Ordering::Acquire))
    }

    #[must_use]
    pub fn observations(&self) -> u64 {
        self.observations.load(Ordering::Relaxed)
    }

    #[must_use]
    pub const fn threshold(&self) -> u64 {
        self.threshold
    }

    #[must_use]
    pub const fn cap(&self) -> u64 {
        self.cap
    }

    #[must_use]
    pub const fn alpha_budget(&self) -> (u64, u64) {
        (self.alpha_num, self.alpha_den)
    }

    /// True ONLY when this stream's statistical first-crossing guarantee remains valid
    /// (Active or cleanly terminated at FirstCrossed; Exhausted/Uncalibrated/Unreachable/Reset
    /// all block certification without disabling safety checks).
    #[must_use]
    pub fn certification_valid(&self) -> bool {
        matches!(
            self.status(),
            ExactCapitalStatus::Active | ExactCapitalStatus::FirstCrossed
        )
    }

    /// True if a certified first crossing has occurred.
    #[must_use]
    pub fn first_crossed(&self) -> bool {
        matches!(self.status(), ExactCapitalStatus::FirstCrossed)
    }
}

/// Multi-family bank of `ApiFamily::COUNT` (20) independent exact integer-capital
/// first-crossing streams with fixed pre-specified per-family budgets summing to `<= alpha`.
///
/// Default allocation: `S = 1_000`, `C = 1_000_000`, global `alpha = 1/20` (5%),
/// per-family `alpha_i = 1/400` (0.25%), so `20 * (1/400) = 1/20 <= alpha` and
/// each family threshold is `T_i = ceil(1_000 * 400 / 1) = 400_000 <= 1_000_000` (reachable!).
pub struct ExactFirstCrossingFamilyBank {
    streams: [ExactFirstCrossingStream; ApiFamily::COUNT],
    global_alpha_num: u64,
    global_alpha_den: u64,
}

impl ExactFirstCrossingFamilyBank {
    /// Construct the default certified 20-family bank (`alpha = 1/20`, `alpha_i = 1/400`,
    /// `S = 1_000`, `T_i = 400_000 <= C = 1_000_000`).
    #[must_use]
    pub fn new_default() -> Self {
        Self::new_uniform(EXACT_CAPITAL_INITIAL, EXACT_CAPITAL_DEFAULT_CAP, 1, 20)
    }

    /// Construct a bank dividing `global_alpha_num / global_alpha_den` uniformly across
    /// all `ApiFamily::COUNT` streams (`alpha_i = global_alpha_num / (global_alpha_den * COUNT)`).
    #[must_use]
    pub fn new_uniform(
        initial_capital: u64,
        cap: u64,
        global_alpha_num: u64,
        global_alpha_den: u64,
    ) -> Self {
        let per_den = global_alpha_den.saturating_mul(ApiFamily::COUNT as u64);
        Self {
            streams: std::array::from_fn(|_| {
                ExactFirstCrossingStream::new(initial_capital, cap, global_alpha_num, per_den)
            }),
            global_alpha_num,
            global_alpha_den,
        }
    }

    /// Verify exact union-bound budget invariant `sum_i (alpha_num_i / alpha_den_i) <= global_alpha`
    /// using exact rational arithmetic (no floating-point error) and confirm every stream threshold
    /// is reachable (`<= cap`).
    #[must_use]
    pub fn verify_union_bound(&self) -> bool {
        if self.global_alpha_num == 0
            || self.global_alpha_den == 0
            || self.global_alpha_num > self.global_alpha_den
        {
            return false;
        }
        // Accumulate sum as rational num/den reducing via gcd to avoid overflow.
        let mut sum_num: u128 = 0;
        let mut sum_den: u128 = 1;
        for stream in &self.streams {
            let (an, ad) = stream.alpha_budget();
            if an == 0 || ad == 0 || stream.threshold() == 0 || stream.threshold() > stream.cap() {
                return false;
            }
            let n = an as u128;
            let d = ad as u128;
            let g = gcd_u128(sum_den, d);
            let next_den = match (sum_den / g).checked_mul(d) {
                Some(v) => v,
                None => return false,
            };
            let lhs = match sum_num.checked_mul(d / g) {
                Some(v) => v,
                None => return false,
            };
            let rhs = match n.checked_mul(sum_den / g) {
                Some(v) => v,
                None => return false,
            };
            sum_num = match lhs.checked_add(rhs) {
                Some(v) => v,
                None => return false,
            };
            sum_den = next_den;
            let rg = gcd_u128(sum_num, sum_den);
            if rg > 1 {
                sum_num /= rg;
                sum_den /= rg;
            }
        }
        // Check sum_num / sum_den <= global_alpha_num / global_alpha_den
        match (
            sum_num.checked_mul(self.global_alpha_den as u128),
            sum_den.checked_mul(self.global_alpha_num as u128),
        ) {
            (Some(l), Some(r)) => l <= r,
            _ => false,
        }
    }

    pub fn observe(&self, family: ApiFamily, adverse: bool) -> ExactCapitalTransitionReport {
        self.streams[usize::from(family as u8)].observe(adverse)
    }

    #[must_use]
    pub fn stream(&self, family: ApiFamily) -> &ExactFirstCrossingStream {
        &self.streams[usize::from(family as u8)]
    }

    #[must_use]
    pub fn first_crossed_family_count(&self) -> u32 {
        let mut count = 0u32;
        for s in &self.streams {
            if s.first_crossed() {
                count += 1;
            }
        }
        count
    }

    #[must_use]
    pub fn all_streams_certified(&self) -> bool {
        self.verify_union_bound() && self.streams.iter().all(|s| s.certification_valid())
    }
}

impl Default for ExactFirstCrossingFamilyBank {
    fn default() -> Self {
        Self::new_default()
    }
}

const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

fn all_families() -> [ApiFamily; ApiFamily::COUNT] {
    [
        ApiFamily::PointerValidation,
        ApiFamily::Allocator,
        ApiFamily::StringMemory,
        ApiFamily::Stdio,
        ApiFamily::Threading,
        ApiFamily::Resolver,
        ApiFamily::MathFenv,
        ApiFamily::Loader,
        ApiFamily::Stdlib,
        ApiFamily::Ctype,
        ApiFamily::Time,
        ApiFamily::Signal,
        ApiFamily::IoFd,
        ApiFamily::Socket,
        ApiFamily::Locale,
        ApiFamily::Termios,
        ApiFamily::Inet,
        ApiFamily::Process,
        ApiFamily::VirtualMemory,
        ApiFamily::Poll,
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_calibrating() {
        let mon = AnytimeEProcessMonitor::new();
        assert_eq!(
            mon.state(ApiFamily::PointerValidation),
            SequentialState::Calibrating
        );
    }

    #[test]
    fn adverse_streak_triggers_alarm() {
        let mon = AnytimeEProcessMonitor::new_with_params(0.02, 0.25, 16, 10.0, 100.0);
        for _ in 0..128 {
            mon.observe(ApiFamily::Allocator, true);
        }
        assert_eq!(mon.state(ApiFamily::Allocator), SequentialState::Alarm);
        assert!(mon.e_value(ApiFamily::Allocator) > 100.0);
    }

    #[test]
    fn clean_traffic_stays_normal_after_warmup() {
        let mon = AnytimeEProcessMonitor::new_with_params(0.02, 0.2, 16, 10.0, 100.0);
        for _ in 0..256 {
            mon.observe(ApiFamily::StringMemory, false);
        }
        assert_eq!(mon.state(ApiFamily::StringMemory), SequentialState::Normal);
        assert!(mon.e_value(ApiFamily::StringMemory) <= 1.0);
    }

    #[test]
    fn summary_reports_counts() {
        let mon = AnytimeEProcessMonitor::new_with_params(0.02, 0.2, 4, 10.0, 100.0);
        for i in 0..10 {
            mon.observe(ApiFamily::Resolver, i % 3 == 0);
        }
        let s = mon.summary(ApiFamily::Resolver);
        assert_eq!(s.calls, 10);
        assert_eq!(s.adverse, 4);
        assert!(s.e_value.is_finite());
    }

    #[test]
    fn high_index_family_contributes_to_alarm_count_and_max() {
        let mon = AnytimeEProcessMonitor::new_with_params(0.02, 0.25, 16, 10.0, 100.0);

        for _ in 0..128 {
            mon.observe(ApiFamily::Poll, true);
            mon.observe(ApiFamily::Loader, false);
        }

        assert_eq!(mon.state(ApiFamily::Poll), SequentialState::Alarm);
        assert_eq!(mon.state(ApiFamily::Loader), SequentialState::Normal);
        assert!(
            mon.alarmed_family_count() >= 1,
            "high-index family alarms should be included in aggregate alarm count"
        );
        assert!(
            mon.max_e_value() >= mon.e_value(ApiFamily::Poll),
            "max_e_value should include high-index family contributions"
        );
    }

    #[test]
    fn warning_precedes_alarm_when_thresholds_are_separated() {
        let mon = AnytimeEProcessMonitor::new_with_params(0.10, 0.30, 1, 2.0, 10.0);

        mon.observe(ApiFamily::Stdio, true);
        assert_eq!(mon.state(ApiFamily::Stdio), SequentialState::Warning);
        assert!(mon.e_value(ApiFamily::Stdio) >= 2.0);
        assert!(mon.e_value(ApiFamily::Stdio) < 10.0);

        mon.observe(ApiFamily::Stdio, true);
        assert_eq!(mon.state(ApiFamily::Stdio), SequentialState::Warning);

        mon.observe(ApiFamily::Stdio, true);
        assert_eq!(mon.state(ApiFamily::Stdio), SequentialState::Alarm);
        assert!(mon.e_value(ApiFamily::Stdio) >= 10.0);
    }

    #[test]
    fn adverse_evidence_saturates_at_cap() {
        let mon = AnytimeEProcessMonitor::new_with_params(0.001, 0.999, 1, 2.0, 4.0);

        for _ in 0..10_000 {
            mon.observe(ApiFamily::PointerValidation, true);
        }

        let idx = usize::from(ApiFamily::PointerValidation as u8);
        assert_eq!(mon.log_e_scaled[idx].load(Ordering::Relaxed), LOG_E_CAP);

        let capped_e = mon.e_value(ApiFamily::PointerValidation);
        let expected_cap = ((LOG_E_CAP as f64) / SCALE).exp();
        assert!(capped_e.is_finite());
        assert!(capped_e >= expected_cap * 0.999_999);
        assert!(capped_e <= expected_cap * 1.000_001);
    }

    #[test]
    fn clean_evidence_saturates_at_floor() {
        let mon = AnytimeEProcessMonitor::new_with_params(0.02, 0.80, 1, 2.0, 4.0);

        for _ in 0..10_000 {
            mon.observe(ApiFamily::Allocator, false);
        }

        let idx = usize::from(ApiFamily::Allocator as u8);
        assert_eq!(mon.log_e_scaled[idx].load(Ordering::Relaxed), LOG_E_FLOOR);

        let floored_e = mon.e_value(ApiFamily::Allocator);
        let expected_floor = ((LOG_E_FLOOR as f64) / SCALE).exp();
        assert!(floored_e.is_finite());
        assert!(floored_e > 0.0);
        assert!(floored_e >= expected_floor * 0.999_999);
        assert!(floored_e <= expected_floor * 1.000_001);
        assert_eq!(mon.state(ApiFamily::Allocator), SequentialState::Normal);
    }

    #[test]
    fn extreme_null_rate_does_not_panic() {
        // Regression: with p0 near 1.0 the q1 clamp lower bound (p0 + 1e-6)
        // rounded above its upper bound (1 - 1e-6), so `f64::clamp` panicked
        // with "min > max". The constructor must degrade gracefully instead.
        for &p0 in &[0.999_998_f64, 0.999_999, 1.0] {
            let mon = AnytimeEProcessMonitor::new_with_params(p0, 0.5, 8, 2.0, 4.0);
            mon.observe(ApiFamily::IoFd, false);
            mon.observe(ApiFamily::IoFd, true);
            let e = mon.e_value(ApiFamily::IoFd);
            assert!(
                e.is_finite() && e > 0.0,
                "e-value must stay finite and positive for p0={p0}, got {e}"
            );
        }
    }

    #[test]
    fn reflected_floor_counterexample_reached_after_99_clean_events() {
        assert!(!AnytimeEProcessMonitor::formal_supermartingale_certified());
        let w = witness_reflected_floor_supermartingale_violation();
        assert_eq!(
            w.clean_steps_to_floor, 99,
            "default p0=0.02, q1=0.20 reaches LOG_E_FLOOR after exactly 99 clean steps"
        );
        assert_eq!(w.floor_log_e_scaled, LOG_E_FLOOR);
        assert_eq!(w.clean_next_log_e_scaled, LOG_E_FLOOR);
        assert!(w.adverse_next_log_e_scaled > LOG_E_FLOOR);
        assert!(
            w.violates_supermartingale && w.conditional_mean_ratio_at_floor > 1.17,
            "reflected floor must violate local supermartingale (~1.18 > 1.0), got {}",
            w.conditional_mean_ratio_at_floor
        );
    }

    #[test]
    fn exact_capital_exhaustive_1_000_001_states_supermartingale_and_monotonicity() {
        let proof = verify_exact_supermartingale_all_states(EXACT_CAPITAL_DEFAULT_CAP)
            .expect("all 1,000,001 states 0..=1_000_000 must satisfy exact supermartingale");
        assert_eq!(proof.states_checked, 1_000_001);
        assert!(proof.absorbing_zero_verified);
        assert!(proof.monotone_in_p_verified);
        assert!(proof.max_lhs_minus_rhs <= 0);
        // Exact boundary checks including upper saturation and near-zero absorption.
        assert_eq!(step_exact_capital(0, false, EXACT_CAPITAL_DEFAULT_CAP), 0);
        assert_eq!(step_exact_capital(0, true, EXACT_CAPITAL_DEFAULT_CAP), 0);
        assert_eq!(step_exact_capital(1, false, EXACT_CAPITAL_DEFAULT_CAP), 0);
        assert_eq!(step_exact_capital(1, true, EXACT_CAPITAL_DEFAULT_CAP), 10);
        assert_eq!(
            step_exact_capital(200_000, true, EXACT_CAPITAL_DEFAULT_CAP),
            EXACT_CAPITAL_DEFAULT_CAP
        );
        assert_eq!(
            step_exact_capital(EXACT_CAPITAL_DEFAULT_CAP, true, EXACT_CAPITAL_DEFAULT_CAP),
            EXACT_CAPITAL_DEFAULT_CAP
        );
        assert_eq!(
            step_exact_capital(EXACT_CAPITAL_DEFAULT_CAP, false, EXACT_CAPITAL_DEFAULT_CAP),
            816_326
        );
    }

    #[test]
    fn exact_first_crossing_boundaries_overflow_unreachable_and_absorbing_zero() {
        // Unreachable threshold: S=1000, alpha=1/2000 => T=2_000_000 > cap=1_000_000.
        let unreachable = ExactFirstCrossingStream::new(1_000, 1_000_000, 1, 2_000);
        assert_eq!(
            unreachable.status(),
            ExactCapitalStatus::UnreachableThreshold
        );
        assert!(!unreachable.certification_valid());

        // Overflow / invalid parameters fail closed as Uncalibrated.
        let overflow_stream = ExactFirstCrossingStream::new(u64::MAX, u64::MAX, 1, u64::MAX);
        assert_eq!(overflow_stream.status(), ExactCapitalStatus::Uncalibrated);
        assert!(!overflow_stream.certification_valid());
        assert_eq!(exact_crossing_threshold(u64::MAX, 1, u64::MAX), None);

        // Sustained clean drains capital to absorbing 0 (Exhausted); subsequent adverse CANNOT restore it.
        let clean_stream = ExactFirstCrossingStream::new(1_000, 1_000_000, 1, 400);
        assert!(clean_stream.certification_valid());
        assert_eq!(clean_stream.threshold(), 400_000);
        for _ in 0..64 {
            clean_stream.observe(false);
        }
        assert_eq!(clean_stream.capital(), 0);
        assert_eq!(clean_stream.status(), ExactCapitalStatus::Exhausted);
        assert!(!clean_stream.certification_valid());
        let after_adv = clean_stream.observe(true);
        assert_eq!(after_adv.pre_capital, 0);
        assert_eq!(after_adv.post_capital, 0);
        assert_eq!(after_adv.status_after, ExactCapitalStatus::Exhausted);

        // Adverse streak reaches first crossing (1000 -> 10_000 -> 100_000 -> 1_000_000 >= 400_000).
        let adv_stream = ExactFirstCrossingStream::new(1_000, 1_000_000, 1, 400);
        assert_eq!(
            adv_stream.observe(true).status_after,
            ExactCapitalStatus::Active
        );
        assert_eq!(
            adv_stream.observe(true).status_after,
            ExactCapitalStatus::Active
        );
        let cross = adv_stream.observe(true);
        assert_eq!(cross.post_capital, 1_000_000);
        assert_eq!(cross.status_after, ExactCapitalStatus::FirstCrossed);
        assert!(adv_stream.first_crossed());
        assert!(adv_stream.certification_valid());
        // Stopping time freezes state: subsequent clean cannot undo first crossing.
        let post_clean = adv_stream.observe(false);
        assert_eq!(post_clean.status_after, ExactCapitalStatus::FirstCrossed);
        assert_eq!(post_clean.post_capital, 1_000_000);
    }

    #[test]
    fn exact_first_crossing_unbudgeted_reset_revokes_certification() {
        let stream = ExactFirstCrossingStream::new(1_000, 1_000_000, 1, 400);
        assert!(stream.certification_valid());
        stream.observe(false);
        stream.mark_unbudgeted_reset();
        assert_eq!(stream.status(), ExactCapitalStatus::UnbudgetedReset);
        assert!(!stream.certification_valid());
        assert!(!stream.first_crossed());
    }

    #[test]
    fn exact_first_crossing_family_bank_union_bound_and_order() {
        let bank = ExactFirstCrossingFamilyBank::new_default();
        assert!(bank.verify_union_bound());
        assert!(bank.all_streams_certified());
        assert_eq!(bank.first_crossed_family_count(), 0);
        for _ in 0..3 {
            bank.observe(ApiFamily::Allocator, true);
        }
        assert!(bank.stream(ApiFamily::Allocator).first_crossed());
        assert_eq!(bank.first_crossed_family_count(), 1);
        assert!(!bank.stream(ApiFamily::StringMemory).first_crossed());
    }
}
