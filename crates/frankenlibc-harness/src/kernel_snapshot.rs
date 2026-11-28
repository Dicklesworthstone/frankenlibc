//! Deterministic snapshot capture for `frankenlibc-membrane` runtime_math kernels.
//!
//! Output is intended for fixture diffing and sha256 gating:
//! - no timestamps
//! - stable ordering
//! - seed + step count included for reproducibility

use frankenlibc_membrane::runtime_math::{
    RUNTIME_MATH_SUBMODULES, RuntimeKernelSnapshot, ValidationProfile,
};
use frankenlibc_membrane::{
    ApiFamily, MembraneAction, RuntimeContext, RuntimeMathKernel, SafetyLevel,
};
use serde::{Deserialize, Serialize};

const FIXTURE_VERSION: &str = "v1";
const SCENARIO_ID: &str = "runtime_math_kernel_snapshot_smoke";

const SCENARIO_FAMILIES: &[ApiFamily] = &[
    ApiFamily::PointerValidation,
    ApiFamily::Allocator,
    ApiFamily::StringMemory,
    ApiFamily::Threading,
    ApiFamily::Socket,
    ApiFamily::Inet,
    ApiFamily::Time,
];

/// Snapshot mode selection for the capture command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotMode {
    Strict,
    Hardened,
    Both,
}

impl SnapshotMode {
    #[must_use]
    pub fn from_str_loose(raw: &str) -> Option<Self> {
        match raw.to_ascii_lowercase().as_str() {
            "strict" => Some(Self::Strict),
            "hardened" => Some(Self::Hardened),
            "both" => Some(Self::Both),
            _ => None,
        }
    }
}

/// Deterministic snapshot fixture schema (v1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RuntimeKernelSnapshotFixtureV1 {
    pub version: String,
    pub scenario: KernelSnapshotScenarioV1,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict: Option<ModeSnapshotV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardened: Option<ModeSnapshotV1>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KernelSnapshotScenarioV1 {
    pub id: String,
    pub seed: u64,
    pub steps: u32,
    pub families: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModeSnapshotV1 {
    pub mode: String,
    pub snapshot: RuntimeKernelSnapshot,
}

#[must_use]
pub fn build_kernel_snapshot_fixture(
    seed: u64,
    steps: u32,
    mode: SnapshotMode,
) -> RuntimeKernelSnapshotFixtureV1 {
    let scenario = KernelSnapshotScenarioV1 {
        id: String::from(SCENARIO_ID),
        seed,
        steps,
        families: SCENARIO_FAMILIES
            .iter()
            .map(|family| api_family_name(*family).to_string())
            .collect(),
    };

    let strict = matches!(mode, SnapshotMode::Strict | SnapshotMode::Both)
        .then(|| capture_for_mode(seed, steps, SafetyLevel::Strict));
    let hardened = matches!(mode, SnapshotMode::Hardened | SnapshotMode::Both)
        .then(|| capture_for_mode(seed, steps, SafetyLevel::Hardened));

    RuntimeKernelSnapshotFixtureV1 {
        version: String::from(FIXTURE_VERSION),
        scenario,
        strict,
        hardened,
    }
}

fn capture_for_mode(seed: u64, steps: u32, mode: SafetyLevel) -> ModeSnapshotV1 {
    // NOTE: `RuntimeKernelSnapshot` is intentionally large, and debug rendering may
    // require a larger-than-default stack in `libtest` threads. Capture the fixture
    // on a dedicated thread with an explicit stack size for determinism and safety.
    let snapshot = std::thread::Builder::new()
        .name(format!("kernel-snapshot-{:?}", mode))
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            let kernel = RuntimeMathKernel::new();
            run_scenario(&kernel, seed, steps, mode);
            kernel.snapshot(mode)
        })
        .expect("spawn kernel snapshot capture")
        .join()
        .expect("join kernel snapshot capture");

    ModeSnapshotV1 {
        mode: match mode {
            SafetyLevel::Strict => String::from("strict"),
            SafetyLevel::Hardened => String::from("hardened"),
            SafetyLevel::Off => String::from("off"),
        },
        snapshot,
    }
}

fn run_scenario(kernel: &RuntimeMathKernel, seed: u64, steps: u32, mode: SafetyLevel) {
    let mode_tag = match mode {
        SafetyLevel::Strict => 1u64,
        SafetyLevel::Hardened => 2u64,
        SafetyLevel::Off => 3u64,
    };
    let mut rng = seed ^ mode_tag;

    for i in 0..steps {
        let family = SCENARIO_FAMILIES[(i as usize) % SCENARIO_FAMILIES.len()];
        let r = next_u64(&mut rng);

        let ctx = RuntimeContext {
            family,
            addr_hint: (r as usize) & !0xfff,
            requested_bytes: ((r >> 16) as usize) & 0x3fff,
            is_write: (r & 1) == 0,
            contention_hint: ((r >> 32) as u16) & 0x03ff,
            bloom_negative: (r & 0x10) != 0,
        };

        let _ = kernel.decide(mode, ctx);

        // Deterministically exercise overlap-consistency monitoring.
        if i % 17 == 0 {
            let left = (r as usize) & 0x0f;
            let right = ((r >> 8) as usize) & 0x0f;
            let witness = next_u64(&mut rng);
            let _ = kernel.note_overlap(left, right, witness);
        }
    }
}

fn next_u64(state: &mut u64) -> u64 {
    // PCG-style LCG; deterministic and cheap.
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state
}

fn api_family_name(family: ApiFamily) -> &'static str {
    match family {
        ApiFamily::PointerValidation => "pointer_validation",
        ApiFamily::Allocator => "allocator",
        ApiFamily::StringMemory => "string_memory",
        ApiFamily::Stdio => "stdio",
        ApiFamily::Threading => "threading",
        ApiFamily::Resolver => "resolver",
        ApiFamily::MathFenv => "math_fenv",
        ApiFamily::Loader => "loader",
        ApiFamily::Stdlib => "stdlib",
        ApiFamily::Ctype => "ctype",
        ApiFamily::Time => "time",
        ApiFamily::Signal => "signal",
        ApiFamily::IoFd => "io_fd",
        ApiFamily::Socket => "socket",
        ApiFamily::Locale => "locale",
        ApiFamily::Termios => "termios",
        ApiFamily::Inet => "inet",
        ApiFamily::Process => "process",
        ApiFamily::VirtualMemory => "virtual_memory",
        ApiFamily::Poll => "poll",
    }
}

// ---------------------------------------------------------------------------
// Multi-regime golden matrix & 70-module causal ablation (bd-reality-202609-lx578q.25/.26)
// ---------------------------------------------------------------------------

/// Six canonical runtime regimes exercised for multi-regime golden locking and
/// causal controller ablation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanonicalRegime {
    BenignSteadyState,
    BurstSpatialOverflow,
    SustainedUafDoubleFree,
    MultithreadContentionSpike,
    SuddenWorkloadDrift,
    RuntimeMathOff,
}

impl CanonicalRegime {
    pub const ALL: &[Self] = &[
        Self::BenignSteadyState,
        Self::BurstSpatialOverflow,
        Self::SustainedUafDoubleFree,
        Self::MultithreadContentionSpike,
        Self::SuddenWorkloadDrift,
        Self::RuntimeMathOff,
    ];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::BenignSteadyState => "benign_steady_state",
            Self::BurstSpatialOverflow => "burst_spatial_overflow",
            Self::SustainedUafDoubleFree => "sustained_uaf_double_free",
            Self::MultithreadContentionSpike => "multithread_contention_spike",
            Self::SuddenWorkloadDrift => "sudden_workload_drift",
            Self::RuntimeMathOff => "runtime_math_off",
        }
    }

    #[must_use]
    pub const fn golden_filename(self) -> &'static str {
        match self {
            Self::BenignSteadyState => "regime_benign_steady_state.v1.json",
            Self::BurstSpatialOverflow => "regime_burst_spatial_overflow.v1.json",
            Self::SustainedUafDoubleFree => "regime_sustained_uaf_double_free.v1.json",
            Self::MultithreadContentionSpike => "regime_multithread_contention_spike.v1.json",
            Self::SuddenWorkloadDrift => "regime_sudden_workload_drift.v1.json",
            Self::RuntimeMathOff => "regime_runtime_math_off.v1.json",
        }
    }
}

/// Deterministic trajectory summary across a regime execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegimeTrajectoryV1 {
    pub steps: u32,
    pub allow_count: u32,
    pub full_validate_count: u32,
    pub repair_count: u32,
    pub deny_count: u32,
    pub fast_profile_count: u32,
    pub full_profile_count: u32,
    pub mean_risk_ppm: u32,
    pub max_risk_ppm: u32,
    pub initial_quarantine_depth: usize,
    pub final_quarantine_depth: usize,
    pub first_escalation_step: Option<u32>,
    pub deescalation_observed: bool,
    pub decisions_recorded: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegimeModeRecordV1 {
    pub mode: String,
    pub trajectory: RegimeTrajectoryV1,
    pub snapshot: RuntimeKernelSnapshot,
}

/// Deterministic multi-regime golden fixture schema (v1).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RegimeSnapshotFixtureV1 {
    pub version: String,
    pub regime_id: String,
    pub seed: u64,
    pub steps: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strict: Option<RegimeModeRecordV1>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hardened: Option<RegimeModeRecordV1>,
}

fn execute_regime_on_kernel(
    kernel: &RuntimeMathKernel,
    regime: CanonicalRegime,
    seed: u64,
    steps: u32,
    mode: SafetyLevel,
    deliver_adverse_feedback: bool,
) -> RegimeTrajectoryV1 {
    let mode_tag = match mode {
        SafetyLevel::Strict => 1u64,
        SafetyLevel::Hardened => 2u64,
        SafetyLevel::Off => 3u64,
    };
    let regime_tag = match regime {
        CanonicalRegime::BenignSteadyState => 0x11u64,
        CanonicalRegime::BurstSpatialOverflow => 0x22u64,
        CanonicalRegime::SustainedUafDoubleFree => 0x33u64,
        CanonicalRegime::MultithreadContentionSpike => 0x44u64,
        CanonicalRegime::SuddenWorkloadDrift => 0x55u64,
        CanonicalRegime::RuntimeMathOff => 0x66u64,
    };
    let mut rng = seed ^ mode_tag ^ (regime_tag << 32);

    let initial_quarantine_depth = kernel.quarantine_snapshot().depth;
    let mut allow_count = 0u32;
    let mut full_validate_count = 0u32;
    let mut repair_count = 0u32;
    let mut deny_count = 0u32;
    let mut fast_profile_count = 0u32;
    let mut full_profile_count = 0u32;
    let mut risk_sum = 0u64;
    let mut max_risk_ppm = 0u32;
    let mut first_escalation_step = None;
    let mut saw_escalated = false;
    let mut deescalation_observed = false;

    for step in 0..steps {
        let r = next_u64(&mut rng);
        let (
            family,
            requested_bytes,
            is_write,
            contention_hint,
            bloom_negative,
            adverse,
            cost_ns,
            q_hit,
        ) = match regime {
            CanonicalRegime::BenignSteadyState => (
                SCENARIO_FAMILIES[(step as usize) % SCENARIO_FAMILIES.len()],
                64usize + ((r as usize) & 0xff),
                (r & 3) == 0,
                2u16,
                false,
                false,
                18u64,
                false,
            ),
            CanonicalRegime::BurstSpatialOverflow => {
                let in_burst = (64..192).contains(&step);
                (
                    if in_burst {
                        if step % 2 == 0 {
                            ApiFamily::StringMemory
                        } else {
                            ApiFamily::PointerValidation
                        }
                    } else {
                        ApiFamily::StringMemory
                    },
                    if in_burst { 65_536 } else { 64 },
                    in_burst,
                    if in_burst { 96 } else { 2 },
                    in_burst,
                    in_burst && (step % 2 == 0),
                    if in_burst { 240 } else { 16 },
                    false,
                )
            }
            CanonicalRegime::SustainedUafDoubleFree => {
                let in_attack = step >= 32;
                (
                    ApiFamily::Allocator,
                    128usize + ((r as usize) & 0x3ff),
                    true,
                    if in_attack { 64 } else { 4 },
                    in_attack,
                    in_attack,
                    if in_attack { 180 } else { 24 },
                    in_attack,
                )
            }
            CanonicalRegime::MultithreadContentionSpike => {
                let spiked = (64..320).contains(&step);
                (
                    if step % 3 == 0 {
                        ApiFamily::Threading
                    } else {
                        ApiFamily::Allocator
                    },
                    512usize,
                    true,
                    if spiked { 896 } else { 4 },
                    false,
                    spiked && (step % 8 == 0),
                    if spiked { 420 } else { 20 },
                    false,
                )
            }
            CanonicalRegime::SuddenWorkloadDrift => {
                let drifted = step >= steps / 2;
                let fam = if drifted {
                    match step % 3 {
                        0 => ApiFamily::Socket,
                        1 => ApiFamily::Inet,
                        _ => ApiFamily::Stdio,
                    }
                } else {
                    ApiFamily::PointerValidation
                };
                (
                    fam,
                    if drifted { 16_384 } else { 64 },
                    drifted,
                    if drifted { 256 } else { 2 },
                    drifted,
                    drifted && (step % 3 == 0),
                    if drifted { 310 } else { 15 },
                    false,
                )
            }
            CanonicalRegime::RuntimeMathOff => (
                ApiFamily::StringMemory,
                4096usize,
                true,
                128u16,
                true,
                true,
                250u64,
                false,
            ),
        };

        let ctx = RuntimeContext {
            family,
            addr_hint: (r as usize) & !0xfff,
            requested_bytes,
            is_write,
            contention_hint,
            bloom_negative,
        };
        let decision = kernel.decide(mode, ctx);
        match decision.action {
            MembraneAction::Allow => allow_count += 1,
            MembraneAction::FullValidate => full_validate_count += 1,
            MembraneAction::Repair(_) => repair_count += 1,
            MembraneAction::Deny => deny_count += 1,
        }
        match decision.profile {
            ValidationProfile::Fast => fast_profile_count += 1,
            ValidationProfile::Full => full_profile_count += 1,
        }
        risk_sum += u64::from(decision.risk_upper_bound_ppm);
        if decision.risk_upper_bound_ppm > max_risk_ppm {
            max_risk_ppm = decision.risk_upper_bound_ppm;
        }
        let escalated = matches!(
            decision.action,
            MembraneAction::FullValidate | MembraneAction::Repair(_) | MembraneAction::Deny
        );
        if escalated {
            if first_escalation_step.is_none() {
                first_escalation_step = Some(step);
            }
            saw_escalated = true;
        } else if saw_escalated {
            deescalation_observed = true;
        }

        let effective_adverse = deliver_adverse_feedback && adverse;
        kernel.observe_validation_result(
            mode,
            family,
            decision.profile,
            cost_ns,
            effective_adverse,
        );
        if deliver_adverse_feedback && q_hit {
            kernel.observe_allocator_free(
                mode,
                frankenlibc_membrane::arena::FreeResult::DoubleFree,
                cost_ns,
            );
        } else if matches!(family, ApiFamily::Allocator) {
            kernel.observe_allocator_free(mode, frankenlibc_membrane::arena::FreeResult::Freed, 20);
        }
        if deliver_adverse_feedback
            && matches!(regime, CanonicalRegime::BurstSpatialOverflow)
            && (64..192).contains(&step)
            && step % 16 == 0
        {
            let _ = kernel.note_overlap((step as usize) & 7, ((step as usize) + 1) & 7, r);
        }
    }

    RegimeTrajectoryV1 {
        steps,
        allow_count,
        full_validate_count,
        repair_count,
        deny_count,
        fast_profile_count,
        full_profile_count,
        mean_risk_ppm: if steps > 0 {
            (risk_sum / u64::from(steps)) as u32
        } else {
            0
        },
        max_risk_ppm,
        initial_quarantine_depth,
        final_quarantine_depth: kernel.quarantine_snapshot().depth,
        first_escalation_step,
        deescalation_observed,
        decisions_recorded: kernel.decision_count(),
    }
}

fn capture_regime_for_mode(
    regime: CanonicalRegime,
    seed: u64,
    steps: u32,
    mode: SafetyLevel,
) -> RegimeModeRecordV1 {
    let routing_enabled = !matches!(regime, CanonicalRegime::RuntimeMathOff);
    let (trajectory, snapshot) = std::thread::Builder::new()
        .name(format!("regime-{}-{:?}", regime.id(), mode))
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            let kernel = RuntimeMathKernel::new_for_causal_ablation(mode, routing_enabled, true);
            let traj = execute_regime_on_kernel(&kernel, regime, seed, steps, mode, true);
            let snap = kernel.snapshot(mode);
            (traj, snap)
        })
        .expect("spawn regime snapshot capture")
        .join()
        .expect("join regime snapshot capture");

    RegimeModeRecordV1 {
        mode: match mode {
            SafetyLevel::Strict => String::from("strict"),
            SafetyLevel::Hardened => String::from("hardened"),
            SafetyLevel::Off => String::from("off"),
        },
        trajectory,
        snapshot,
    }
}

#[must_use]
pub fn build_regime_snapshot_fixture(
    regime: CanonicalRegime,
    seed: u64,
    steps: u32,
    mode: SnapshotMode,
) -> RegimeSnapshotFixtureV1 {
    let strict = matches!(mode, SnapshotMode::Strict | SnapshotMode::Both)
        .then(|| capture_regime_for_mode(regime, seed, steps, SafetyLevel::Strict));
    let hardened = matches!(mode, SnapshotMode::Hardened | SnapshotMode::Both)
        .then(|| capture_regime_for_mode(regime, seed, steps, SafetyLevel::Hardened));
    RegimeSnapshotFixtureV1 {
        version: String::from(FIXTURE_VERSION),
        regime_id: String::from(regime.id()),
        seed,
        steps,
        strict,
        hardened,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RegimeAblationArmDeltaV1 {
    pub regime_id: String,
    pub mode: String,
    pub full_70: RegimeTrajectoryV1,
    pub core_causal_only: RegimeTrajectoryV1,
    pub no_adverse_feedback: RegimeTrajectoryV1,
    pub routing_off: RegimeTrajectoryV1,
    pub advisory_action_delta: i64,
    pub advisory_max_risk_delta_ppm: i64,
    pub causal_feedback_action_delta: i64,
    pub causal_feedback_max_risk_delta_ppm: i64,
    pub routing_off_decision_delta: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ModuleAttributionV1 {
    pub module: String,
    pub classification: String,
    pub decision_path_role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CausalAblationReportV1 {
    pub schema_version: String,
    pub seed: u64,
    pub steps_per_regime: u32,
    pub total_submodules: usize,
    pub causal_decision_driver_count: usize,
    pub advisory_telemetry_count: usize,
    pub regimes: Vec<RegimeAblationArmDeltaV1>,
    pub modules: Vec<ModuleAttributionV1>,
}

fn run_single_arm(
    regime: CanonicalRegime,
    seed: u64,
    steps: u32,
    mode: SafetyLevel,
    routing_enabled: bool,
    advisory_bonuses_enabled: bool,
    deliver_adverse_feedback: bool,
) -> RegimeTrajectoryV1 {
    std::thread::Builder::new()
        .name(format!("ablation-{}-{:?}", regime.id(), mode))
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            let kernel = RuntimeMathKernel::new_for_causal_ablation(
                mode,
                routing_enabled,
                advisory_bonuses_enabled,
            );
            execute_regime_on_kernel(&kernel, regime, seed, steps, mode, deliver_adverse_feedback)
        })
        .expect("spawn ablation arm")
        .join()
        .expect("join ablation arm")
}

#[must_use]
pub fn run_causal_ablation_matrix(seed: u64, steps: u32) -> CausalAblationReportV1 {
    let mut regimes = Vec::new();
    for &regime in CanonicalRegime::ALL {
        for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
            let full_routing = !matches!(regime, CanonicalRegime::RuntimeMathOff);
            let full_70 = run_single_arm(regime, seed, steps, mode, full_routing, true, true);
            let core_causal_only =
                run_single_arm(regime, seed, steps, mode, full_routing, false, true);
            let no_adverse_feedback =
                run_single_arm(regime, seed, steps, mode, full_routing, true, false);
            let routing_off = run_single_arm(regime, seed, steps, mode, false, false, true);

            let escalated = |t: &RegimeTrajectoryV1| -> i64 {
                i64::from(t.full_validate_count)
                    + i64::from(t.repair_count)
                    + i64::from(t.deny_count)
            };
            regimes.push(RegimeAblationArmDeltaV1 {
                regime_id: String::from(regime.id()),
                mode: match mode {
                    SafetyLevel::Strict => String::from("strict"),
                    SafetyLevel::Hardened => String::from("hardened"),
                    SafetyLevel::Off => String::from("off"),
                },
                advisory_action_delta: escalated(&full_70) - escalated(&core_causal_only),
                advisory_max_risk_delta_ppm: i64::from(full_70.max_risk_ppm)
                    - i64::from(core_causal_only.max_risk_ppm),
                causal_feedback_action_delta: escalated(&full_70) - escalated(&no_adverse_feedback),
                causal_feedback_max_risk_delta_ppm: i64::from(full_70.max_risk_ppm)
                    - i64::from(no_adverse_feedback.max_risk_ppm),
                routing_off_decision_delta: (full_70.decisions_recorded as i64)
                    - (routing_off.decisions_recorded as i64),
                full_70,
                core_causal_only,
                no_adverse_feedback,
                routing_off,
            });
        }
    }

    let modules: Vec<ModuleAttributionV1> = RUNTIME_MATH_SUBMODULES
        .iter()
        .map(|&(name, class)| ModuleAttributionV1 {
            module: String::from(name),
            classification: String::from(class),
            decision_path_role: if class == "causal_decision_driver" {
                String::from("directly governs MembraneAction, ValidationProfile, risk_upper_bound_ppm, or admissibility")
            } else {
                String::from("cadence-sampled advisory risk bonus or offline/telemetry observer; decoupled from nominal hot path")
            },
        })
        .collect();
    let causal_decision_driver_count = modules
        .iter()
        .filter(|m| m.classification == "causal_decision_driver")
        .count();
    let advisory_telemetry_count = modules.len() - causal_decision_driver_count;

    CausalAblationReportV1 {
        schema_version: String::from("v1"),
        seed,
        steps_per_regime: steps,
        total_submodules: modules.len(),
        causal_decision_driver_count,
        advisory_telemetry_count,
        regimes,
        modules,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn fixture_is_stable_for_same_seed_steps() {
        let a = build_kernel_snapshot_fixture(0xDEAD_BEEF, 128, SnapshotMode::Both);
        let b = build_kernel_snapshot_fixture(0xDEAD_BEEF, 128, SnapshotMode::Both);
        assert_eq!(a, b);
    }

    #[test]
    fn fixture_serializes_structured_snapshot_payload() {
        let fixture = build_kernel_snapshot_fixture(0xDEAD_BEEF, 32, SnapshotMode::Strict);
        let value = serde_json::to_value(&fixture).expect("fixture should serialize");
        let strict = value
            .get("strict")
            .and_then(Value::as_object)
            .expect("strict mode snapshot should exist");
        let snapshot = strict
            .get("snapshot")
            .and_then(Value::as_object)
            .expect("structured snapshot payload should serialize as an object");
        assert!(
            snapshot.contains_key("schema_version"),
            "snapshot object should contain kernel fields"
        );
        assert!(
            !strict.contains_key("snapshot_lines"),
            "legacy debug-line payload should not be emitted anymore"
        );
    }
}
