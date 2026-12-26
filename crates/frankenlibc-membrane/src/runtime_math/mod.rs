//! Runtime math kernel for membrane decision control.
//!
//! This module makes the "alien-artifact" stack operational at runtime by
//! compiling advanced methods into tiny online controllers:
//! - conformal-like risk upper bounds (`risk`)
//! - constrained bandit routing of validation depth (`bandit`)
//! - primal-dual budget controller (`control`)
//! - barrier admissibility filter (`barrier`)
//! - incremental overlap-consistency monitor (`cohomology`)
//!
//! The runtime path remains deterministic and low overhead. Heavy synthesis
//! stays offline; online code only executes compact control kernels.

use crate::ids::{DecisionId, MEMBRANE_SCHEMA_VERSION, PolicyId, TraceId};

/// Offered observations per change-point detector update.
const CHANGEPOINT_CADENCE: u64 = 16;

// Runtime controllers use baseline IEEE-754 SSE2 arithmetic (`x * y + z`) for
// deterministic state updates across all x86-64 CPUs without emitting VEX FMA
// instructions outside the baseline ISA allow-list or lowering `f64::mul_add`
// through the public `fma` ABI symbol (bd-rc0923-epic-eeuy4f.29).
mod internal_fma {
    #[inline(always)]
    pub(super) fn mul_add(x: f64, y: f64, z: f64) -> f64 {
        x * y + z
    }

    #[inline(always)]
    pub(super) fn ewma_repeated(state: &mut [f64], sample: &[f64], alpha: f64, repetitions: u64) {
        debug_assert_eq!(state.len(), sample.len());
        if repetitions == 0 {
            return;
        }
        let decay = 1.0 - alpha;
        for _ in 0..repetitions {
            for (value, observation) in state.iter_mut().zip(sample) {
                *value = *value * decay + alpha * observation;
            }
        }
    }
}

// Hardware boundary: policy arithmetic must not alter the C caller's fenv.
// Kept here (rather than only in the ABI guard) because pointer validation owns
// a separate kernel. Covers both supported x86_64 and aarch64 ABIs.
#[allow(unsafe_code)]
mod floating_environment {
    pub struct Guard {
        #[cfg(target_arch = "x86_64")]
        x87: [u32; 7],
        #[cfg(target_arch = "x86_64")]
        mxcsr: u32,
        #[cfg(target_arch = "aarch64")]
        fpcr: u64,
        #[cfg(target_arch = "aarch64")]
        fpsr: u64,
        // Restoring another thread's environment would be incorrect.
        _thread_bound: core::marker::PhantomData<*mut ()>,
    }

    impl Guard {
        #[inline]
        pub fn enter() -> Self {
            #[cfg_attr(
                not(any(target_arch = "x86_64", target_arch = "aarch64")),
                allow(unused_mut)
            )]
            let mut guard = Self {
                #[cfg(target_arch = "x86_64")]
                x87: [0; 7],
                #[cfg(target_arch = "x86_64")]
                mxcsr: 0,
                #[cfg(target_arch = "aarch64")]
                fpcr: 0,
                #[cfg(target_arch = "aarch64")]
                fpsr: 0,
                _thread_bound: core::marker::PhantomData,
            };
            #[cfg(target_arch = "x86_64")]
            {
                let control = 0x037fu16;
                let mxcsr = 0x1f80u32;
                // SAFETY: fnstenv writes exactly 28 bytes to our live array;
                // stmxcsr writes four bytes. All input words are valid hardware
                // settings. Mask/clear exceptions and use nearest rounding for
                // internal arithmetic, without changing the x87 register stack.
                unsafe {
                    core::arch::asm!(
                        "fnstenv [{env}]", "stmxcsr [{saved_mxcsr}]",
                        "fnclex", "fldcw [{control}]", "ldmxcsr [{mxcsr}]",
                        env = in(reg) guard.x87.as_mut_ptr(),
                        saved_mxcsr = in(reg) &mut guard.mxcsr,
                        control = in(reg) &control,
                        mxcsr = in(reg) &mxcsr,
                        options(nostack, preserves_flags),
                    );
                }
            }
            #[cfg(target_arch = "aarch64")]
            {
                // SAFETY: `mrs`/`msr` access this thread's AArch64 FP control
                // and status registers. Clear RMode (bits 22..23 -> nearest)
                // and trap enables (bits 8..12) while preserving architectural
                // flags, and clear sticky status bits for internal arithmetic.
                unsafe {
                    core::arch::asm!(
                        "mrs {fpcr}, fpcr",
                        "mrs {fpsr}, fpsr",
                        fpcr = out(reg) guard.fpcr,
                        fpsr = out(reg) guard.fpsr,
                        options(nomem, nostack, preserves_flags),
                    );
                    let clean_fpcr = guard.fpcr & !0x00c0_1f00u64;
                    core::arch::asm!(
                        "msr fpcr, {clean}",
                        "msr fpsr, xzr",
                        clean = in(reg) clean_fpcr,
                        options(nomem, nostack, preserves_flags),
                    );
                }
            }
            guard
        }
    }

    impl Drop for Guard {
        #[inline]
        fn drop(&mut self) {
            #[cfg(target_arch = "x86_64")]
            // SAFETY: these are the exact hardware-produced bytes saved on
            // this thread at entry. Restore sticky flags as well as controls,
            // including on unwinding. Internal x87 exceptions are masked
            // before restoration.
            unsafe {
                core::arch::asm!(
                    "fldenv [{env}]", "ldmxcsr [{mxcsr}]",
                    env = in(reg) self.x87.as_ptr(),
                    mxcsr = in(reg) &self.mxcsr,
                    options(nostack, preserves_flags),
                );
            }
            #[cfg(target_arch = "aarch64")]
            // SAFETY: restores the exact FPCR/FPSR values captured at entry on
            // this thread, preserving caller rounding mode and sticky flags.
            unsafe {
                core::arch::asm!(
                    "msr fpcr, {fpcr}",
                    "msr fpsr, {fpsr}",
                    fpcr = in(reg) self.fpcr,
                    fpsr = in(reg) self.fpsr,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
    }

    #[cfg(all(test, target_arch = "x86_64"))]
    mod tests {
        use super::Guard;

        fn settings() -> (u32, u16, u16) {
            let (mut mxcsr, mut cw, mut sw) = (0u32, 0u16, 0u16);
            // SAFETY: each hardware store targets a live, correctly sized word.
            unsafe {
                core::arch::asm!(
                    "stmxcsr [{mxcsr}]", "fnstcw [{cw}]", "fnstsw [{sw}]",
                    mxcsr = in(reg) &mut mxcsr,
                    cw = in(reg) &mut cw,
                    sw = in(reg) &mut sw,
                    options(nostack, preserves_flags),
                );
            }
            (mxcsr, cw, sw)
        }

        fn exercise(unwind: bool) {
            let _restore_test_thread = Guard::enter();
            let mut seeded = Guard::enter();
            seeded.mxcsr = 0x7f81; // toward zero, pre-existing invalid flag
            seeded.x87[0] |= 0x0c00; // same x87 rounding direction
            seeded.x87[1] |= 1; // preserve a pre-existing x87 invalid flag
            drop(seeded);
            let before = settings();
            let mut inside = (0, 0, 0);
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _scope = Guard::enter();
                inside = settings();
                if unwind {
                    panic!("exercise floating environment restoration");
                }
            }));
            let after = settings();
            assert_eq!(inside.0, 0x1f80);
            assert_eq!(inside.1, 0x037f);
            assert_eq!(inside.2 & 0x3f, 0);
            assert_eq!(before, after);
            assert_eq!(result.is_err(), unwind);
        }

        #[test]
        fn floating_environment_restores_flags_and_rounding() {
            exercise(false);
        }

        #[test]
        fn floating_environment_restores_on_unwind() {
            exercise(true);
        }
    }
}
pub(crate) use floating_environment::Guard as FloatingEnvironmentGuard;

/// Thread-bound scope preserving caller floating-point state around internal
/// runtime-math work, including ABI-side allocation and compiler-generated
/// copies during initialization. Hardware preservation is currently x86_64-only.
pub use floating_environment::Guard as RuntimeMathEnvironmentGuard;

pub mod admm_budget;
pub mod allocator_telemetry;
pub mod alpha_investing;
pub mod approachability;
pub mod atiyah_bott;
pub mod azuma_hoeffding;
pub mod bandit;
pub mod barrier;
pub mod bifurcation_detector;
pub mod birkhoff_ergodic;
pub mod borel_cantelli;
pub mod changepoint;
pub mod clifford;
pub mod cohomology;
pub mod commitment_audit;
pub mod conformal;
pub mod control;
pub mod coupling;
pub mod covering_array;
pub mod cvar;
pub mod derived_tstructure;
pub mod design;
pub mod dispersion_index;
pub mod dobrushin_contraction;
pub mod doob_decomposition;
pub mod entropy_rate;
pub mod eprocess;
pub mod equivariant;
pub mod evidence;
pub mod fano_bound;
pub mod fusion;
pub mod grobner_normalizer;
pub mod grothendieck_glue;
pub mod higher_topos;
pub mod hodge_decomposition;
pub mod hurst_exponent;
pub mod info_geometry;
pub mod ito_quadratic_variation;
pub mod kernel_mmd;
pub mod ktheory;
pub mod lempel_ziv;
pub mod localization_chooser;
pub mod loss_minimizer;
pub mod lyapunov_stability;
pub mod malliavin_sensitivity;
pub mod matrix_concentration;
pub mod microlocal;
pub mod nerve_complex;
pub mod obstruction_detector;
pub mod operator_norm;
pub mod ornstein_uhlenbeck;
pub mod pac_bayes;
pub mod pareto;
pub mod policy_table;
pub mod pomdp_repair;
pub mod provenance_info;
pub mod rademacher_complexity;
pub mod redundancy_tuner;
pub mod renewal_theory;
pub mod risk;
pub mod serre_spectral;
pub mod sobol;
pub mod sos_barrier;
pub mod sos_invariant;
pub mod sparse;
pub mod spectral_gap;
pub mod stein_discrepancy;
pub mod submodular_coverage;
pub mod transfer_entropy;
pub mod wasserstein_drift;

#[cfg(all(
    feature = "runtime-math-research",
    not(feature = "runtime-math-production")
))]
compile_error!(
    "`runtime-math-research` requires `runtime-math-production` to keep the default membrane decision law intact."
);

/// Compile-time flag indicating the production runtime-math kernel is enabled.
pub const RUNTIME_MATH_PRODUCTION_ENABLED: bool = cfg!(feature = "runtime-math-production");
/// Compile-time flag indicating research runtime-math extensions are enabled.
pub const RUNTIME_MATH_RESEARCH_ENABLED: bool = cfg!(feature = "runtime-math-research");
const OBSERVE_FEEDBACK_ENABLED: u8 = 1;
// Enable by default: bd-06bxm.1 verified safe RUNTIME_READY arming, so the exotic
// cached_state atomics can now receive live feedback from observations.
static OBSERVE_FEEDBACK_STATE: AtomicU8 = AtomicU8::new(OBSERVE_FEEDBACK_ENABLED);

const POLICY_LOAD_STATE_NONE: u8 = 0;
const POLICY_LOAD_STATE_LOADED: u8 = 1;
const POLICY_LOAD_STATE_VERIFY_FAILED: u8 = 2;

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

use crate::util::NoPoisonMutex as Mutex;
use crate::util::now_utc_iso_like;
use serde::{Deserialize, Serialize};

use crate::check_oracle::{CheckContext, CheckOracle, CheckStage};
use crate::config::SafetyLevel;
use crate::grobner;
use crate::heal::HealingAction;
use crate::hji_reachability::{HjiReachabilityController, ReachState};
use crate::large_deviations::{LargeDeviationsMonitor, RateState};
use crate::mean_field_game::{MeanFieldGameController, MfgState};
use crate::padic_valuation::{PadicState, PadicValuationMonitor};
use crate::persistence::{PersistenceDetector, TopologicalState};
use crate::pressure_sensor::{PressureSensor, PressureSignals, SystemRegime};
use crate::quarantine_controller::{
    QuarantineController, QuarantineSnapshot, current_depth, publish_depth,
};
use crate::risk_engine::{CallFamily, RiskDecision, RiskEngine};
use crate::rough_path::{RoughPathMonitor, SignatureState};
use crate::schrodinger_bridge::{BridgeState, SchrodingerBridgeController};
use crate::spectral_monitor::{PhaseState, SpectralMonitor};
use crate::symplectic_reduction::{ResourceType, SymplecticReductionController, SymplecticState};
use crate::tropical_latency::{PipelinePath, TROPICAL_METRICS, TropicalLatencyCompositor};

use self::admm_budget::{AdmmBudgetController, AdmmState};
use self::alpha_investing::{AlphaInvestingController, AlphaInvestingState};
use self::approachability::{ApproachabilityController, ApproachabilityState};
use self::atiyah_bott::{AtiyahBottController, LocalizationState};
use self::azuma_hoeffding::{AzumaHoeffdingMonitor, AzumaState};
use self::bandit::ConstrainedBanditRouter;
use self::barrier::BarrierOracle;
use self::bifurcation_detector::{BifurcationDetector, BifurcationState};
use self::birkhoff_ergodic::{BirkhoffErgodicMonitor, ErgodicState};
use self::borel_cantelli::{BorelCantelliMonitor, BorelCantelliState};
use self::changepoint::{ChangepointController, ChangepointState};
use self::clifford::{AlignmentObservation, AlignmentRegime, CliffordController, CliffordState};
use self::cohomology::CohomologyMonitor;
use self::commitment_audit::{AuditState, CommitmentAuditController};
use self::conformal::{ConformalRiskController, ConformalState};
use self::control::PrimalDualController;
use self::coupling::{CouplingController, CouplingState};
use self::covering_array::{CoverageState, CoveringArrayController};
use self::cvar::{DroCvarController, TailState};
use self::derived_tstructure::{TStructureController, TStructureState};
use self::design::{OptimalDesignController, Probe, ProbePlan};
use self::dispersion_index::{DispersionIndexMonitor, DispersionState};
use self::dobrushin_contraction::{DobrushinContractionMonitor, DobrushinState};
use self::doob_decomposition::{DoobDecompositionMonitor, DoobState};
use self::entropy_rate::{EntropyRateMonitor, EntropyRateState};
use self::eprocess::ExactFirstCrossingFamilyBank;
use self::eprocess::{AnytimeEProcessMonitor, SequentialState};
use self::equivariant::{EquivariantState, EquivariantTransportController};
use self::evidence::DecisionCardV1;
use self::fano_bound::{FanoBoundMonitor, FanoState};
use self::fusion::KernelFusionController;
use self::grobner_normalizer::{GrobnerNormalizerController, GrobnerState};
use self::grothendieck_glue::{
    CocycleObservation, DataSource, GlueState, GrothendieckGlueController, QueryFamily,
};
use self::higher_topos::{HigherToposController, ToposState};
use self::hodge_decomposition::{HodgeDecompositionMonitor, HodgeState};
use self::hurst_exponent::{HurstExponentMonitor, HurstState};
use self::info_geometry::{GeometryState, InfoGeometryMonitor};
use self::ito_quadratic_variation::{ItoQuadraticVariationMonitor, ItoQvState};
use self::kernel_mmd::{KernelMmdMonitor, MmdState};
use self::ktheory::{KTheoryController, KTheoryState};
use self::lempel_ziv::{LempelZivMonitor, LempelZivState};
use self::localization_chooser::{ChooserState, LocalizationChooser};
use self::loss_minimizer::{LossMinimizationController, LossState};
use self::lyapunov_stability::{LyapunovStabilityMonitor, LyapunovState};
use self::malliavin_sensitivity::{MalliavSensitivity, SensitivityState};
use self::matrix_concentration::{ConcentrationState, MatrixConcentrationMonitor};
use self::microlocal::{MicrolocalController, MicrolocalState, Stratum};
use self::nerve_complex::{NerveComplexMonitor, NerveState};
use self::obstruction_detector::{ObstructionDetector, ObstructionState};
use self::operator_norm::{OperatorNormMonitor, StabilityState};
use self::ornstein_uhlenbeck::{OrnsteinUhlenbeckMonitor, OuState};
use self::pac_bayes::{PacBayesMonitor, PacBayesState};
use self::pareto::ParetoController;
use self::pomdp_repair::{PomdpRepairController, PomdpState};
use self::provenance_info::{ProvenanceInfoController, ProvenanceState};
use self::rademacher_complexity::{RademacherComplexityMonitor, RademacherState};
use self::redundancy_tuner::RedundancyTuner;
use self::renewal_theory::{RenewalState, RenewalTheoryMonitor};
use self::risk::ConformalRiskEngine;
use self::serre_spectral::{
    InvariantClass, LayerPair, SerreSpectralController, SpectralSequenceState,
};
use self::sobol::SobolGenerator;
use self::sos_barrier::{
    SosBarrierController, SosBarrierState, compose_memory_pressure_ppm,
    depth_to_arena_utilization_ppm,
};
use self::sos_invariant::{SosInvariantController, SosState};
use self::sparse::{SparseRecoveryController, SparseState};
use self::spectral_gap::{SpectralGapMonitor, SpectralGapState};
use self::stein_discrepancy::{SteinDiscrepancyMonitor, SteinState};
use self::submodular_coverage::{SubmodularCoverageMonitor, SubmodularState};
use self::transfer_entropy::{TransferEntropyMonitor, TransferEntropyState};
use self::wasserstein_drift::{DriftState, WassersteinDriftMonitor};

#[inline]
fn observe_feedback_enabled() -> bool {
    OBSERVE_FEEDBACK_STATE.load(Ordering::Relaxed) == OBSERVE_FEEDBACK_ENABLED
}

const FAST_PATH_BUDGET_NS: u64 = 20;
const FULL_PATH_BUDGET_NS: u64 = 200;
const REVERSE_ROUND_DIVERSITY_WARN_THRESHOLD_PPM: u64 = 350_000;
const REVERSE_ROUND_DIVERSITY_ERROR_THRESHOLD_PPM: u64 = 400_000;
const REVERSE_ROUND_COVERAGE_MILESTONE_TARGET: usize = 3;
const PRESSURE_REGIME_NOMINAL: u8 = 0;
const PRESSURE_REGIME_PRESSURED: u8 = 1;
const PRESSURE_REGIME_OVERLOADED: u8 = 2;
const PRESSURE_REGIME_RECOVERY: u8 = 3;
const OVERLOAD_POLICY_NONE: u8 = 0;
const OVERLOAD_POLICY_PRESSURED_FAST_ALLOW: u8 = 1;
const OVERLOAD_POLICY_OVERLOADED_SAFE_FALLBACK: u8 = 2;

/// Number of base severity signals fed from hot-path cached atomics.
const BASE_SEVERITY_LEN: usize = 25;
/// Number of meta-controller severity signals appended after the base set.
const META_SEVERITY_LEN: usize = 39;
/// Compile-time assertion: fusion::SIGNALS == BASE + META severity slots.
const _: () = assert!(
    fusion::SIGNALS == BASE_SEVERITY_LEN + META_SEVERITY_LEN,
    "fusion::SIGNALS must equal BASE_SEVERITY_LEN + META_SEVERITY_LEN"
);

/// Runtime API family used for online control decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ApiFamily {
    PointerValidation = 0,
    Allocator = 1,
    StringMemory = 2,
    Stdio = 3,
    Threading = 4,
    Resolver = 5,
    MathFenv = 6,
    Loader = 7,
    Stdlib = 8,
    Ctype = 9,
    Time = 10,
    Signal = 11,
    IoFd = 12,
    Socket = 13,
    Locale = 14,
    Termios = 15,
    Inet = 16,
    Process = 17,
    VirtualMemory = 18,
    Poll = 19,
}

impl ApiFamily {
    pub const COUNT: usize = 20;

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PointerValidation => "pointer_validation",
            Self::Allocator => "allocator",
            Self::StringMemory => "string_memory",
            Self::Stdio => "stdio",
            Self::Threading => "threading",
            Self::Resolver => "resolver",
            Self::MathFenv => "math_fenv",
            Self::Loader => "loader",
            Self::Stdlib => "stdlib",
            Self::Ctype => "ctype",
            Self::Time => "time",
            Self::Signal => "signal",
            Self::IoFd => "io_fd",
            Self::Socket => "socket",
            Self::Locale => "locale",
            Self::Termios => "termios",
            Self::Inet => "inet",
            Self::Process => "process",
            Self::VirtualMemory => "virtual_memory",
            Self::Poll => "poll",
        }
    }
}

#[cold]
#[inline(never)]
fn emit_upgrade_to_safe_variant_log(
    mode: SafetyLevel,
    family: ApiFamily,
    risk_ppm: u32,
    full_trigger_ppm: u32,
    repair_trigger_ppm: u32,
    evidence_seqno: u64,
) {
    if !crate::heal::runtime_log_is_configured() {
        return;
    }
    use core::fmt::Write as _;
    let seq = crate::heal::next_runtime_log_sequence();
    let pid = crate::heal::runtime_log_process_id();
    let mut buf = crate::heal::RuntimeLogBuffer::new();
    if write!(
        &mut buf,
        "{{\"schema_version\":\"1.0\",\"timestamp\":\"1970-01-01T00:00:00Z\",\"pid\":{pid},\
\"event\":\"runtime_math_upgrade_to_safe_variant\",\"seq\":{seq},\"runtime_mode\":\"{}\",\
\"family\":\"{}\",\"action\":\"UpgradeToSafeVariant\",\"membrane_action\":\"Repair(UpgradeToSafeVariant)\",\"risk_ppm\":{risk_ppm},\
\"full_trigger_ppm\":{full_trigger_ppm},\"repair_trigger_ppm\":{repair_trigger_ppm},\
\"evidence_seqno\":{evidence_seqno}}}",
        mode_name(mode),
        family.as_str()
    )
    .is_ok()
    {
        crate::heal::append_runtime_log_record(buf.as_str());
    } else {
        crate::heal::note_runtime_log_drop();
    }
}

#[cold]
#[inline(never)]
fn emit_quarantine_depth_transition_log(
    mode: SafetyLevel,
    (from_depth, to_depth): (usize, usize),
    contention: u32,
    adverse_ppm: u32,
    escape_rate_ppm: u32,
    epochs: u64,
    total_hits: u64,
) {
    if !crate::heal::runtime_log_is_configured() {
        return;
    }
    use core::fmt::Write as _;
    let seq = crate::heal::next_runtime_log_sequence();
    let pid = crate::heal::runtime_log_process_id();
    let mut buf = crate::heal::RuntimeLogBuffer::new();
    if write!(
        &mut buf,
        "{{\"schema_version\":\"1.0\",\"timestamp\":\"1970-01-01T00:00:00Z\",\"pid\":{pid},\
\"event\":\"quarantine_depth_transition\",\"seq\":{seq},\"runtime_mode\":\"{}\",\
\"from_depth\":{from_depth},\"to_depth\":{to_depth},\"contention\":{contention},\
\"adverse_ppm\":{adverse_ppm},\"escape_rate_ppm\":{escape_rate_ppm},\
\"epochs\":{epochs},\"total_hits\":{total_hits}}}",
        mode_name(mode)
    )
    .is_ok()
    {
        crate::heal::append_runtime_log_record(buf.as_str());
    } else {
        crate::heal::note_runtime_log_drop();
    }
}

/// Validation profile selected by the runtime controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationProfile {
    Fast,
    Full,
}

impl ValidationProfile {
    /// Returns true if full pipeline checks are required.
    #[must_use]
    pub const fn requires_full(self) -> bool {
        matches!(self, Self::Full)
    }
}

/// Compact runtime context for online policy decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeContext {
    pub family: ApiFamily,
    pub addr_hint: usize,
    pub requested_bytes: usize,
    pub is_write: bool,
    pub contention_hint: u16,
    pub bloom_negative: bool,
}

impl RuntimeContext {
    /// Convenience constructor for pointer-validation flow.
    #[must_use]
    pub const fn pointer_validation(addr_hint: usize, bloom_negative: bool) -> Self {
        Self {
            family: ApiFamily::PointerValidation,
            addr_hint,
            requested_bytes: 0,
            is_write: false,
            contention_hint: 0,
            bloom_negative,
        }
    }
}

/// Runtime membrane action selected by control kernels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MembraneAction {
    Allow,
    FullValidate,
    Repair(HealingAction),
    Deny,
}

/// Online decision output consumed by membrane call paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeDecision {
    pub profile: ValidationProfile,
    pub action: MembraneAction,
    pub policy_id: u32,
    pub risk_upper_bound_ppm: u32,
    /// Evidence ring-buffer seqno linked to this decision (0 when not sampled).
    pub evidence_seqno: u64,
}

impl RuntimeDecision {
    /// Returns true if call path should execute full validation checks.
    #[must_use]
    pub const fn requires_full_validation(self) -> bool {
        self.profile.requires_full()
            || matches!(
                self.action,
                MembraneAction::FullValidate | MembraneAction::Repair(_)
            )
    }
}

pub const RUNTIME_DECISION_TELEMETRY_MODE_COUNT: usize = 3;
pub const RUNTIME_DECISION_TELEMETRY_ACTION_COUNT: usize = 4;
pub const RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT: usize = 2;
pub const RUNTIME_DECISION_TELEMETRY_REPAIR_ACTION_COUNT: usize = 8;

/// Stable, explicit evidence-export counters exposed by the runtime kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeEvidenceContractSnapshot {
    /// Monotonic evidence record sequence number.
    pub evidence_seqno: u64,
    /// Number of evidence losses caused by bounded-ring overwrites.
    pub evidence_loss_count: u64,
    /// Highest observed evidence epoch across all streams.
    pub evidence_max_epoch: u64,
}

/// Low-overhead decision telemetry for correlating hot-path overhead runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeDecisionTelemetrySnapshot {
    pub decisions: u64,
    pub mode_decision_counts: [u64; RUNTIME_DECISION_TELEMETRY_MODE_COUNT],
    pub action_counts: [u64; RUNTIME_DECISION_TELEMETRY_ACTION_COUNT],
    pub mode_action_counts:
        [[u64; RUNTIME_DECISION_TELEMETRY_ACTION_COUNT]; RUNTIME_DECISION_TELEMETRY_MODE_COUNT],
    pub family_action_counts: [[u64; RUNTIME_DECISION_TELEMETRY_ACTION_COUNT]; ApiFamily::COUNT],
    pub profile_counts: [u64; RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT],
    pub mode_profile_counts:
        [[u64; RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT]; RUNTIME_DECISION_TELEMETRY_MODE_COUNT],
    pub family_profile_counts: [[u64; RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT]; ApiFamily::COUNT],
    pub repair_action_counts: [u64; RUNTIME_DECISION_TELEMETRY_REPAIR_ACTION_COUNT],
    pub tls_cache_hits: u64,
    pub tls_cache_misses: u64,
    pub tls_cache_hit_delta: u64,
    pub tls_cache_miss_delta: u64,
}

impl RuntimeDecisionTelemetrySnapshot {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            decisions: 0,
            mode_decision_counts: [0; RUNTIME_DECISION_TELEMETRY_MODE_COUNT],
            action_counts: [0; RUNTIME_DECISION_TELEMETRY_ACTION_COUNT],
            mode_action_counts: [[0; RUNTIME_DECISION_TELEMETRY_ACTION_COUNT];
                RUNTIME_DECISION_TELEMETRY_MODE_COUNT],
            family_action_counts: [[0; RUNTIME_DECISION_TELEMETRY_ACTION_COUNT]; ApiFamily::COUNT],
            profile_counts: [0; RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT],
            mode_profile_counts: [[0; RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT];
                RUNTIME_DECISION_TELEMETRY_MODE_COUNT],
            family_profile_counts: [[0; RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT];
                ApiFamily::COUNT],
            repair_action_counts: [0; RUNTIME_DECISION_TELEMETRY_REPAIR_ACTION_COUNT],
            tls_cache_hits: 0,
            tls_cache_misses: 0,
            tls_cache_hit_delta: 0,
            tls_cache_miss_delta: 0,
        }
    }

    #[must_use]
    pub fn missing_decision_telemetry(self) -> bool {
        let action_total = sum_u64_array(&self.action_counts);
        let profile_total = sum_u64_array(&self.profile_counts);
        let mode_total = sum_u64_array(&self.mode_decision_counts);
        let mode_action_total = sum_u64_matrix(&self.mode_action_counts);
        let mode_profile_total = sum_u64_matrix(&self.mode_profile_counts);
        let family_action_total = sum_u64_matrix(&self.family_action_counts);
        let family_profile_total = sum_u64_matrix(&self.family_profile_counts);
        let repair_action_total = sum_u64_array(&self.repair_action_counts);
        let repair_decisions = self.action_counts[2];

        self.decisions != action_total
            || self.decisions != profile_total
            || self.decisions != mode_total
            || self.decisions != mode_action_total
            || self.decisions != mode_profile_total
            || self.decisions != family_action_total
            || self.decisions != family_profile_total
            || repair_decisions != repair_action_total
    }
}

/// Reverse-round branch-diversity state derived from decision-card exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeReverseRoundDiversityState {
    Healthy,
    NearViolation,
    Violation,
}

impl RuntimeReverseRoundDiversityState {
    #[must_use]
    const fn event_and_level(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Healthy => None,
            Self::NearViolation => Some(("runtime_reverse_round_diversity_near_violation", "warn")),
            Self::Violation => Some(("runtime_reverse_round_diversity_violation", "error")),
        }
    }
}

/// Reverse-round diversity contract snapshot for branch-diversity enforcement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeReverseRoundDiversitySnapshot {
    pub total_decisions: u64,
    pub active_family_count: usize,
    pub dominant_family: ApiFamily,
    pub dominant_family_share_ppm: u64,
    pub warn_threshold_ppm: u64,
    pub error_threshold_ppm: u64,
    pub coverage_milestone_target: usize,
    pub coverage_milestone_reached: bool,
    pub state: RuntimeReverseRoundDiversityState,
}

/// Common runtime-kernel framework contract.
///
/// This provides a shared `evaluate -> calibrate -> snapshot` surface for
/// controller orchestration and deterministic evidence export wiring.
pub trait RuntimeKernelFramework {
    type Snapshot;

    /// Evaluate one runtime context and return the selected decision.
    fn evaluate(&self, mode: SafetyLevel, ctx: RuntimeContext) -> RuntimeDecision;

    /// Calibrate kernel state with observed post-decision outcome data.
    fn calibrate(
        &self,
        mode: SafetyLevel,
        family: ApiFamily,
        profile: ValidationProfile,
        estimated_cost_ns: u64,
        adverse: bool,
    );

    /// Capture a point-in-time kernel snapshot.
    fn snapshot(&self, mode: SafetyLevel) -> Self::Snapshot;

    /// Capture evidence-export counters for traceability and audit checks.
    fn evidence_contract_snapshot(&self) -> RuntimeEvidenceContractSnapshot;

    /// Capture decision telemetry counters for hot-path overhead correlation.
    fn decision_telemetry_snapshot(&self) -> RuntimeDecisionTelemetrySnapshot;

    /// Capture reverse-round branch-diversity state for runtime enforcement checks.
    fn reverse_round_diversity_snapshot(&self) -> RuntimeReverseRoundDiversitySnapshot;

    /// Export structured JSON decision-card evidence for deterministic tooling ingestion.
    fn export_decision_cards_json(&self) -> String;

    /// Export deterministic runtime-math JSONL logs for harness and CI ingestion.
    fn export_runtime_math_log_jsonl(
        &self,
        mode: SafetyLevel,
        bead_id: &str,
        run_id: &str,
    ) -> String;
}

/// Stable schema version for [`RuntimeKernelSnapshot`].
///
/// Policy:
/// - Additive-only changes are allowed without bumping the version.
/// - Any rename/removal/semantic change requires bump + explicit migration plan
///   for fixtures and harness diff tooling.
pub const RUNTIME_KERNEL_SNAPSHOT_SCHEMA_VERSION: u32 = 3;

/// Runtime state snapshot useful for tests/telemetry export.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct RuntimeKernelSnapshot {
    /// Snapshot schema version (see `RUNTIME_KERNEL_SNAPSHOT_SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Total number of `decide(...)` decisions produced by this kernel instance.
    pub decisions: u64,
    /// Total overlap-consistency (cocycle) faults observed by the cohomology monitor.
    pub consistency_faults: u64,
    /// Controller threshold: risk ppm at/above which full validation is forced.
    ///
    /// Units: ppm (0..=1_000_000).
    pub full_validation_trigger_ppm: u32,
    /// Controller threshold: risk ppm at/above which repair actions are allowed/forced.
    ///
    /// Units: ppm (0..=1_000_000).
    pub repair_trigger_ppm: u32,
    /// Sampled high-order risk bonus (ppm) currently applied from `risk_engine`.
    pub sampled_risk_bonus_ppm: u32,
    /// Cumulative regret tracked by the Pareto controller.
    ///
    /// Units: milli-units (1e-3), monotone non-decreasing.
    pub pareto_cumulative_regret_milli: u64,
    /// Number of times hard regret caps were enforced by Pareto routing.
    pub pareto_cap_enforcements: u64,
    /// Number of API families whose Pareto regret budget is exhausted for the current mode.
    pub pareto_exhausted_families: u32,
    /// Current published allocator quarantine depth (temporal-safety budget).
    pub quarantine_depth: usize,
    /// Cached pressure-regime code (0=Nominal,1=Pressured,2=Overloaded,3=Recovery).
    pub pressure_regime_code: u8,
    /// Cached EWMA pressure score scaled by 1e3.
    pub pressure_score_milli: u32,
    /// Cached raw pressure score scaled by 1e3.
    pub pressure_raw_score_milli: u32,
    /// Pressure sensor epoch counter.
    pub pressure_epoch: u64,
    /// Pressure-regime transition counter.
    pub pressure_transition_count: u64,
    /// Total number of overload-policy applications.
    pub overload_policy_count: u64,
    /// Last applied overload-policy tag (0=none,1=pressured-fast,2=overloaded-fallback).
    pub overload_policy_tag: u8,
    /// Tropical worst-case latency for the full pipeline path (ns).
    pub tropical_full_wcl_ns: u64,
    /// Spectral edge ratio (max_eigenvalue / median_eigenvalue).
    pub spectral_edge_ratio: f64,
    /// Whether a spectral phase transition is active.
    pub spectral_phase_transition: bool,
    /// Rough-path signature anomaly score (0 = normal, >2 = anomalous).
    pub signature_anomaly_score: f64,
    /// Total rough-path anomaly detections.
    pub signature_anomaly_count: u64,
    /// Persistence entropy of the validation cost point cloud.
    pub persistence_entropy: f64,
    /// Total topological anomaly detections.
    pub topo_anomaly_count: u64,
    /// Maximum anytime e-process value across runtime families.
    pub anytime_max_e_value: f64,
    /// Number of families currently in e-process alarm mode.
    pub anytime_alarmed_families: u32,
    /// Maximum robust CVaR latency estimate across families.
    pub cvar_max_robust_ns: u64,
    /// Number of families in CVaR alarm state.
    pub cvar_alarmed_families: u32,
    /// Schrödinger bridge transport distance (W_ε between current policy and equilibrium).
    pub bridge_transport_distance: f64,
    /// Whether a regime transition is detected via optimal transport.
    pub bridge_transitioning: bool,
    /// Number of families with elevated/critical large-deviation rate state.
    pub ld_elevated_families: u32,
    /// Maximum anomaly count across families in the large-deviation monitor.
    pub ld_max_anomaly_count: u64,
    /// HJI reachability value at current discrete state (>0 = safe, ≤0 = breached).
    pub hji_safety_value: f64,
    /// Whether the system state is inside the backward reachable tube.
    pub hji_breached: bool,
    /// Mean-field game empirical contention level (normalized 0..1).
    pub mfg_mean_contention: f64,
    /// Mean-field game congestion collapse detections.
    pub mfg_congestion_count: u64,
    /// p-adic ultrametric distance between current and baseline valuation profiles.
    pub padic_ultrametric_distance: f64,
    /// p-adic regime drift detection count.
    pub padic_drift_count: u64,
    /// Symplectic Hamiltonian energy (deadlock risk indicator, 0..N).
    pub symplectic_energy: f64,
    /// Symplectic admissibility violation count.
    pub symplectic_violation_count: u64,
    /// Higher-topos descent violation rate (EWMA, 0..1).
    pub topos_violation_rate: f64,
    /// Higher-topos descent violation count.
    pub topos_violation_count: u64,
    /// Commitment audit martingale process value.
    pub audit_martingale_value: f64,
    /// Commitment audit replay detection count.
    pub audit_replay_count: u64,
    /// Bayesian change-point posterior short-run-length mass (0..1).
    pub changepoint_posterior_short_mass: f64,
    /// Bayesian change-point detection count.
    pub changepoint_count: u64,
    /// Conformal prediction empirical coverage (0..1).
    pub conformal_empirical_coverage: f64,
    /// Conformal prediction coverage violation count.
    pub conformal_violation_count: u64,
    /// Design-kernel identifiability score (0..1e6).
    pub design_identifiability_ppm: u32,
    /// Number of heavy probes selected in the current budgeted plan.
    pub design_selected_probes: u8,
    /// Probe-budget assigned by mode/controller.
    pub design_budget_ns: u64,
    /// Expected cost of selected probes.
    pub design_expected_cost_ns: u64,
    /// Sparse-recovery latent support size.
    pub sparse_support_size: u8,
    /// Sparse-recovery L1 energy.
    pub sparse_l1_energy: f64,
    /// Sparse-recovery residual EWMA.
    pub sparse_residual_ewma: f64,
    /// Sparse-recovery critical detections.
    pub sparse_critical_count: u64,
    /// Gröbner canonical root-cause class ID (0=none, 1-6=single cause, 7=compound).
    pub sparse_canonical_class: u8,
    /// Per-canonical-class observation counts (8 bins).
    pub sparse_canonical_counts: [u64; grobner::NUM_CANONICAL_CLASSES],
    /// Equivariant controller alignment score (higher is more symmetric/stable).
    pub equivariant_alignment_ppm: u32,
    /// Equivariant drift detections.
    pub equivariant_drift_count: u64,
    /// Equivariant fractured-state detections.
    pub equivariant_fractured_count: u64,
    /// Most active runtime orbit class.
    pub equivariant_dominant_orbit: u8,
    /// Robust fusion bonus currently applied to risk.
    pub fusion_bonus_ppm: u32,
    /// Fusion entropy (0..1000) over signal trust weights.
    pub fusion_entropy_milli: u32,
    /// Fusion weight-drift score in ppm.
    pub fusion_drift_ppm: u32,
    /// Dominant fused signal index.
    pub fusion_dominant_signal: u8,
    /// Microlocal wavefront active strata count.
    pub microlocal_active_strata: u8,
    /// Microlocal propagation failure rate (EWMA, 0..1).
    pub microlocal_failure_rate: f64,
    /// Microlocal fault boundary detection count.
    pub microlocal_fault_count: u64,
    /// Serre spectral sequence max differential density.
    pub serre_max_differential: f64,
    /// Serre spectral sequence non-trivial cell count.
    pub serre_nontrivial_cells: u8,
    /// Serre spectral sequence lifting failure count.
    pub serre_lifting_count: u64,
    /// Clifford grade-2 (bivector) energy fraction.
    pub clifford_grade2_energy: f64,
    /// Clifford grade parity imbalance.
    pub clifford_parity_imbalance: f64,
    /// Clifford overlap violation count.
    pub clifford_violation_count: u64,
    /// K-theory maximum transport distance across ABI families.
    pub ktheory_max_transport_distance: f64,
    /// K-theory ABI fracture detection count.
    pub ktheory_fracture_count: u64,
    /// Covering-array conformance coverage fraction (0..1).
    pub covering_coverage_fraction: f64,
    /// Covering-array coverage gap detection count.
    pub covering_gap_count: u64,
    /// Derived t-structure maximum ordering violation rate.
    pub tstructure_max_violation_rate: f64,
    /// Derived t-structure orthogonality violation count.
    pub tstructure_violation_count: u64,
    /// Atiyah-Bott localization Euler weight.
    pub atiyah_bott_euler_weight: f64,
    /// Atiyah-Bott concentrated anomaly detection count.
    pub atiyah_bott_concentration_count: u64,
    /// POMDP repair optimality gap (0..1+).
    pub pomdp_optimality_gap: f64,
    /// POMDP policy divergence detection count.
    pub pomdp_divergence_count: u64,
    /// SOS invariant maximum stress fraction.
    pub sos_max_stress: f64,
    /// SOS invariant violation event count.
    pub sos_violation_count: u64,
    /// SOS barrier provenance certificate value (ppm, negative = violation).
    pub sos_barrier_provenance_value: i64,
    /// SOS barrier quarantine certificate value (milli-units, negative = violation).
    pub sos_barrier_quarantine_value: i64,
    /// Advisory resource-pressure score; not an observed result while
    /// evaluations is zero. A negative score does not deny valid accesses.
    pub sos_barrier_fragmentation_value: i64,
    /// Thread-safety score; not an observed result while evaluations is zero.
    pub sos_barrier_thread_safety_value: i64,
    #[serde(default)]
    pub sos_barrier_fragmentation_evaluations: u64,
    #[serde(default)]
    pub sos_barrier_fragmentation_pressure_events: u64,
    #[serde(default)]
    pub sos_barrier_thread_safety_evaluations: u64,
    /// Actual hardened-arena counters behind the most recent measured score.
    /// None means this kernel has received no arena sample.
    #[serde(default)]
    pub sos_barrier_arena_fragmentation: Option<allocator_telemetry::ArenaFragmentationSnapshot>,
    /// SOS barrier size-class certificate value (milli-units, negative = violation).
    pub sos_barrier_size_class_value: i64,
    /// SOS barrier total violation count.
    pub sos_barrier_violations: u64,
    /// ADMM primal-dual gap (0..∞, lower is better).
    pub admm_primal_dual_gap: f64,
    /// ADMM constraint violation count.
    pub admm_violation_count: u64,
    /// Spectral-sequence obstruction norm (0..∞).
    pub obstruction_norm: f64,
    /// Critical obstruction detection count.
    pub obstruction_critical_count: u64,
    /// Operator-norm spectral radius estimate.
    pub operator_norm_spectral_radius: f64,
    /// Operator-norm instability detection count.
    pub operator_norm_instability_count: u64,
    /// Provenance Shannon entropy per byte (0..8, ideal = 8.0).
    pub provenance_shannon_entropy: f64,
    /// Provenance Rényi H₂ collision entropy per byte (0..8).
    pub provenance_renyi_h2: f64,
    /// Provenance collision risk detection count.
    pub provenance_collision_count: u64,
    /// Grobner constraint violation rate (EWMA, 0..1).
    pub grobner_violation_rate: f64,
    /// Grobner structural fault detection count.
    pub grobner_fault_count: u64,
    /// Grothendieck glue global cocycle violation rate (EWMA, 0..1).
    pub grothendieck_violation_rate: f64,
    /// Grothendieck stackification fault detection count.
    pub grothendieck_stack_fault_count: u64,
    /// Malliavin sensitivity norm (0..∞, higher = more fragile).
    pub malliavin_sensitivity_norm: f64,
    /// Malliavin fragility index (innovation-to-total variance ratio, 0..1).
    pub malliavin_fragility_index: f64,
    /// Information geometry aggregate geodesic distance from baseline (0..∞).
    pub info_geo_geodesic_distance: f64,
    /// Information geometry max single-controller Fisher-Rao distance.
    pub info_geo_max_controller_distance: f64,
    /// Matrix concentration spectral deviation from baseline covariance.
    pub matrix_conc_spectral_deviation: f64,
    /// Matrix concentration Bernstein confidence bound.
    pub matrix_conc_bernstein_bound: f64,
    /// Nerve complex β₀ (connected components, 1 = cohesive).
    pub nerve_betti_0: u32,
    /// Nerve complex β₁ (1-cycles in correlation graph).
    pub nerve_betti_1: u32,
    /// Wasserstein drift aggregate distance from baseline (0..3).
    pub wasserstein_aggregate_distance: f64,
    /// Wasserstein drift max single-controller distance.
    pub wasserstein_max_controller_distance: f64,
    /// Kernel MMD² estimate (0..2, higher = more discrepant).
    pub mmd_squared: f64,
    /// Kernel MMD mean shift norm (Euclidean distance of means).
    pub mmd_mean_shift_norm: f64,
    /// PAC-Bayes generalization bound (0..1, lower = tighter).
    pub pac_bayes_bound: f64,
    /// PAC-Bayes KL divergence from posterior to prior.
    pub pac_bayes_kl_divergence: f64,
    /// PAC-Bayes weighted empirical error rate.
    pub pac_bayes_empirical_error: f64,
    /// Stein discrepancy KSD² estimate (0..∞).
    pub stein_ksd_squared: f64,
    /// Stein discrepancy max per-controller score deviation.
    pub stein_max_score_deviation: f64,
    /// Lyapunov stability exponent estimate (negative = stable).
    pub lyapunov_exponent: f64,
    /// Lyapunov smoothed expansion ratio.
    pub lyapunov_expansion_ratio: f64,
    /// Rademacher complexity estimate (0..∞, lower = better-regularized).
    pub rademacher_complexity: f64,
    /// Rademacher generalization gap bound (2R̂ + concentration).
    pub rademacher_gen_gap_bound: f64,
    /// Transfer entropy max pairwise TE (0..∞, higher = stronger causal coupling).
    pub transfer_entropy_max_te: f64,
    /// Transfer entropy mean pairwise TE.
    pub transfer_entropy_mean_te: f64,
    /// Hodge decomposition inconsistency ratio (0..1, 0 = coherent).
    pub hodge_inconsistency_ratio: f64,
    /// Hodge decomposition curl energy (squared cycle residual).
    pub hodge_curl_energy: f64,
    /// Doob decomposition smoothed drift rate (0..∞).
    pub doob_drift_rate: f64,
    /// Doob decomposition max per-controller cumulative drift magnitude.
    pub doob_max_drift: f64,
    /// Fano mutual information bound mean MI across controllers (nats).
    pub fano_mean_mi: f64,
    /// Fano error lower bound (0..1, higher = less predictable).
    pub fano_mean_bound: f64,
    /// Dobrushin contraction coefficient max across controllers (0..1).
    pub dobrushin_max_contraction: f64,
    /// Dobrushin contraction coefficient mean across controllers (0..1).
    pub dobrushin_mean_contraction: f64,
    /// Azuma-Hoeffding max exceedance ratio (0..∞, >1 = bounds violated).
    pub azuma_max_exceedance: f64,
    /// Azuma-Hoeffding mean exceedance ratio across controllers.
    pub azuma_mean_exceedance: f64,
    /// Renewal theory max age ratio across controllers (0..∞).
    pub renewal_max_age_ratio: f64,
    /// Renewal theory mean inter-arrival time.
    pub renewal_mean_time: f64,
    /// Lempel-Ziv max complexity ratio across controllers (0..1+).
    pub lz_max_complexity_ratio: f64,
    /// Lempel-Ziv mean complexity ratio across controllers.
    pub lz_mean_complexity_ratio: f64,
    /// Ito quadratic variation max per step (realized volatility).
    pub ito_qv_max_per_step: f64,
    /// Ito quadratic variation mean per step.
    pub ito_qv_mean_per_step: f64,
    /// Borel-Cantelli max exceedance rate across controllers (0..1).
    pub borel_cantelli_max_rate: f64,
    /// Borel-Cantelli mean exceedance rate across controllers (0..1).
    pub borel_cantelli_mean_rate: f64,
    /// Ornstein-Uhlenbeck min θ across controllers (negative = explosive).
    pub ou_min_theta: f64,
    /// Ornstein-Uhlenbeck mean θ across controllers.
    pub ou_mean_theta: f64,
    /// Hurst exponent max across controllers (0..1, 0.5 = independent).
    pub hurst_max: f64,
    /// Hurst exponent mean across controllers.
    pub hurst_mean: f64,
    /// Dispersion index max across controllers (Var/Mean, 1 = Poisson).
    pub dispersion_max: f64,
    /// Dispersion index mean across controllers.
    pub dispersion_mean: f64,
    /// Birkhoff ergodic max convergence gap across controllers (0..1+).
    pub birkhoff_max_gap: f64,
    /// Birkhoff ergodic mean convergence gap across controllers.
    pub birkhoff_mean_gap: f64,
    /// Coupling empirical divergence bound (p_hat + Hoeffding eps, 0..1).
    pub coupling_divergence_bound: f64,
    /// Coupling certification margin (threshold - bound, positive = certified).
    pub coupling_certification_margin: f64,
    /// Loss-minimizer recommended action (0=allow, 1=full-validate, 2=repair, 3=deny).
    pub loss_recommended_action: u8,
    /// Loss-minimizer posterior `P(C=Adverse | evidence)` in ppm.
    pub loss_posterior_adverse_ppm: u32,
    /// Loss-minimizer selected expected-loss cost (milli-units).
    pub loss_selected_expected_cost_milli: u64,
    /// Loss-minimizer competing action (second-best expected-loss action).
    pub loss_competing_action: u8,
    /// Loss-minimizer competing expected-loss cost (milli-units).
    pub loss_competing_expected_cost_milli: u64,
    /// Loss-minimizer cost explosion detection count.
    pub loss_cost_explosion_count: u64,
    /// Spectral gap max |λ₂| across controllers (0..1, lower = faster mixing).
    pub spectral_gap_max_eigenvalue: f64,
    /// Spectral gap mean |λ₂| across controllers (0..1).
    pub spectral_gap_mean_eigenvalue: f64,
    /// Submodular coverage ratio under budget (0..1, higher = better).
    pub submodular_coverage_ratio: f64,
    /// Submodular selected stage count under budget.
    pub submodular_selected_stages: u8,
    /// Bifurcation max lag-1 autocorrelation (sensitivity) across controllers (0..1).
    pub bifurcation_max_sensitivity: f64,
    /// Bifurcation mean sensitivity across controllers (0..1).
    pub bifurcation_mean_sensitivity: f64,
    /// Shannon entropy rate of severity process (bits, 0..log₂K).
    pub entropy_rate_bits: f64,
    /// Normalized entropy rate ratio (0..1, 0=deterministic, 1=IID uniform).
    pub entropy_rate_ratio: f64,
    /// Alpha-Investing current wealth (milli-units, 0 = depleted).
    pub alpha_investing_wealth_milli: u64,
    /// Alpha-Investing total accepted discoveries.
    pub alpha_investing_rejections: u64,
    /// Alpha-Investing empirical false discovery rate (0..1).
    pub alpha_investing_empirical_fdr: f64,
    /// Approachability squared deviation from safe set (milli² units).
    pub approachability_deviation_sq_milli: u64,
    /// Approachability recommended arm (0..3).
    pub approachability_recommended_arm: u8,
    /// Approachability controller state code (0=Calibrating..3=Violated).
    pub approachability_state: u8,
    /// Localization chooser selected policy arm (0=Minimal, 1=Cautious, 2=Thorough, 3=Protective, 4=Lockdown).
    pub localization_selected_arm: u8,
    /// Localization chooser total observation count.
    pub localization_count: u64,
    /// Sobol scheduler sequence index (monotonic, wraps at 2^32).
    pub sobol_index: u32,
    /// Sobol scheduler augmented probe mask (bits set by Sobol rotation).
    pub sobol_augmented_mask: u32,
    /// Number of probes added by Sobol rotation beyond the D-optimal base set.
    pub sobol_augmented_count: u8,
    /// First 8 bytes of the active policy table hash (0 if no table loaded).
    pub policy_hash_prefix: u64,
    /// Action distribution: [Allow, FullValidate, Repair, Deny] counts.
    pub policy_action_dist: [u64; 4],
    /// Evidence ring buffer: total records written (monotonic seqno).
    pub evidence_seqno: u64,
    /// Evidence ring buffer: loss count (overwrites before consumption).
    pub evidence_loss_count: u64,
    /// Evidence: current epoch counter (max across all streams).
    pub evidence_max_epoch: u64,
    /// Adaptive redundancy tuner: current overhead in ppm.
    pub redundancy_overhead_ppm: u32,
    /// Adaptive redundancy tuner: observed loss rate in ppm (EWMA).
    pub redundancy_loss_rate_ppm: u32,
    /// Adaptive redundancy tuner: state (0=Calibrating,1=Nominal,2=Stressed,3=Critical).
    pub redundancy_state: u8,
    /// Adaptive redundancy tuner: total adjustments made.
    pub redundancy_adjustments: u64,
}

/// Online control kernel for strict/hardened runtime decisions.
pub struct RuntimeMathKernel {
    risk: ConformalRiskEngine,
    router: ConstrainedBanditRouter,
    controller: PrimalDualController,
    barrier: BarrierOracle,
    cohomology: CohomologyMonitor,
    pareto: ParetoController,
    sampled_risk: Mutex<RiskEngine>,
    sampled_oracle: Mutex<CheckOracle>,
    quarantine: Mutex<QuarantineController>,
    /// Lock-free batch accumulator for healthy (`was_quarantine_hit = false`,
    /// `estimated_cost_ns = 20`) frees flushed into `quarantine` every 64 frees
    /// (4x per 256-free epoch), on any adverse hit/custom cost, or on snapshot.
    pending_healthy_frees: std::sync::atomic::AtomicU64,
    pressure_sensor: Mutex<PressureSensor>,
    tropical: Mutex<TropicalLatencyCompositor>,
    spectral: Mutex<SpectralMonitor>,
    rough_path: Mutex<RoughPathMonitor>,
    persistence: Mutex<PersistenceDetector>,
    anytime: AnytimeEProcessMonitor,
    exact_first_crossing: ExactFirstCrossingFamilyBank,
    cvar: Mutex<DroCvarController>,
    bridge: Mutex<SchrodingerBridgeController>,
    large_dev: Mutex<LargeDeviationsMonitor>,
    hji: Mutex<HjiReachabilityController>,
    mfg: Mutex<MeanFieldGameController>,
    padic: Mutex<PadicValuationMonitor>,
    symplectic: Mutex<SymplecticReductionController>,
    design: Mutex<OptimalDesignController>,
    sparse: Mutex<SparseRecoveryController>,
    equivariant: Mutex<EquivariantTransportController>,
    topos: Mutex<HigherToposController>,
    audit: Mutex<CommitmentAuditController>,
    changepoint: Mutex<ChangepointController>,
    conformal: Mutex<ConformalRiskController>,
    loss_minimizer: Mutex<LossMinimizationController>,
    coupling: Mutex<CouplingController>,
    fusion: Mutex<KernelFusionController>,
    microlocal: Mutex<MicrolocalController>,
    serre: Mutex<SerreSpectralController>,
    clifford: Mutex<CliffordController>,
    ktheory: Mutex<KTheoryController>,
    covering: Mutex<CoveringArrayController>,
    tstructure: Mutex<TStructureController>,
    admm: Mutex<AdmmBudgetController>,
    atiyah_bott: Mutex<AtiyahBottController>,
    obstruction: Mutex<ObstructionDetector>,
    operator_norm: Mutex<OperatorNormMonitor>,
    pomdp: Mutex<PomdpRepairController>,
    sos: Mutex<SosInvariantController>,
    sos_barrier: Mutex<SosBarrierController>,
    provenance: Mutex<ProvenanceInfoController>,
    grobner: Mutex<GrobnerNormalizerController>,
    grothendieck: Mutex<GrothendieckGlueController>,
    info_geometry: Mutex<InfoGeometryMonitor>,
    kernel_mmd: Mutex<KernelMmdMonitor>,
    malliavin: Mutex<MalliavSensitivity>,
    matrix_concentration: Mutex<MatrixConcentrationMonitor>,
    nerve_complex: Mutex<NerveComplexMonitor>,
    wasserstein: Mutex<WassersteinDriftMonitor>,
    pac_bayes: Mutex<PacBayesMonitor>,
    stein: Mutex<SteinDiscrepancyMonitor>,
    lyapunov: Mutex<LyapunovStabilityMonitor>,
    rademacher: Mutex<RademacherComplexityMonitor>,
    transfer_entropy: Mutex<TransferEntropyMonitor>,
    hodge: Mutex<HodgeDecompositionMonitor>,
    doob: Mutex<DoobDecompositionMonitor>,
    fano: Mutex<FanoBoundMonitor>,
    dobrushin: Mutex<DobrushinContractionMonitor>,
    azuma: Mutex<AzumaHoeffdingMonitor>,
    renewal: Mutex<RenewalTheoryMonitor>,
    lempel_ziv: Mutex<LempelZivMonitor>,
    spectral_gap: Mutex<SpectralGapMonitor>,
    submodular: Mutex<SubmodularCoverageMonitor>,
    bifurcation: Mutex<BifurcationDetector>,
    entropy_rate: Mutex<EntropyRateMonitor>,
    ito_qv: Mutex<ItoQuadraticVariationMonitor>,
    borel_cantelli: Mutex<BorelCantelliMonitor>,
    ornstein_uhlenbeck: Mutex<OrnsteinUhlenbeckMonitor>,
    hurst: Mutex<HurstExponentMonitor>,
    dispersion: Mutex<DispersionIndexMonitor>,
    birkhoff: Mutex<BirkhoffErgodicMonitor>,
    alpha_investing: Mutex<AlphaInvestingController>,
    approachability: Mutex<ApproachabilityController>,
    localization: Mutex<LocalizationChooser>,
    sobol_scheduler: Mutex<SobolGenerator>,
    redundancy_tuner: Mutex<RedundancyTuner>,
    evidence_log: Box<evidence::SystematicEvidenceLog<512>>,
    cached_evidence_seqno: AtomicU64,
    cached_evidence_loss: AtomicU64,
    cached_evidence_max_epoch: AtomicU64,
    policy_lookup: Option<policy_table::PolicyTableLookup>,
    cached_policy_hash: AtomicU64,
    cached_policy_load_state: AtomicU8,
    // Compact [mode][family][profile * 4 + action] decision cube: replaces six
    // redundant atomic telemetry arrays (reducing 6 hot-path LOCK XADDs to 1)
    // while projecting bit-for-bit identical snapshot/telemetry tables on read.
    cached_decision_cube: [[[AtomicU64;
        RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT * RUNTIME_DECISION_TELEMETRY_ACTION_COUNT];
        ApiFamily::COUNT]; RUNTIME_DECISION_TELEMETRY_MODE_COUNT],
    // Per-(mode, family) packed core-causal nominal decision cache (zero when
    // empty/invalidated). Invalidated on every causal state mutation (`observe`,
    // `note_overlap`, `load_policy_table`, pressure/SOS/tropical epoch change).
    cached_core_decision: [[AtomicU64; ApiFamily::COUNT]; RUNTIME_DECISION_TELEMETRY_MODE_COUNT],
    cached_repair_action_counts: [AtomicU64; RUNTIME_DECISION_TELEMETRY_REPAIR_ACTION_COUNT],
    last_telemetry_tls_cache_hits: AtomicU64,
    last_telemetry_tls_cache_misses: AtomicU64,
    cached_pressure_regime: AtomicU8,
    cached_pressure_score_milli: AtomicU64,
    cached_pressure_raw_score_milli: AtomicU64,
    cached_pressure_epoch: AtomicU64,
    cached_pressure_transitions: AtomicU64,
    cached_overload_policy_count: AtomicU64,
    cached_overload_policy_tag: AtomicU8,
    cached_risk_bonus_ppm: AtomicU64,
    cached_oracle_bias: [AtomicU8; ApiFamily::COUNT],
    cached_check_orderings: [AtomicU64; 16],
    cached_spectral_phase: AtomicU8,
    cached_signature_state: AtomicU8,
    cached_topological_state: AtomicU8,
    cached_anytime_state: [AtomicU8; ApiFamily::COUNT],
    cached_cvar_state: [AtomicU8; ApiFamily::COUNT],
    cached_bridge_state: AtomicU8,
    cached_ld_state: [AtomicU8; ApiFamily::COUNT],
    cached_hji_state: AtomicU8,
    cached_mfg_state: AtomicU8,
    cached_padic_state: AtomicU8,
    cached_symplectic_state: AtomicU8,
    cached_probe_mask: AtomicU64,
    cached_design_ident_ppm: AtomicU64,
    cached_design_budget_ns: AtomicU64,
    cached_design_expected_ns: AtomicU64,
    cached_design_selected: AtomicU8,
    cached_sparse_state: AtomicU8,
    cached_equivariant_state: AtomicU8,
    cached_equivariant_alignment_ppm: AtomicU64,
    cached_equivariant_orbit: AtomicU8,
    cached_topos_state: AtomicU8,
    cached_audit_state: AtomicU8,
    cached_changepoint_state: AtomicU8,
    /// Observations offered to the change-point detector; it runs on every
    /// `CHANGEPOINT_CADENCE`-th (see its call site).
    changepoint_cadence: AtomicU64,
    cached_conformal_state: AtomicU8,
    cached_loss_minimizer_state: AtomicU8,
    cached_loss_posterior_ppm: AtomicU64,
    cached_loss_selected_action: AtomicU8,
    cached_loss_selected_cost_milli: AtomicU64,
    cached_loss_competing_action: AtomicU8,
    cached_loss_competing_cost_milli: AtomicU64,
    cached_coupling_state: AtomicU8,
    cached_fusion_bonus_ppm: AtomicU64,
    cached_fusion_entropy_milli: AtomicU64,
    cached_fusion_drift_ppm: AtomicU64,
    cached_fusion_dominant_signal: AtomicU8,
    cached_microlocal_state: AtomicU8,
    cached_serre_state: AtomicU8,
    cached_clifford_state: AtomicU8,
    cached_ktheory_state: AtomicU8,
    cached_covering_state: AtomicU8,
    cached_tstructure_state: AtomicU8,
    cached_admm_state: AtomicU8,
    cached_atiyah_bott_state: AtomicU8,
    cached_obstruction_state: AtomicU8,
    cached_operator_norm_state: AtomicU8,
    cached_pomdp_state: AtomicU8,
    cached_sos_state: AtomicU8,
    cached_sos_barrier_state: AtomicU8,
    cached_provenance_state: AtomicU8,
    cached_grobner_state: AtomicU8,
    cached_grothendieck_state: AtomicU8,
    cached_info_geometry_state: AtomicU8,
    cached_kernel_mmd_state: AtomicU8,
    cached_malliavin_state: AtomicU8,
    cached_matrix_concentration_state: AtomicU8,
    cached_nerve_state: AtomicU8,
    cached_wasserstein_state: AtomicU8,
    cached_pac_bayes_state: AtomicU8,
    cached_stein_state: AtomicU8,
    cached_lyapunov_state: AtomicU8,
    cached_rademacher_state: AtomicU8,
    cached_transfer_entropy_state: AtomicU8,
    cached_hodge_state: AtomicU8,
    cached_doob_state: AtomicU8,
    cached_fano_state: AtomicU8,
    cached_dobrushin_state: AtomicU8,
    cached_azuma_state: AtomicU8,
    cached_renewal_state: AtomicU8,
    cached_lz_state: AtomicU8,
    cached_spectral_gap_state: AtomicU8,
    cached_submodular_state: AtomicU8,
    cached_bifurcation_state: AtomicU8,
    cached_entropy_rate_state: AtomicU8,
    cached_ito_qv_state: AtomicU8,
    cached_borel_cantelli_state: AtomicU8,
    cached_ou_state: AtomicU8,
    cached_hurst_state: AtomicU8,
    cached_dispersion_state: AtomicU8,
    cached_birkhoff_state: AtomicU8,
    cached_alpha_investing_state: AtomicU8,
    cached_approachability_state: AtomicU8,
    cached_localization_state: AtomicU8,
    cached_localization_arm: AtomicU8,
    cached_redundancy_state: AtomicU8,
    cached_redundancy_overhead_ppm: AtomicU64,
    cached_sobol_index: AtomicU64,
    cached_sobol_augmented_mask: AtomicU64,
    decisions: AtomicU64,
    /// Observations offered to the probe cascade; it consumes every
    /// `CASCADE_STRIDE`-th. Per kernel, so a replay of the same event sequence
    /// samples the same events.
    cascade_ticks: AtomicU32,
    /// Immutable routing/feedback switch; basic pointer checks live outside this kernel.
    routing_enabled: bool,
    /// When false, disables high-order cadence-sampled advisory risk bonuses
    /// while keeping core causal controllers (`risk`, `bandit`, `control`,
    /// `barrier`, `cohomology`, `pareto`, `pressure_sensor`, `quarantine`,
    /// `policy_table`) active. Used by causal ablation harnesses.
    advisory_bonuses_enabled: bool,
    /// Per-kernel quarantine depth mirror used by isolated deterministic replay
    /// and causal-ablation kernels so cross-instance runs never pollute each
    /// other through process-global `QUARANTINE_DEPTH`.
    local_quarantine_depth: AtomicU64,
    /// True for production kernels (reads/publishes process-global
    /// `QUARANTINE_DEPTH` and `CONTENTION`); false for hermetically isolated
    /// deterministic replay/ablation kernels.
    use_global_quarantine: bool,
}

/// Complete inventory of all 70 `runtime_math` submodules and their structural
/// classification (`causal_decision_driver` vs `advisory_telemetry`).
pub const RUNTIME_MATH_SUBMODULES: &[(&str, &str)] = &[
    ("admm_budget", "advisory_telemetry"),
    ("allocator_telemetry", "advisory_telemetry"),
    ("alpha_investing", "advisory_telemetry"),
    ("approachability", "causal_decision_driver"),
    ("atiyah_bott", "advisory_telemetry"),
    ("azuma_hoeffding", "advisory_telemetry"),
    ("bandit", "causal_decision_driver"),
    ("barrier", "causal_decision_driver"),
    ("bifurcation_detector", "advisory_telemetry"),
    ("birkhoff_ergodic", "advisory_telemetry"),
    ("borel_cantelli", "advisory_telemetry"),
    ("changepoint", "advisory_telemetry"),
    ("clifford", "advisory_telemetry"),
    ("cohomology", "causal_decision_driver"),
    ("commitment_audit", "advisory_telemetry"),
    ("conformal", "advisory_telemetry"),
    ("control", "causal_decision_driver"),
    ("coupling", "advisory_telemetry"),
    ("covering_array", "advisory_telemetry"),
    ("cvar", "causal_decision_driver"),
    ("derived_tstructure", "advisory_telemetry"),
    ("design", "causal_decision_driver"),
    ("dispersion_index", "advisory_telemetry"),
    ("dobrushin_contraction", "advisory_telemetry"),
    ("doob_decomposition", "advisory_telemetry"),
    ("entropy_rate", "advisory_telemetry"),
    ("eprocess", "advisory_telemetry"),
    ("equivariant", "causal_decision_driver"),
    ("evidence", "advisory_telemetry"),
    ("fano_bound", "advisory_telemetry"),
    ("fusion", "advisory_telemetry"),
    ("grobner_normalizer", "advisory_telemetry"),
    ("grothendieck_glue", "advisory_telemetry"),
    ("higher_topos", "advisory_telemetry"),
    ("hodge_decomposition", "advisory_telemetry"),
    ("hurst_exponent", "advisory_telemetry"),
    ("info_geometry", "advisory_telemetry"),
    ("ito_quadratic_variation", "advisory_telemetry"),
    ("kernel_mmd", "advisory_telemetry"),
    ("ktheory", "advisory_telemetry"),
    ("lempel_ziv", "advisory_telemetry"),
    ("localization_chooser", "causal_decision_driver"),
    ("loss_minimizer", "advisory_telemetry"),
    ("lyapunov_stability", "advisory_telemetry"),
    ("malliavin_sensitivity", "advisory_telemetry"),
    ("matrix_concentration", "advisory_telemetry"),
    ("microlocal", "advisory_telemetry"),
    ("nerve_complex", "advisory_telemetry"),
    ("obstruction_detector", "advisory_telemetry"),
    ("operator_norm", "advisory_telemetry"),
    ("ornstein_uhlenbeck", "advisory_telemetry"),
    ("pac_bayes", "advisory_telemetry"),
    ("pareto", "causal_decision_driver"),
    ("policy_table", "causal_decision_driver"),
    ("pomdp_repair", "advisory_telemetry"),
    ("provenance_info", "advisory_telemetry"),
    ("rademacher_complexity", "advisory_telemetry"),
    ("redundancy_tuner", "advisory_telemetry"),
    ("renewal_theory", "advisory_telemetry"),
    ("risk", "causal_decision_driver"),
    ("serre_spectral", "advisory_telemetry"),
    ("sobol", "advisory_telemetry"),
    ("sos_barrier", "causal_decision_driver"),
    ("sos_invariant", "advisory_telemetry"),
    ("sparse", "causal_decision_driver"),
    ("spectral_gap", "advisory_telemetry"),
    ("stein_discrepancy", "advisory_telemetry"),
    ("submodular_coverage", "advisory_telemetry"),
    ("transfer_entropy", "advisory_telemetry"),
    ("wasserstein_drift", "advisory_telemetry"),
];

/// One observation in this many feeds the probe cascade (see
/// `observe_validation_result_enabled`).
const CASCADE_STRIDE: u32 = 8;

/// Cached observer profile from `FRANKENLIBC_RUNTIME_MATH_OBSERVERS`:
/// 0 = uninitialized, 1 = core causal (default), 2 = full (all 56 advisory monitors).
static RUNTIME_MATH_OBSERVERS_MODE: AtomicU8 = AtomicU8::new(0);

/// Returns `true` when `FRANKENLIBC_RUNTIME_MATH_OBSERVERS=full` is set.
///
/// Defaults to `false` (core causal drivers only on the hot `decide()` path)
/// so strict/hardened latency stays within budget and benign steady state
/// stays free of advisory false-escalation, while keeping all 56 advisory
/// monitors intact and deterministic under opt-in `=full`.
#[must_use]
#[inline]
pub fn full_observers_enabled() -> bool {
    let cached = RUNTIME_MATH_OBSERVERS_MODE.load(Ordering::Relaxed);
    if cached != 0 {
        return cached == 2;
    }
    full_observers_enabled_slow()
}

#[cold]
#[inline(never)]
fn full_observers_enabled_slow() -> bool {
    let full = std::env::var_os("FRANKENLIBC_RUNTIME_MATH_OBSERVERS")
        .and_then(|v| v.into_string().ok())
        .is_some_and(|s| s.eq_ignore_ascii_case("full"));
    RUNTIME_MATH_OBSERVERS_MODE.store(if full { 2 } else { 1 }, Ordering::Relaxed);
    full
}

/// Cache-line-compact (`<= 4 KiB`), zero-lock hot-path causal decision kernel.
///
/// Runs the core causal drivers (conformal risk upper bound, constrained bandit
/// router, primal-dual hysteresis limits, barrier admissibility, Pareto frontier,
/// and optional BLAKE3-verified `.pcpt` policy lookup) with zero mutexes, zero
/// heap allocations, and zero floating-point instructions on `decide()`, making
/// it safe to initialize in-place even on `PTHREAD_STACK_MIN` stacks.
pub struct CoreCausalKernel {
    risk: ConformalRiskEngine,
    router: ConstrainedBanditRouter,
    controller: PrimalDualController,
    barrier: BarrierOracle,
    pareto: ParetoController,
    policy_lookup: Option<policy_table::PolicyTableLookup>,
    decisions: AtomicU64,
    routing_enabled: bool,
}

impl RuntimeMathKernel {
    /// Read the consultation count without initializing, locking, or changing telemetry.
    #[must_use]
    pub fn decision_count(&self) -> u64 {
        self.aggregate_total_decisions()
    }

    /// Whether the 56 advisory telemetry/meta controllers are active on `decide()`
    /// and `observe_validation_result()`.
    #[must_use]
    pub fn advisory_bonuses_enabled(&self) -> bool {
        self.advisory_bonuses_enabled
    }

    /// Policy table verification state (`0=none`, `1=loaded`, `2=verify_failed`).
    #[must_use]
    pub fn policy_table_load_state(&self) -> u8 {
        self.cached_policy_load_state.load(Ordering::Relaxed)
    }

    /// Bitmask of `ApiFamily` indices with any non-`Allow` hardened rule in
    /// the loaded `.pcpt` table (0 if no policy table is loaded).
    #[must_use]
    pub fn policy_table_non_allow_family_mask(&self) -> u32 {
        self.policy_lookup
            .as_ref()
            .map_or(0, policy_table::PolicyTableLookup::non_allow_family_mask)
    }

    /// Create a new runtime kernel.
    #[must_use]
    pub fn new() -> Self {
        Self::new_for_mode(crate::config::safety_level())
    }

    /// Create a new runtime kernel with an explicit mode.
    ///
    /// This avoids relying on global env-backed config during tests and other
    /// deterministic harness scenarios.
    #[must_use]
    pub fn new_for_mode(mode: SafetyLevel) -> Self {
        Self::new_with_routing(mode, true)
    }

    /// Create a kernel with immutable per-call routing and feedback enablement.
    /// Disabled routing requests full basic validation, never a fast-path bypass.
    #[must_use]
    pub fn new_with_routing(mode: SafetyLevel, routing_enabled: bool) -> Self {
        Self::new_internal(mode, routing_enabled, full_observers_enabled(), true)
    }

    /// Create a hermetically isolated kernel with explicit routing and
    /// advisory-bonus switches for deterministic replay and causal ablation
    /// experiments (never reads or mutates process-global `QUARANTINE_DEPTH`
    /// or `CONTENTION`).
    #[must_use]
    pub fn new_for_causal_ablation(
        mode: SafetyLevel,
        routing_enabled: bool,
        advisory_bonuses_enabled: bool,
    ) -> Self {
        Self::new_internal(mode, routing_enabled, advisory_bonuses_enabled, false)
    }

    fn new_internal(
        mode: SafetyLevel,
        routing_enabled: bool,
        advisory_bonuses_enabled: bool,
        use_global_quarantine: bool,
    ) -> Self {
        let _floating_environment = floating_environment::Guard::enter();
        // The observe() hot path uses a cached probe mask to decide which heavy
        // monitors should run. The microbench for observe() constructs a fresh
        // kernel and never calls decide(), so we must seed a budget-feasible
        // probe plan here (instead of defaulting to all probes).
        let risk_prior_ppm = 20_000_u32;
        let mut design = OptimalDesignController::new();
        let plan = design.choose_plan(mode, risk_prior_ppm, false, false);
        let ident_ppm = design.identifiability_ppm();

        Self {
            risk: ConformalRiskEngine::new(risk_prior_ppm, 3.0),
            router: ConstrainedBanditRouter::new(),
            controller: PrimalDualController::new(),
            barrier: BarrierOracle::new(),
            cohomology: CohomologyMonitor::new(),
            pareto: ParetoController::new(),
            sampled_risk: Mutex::new(RiskEngine::new()),
            sampled_oracle: Mutex::new(CheckOracle::new()),
            quarantine: Mutex::new(QuarantineController::new()),
            pending_healthy_frees: std::sync::atomic::AtomicU64::new(0),
            pressure_sensor: Mutex::new(PressureSensor::new()),
            tropical: Mutex::new(TropicalLatencyCompositor::new()),
            spectral: Mutex::new(SpectralMonitor::new()),
            rough_path: Mutex::new(RoughPathMonitor::new()),
            persistence: Mutex::new(PersistenceDetector::new()),
            anytime: AnytimeEProcessMonitor::new(),
            exact_first_crossing: ExactFirstCrossingFamilyBank::new_default(),
            cvar: Mutex::new(DroCvarController::new()),
            bridge: Mutex::new(SchrodingerBridgeController::new()),
            large_dev: Mutex::new(LargeDeviationsMonitor::new()),
            hji: Mutex::new(HjiReachabilityController::new()),
            mfg: Mutex::new(MeanFieldGameController::new()),
            padic: Mutex::new(PadicValuationMonitor::new()),
            symplectic: Mutex::new(SymplecticReductionController::new()),
            design: Mutex::new(design),
            sparse: Mutex::new(SparseRecoveryController::new()),
            equivariant: Mutex::new(EquivariantTransportController::new()),
            topos: Mutex::new(HigherToposController::new()),
            audit: Mutex::new(CommitmentAuditController::new()),
            changepoint: Mutex::new(ChangepointController::new()),
            conformal: Mutex::new(ConformalRiskController::new()),
            loss_minimizer: Mutex::new(LossMinimizationController::new()),
            coupling: Mutex::new(CouplingController::new()),
            fusion: Mutex::new(KernelFusionController::new()),
            microlocal: Mutex::new(MicrolocalController::new()),
            serre: Mutex::new(SerreSpectralController::new()),
            clifford: Mutex::new(CliffordController::new()),
            ktheory: Mutex::new(KTheoryController::new()),
            covering: Mutex::new(CoveringArrayController::new()),
            tstructure: Mutex::new(TStructureController::new()),
            admm: Mutex::new(AdmmBudgetController::new()),
            atiyah_bott: Mutex::new(AtiyahBottController::new()),
            obstruction: Mutex::new(ObstructionDetector::new()),
            operator_norm: Mutex::new(OperatorNormMonitor::new()),
            pomdp: Mutex::new(PomdpRepairController::new()),
            sos: Mutex::new(SosInvariantController::new()),
            sos_barrier: Mutex::new(SosBarrierController::new()),
            provenance: Mutex::new(ProvenanceInfoController::new()),
            grobner: Mutex::new(GrobnerNormalizerController::new()),
            grothendieck: Mutex::new(GrothendieckGlueController::new()),
            info_geometry: Mutex::new(InfoGeometryMonitor::new()),
            kernel_mmd: Mutex::new(KernelMmdMonitor::new()),
            malliavin: Mutex::new(MalliavSensitivity::new()),
            matrix_concentration: Mutex::new(MatrixConcentrationMonitor::new()),
            nerve_complex: Mutex::new(NerveComplexMonitor::new()),
            wasserstein: Mutex::new(WassersteinDriftMonitor::new()),
            pac_bayes: Mutex::new(PacBayesMonitor::new()),
            stein: Mutex::new(SteinDiscrepancyMonitor::new()),
            lyapunov: Mutex::new(LyapunovStabilityMonitor::new()),
            rademacher: Mutex::new(RademacherComplexityMonitor::new()),
            transfer_entropy: Mutex::new(TransferEntropyMonitor::new()),
            hodge: Mutex::new(HodgeDecompositionMonitor::new()),
            doob: Mutex::new(DoobDecompositionMonitor::new()),
            fano: Mutex::new(FanoBoundMonitor::new()),
            dobrushin: Mutex::new(DobrushinContractionMonitor::new()),
            azuma: Mutex::new(AzumaHoeffdingMonitor::new()),
            renewal: Mutex::new(RenewalTheoryMonitor::new()),
            lempel_ziv: Mutex::new(LempelZivMonitor::new()),
            spectral_gap: Mutex::new(SpectralGapMonitor::new()),
            submodular: Mutex::new(SubmodularCoverageMonitor::new()),
            bifurcation: Mutex::new(BifurcationDetector::new()),
            entropy_rate: Mutex::new(EntropyRateMonitor::new()),
            ito_qv: Mutex::new(ItoQuadraticVariationMonitor::new()),
            borel_cantelli: Mutex::new(BorelCantelliMonitor::new()),
            ornstein_uhlenbeck: Mutex::new(OrnsteinUhlenbeckMonitor::new()),
            hurst: Mutex::new(HurstExponentMonitor::new()),
            dispersion: Mutex::new(DispersionIndexMonitor::new()),
            birkhoff: Mutex::new(BirkhoffErgodicMonitor::new()),
            alpha_investing: Mutex::new(AlphaInvestingController::new()),
            approachability: Mutex::new(ApproachabilityController::new(mode)),
            localization: Mutex::new(LocalizationChooser::new(mode)),
            sobol_scheduler: Mutex::new(SobolGenerator::new(sobol::MAX_DIM)),
            redundancy_tuner: Mutex::new(RedundancyTuner::new()),
            evidence_log: Box::new(evidence::SystematicEvidenceLog::new(0xDEAD_C0DE_CAFE_F00D)),
            cached_evidence_seqno: AtomicU64::new(0),
            cached_evidence_loss: AtomicU64::new(0),
            cached_evidence_max_epoch: AtomicU64::new(0),
            policy_lookup: None,
            cached_policy_hash: AtomicU64::new(0),
            cached_policy_load_state: AtomicU8::new(POLICY_LOAD_STATE_NONE),
            cached_decision_cube: std::array::from_fn(|_| {
                std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0)))
            }),
            cached_core_decision: std::array::from_fn(|_| {
                std::array::from_fn(|_| AtomicU64::new(0))
            }),
            cached_repair_action_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            last_telemetry_tls_cache_hits: AtomicU64::new(0),
            last_telemetry_tls_cache_misses: AtomicU64::new(0),
            cached_pressure_regime: AtomicU8::new(PRESSURE_REGIME_NOMINAL),
            cached_pressure_score_milli: AtomicU64::new(0),
            cached_pressure_raw_score_milli: AtomicU64::new(0),
            cached_pressure_epoch: AtomicU64::new(0),
            cached_pressure_transitions: AtomicU64::new(0),
            cached_overload_policy_count: AtomicU64::new(0),
            cached_overload_policy_tag: AtomicU8::new(OVERLOAD_POLICY_NONE),
            cached_risk_bonus_ppm: AtomicU64::new(0),
            cached_oracle_bias: std::array::from_fn(|_| AtomicU8::new(1)),
            cached_check_orderings: std::array::from_fn(|_| {
                AtomicU64::new(crate::check_oracle::pack_ordering(
                    &crate::check_oracle::DEFAULT_ORDER,
                ))
            }),
            cached_spectral_phase: AtomicU8::new(0),
            cached_signature_state: AtomicU8::new(0),
            cached_topological_state: AtomicU8::new(0),
            cached_anytime_state: std::array::from_fn(|_| AtomicU8::new(0)),
            cached_cvar_state: std::array::from_fn(|_| AtomicU8::new(0)),
            cached_bridge_state: AtomicU8::new(0),
            cached_ld_state: std::array::from_fn(|_| AtomicU8::new(0)),
            cached_hji_state: AtomicU8::new(0),
            cached_mfg_state: AtomicU8::new(0),
            cached_padic_state: AtomicU8::new(0),
            cached_symplectic_state: AtomicU8::new(0),
            cached_probe_mask: AtomicU64::new(u64::from(plan.mask)),
            cached_design_ident_ppm: AtomicU64::new(u64::from(ident_ppm)),
            cached_design_budget_ns: AtomicU64::new(plan.budget_ns),
            cached_design_expected_ns: AtomicU64::new(plan.expected_cost_ns),
            cached_design_selected: AtomicU8::new(plan.selected_count()),
            cached_sparse_state: AtomicU8::new(0),
            cached_equivariant_state: AtomicU8::new(0),
            cached_equivariant_alignment_ppm: AtomicU64::new(0),
            cached_equivariant_orbit: AtomicU8::new(0),
            cached_topos_state: AtomicU8::new(0),
            cached_audit_state: AtomicU8::new(0),
            cached_changepoint_state: AtomicU8::new(0),
            changepoint_cadence: AtomicU64::new(0),
            cached_conformal_state: AtomicU8::new(0),
            cached_loss_minimizer_state: AtomicU8::new(0),
            cached_loss_posterior_ppm: AtomicU64::new(500_000),
            cached_loss_selected_action: AtomicU8::new(1),
            cached_loss_selected_cost_milli: AtomicU64::new(0),
            cached_loss_competing_action: AtomicU8::new(0),
            cached_loss_competing_cost_milli: AtomicU64::new(0),
            cached_coupling_state: AtomicU8::new(0),
            cached_fusion_bonus_ppm: AtomicU64::new(0),
            cached_fusion_entropy_milli: AtomicU64::new(0),
            cached_fusion_drift_ppm: AtomicU64::new(0),
            cached_fusion_dominant_signal: AtomicU8::new(0),
            cached_microlocal_state: AtomicU8::new(0),
            cached_serre_state: AtomicU8::new(0),
            cached_clifford_state: AtomicU8::new(0),
            cached_ktheory_state: AtomicU8::new(0),
            cached_covering_state: AtomicU8::new(0),
            cached_tstructure_state: AtomicU8::new(0),
            cached_admm_state: AtomicU8::new(0),
            cached_atiyah_bott_state: AtomicU8::new(0),
            cached_obstruction_state: AtomicU8::new(0),
            cached_operator_norm_state: AtomicU8::new(0),
            cached_pomdp_state: AtomicU8::new(0),
            cached_sos_state: AtomicU8::new(0),
            cached_sos_barrier_state: AtomicU8::new(0),
            cached_provenance_state: AtomicU8::new(0),
            cached_grobner_state: AtomicU8::new(0),
            cached_grothendieck_state: AtomicU8::new(0),
            cached_info_geometry_state: AtomicU8::new(0),
            cached_kernel_mmd_state: AtomicU8::new(0),
            cached_malliavin_state: AtomicU8::new(0),
            cached_matrix_concentration_state: AtomicU8::new(0),
            cached_nerve_state: AtomicU8::new(0),
            cached_wasserstein_state: AtomicU8::new(0),
            cached_pac_bayes_state: AtomicU8::new(0),
            cached_stein_state: AtomicU8::new(0),
            cached_lyapunov_state: AtomicU8::new(0),
            cached_rademacher_state: AtomicU8::new(0),
            cached_transfer_entropy_state: AtomicU8::new(0),
            cached_hodge_state: AtomicU8::new(0),
            cached_doob_state: AtomicU8::new(0),
            cached_fano_state: AtomicU8::new(0),
            cached_dobrushin_state: AtomicU8::new(0),
            cached_azuma_state: AtomicU8::new(0),
            cached_renewal_state: AtomicU8::new(0),
            cached_lz_state: AtomicU8::new(0),
            cached_spectral_gap_state: AtomicU8::new(0),
            cached_submodular_state: AtomicU8::new(0),
            cached_bifurcation_state: AtomicU8::new(0),
            cached_entropy_rate_state: AtomicU8::new(0),
            cached_ito_qv_state: AtomicU8::new(0),
            cached_borel_cantelli_state: AtomicU8::new(0),
            cached_ou_state: AtomicU8::new(0),
            cached_hurst_state: AtomicU8::new(0),
            cached_dispersion_state: AtomicU8::new(0),
            cached_birkhoff_state: AtomicU8::new(0),
            cached_alpha_investing_state: AtomicU8::new(0),
            cached_approachability_state: AtomicU8::new(0),
            cached_localization_state: AtomicU8::new(0),
            cached_localization_arm: AtomicU8::new(1), // Default: Cautious
            cached_redundancy_state: AtomicU8::new(0),
            cached_redundancy_overhead_ppm: AtomicU64::new(100_000), // 10% default
            cached_sobol_index: AtomicU64::new(0),
            cached_sobol_augmented_mask: AtomicU64::new(0),
            decisions: AtomicU64::new(0),
            cascade_ticks: AtomicU32::new(0),
            routing_enabled,
            advisory_bonuses_enabled,
            local_quarantine_depth: AtomicU64::new(
                crate::quarantine_controller::DEFAULT_DEPTH as u64,
            ),
            use_global_quarantine,
        }
    }

    #[inline]
    fn effective_quarantine_depth(&self) -> usize {
        if self.use_global_quarantine {
            current_depth()
        } else {
            self.local_quarantine_depth.load(Ordering::Acquire) as usize
        }
    }

    #[inline]
    fn publish_quarantine_depth(&self, controller: &QuarantineController) {
        self.local_quarantine_depth
            .store(controller.depth() as u64, Ordering::Release);
        if self.use_global_quarantine {
            publish_depth(controller);
        }
    }

    #[inline]
    fn effective_contention_peak(&self) -> u32 {
        if self.use_global_quarantine {
            crate::quarantine_controller::CONTENTION.current_peak()
        } else {
            0
        }
    }

    #[inline]
    fn effective_lambda_latency(&self) -> i64 {
        if self.use_global_quarantine {
            crate::quarantine_controller::current_lambda_latency()
        } else {
            1
        }
    }

    /// Load a proof-carrying policy table from a `.pcpt` artifact.
    ///
    /// The artifact is verified once (hash + structural invariants) and then
    /// provides O(1) lookups in `decide()`. If verification fails, the kernel
    /// continues without a policy table (conservative built-in policy).
    pub fn load_policy_table(
        &mut self,
        artifact: &[u8],
    ) -> Result<(), policy_table::PolicyTableError> {
        self.invalidate_all_core_decisions();
        match policy_table::PolicyTableLookup::from_artifact(artifact) {
            Ok(lookup) => {
                self.cached_policy_hash
                    .store(lookup.hash_prefix(), Ordering::Relaxed);
                self.cached_policy_load_state
                    .store(POLICY_LOAD_STATE_LOADED, Ordering::Relaxed);
                self.policy_lookup = Some(lookup);
                Ok(())
            }
            Err(err) => {
                self.cached_policy_hash.store(0, Ordering::Relaxed);
                self.cached_policy_load_state
                    .store(POLICY_LOAD_STATE_VERIFY_FAILED, Ordering::Relaxed);
                self.policy_lookup = None;
                Err(err)
            }
        }
    }

    #[inline(always)]
    fn record_decision_telemetry(
        &self,
        mode: SafetyLevel,
        family: ApiFamily,
        profile: ValidationProfile,
        action: MembraneAction,
    ) -> u64 {
        let mode_idx = mode_telemetry_index(mode);
        let family_idx = family as usize;
        let profile_idx = profile_telemetry_index(profile);
        let action_idx = action_telemetry_index(action);
        let bucket = profile_idx * RUNTIME_DECISION_TELEMETRY_ACTION_COUNT + action_idx;

        let bucket_seq = self.cached_decision_cube[mode_idx][family_idx][bucket]
            .fetch_add(1, Ordering::Relaxed)
            + 1;

        if let MembraneAction::Repair(healing_action) = action {
            let repair_idx = repair_action_telemetry_index(healing_action);
            self.cached_repair_action_counts[repair_idx].fetch_add(1, Ordering::Relaxed);
        }
        bucket_seq
    }

    #[inline]
    fn invalidate_family_core_decisions(&self, family: ApiFamily) {
        let family_idx = family as usize;
        for mode_slots in &self.cached_core_decision {
            if mode_slots[family_idx].load(Ordering::Relaxed) != 0 {
                mode_slots[family_idx].store(0, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    fn invalidate_all_core_decisions(&self) {
        for mode_slots in &self.cached_core_decision {
            for slot in mode_slots {
                if slot.load(Ordering::Relaxed) != 0 {
                    slot.store(0, Ordering::Relaxed);
                }
            }
        }
    }

    fn aggregate_total_decisions(&self) -> u64 {
        let mut total = 0u64;
        for mode_cube in &self.cached_decision_cube {
            for family_cube in mode_cube {
                for counter in family_cube {
                    total = total.saturating_add(counter.load(Ordering::Relaxed));
                }
            }
        }
        total
    }

    fn aggregate_decision_cube(&self) -> DecisionCubeTotals {
        let mut totals = DecisionCubeTotals::default();
        for (m, mode_cube) in self.cached_decision_cube.iter().enumerate() {
            for (f, family_cube) in mode_cube.iter().enumerate() {
                for p in 0..RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT {
                    for a in 0..RUNTIME_DECISION_TELEMETRY_ACTION_COUNT {
                        let count = family_cube[p * RUNTIME_DECISION_TELEMETRY_ACTION_COUNT + a]
                            .load(Ordering::Relaxed);
                        if count != 0 {
                            totals.mode_decision_counts[m] += count;
                            totals.action_counts[a] += count;
                            totals.mode_action_counts[m][a] += count;
                            totals.family_action_counts[f][a] += count;
                            totals.mode_profile_counts[m][p] += count;
                            totals.family_profile_counts[f][p] += count;
                        }
                    }
                }
            }
        }
        totals
    }

    fn aggregate_policy_action_dist(&self) -> [u64; 4] {
        let mut dist = [0u64; 4];
        for mode_cube in &self.cached_decision_cube {
            for family_cube in mode_cube {
                for p in 0..RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT {
                    for (a, slot) in dist.iter_mut().enumerate() {
                        *slot += family_cube[p * RUNTIME_DECISION_TELEMETRY_ACTION_COUNT + a]
                            .load(Ordering::Relaxed);
                    }
                }
            }
        }
        dist
    }

    /// Decide runtime validation/repair strategy for one call context.
    #[must_use]
    pub fn decide(&self, mode: SafetyLevel, ctx: RuntimeContext) -> RuntimeDecision {
        if !self.routing_enabled {
            return RuntimeDecision {
                action: MembraneAction::FullValidate,
                profile: ValidationProfile::Full,
                policy_id: 0,
                risk_upper_bound_ppm: 0,
                evidence_seqno: 0,
            };
        }
        if !self.advisory_bonuses_enabled
            && let Some(decision) = self.try_core_causal_fast_decision(mode, ctx)
        {
            return decision;
        }
        let sequence = self.decisions.fetch_add(1, Ordering::Relaxed) + 1;
        // Cadence-gate expensive sampling/oracle updates. Strict mode prioritizes
        // latency stability over reactivity; hardened can resample more often.
        let do_resample = self.advisory_bonuses_enabled
            && match mode {
                SafetyLevel::Strict => sequence.is_multiple_of(512),
                SafetyLevel::Hardened => sequence.is_multiple_of(512),
                SafetyLevel::Off => sequence.is_multiple_of(1024),
            };
        if do_resample {
            let _floating_environment = floating_environment::Guard::enter();
            self.resample_high_order_kernels(mode, ctx);
        }
        if let Some(decision) = self.try_strict_nominal_allow_decision(mode, sequence, ctx) {
            return decision;
        }
        if let Some(decision) = self.try_hardened_nominal_pointer_decision(mode, sequence, ctx) {
            return decision;
        }

        let base_risk_ppm = self.risk.upper_bound_ppm(ctx.family);
        let sampled_bonus = self.cached_risk_bonus_ppm.load(Ordering::Relaxed) as u32;
        let consistency_faults = self.cohomology.fault_count();
        let cohomology_bonus = (consistency_faults.min(16) as u32) * 15_000;
        let fast_wcl = TROPICAL_METRICS.fast_wcl_ns.load(Ordering::Relaxed);
        let full_wcl = TROPICAL_METRICS.full_wcl_ns.load(Ordering::Relaxed);
        let fast_over_budget = fast_wcl > FAST_PATH_BUDGET_NS;
        let full_over_budget = full_wcl > FULL_PATH_BUDGET_NS;
        let tropical_bonus = match (fast_over_budget, full_over_budget) {
            (true, true) => 120_000u32,
            (false, true) => 60_000u32,
            _ => 0u32,
        };
        // Aggregate core causal risk contributions without saturating arithmetic;
        // advisory monitors are ONLY loaded when `advisory_bonuses_enabled` is true.
        let mut pre_design_risk_ppm_acc = u64::from(base_risk_ppm)
            + u64::from(sampled_bonus)
            + u64::from(cohomology_bonus)
            + u64::from(tropical_bonus);
        if self.advisory_bonuses_enabled {
            // Spectral phase transition: boost risk by 100k ppm when workload regime changes.
            let spectral_bonus = match self.cached_spectral_phase.load(Ordering::Relaxed) {
                2 => 100_000u32, // NewRegime
                1 => 50_000u32,  // Transitioning
                _ => 0u32,       // Stationary
            };
            // Rough-path signature anomaly: the signature captures ALL moments and
            // temporal ordering — strictly more powerful than spectral (2nd-order only).
            let sig_bonus = match self.cached_signature_state.load(Ordering::Relaxed) {
                2 => 75_000u32, // Anomalous
                _ => 0u32,      // Calibrating/Normal
            };
            // Persistent homology anomaly: detects structural changes in the data
            // shape that are invisible to all statistical methods.
            let topo_bonus = match self.cached_topological_state.load(Ordering::Relaxed) {
                2 => 80_000u32, // Anomalous
                _ => 0u32,      // Calibrating/Normal
            };
            let anytime_bonus = match self.cached_anytime_state[usize::from(ctx.family as u8)]
                .load(Ordering::Relaxed)
            {
                3 => 150_000u32, // Alarm
                2 => 60_000u32,  // Warning
                _ => 0u32,       // Calibrating/Normal
            };
            let cvar_bonus = match self.cached_cvar_state[usize::from(ctx.family as u8)]
                .load(Ordering::Relaxed)
            {
                3 => 130_000u32, // Alarm
                2 => 45_000u32,  // Warning
                _ => 0u32,       // Calibrating/Normal
            };
            // Schrödinger bridge: entropic optimal transport detects regime
            // transitions as the W_ε distance between current and equilibrium policy.
            let bridge_bonus = match self.cached_bridge_state.load(Ordering::Relaxed) {
                2 => 90_000u32, // Transitioning
                _ => 0u32,      // Calibrating/Stable
            };
            // Large-deviations rate function: Cramér bound gives rigorous
            // exponential probability guarantees for catastrophic failure sequences.
            let ld_bonus =
                match self.cached_ld_state[usize::from(ctx.family as u8)].load(Ordering::Relaxed) {
                    3 => 140_000u32, // Critical — rate function collapse
                    2 => 55_000u32,  // Elevated
                    _ => 0u32,       // Calibrating/Normal
                };
            // Hamilton-Jacobi-Isaacs reachability: formal worst-case safety
            // certificate. Breached = adversary has a winning strategy.
            let hji_bonus = match self.cached_hji_state.load(Ordering::Relaxed) {
                3 => 200_000u32, // Breached — inside backward reachable tube
                2 => 70_000u32,  // Approaching — near BRT boundary
                _ => 0u32,       // Calibrating/Safe
            };
            // Mean-field game congestion: Nash equilibrium deviation signals
            // resource coordination failure (tragedy of the commons).
            let mfg_bonus = match self.cached_mfg_state.load(Ordering::Relaxed) {
                3 => 100_000u32, // Collapsed — severe congestion failure
                2 => 40_000u32,  // Congested — above equilibrium
                _ => 0u32,       // Calibrating/Equilibrium
            };
            // p-adic valuation: non-Archimedean regime drift in floating-point
            // exponents. ExceptionalRegime means NaN/Inf/subnormal flood.
            let padic_bonus = match self.cached_padic_state.load(Ordering::Relaxed) {
                3 => 110_000u32, // ExceptionalRegime
                2 => 45_000u32,  // DenormalDrift
                _ => 0u32,       // Calibrating/Normal
            };
            // Symplectic reduction: resource lifecycle admissibility guard.
            // Inadmissible means outside the conservation-law polytope.
            let symplectic_bonus = match self.cached_symplectic_state.load(Ordering::Relaxed) {
                3 => 120_000u32, // Inadmissible — outside polytope
                2 => 50_000u32,  // NearBoundary — approaching capacity
                _ => 0u32,       // Calibrating/Admissible
            };
            // Sparse-recovery root-cause concentration:
            // focused high-energy support indicates a coherent fault source; critical
            // indicates high-residual adversarial or unstable latent dynamics.
            let sparse_bonus = match self.cached_sparse_state.load(Ordering::Relaxed) {
                4 => 150_000u32, // Critical
                3 => 70_000u32,  // Diffuse
                2 => 40_000u32,  // Focused
                _ => 0u32,       // Calibrating/Stable
            };
            let equivariant_bonus = match self.cached_equivariant_state.load(Ordering::Relaxed) {
                3 => 160_000u32, // Fractured cross-family symmetry
                2 => 60_000u32,  // Drift
                _ => 0u32,       // Calibrating/Aligned
            };
            // Higher-topos descent: locale/catalog coherence violation
            // signals i18n fallback chain corruption.
            let topos_bonus = match self.cached_topos_state.load(Ordering::Relaxed) {
                3 => 110_000u32, // Incoherent — sustained descent violation
                2 => 45_000u32,  // DescentViolation
                _ => 0u32,       // Calibrating/Coherent
            };
            // Commitment audit: martingale-based tamper detection for
            // session/accounting traces.
            let audit_bonus = match self.cached_audit_state.load(Ordering::Relaxed) {
                3 => 130_000u32, // TamperDetected — martingale alarm
                2 => 55_000u32,  // Anomalous — martingale warning
                _ => 0u32,       // Calibrating/Consistent
            };
            // Bayesian change-point: posterior mass on short run-lengths
            // signals abrupt shift in adverse-rate regime.
            let changepoint_bonus = match self.cached_changepoint_state.load(Ordering::Relaxed) {
                3 => 140_000u32, // ChangePoint — high posterior short mass
                2 => 50_000u32,  // Drift — moderate posterior shift
                _ => 0u32,       // Calibrating/Stable
            };
            // Conformal prediction: empirical coverage dropping below
            // finite-sample guarantee indicates distribution shift.
            let conformal_bonus = match self.cached_conformal_state.load(Ordering::Relaxed) {
                3 => 120_000u32, // CoverageFailure — severe miscoverage
                2 => 45_000u32,  // Undercoverage — coverage drifting
                _ => 0u32,       // Calibrating/Covered
            };
            // Decision-theoretic loss minimizer: cost explosion across all
            // action categories signals a fundamentally adversarial regime.
            let loss_min_bonus = match self.cached_loss_minimizer_state.load(Ordering::Relaxed) {
                4 => 160_000u32, // CostExplosion — all actions losing
                3 => 50_000u32,  // DenyBiased — deny is cheapest (suspicious)
                2 => 35_000u32,  // RepairBiased — repairs dominating
                _ => 0u32,       // Calibrating/Balanced
            };
            // Probabilistic coupling: strict/hardened divergence beyond
            // Hoeffding concentration bound signals mode inconsistency.
            let coupling_bonus = match self.cached_coupling_state.load(Ordering::Relaxed) {
                4 => 170_000u32, // CertificationFailure — modes incompatible
                3 => 65_000u32,  // Diverged — significant disagreement
                2 => 30_000u32,  // Drifting — mild disagreement
                _ => 0u32,       // Calibrating/Coupled
            };
            let fusion_bonus = self.cached_fusion_bonus_ppm.load(Ordering::Relaxed) as u32;
            // Microlocal sheaf: wavefront set propagation fault-surface control.
            // SingularSupport means dense active microsupport.
            let microlocal_bonus = match self.cached_microlocal_state.load(Ordering::Relaxed) {
                3 => 130_000u32, // SingularSupport — dense fault surface
                2 => 55_000u32,  // FaultBoundary — localized fault
                _ => 0u32,       // Calibrating/Propagating
            };
            // Serre spectral sequence: cross-layer lifting failure detection.
            let serre_bonus = match self.cached_serre_state.load(Ordering::Relaxed) {
                3 => 140_000u32, // Collapsed — diverging spectral sequence
                2 => 50_000u32,  // LiftingFailure — non-trivial differentials
                _ => 0u32,       // Calibrating/Converged
            };
            // Clifford algebra: SIMD alignment/overlap correctness.
            let clifford_bonus = match self.cached_clifford_state.load(Ordering::Relaxed) {
                3 => 120_000u32, // OverlapViolation — Pin parity break
                2 => 45_000u32,  // MisalignmentDrift — bivector energy rising
                _ => 0u32,       // Calibrating/Aligned
            };
            // K-theory transport: ABI compatibility integrity.
            // Fractured K-class means ABI contract bundle diverged from baseline.
            let ktheory_bonus = match self.cached_ktheory_state.load(Ordering::Relaxed) {
                3 => 130_000u32, // Fractured — ABI compatibility broken
                2 => 50_000u32,  // Drift — compatibility degrading
                _ => 0u32,       // Calibrating/Compatible
            };
            // Covering-array matroid: conformance interaction coverage.
            // CriticalGap means many interaction tuples are untested.
            let covering_bonus = match self.cached_covering_state.load(Ordering::Relaxed) {
                3 => 100_000u32, // CriticalGap — many untested interactions
                2 => 40_000u32,  // CoverageGap — some missing coverage
                _ => 0u32,       // Calibrating/Complete
            };
            // Derived t-structure: bootstrap ordering invariants.
            // OrthogonalityViolation means stages executing severely out of order.
            let tstructure_bonus = match self.cached_tstructure_state.load(Ordering::Relaxed) {
                3 => 140_000u32, // OrthogonalityViolation — severe ordering fault
                2 => 55_000u32,  // Disorder — minor ordering issues
                _ => 0u32,       // Calibrating/WellOrdered
            };
            // Atiyah-Bott fixed-point localization: concentrated anomaly detection.
            // ConcentratedAnomaly means risk localizes at very few controllers
            // while the rest are perfectly stable — an isolated severe fault.
            let atiyah_bott_bonus = match self.cached_atiyah_bott_state.load(Ordering::Relaxed) {
                3 => 150_000u32, // ConcentratedAnomaly — isolated severe fault
                2 => 45_000u32,  // Localized — risk concentrating
                _ => 0u32,       // Calibrating/Distributed
            };
            // POMDP repair policy: optimality gap monitoring.
            // PolicyDivergence means the threshold cascade is severely miscalibrated
            // relative to the Bellman-optimal policy.
            let pomdp_bonus = match self.cached_pomdp_state.load(Ordering::Relaxed) {
                3 => 120_000u32, // PolicyDivergence — severe miscalibration
                2 => 50_000u32,  // SuboptimalPolicy — growing gap
                _ => 0u32,       // Calibrating/Optimal
            };
            // SOS polynomial invariant: cross-controller coherence guard.
            // InvariantViolated means the combined controller state is in a region
            // that the SOS certificate proved impossible under normal operation.
            let sos_bonus = match self.cached_sos_state.load(Ordering::Relaxed) {
                3 => 180_000u32, // InvariantViolated — structurally impossible state
                2 => 60_000u32,  // InvariantStressed — approaching violation
                _ => 0u32,       // Calibrating/InvariantSatisfied
            };
            // ADMM budget allocator: primal-dual convergence of budget allocation.
            // ConstraintViolation means the risk/latency/coverage budget split
            // is significantly suboptimal — shadow prices indicate binding constraints.
            let admm_bonus = match self.cached_admm_state.load(Ordering::Relaxed) {
                3 => 130_000u32, // ConstraintViolation — budget severely suboptimal
                2 => 45_000u32,  // DualDrift — budget allocation adapting
                _ => 0u32,       // Calibrating/Converged
            };
            // Spectral-sequence obstruction: cross-layer consistency defects.
            // CriticalObstruction means d² ≠ 0 — the controller ensemble has
            // a global consistency defect invisible to individual controllers.
            let obstruction_bonus = match self.cached_obstruction_state.load(Ordering::Relaxed) {
                3 => 160_000u32, // CriticalObstruction — ensemble breakdown
                2 => 50_000u32,  // MinorObstruction — emerging defect
                _ => 0u32,       // Calibrating/Exact
            };
            // Operator-norm spectral radius: ensemble dynamics stability.
            // Unstable means perturbations are amplifying across the controller
            // ensemble — a positive feedback cascade.
            let operator_norm_bonus = match self.cached_operator_norm_state.load(Ordering::Relaxed)
            {
                3 => 170_000u32, // Unstable — perturbation amplification
                2 => 55_000u32,  // Marginal — near stability boundary
                _ => 0u32,       // Calibrating/Contractive
            };
            // Malliavin sensitivity: fragile configuration near decision boundary.
            // Fragile means small perturbations could flip the safety decision.
            let malliavin_bonus = match self.cached_malliavin_state.load(Ordering::Relaxed) {
                3 => 140_000u32, // Fragile — dominated by unpredictable perturbations
                2 => 50_000u32,  // Sensitive — near decision boundary
                _ => 0u32,       // Calibrating/Robust
            };
            // Information geometry: Fisher-Rao geodesic distance on state manifold.
            // StructuralBreak means the shape of the ensemble distribution shifted.
            let info_geo_bonus = match self.cached_info_geometry_state.load(Ordering::Relaxed) {
                3 => 150_000u32, // StructuralBreak — distributional shape change
                2 => 55_000u32,  // Drifting — gradual regime drift
                _ => 0u32,       // Calibrating/Stationary
            };
            // Matrix concentration: Bernstein bound violation on covariance.
            // BoundViolation means statistically significant structural change.
            let matrix_conc_bonus = match self
                .cached_matrix_concentration_state
                .load(Ordering::Relaxed)
            {
                3 => 160_000u32, // BoundViolation — covariance change significant
                2 => 50_000u32,  // BoundaryApproach — approaching bound
                _ => 0u32,       // Calibrating/WithinBound
            };
            // Nerve complex: Čech nerve correlation coherence. Fragmented means
            // controllers have decorrelated into disjoint behavior clusters.
            let nerve_bonus = match self.cached_nerve_state.load(Ordering::Relaxed) {
                3 => 140_000u32, // Fragmented — severe decorrelation
                2 => 50_000u32,  // Weakening — partial decorrelation
                _ => 0u32,       // Calibrating/Cohesive
            };
            // Wasserstein drift: Earth Mover's distance on severity histograms.
            // Displaced means the metric distance to baseline is large.
            let wasserstein_bonus = match self.cached_wasserstein_state.load(Ordering::Relaxed) {
                3 => 150_000u32, // Displaced — large metric shift
                2 => 55_000u32,  // Transporting — moderate drift
                _ => 0u32,       // Calibrating/Stable
            };
            // Kernel MMD: distribution-free two-sample test in RKHS.
            // Anomalous means arbitrary distributional shift detected.
            let mmd_bonus = match self.cached_kernel_mmd_state.load(Ordering::Relaxed) {
                3 => 160_000u32, // Anomalous — significant discrepancy
                2 => 50_000u32,  // Drifting — moderate distributional shift
                _ => 0u32,       // Calibrating/Conforming
            };
            // PAC-Bayes generalization bound: trust monitoring for the ensemble.
            // Unreliable means the bound is too loose to trust ensemble decisions.
            let pac_bayes_bonus = match self.cached_pac_bayes_state.load(Ordering::Relaxed) {
                3 => 140_000u32, // Unreliable — ensemble cannot be trusted
                2 => 50_000u32,  // Uncertain — bound loosening
                _ => 0u32,       // Calibrating/Tight
            };
            // Stein discrepancy: goodness-of-fit vs reference model.
            // Rejected means strong evidence the system has left the reference regime.
            let stein_bonus = match self.cached_stein_state.load(Ordering::Relaxed) {
                3 => 150_000u32, // Rejected — model misspecification
                2 => 55_000u32,  // Deviant — moderate deviation
                _ => 0u32,       // Calibrating/Consistent
            };
            // Lyapunov stability: trajectory-level divergence detection.
            // Chaotic means perturbations are growing exponentially.
            let lyapunov_bonus = match self.cached_lyapunov_state.load(Ordering::Relaxed) {
                3 => 160_000u32, // Chaotic — exponential divergence
                2 => 55_000u32,  // Marginal — near stability boundary
                _ => 0u32,       // Calibrating/Stable
            };
            // Rademacher complexity: data-dependent ensemble capacity monitoring.
            // Overfit means the ensemble can fit noise — predictions unreliable.
            let rademacher_bonus = match self.cached_rademacher_state.load(Ordering::Relaxed) {
                3 => 140_000u32, // Overfit — ensemble too expressive
                2 => 50_000u32,  // Elevated — approaching capacity limit
                _ => 0u32,       // Calibrating/Controlled
            };
            // Transfer entropy: directed causal information flow detection.
            // CascadeRisk means strong directional dependencies between controllers.
            let transfer_entropy_bonus =
                match self.cached_transfer_entropy_state.load(Ordering::Relaxed) {
                    3 => 150_000u32, // CascadeRisk — strong causal coupling
                    2 => 50_000u32,  // CausalCoupling — moderate dependencies
                    _ => 0u32,       // Calibrating/Independent
                };
            // Hodge decomposition: cyclic inconsistency in controller ordering.
            // Incoherent means the severity ordering is deeply cyclically inconsistent.
            let hodge_bonus = match self.cached_hodge_state.load(Ordering::Relaxed) {
                3 => 140_000u32, // Incoherent — deep cyclic inconsistency
                2 => 50_000u32,  // Inconsistent — some cyclic structure
                _ => 0u32,       // Calibrating/Coherent
            };
            // Doob decomposition: systematic non-random drift in severity process.
            // Runaway means the predictable component dominates — severity worsening.
            let doob_bonus = match self.cached_doob_state.load(Ordering::Relaxed) {
                3 => 150_000u32, // Runaway — strong systematic drift
                2 => 50_000u32,  // Drifting — moderate non-random trend
                _ => 0u32,       // Calibrating/Stationary
            };
            // Fano bound: information-theoretic error lower bound.
            // Opaque means the severity process is inherently unpredictable.
            let fano_bonus = match self.cached_fano_state.load(Ordering::Relaxed) {
                3 => 120_000u32, // Opaque — nearly i.i.d., no temporal structure
                2 => 45_000u32,  // Uncertain — reduced predictability
                _ => 0u32,       // Calibrating/Predictable
            };
            // Dobrushin contraction: Markov chain mixing/ergodicity failure.
            // NonMixing means the severity chain cannot recover from perturbations.
            let dobrushin_bonus = match self.cached_dobrushin_state.load(Ordering::Relaxed) {
                3 => 160_000u32, // NonMixing — chain trapped, no recovery
                2 => 55_000u32,  // SlowMixing — chain mixing slowly
                _ => 0u32,       // Calibrating/Ergodic
            };
            // Azuma-Hoeffding: concentration bound violation on noise component.
            // Explosive means severity jumps exceed bounded-difference assumption.
            let azuma_bonus = match self.cached_azuma_state.load(Ordering::Relaxed) {
                3 => 170_000u32, // Explosive — Azuma bounds violated
                2 => 60_000u32,  // Diffuse — approaching bounds
                _ => 0u32,       // Calibrating/Concentrated
            };
            // Renewal theory: inter-arrival time of return-to-healthy.
            // Stale means the system is stuck in high severity without recovering.
            let renewal_bonus = match self.cached_renewal_state.load(Ordering::Relaxed) {
                3 => 140_000u32, // Stale — system stuck, recovery overdue
                2 => 50_000u32,  // Aging — recovery taking longer than expected
                _ => 0u32,       // Calibrating/Renewing
            };
            // Lempel-Ziv complexity: algorithmic compressibility of severity.
            // Repetitive means stuck/looping; Entropic means loss of structure.
            let lz_bonus = match self.cached_lz_state.load(Ordering::Relaxed) {
                2 => 110_000u32, // Repetitive — stuck in pattern
                3 => 80_000u32,  // Entropic — near-random, lost structure
                _ => 0u32,       // Calibrating/Structured
            };
            // Ito quadratic variation: realized volatility of severity noise.
            // Volatile means severity transitions are erratic; Frozen means deterministic.
            let ito_qv_bonus = match self.cached_ito_qv_state.load(Ordering::Relaxed) {
                3 => 130_000u32, // Volatile — noise is exploding
                2 => 45_000u32,  // Frozen — process stuck/deterministic
                _ => 0u32,       // Calibrating/Stable
            };
            // Borel-Cantelli recurrence: tail event persistence classification.
            // Absorbing means stuck in failure; Recurrent means failures persist.
            let borel_cantelli_bonus =
                match self.cached_borel_cantelli_state.load(Ordering::Relaxed) {
                    3 => 150_000u32, // Absorbing — stuck in exceedance
                    2 => 55_000u32,  // Recurrent — persistent exceedances
                    _ => 0u32,       // Calibrating/Transient
                };
            // Ornstein-Uhlenbeck mean reversion: equilibrium attraction strength.
            // Explosive means severity diverges from mean; Diffusing means random walk.
            let ou_bonus = match self.cached_ou_state.load(Ordering::Relaxed) {
                3 => 160_000u32, // Explosive — mean-diverging
                2 => 50_000u32,  // Diffusing — random walk, no restoring force
                _ => 0u32,       // Calibrating/Stable
            };
            // Hurst exponent: long-range dependence in severity process.
            // Persistent means failures cluster at multiple time scales beyond EWMA reach.
            let hurst_bonus = match self.cached_hurst_state.load(Ordering::Relaxed) {
                2 => 120_000u32, // Persistent — long-range clustering
                3 => 80_000u32,  // AntiPersistent — self-correcting oscillations
                _ => 0u32,       // Calibrating/Independent
            };
            // Index of dispersion: alarm clustering vs independence.
            // Clustered means failures come in correlated bursts (common-cause).
            let dispersion_bonus = match self.cached_dispersion_state.load(Ordering::Relaxed) {
                2 => 130_000u32, // Clustered — overdispersed, cascading failures
                3 => 60_000u32,  // Underdispersed — unnaturally regular
                _ => 0u32,       // Calibrating/Poisson
            };
            // Birkhoff ergodic convergence: time-average convergence rate.
            // NonErgodic means the system is trapped in a subset of states.
            let birkhoff_bonus = match self.cached_birkhoff_state.load(Ordering::Relaxed) {
                3 => 150_000u32, // NonErgodic — trapped in states
                2 => 55_000u32,  // SlowConvergence — near non-ergodic boundary
                _ => 0u32,       // Calibrating/Ergodic
            };
            // Provenance info-theoretic: fingerprint entropy degradation signals
            // collision resistance loss in the allocation integrity subsystem.
            let provenance_bonus = match self.cached_provenance_state.load(Ordering::Relaxed) {
                3 => 160_000u32, // CollisionRisk — key rotation needed
                2 => 55_000u32,  // EntropyDrift — entropy degrading
                _ => 0u32,       // Calibrating/Secure
            };
            // Grobner normalizer: confluent constraint verification over the
            // controller state vector. StructuralFault = state outside the ideal.
            let grobner_bonus = match self.cached_grobner_state.load(Ordering::Relaxed) {
                3 => 170_000u32, // StructuralFault — impossible controller config
                2 => 50_000u32,  // MinorInconsistency — some constraints breached
                _ => 0u32,       // Calibrating/Consistent
            };
            // Grothendieck glue: cocycle/descent coherence for NSS/resolv/locale.
            // StackificationFault = equivalence classes don't compose.
            let grothendieck_bonus = match self.cached_grothendieck_state.load(Ordering::Relaxed) {
                3 => 140_000u32, // StackificationFault — deep incoherence
                2 => 55_000u32,  // DescentFailure — cocycle violations
                _ => 0u32,       // Calibrating/Coherent
            };
            pre_design_risk_ppm_acc += u64::from(spectral_bonus);
            pre_design_risk_ppm_acc += u64::from(sig_bonus);
            pre_design_risk_ppm_acc += u64::from(topo_bonus);
            pre_design_risk_ppm_acc += u64::from(anytime_bonus);
            pre_design_risk_ppm_acc += u64::from(cvar_bonus);
            pre_design_risk_ppm_acc += u64::from(bridge_bonus);
            pre_design_risk_ppm_acc += u64::from(ld_bonus);
            pre_design_risk_ppm_acc += u64::from(hji_bonus);
            pre_design_risk_ppm_acc += u64::from(mfg_bonus);
            pre_design_risk_ppm_acc += u64::from(padic_bonus);
            pre_design_risk_ppm_acc += u64::from(symplectic_bonus);
            pre_design_risk_ppm_acc += u64::from(sparse_bonus);
            pre_design_risk_ppm_acc += u64::from(equivariant_bonus);
            pre_design_risk_ppm_acc += u64::from(topos_bonus);
            pre_design_risk_ppm_acc += u64::from(audit_bonus);
            pre_design_risk_ppm_acc += u64::from(changepoint_bonus);
            pre_design_risk_ppm_acc += u64::from(conformal_bonus);
            pre_design_risk_ppm_acc += u64::from(loss_min_bonus);
            pre_design_risk_ppm_acc += u64::from(coupling_bonus);
            pre_design_risk_ppm_acc += u64::from(fusion_bonus);
            pre_design_risk_ppm_acc += u64::from(microlocal_bonus);
            pre_design_risk_ppm_acc += u64::from(serre_bonus);
            pre_design_risk_ppm_acc += u64::from(clifford_bonus);
            pre_design_risk_ppm_acc += u64::from(ktheory_bonus);
            pre_design_risk_ppm_acc += u64::from(covering_bonus);
            pre_design_risk_ppm_acc += u64::from(tstructure_bonus);
            pre_design_risk_ppm_acc += u64::from(atiyah_bott_bonus);
            pre_design_risk_ppm_acc += u64::from(pomdp_bonus);
            pre_design_risk_ppm_acc += u64::from(sos_bonus);
            pre_design_risk_ppm_acc += u64::from(admm_bonus);
            pre_design_risk_ppm_acc += u64::from(obstruction_bonus);
            pre_design_risk_ppm_acc += u64::from(operator_norm_bonus);
            pre_design_risk_ppm_acc += u64::from(provenance_bonus);
            pre_design_risk_ppm_acc += u64::from(grobner_bonus);
            pre_design_risk_ppm_acc += u64::from(grothendieck_bonus);
            pre_design_risk_ppm_acc += u64::from(malliavin_bonus);
            pre_design_risk_ppm_acc += u64::from(info_geo_bonus);
            pre_design_risk_ppm_acc += u64::from(matrix_conc_bonus);
            pre_design_risk_ppm_acc += u64::from(nerve_bonus);
            pre_design_risk_ppm_acc += u64::from(wasserstein_bonus);
            pre_design_risk_ppm_acc += u64::from(mmd_bonus);
            pre_design_risk_ppm_acc += u64::from(pac_bayes_bonus);
            pre_design_risk_ppm_acc += u64::from(stein_bonus);
            pre_design_risk_ppm_acc += u64::from(lyapunov_bonus);
            pre_design_risk_ppm_acc += u64::from(rademacher_bonus);
            pre_design_risk_ppm_acc += u64::from(transfer_entropy_bonus);
            pre_design_risk_ppm_acc += u64::from(hodge_bonus);
            pre_design_risk_ppm_acc += u64::from(doob_bonus);
            pre_design_risk_ppm_acc += u64::from(fano_bonus);
            pre_design_risk_ppm_acc += u64::from(dobrushin_bonus);
            pre_design_risk_ppm_acc += u64::from(azuma_bonus);
            pre_design_risk_ppm_acc += u64::from(renewal_bonus);
            pre_design_risk_ppm_acc += u64::from(lz_bonus);
            pre_design_risk_ppm_acc += u64::from(ito_qv_bonus);
            pre_design_risk_ppm_acc += u64::from(borel_cantelli_bonus);
            pre_design_risk_ppm_acc += u64::from(ou_bonus);
            pre_design_risk_ppm_acc += u64::from(hurst_bonus);
            pre_design_risk_ppm_acc += u64::from(dispersion_bonus);
            pre_design_risk_ppm_acc += u64::from(birkhoff_bonus);
        }
        let pre_design_risk_ppm = pre_design_risk_ppm_acc.min(1_000_000) as u32;

        let design_bonus = {
            if self.advisory_bonuses_enabled {
                let ident_ppm = self.cached_design_ident_ppm.load(Ordering::Relaxed) as u32;
                if ident_ppm < 150_000 {
                    95_000u32
                } else if ident_ppm < 300_000 {
                    40_000u32
                } else {
                    0u32
                }
            } else {
                0u32
            }
        };

        let risk_upper_bound_ppm =
            (u64::from(pre_design_risk_ppm) + u64::from(design_bonus)).min(1_000_000) as u32;
        let limits = self.controller.limits(mode);

        // Pressure sensing is cadence-gated to preserve strict fast-path latency.
        // Under elevated pressure or risky contexts, we still observe every call.
        let cached_pressure_code = self.cached_pressure_regime.load(Ordering::Relaxed);
        let cached_pressure_epoch = self.cached_pressure_epoch.load(Ordering::Relaxed);
        let pressure_cadence = match cached_pressure_code {
            PRESSURE_REGIME_NOMINAL => 16_u64,
            PRESSURE_REGIME_PRESSURED => 4_u64,
            PRESSURE_REGIME_RECOVERY => 2_u64,
            PRESSURE_REGIME_OVERLOADED => 1_u64,
            _ => 1_u64,
        };
        let should_observe_pressure = cached_pressure_epoch == 0
            || sequence <= 4
            || sequence.is_multiple_of(pressure_cadence)
            || ctx.contention_hint >= 64
            || ctx.bloom_negative
            || risk_upper_bound_ppm >= 250_000;
        let pressure_regime = if should_observe_pressure {
            let _floating_environment = floating_environment::Guard::enter();
            let pressure_signals = pressure_signals_from_runtime(
                ctx,
                risk_upper_bound_ppm,
                fast_wcl,
                full_wcl,
                consistency_faults,
            );
            let pressure_snapshot = {
                let mut sensor = self.pressure_sensor.lock();
                let _ = sensor.observe(&pressure_signals);
                sensor.snapshot()
            };
            self.cached_pressure_regime.store(
                pressure_regime_code(pressure_snapshot.regime),
                Ordering::Relaxed,
            );
            self.cached_pressure_score_milli.store(
                score_to_milli(pressure_snapshot.pressure_score),
                Ordering::Relaxed,
            );
            self.cached_pressure_raw_score_milli.store(
                score_to_milli(pressure_snapshot.raw_score),
                Ordering::Relaxed,
            );
            self.cached_pressure_epoch
                .store(pressure_snapshot.epoch, Ordering::Relaxed);
            self.cached_pressure_transitions
                .store(pressure_snapshot.transition_count, Ordering::Relaxed);
            pressure_snapshot.regime
        } else {
            pressure_regime_from_code(cached_pressure_code)
        };

        // D-optimal probe scheduling:
        // choose heavy monitors under budget to maximize online identifiability.
        //
        // IMPORTANT: Strict decide() is a hot path; it must not execute heavy
        // floating-point or linear-algebra work per-call. We update the design
        // plan on a cadence and cache its outputs in atomics.
        // Cadence-gate design updates; the controller performs floating-point + logdet
        // work under a mutex, so strict mode updates less frequently.
        let do_design_update = self.advisory_bonuses_enabled
            && (self.cached_design_budget_ns.load(Ordering::Relaxed) == 0
                || match mode {
                    SafetyLevel::Strict => sequence.is_multiple_of(4096),
                    SafetyLevel::Hardened => sequence.is_multiple_of(4096),
                    SafetyLevel::Off => sequence.is_multiple_of(8192),
                });
        if do_design_update {
            let _floating_environment = floating_environment::Guard::enter();
            let adverse_hint = ctx.bloom_negative || (ctx.is_write && ctx.requested_bytes > 4096);
            let mut design = self.design.lock();
            let plan =
                design.choose_plan(mode, pre_design_risk_ppm, adverse_hint, fast_over_budget);
            let ident_ppm = design.identifiability_ppm();
            self.cached_probe_mask
                .store(u64::from(plan.mask), Ordering::Relaxed);
            self.cached_design_ident_ppm
                .store(u64::from(ident_ppm), Ordering::Relaxed);
            self.cached_design_budget_ns
                .store(plan.budget_ns, Ordering::Relaxed);
            self.cached_design_expected_ns
                .store(plan.expected_cost_ns, Ordering::Relaxed);
            self.cached_design_selected
                .store(plan.selected_count(), Ordering::Relaxed);
            // Reset Sobol augmentation diff on plan refresh; the cadence block below re-augments
            // deterministically using the new base plan.
            self.cached_sobol_augmented_mask.store(0, Ordering::Relaxed);
        }

        // Sobol quasi-random probe augmentation: deterministically rotate additional probes
        // beyond the D-optimal base set. Runs on cadence (every 512 decisions) to keep
        // the decide hot path fast.
        if self.advisory_bonuses_enabled && sequence.is_multiple_of(512) {
            let _floating_environment = floating_environment::Guard::enter();
            let current_mask = self.cached_probe_mask.load(Ordering::Relaxed) as u32;
            let augmented_diff = self.cached_sobol_augmented_mask.load(Ordering::Relaxed) as u32;
            let base_mask = current_mask ^ augmented_diff;

            let budget_ns = self.cached_design_budget_ns.load(Ordering::Relaxed);
            let expected_cost_ns = self.cached_design_expected_ns.load(Ordering::Relaxed);
            let budget_remaining = budget_ns.saturating_sub(expected_cost_ns);

            let mut sobol = self.sobol_scheduler.lock();
            let point = sobol.next_ppm();
            let cov_state = self.cached_covering_state.load(Ordering::Relaxed);
            // Base threshold: 500k ppm = 50% activation probability per probe.
            // Coverage gaps lower the threshold to activate more probes and
            // fill uncovered interaction tuples faster.
            let threshold = match cov_state {
                3 => 250_000u32, // CriticalGap: aggressive exploration
                2 => 350_000u32, // CoverageGap: moderate exploration
                _ => 500_000u32, // Calibrating/Complete: standard rotation
            };

            let mut augmented_mask = base_mask;
            let mut augmented_cost = 0u64;
            // Map each probe to a Sobol dimension (mod 8) for activation.
            // Probes whose Sobol coordinate exceeds the threshold are added
            // if they fit within the remaining budget.
            for probe in Probe::ALL {
                if (base_mask & probe.bit()) != 0 {
                    continue; // already in D-optimal set
                }
                let dim_idx = (probe as u8 as usize) % sobol.dim();
                if point[dim_idx] >= threshold {
                    let cost = design::probe_cost_ns(probe);
                    if augmented_cost.saturating_add(cost) <= budget_remaining {
                        augmented_mask |= probe.bit();
                        augmented_cost += cost;
                    }
                }
            }

            // Replace probe mask with Sobol-augmented version.
            self.cached_probe_mask
                .store(u64::from(augmented_mask), Ordering::Relaxed);
            self.cached_sobol_index
                .store(u64::from(sobol.index()), Ordering::Relaxed);
            self.cached_sobol_augmented_mask
                .store(u64::from(augmented_mask ^ base_mask), Ordering::Relaxed);
        }

        let mut profile =
            self.router
                .select_profile(ctx.family, mode, risk_upper_bound_ppm, ctx.contention_hint);
        let pareto_profile = self.pareto.recommend_profile(
            mode,
            ctx.family,
            risk_upper_bound_ppm,
            limits.full_validation_trigger_ppm,
            limits.repair_trigger_ppm,
        );
        let pareto_budget_exhausted = self.pareto.is_budget_exhausted(mode, ctx.family);

        let family_idx = usize::from(ctx.family as u8);
        let oracle_bias = self.cached_oracle_bias[family_idx].load(Ordering::Relaxed);
        if oracle_bias == 0 && risk_upper_bound_ppm >= limits.repair_trigger_ppm / 2 {
            profile = ValidationProfile::Full;
        } else if oracle_bias == 2 && risk_upper_bound_ppm <= limits.full_validation_trigger_ppm / 3
        {
            profile = ValidationProfile::Fast;
        }

        // Tropical budget pressure acts as a runtime governor:
        // - if full path is over budget while fast path is healthy and risk is low,
        //   bias toward fast validation;
        // - if both paths are over budget under elevated risk, force full checks.
        if full_over_budget && !fast_over_budget && risk_upper_bound_ppm < limits.repair_trigger_ppm
        {
            profile = ValidationProfile::Fast;
        }
        if fast_over_budget && full_over_budget && risk_upper_bound_ppm >= limits.repair_trigger_ppm
        {
            profile = ValidationProfile::Full;
        }
        if consistency_faults > 0 && mode.heals_enabled() {
            profile = ValidationProfile::Full;
        }
        if self.advisory_bonuses_enabled
            && self.cached_design_selected.load(Ordering::Relaxed) <= 2
            && risk_upper_bound_ppm >= limits.full_validation_trigger_ppm / 2
        {
            profile = ValidationProfile::Full;
        }
        let sparse_requires_full =
            self.advisory_bonuses_enabled && self.cached_sparse_state.load(Ordering::Relaxed) >= 4;
        if sparse_requires_full {
            profile = ValidationProfile::Full;
        }
        let equivariant_requires_full = self.advisory_bonuses_enabled
            && self.cached_equivariant_state.load(Ordering::Relaxed) >= 3;
        if equivariant_requires_full {
            profile = ValidationProfile::Full;
        }
        let sos_barrier_state = self.cached_sos_barrier_state.load(Ordering::Relaxed);
        // SOS barrier certificate: if the barrier evaluator reports Warning or
        // Violated, force full validation. This is the runtime embodiment of
        // the offline SOS safety proof — monotone escalation only.
        if sos_barrier_state >= SosBarrierState::Warning as u8 {
            profile = ValidationProfile::Full;
        }
        // Blackwell approachability: if the controller detects the cumulative
        // payoff vector is outside the safe set (Violated), force full validation.
        // Drifting is a warning; only Violated (code 3) triggers escalation.
        if self.advisory_bonuses_enabled
            && self.cached_approachability_state.load(Ordering::Relaxed) >= 3
        {
            profile = ValidationProfile::Full;
        }
        // Localization chooser: if the policy arm is Thorough (2) or higher,
        // force full validation. Conservative escalation only — the chooser
        // cannot de-escalate below the current profile.
        if self.advisory_bonuses_enabled
            && self.cached_localization_arm.load(Ordering::Relaxed) >= 2
        {
            profile = ValidationProfile::Full;
        }

        // Pareto kernel contributes a mode-aware latency/risk tradeoff with
        // explicit regret accounting. Merge conservatively with existing profile.
        if matches!(pareto_profile, ValidationProfile::Full) {
            profile = ValidationProfile::Full;
        }
        // In strict mode, once a family has exhausted its regret budget, lock
        // routing to Pareto's deterministic empirical-optimal arm unless hard
        // risk gates already demand full validation.
        if matches!(mode, SafetyLevel::Strict)
            && pareto_budget_exhausted
            && risk_upper_bound_ppm < limits.full_validation_trigger_ppm
        {
            profile = pareto_profile;
        }

        // Adaptive allocator guard: when quarantine depth is low under elevated
        // risk, force full validation to preserve temporal safety.
        let allocator_requires_full = matches!(ctx.family, ApiFamily::Allocator)
            && mode.heals_enabled()
            && self.effective_quarantine_depth() < 128
            && risk_upper_bound_ppm >= limits.repair_trigger_ppm / 2;
        if allocator_requires_full {
            profile = ValidationProfile::Full;
        }
        let cvar_requires_full = self.advisory_bonuses_enabled
            && self.cached_cvar_state[usize::from(ctx.family as u8)].load(Ordering::Relaxed) >= 3;
        if cvar_requires_full {
            profile = ValidationProfile::Full;
        }

        // Proof-carrying policy table: O(1) lookup provides offline-synthesized
        // profile/action suggestion. Strict mode: table only controls validation
        // depth (conservative escalation). Hardened mode: table may choose action.
        let policy_cell = self.policy_lookup.as_ref().and_then(|pt| {
            pt.lookup(
                mode,
                ctx.family,
                risk_upper_bound_ppm,
                fast_over_budget,
                full_over_budget,
                pareto_budget_exhausted,
                consistency_faults,
            )
        });
        if let Some(cell) = policy_cell {
            // Conservative merge: table can only escalate profile, never de-escalate.
            if cell.profile.requires_full() {
                profile = ValidationProfile::Full;
            }
        }

        // Reapply hard depth requirements after all soft profile preferences.
        // Latency budgets and routing recommendations cannot override a risk,
        // certificate, critical-controller, or allocator temporal-safety guard.
        let hard_full_profile = ConstrainedBanditRouter::requires_full_profile(
            mode,
            risk_upper_bound_ppm,
            ctx.contention_hint,
        ) || sos_barrier_state >= SosBarrierState::Warning as u8
            || (mode.heals_enabled() && consistency_faults > 0)
            || sparse_requires_full
            || equivariant_requires_full
            || allocator_requires_full
            || cvar_requires_full;
        if hard_full_profile {
            profile = ValidationProfile::Full;
        }

        let admissible = self
            .barrier
            .admissible(&ctx, mode, profile, risk_upper_bound_ppm, limits);

        // Policy table escalation: extract Deny/Repair/FullValidate suggestions.
        // Allow is NOT extracted — it defers to the normal cascade so that the
        // descending-severity ordering invariant (barrier → repair → full_validation → Allow)
        // is preserved.
        let policy_escalation = policy_cell.and_then(|cell| match cell.action {
            // Hardened mode: table may choose Repair/Deny directly.
            MembraneAction::Deny if mode.heals_enabled() => Some(MembraneAction::Deny),
            MembraneAction::Repair(heal) if mode.heals_enabled() => {
                Some(MembraneAction::Repair(heal))
            }
            // Strict mode: Deny/Repair clamp to FullValidate (depth control
            // only — cannot change externally visible semantics per bd-3kh).
            MembraneAction::Deny | MembraneAction::Repair(_) => Some(MembraneAction::FullValidate),
            MembraneAction::FullValidate => Some(MembraneAction::FullValidate),
            _ => None,
        });

        let mut action = if !admissible {
            if mode.heals_enabled() {
                MembraneAction::Repair(HealingAction::ReturnSafeDefault)
            } else {
                MembraneAction::Deny
            }
        } else if let Some(escalated @ (MembraneAction::Deny | MembraneAction::Repair(_))) =
            policy_escalation
        {
            escalated
        } else if mode.heals_enabled() && risk_upper_bound_ppm >= limits.repair_trigger_ppm {
            profile = ValidationProfile::Full;
            MembraneAction::Repair(HealingAction::UpgradeToSafeVariant)
        } else if matches!(policy_escalation, Some(MembraneAction::FullValidate))
            || profile.requires_full()
            || risk_upper_bound_ppm >= limits.full_validation_trigger_ppm
            || matches!(policy_escalation, Some(MembraneAction::FullValidate))
            || (mode.heals_enabled() && risk_upper_bound_ppm >= limits.repair_trigger_ppm)
        {
            // Repair augments full validation; it is not a shallower alternative.
            // The former FullValidate-first fallthrough made this upgrade
            // unreachable whenever the router or controller required Full.
            if mode.heals_enabled() && risk_upper_bound_ppm >= limits.repair_trigger_ppm {
                profile = ValidationProfile::Full;
                MembraneAction::Repair(HealingAction::UpgradeToSafeVariant)
            } else {
                MembraneAction::FullValidate
            }
        } else {
            MembraneAction::Allow
        };

        let mut overload_policy_tag = OVERLOAD_POLICY_NONE;
        if pressure_regime == SystemRegime::Pressured
            && matches!(action, MembraneAction::FullValidate)
            && risk_upper_bound_ppm < limits.repair_trigger_ppm
            && risk_upper_bound_ppm < limits.full_validation_trigger_ppm
            && !hard_full_profile
            && consistency_faults == 0
            && policy_escalation.is_none()
            && policy_cell.is_none_or(|cell| !cell.profile.requires_full())
            && ctx.contention_hint >= 64
            && sos_barrier_state < SosBarrierState::Warning as u8
        {
            profile = ValidationProfile::Fast;
            action = MembraneAction::Allow;
            overload_policy_tag = OVERLOAD_POLICY_PRESSURED_FAST_ALLOW;
        } else if pressure_regime == SystemRegime::Overloaded
            && admissible
            // A generic upgrade still yields to the existing safe fallback.
            // Explicit policy-table repairs and denials remain authoritative.
            && (matches!(action, MembraneAction::Allow | MembraneAction::FullValidate)
                || (matches!(
                    action,
                    MembraneAction::Repair(HealingAction::UpgradeToSafeVariant)
                ) && !matches!(policy_escalation, Some(MembraneAction::Repair(_)))))
            && sos_barrier_state < SosBarrierState::Warning as u8
        {
            profile = ValidationProfile::Fast;
            action = match mode {
                SafetyLevel::Hardened => MembraneAction::Repair(HealingAction::ReturnSafeDefault),
                SafetyLevel::Strict | SafetyLevel::Off => MembraneAction::Deny,
            };
            overload_policy_tag = OVERLOAD_POLICY_OVERLOADED_SAFE_FALLBACK;
        }
        self.cached_overload_policy_tag
            .store(overload_policy_tag, Ordering::Relaxed);
        if overload_policy_tag != OVERLOAD_POLICY_NONE {
            self.cached_overload_policy_count
                .fetch_add(1, Ordering::Relaxed);
        }

        // SOS barrier memory-pressure certificate: a violated certificate is a
        // hard safety signal. Escalate the final action even if profile/risk
        // logic would otherwise remain permissive.
        if sos_barrier_state >= SosBarrierState::Violated as u8 {
            action = if mode.heals_enabled() {
                if matches!(action, MembraneAction::Deny) {
                    MembraneAction::Deny
                } else {
                    MembraneAction::Repair(HealingAction::ReturnSafeDefault)
                }
            } else {
                MembraneAction::Deny
            };
        }

        // Track policy table action distribution + decision cube in 1 atomic op.
        self.record_decision_telemetry(mode, ctx.family, profile, action);

        let mut decision = RuntimeDecision {
            profile,
            action,
            policy_id: compute_policy_id(mode, ctx.family, profile, action),
            risk_upper_bound_ppm,
            evidence_seqno: 0,
        };

        // Evidence recording is intentionally cadence-gated:
        // `record_decision()` computes integrity hashes + publishes into a ring buffer, which is
        // too expensive to run on every call even in hardened mode.
        //
        // Policy:
        // - Always record adverse decisions (Repair/Deny).
        // - Otherwise, sample on a coarse cadence to keep overhead negligible.
        let adverse = matches!(action, MembraneAction::Deny | MembraneAction::Repair(_));
        let do_evidence = adverse
            || match mode {
                SafetyLevel::Strict => sequence.is_multiple_of(16384),
                SafetyLevel::Hardened => sequence.is_multiple_of(16384),
                SafetyLevel::Off => false,
            };
        if do_evidence {
            let loss_evidence = evidence::LossEvidenceV1 {
                posterior_adverse_ppm: self
                    .cached_loss_posterior_ppm
                    .load(Ordering::Relaxed)
                    .min(1_000_000) as u32,
                selected_action: self.cached_loss_selected_action.load(Ordering::Relaxed),
                competing_action: self.cached_loss_competing_action.load(Ordering::Relaxed),
                selected_expected_loss_milli: self
                    .cached_loss_selected_cost_milli
                    .load(Ordering::Relaxed)
                    .min(u64::from(u32::MAX)) as u32,
                competing_expected_loss_milli: self
                    .cached_loss_competing_cost_milli
                    .load(Ordering::Relaxed)
                    .min(u64::from(u32::MAX)) as u32,
            };
            let seqno = self.evidence_log.record_decision(
                mode,
                ctx,
                decision,
                0,
                adverse,
                Some(loss_evidence),
                0,
                None,
            );
            decision.evidence_seqno = seqno;
            self.cached_evidence_seqno.store(seqno, Ordering::Relaxed);
            if matches!(
                decision.action,
                MembraneAction::Repair(HealingAction::UpgradeToSafeVariant)
            ) && self.risk.upper_bound_ppm(ctx.family) >= limits.repair_trigger_ppm
            {
                emit_upgrade_to_safe_variant_log(
                    mode,
                    ctx.family,
                    risk_upper_bound_ppm,
                    limits.full_validation_trigger_ppm,
                    limits.repair_trigger_ppm,
                    seqno,
                );
            }
            self.cached_evidence_loss.fetch_max(
                self.evidence_log.publication_loss_count(),
                Ordering::Relaxed,
            );
        }

        decision
    }

    /// Zero-lock, zero-FP core causal fast path used when advisory monitors are
    /// decoupled (`!self.advisory_bonuses_enabled`). Handles both `Strict` and
    /// `Hardened` modes across all `ApiFamily`s (including verified `.pcpt`
    /// policy table lookup) in ~8-16 ns while falling back cleanly to the slow
    /// path for adverse evidence recording, elevated pressure, or cadence ticks.
    #[inline(always)]
    fn try_core_causal_fast_decision(
        &self,
        mode: SafetyLevel,
        ctx: RuntimeContext,
    ) -> Option<RuntimeDecision> {
        if ctx.bloom_negative
            || ctx.contention_hint >= 64
            || ctx.requested_bytes > 128 * 1024 * 1024
        {
            return None;
        }
        let mode_idx = mode_telemetry_index(mode);
        let family_idx = ctx.family as usize;
        let tropical_epoch = TROPICAL_METRICS.publish_epoch.load(Ordering::Relaxed) as u8;
        let packed = self.cached_core_decision[mode_idx][family_idx].load(Ordering::Relaxed);
        if packed != 0 && (packed >> 56) as u8 == tropical_epoch {
            let cached_risk_ppm = ((packed >> 4) & 0xF_FFFF) as u32;
            if self.cached_pressure_regime.load(Ordering::Relaxed) == PRESSURE_REGIME_NOMINAL
                && self.cached_risk_bonus_ppm.load(Ordering::Relaxed) == 0
                && self.cached_sos_barrier_state.load(Ordering::Relaxed)
                    < SosBarrierState::Warning as u8
                && self.risk.upper_bound_ppm(ctx.family).min(1_000_000) == cached_risk_ppm
                && (!matches!(ctx.family, ApiFamily::Allocator)
                    || !mode.heals_enabled()
                    || self.effective_quarantine_depth() >= 128)
            {
                let profile_is_full = (packed & 2) != 0;
                let action_is_full = (packed & 4) != 0;
                let profile = if profile_is_full {
                    ValidationProfile::Full
                } else {
                    ValidationProfile::Fast
                };
                let action = if action_is_full {
                    MembraneAction::FullValidate
                } else {
                    MembraneAction::Allow
                };
                let policy_id = ((packed >> 24) & 0xFFFF_FFFF) as u32;
                let bucket = usize::from(profile_is_full) * RUNTIME_DECISION_TELEMETRY_ACTION_COUNT
                    + usize::from(action_is_full);
                let bucket_seq = self.cached_decision_cube[mode_idx][family_idx][bucket]
                    .fetch_add(1, Ordering::Relaxed)
                    + 1;
                let mut decision = RuntimeDecision {
                    profile,
                    action,
                    policy_id,
                    risk_upper_bound_ppm: cached_risk_ppm,
                    evidence_seqno: 0,
                };
                if (bucket_seq & 0x3FF) == 0 {
                    self.refresh_core_pressure_sensor(
                        ctx,
                        cached_risk_ppm,
                        TROPICAL_METRICS.fast_wcl_ns.load(Ordering::Relaxed),
                        TROPICAL_METRICS.full_wcl_ns.load(Ordering::Relaxed),
                    );
                    if (bucket_seq & 0x3FFF) == 0 && !matches!(mode, SafetyLevel::Off) {
                        decision.evidence_seqno =
                            self.record_core_cadence_evidence(mode, ctx, decision);
                    }
                }
                return Some(decision);
            }
        }
        if self.cached_pressure_epoch.load(Ordering::Relaxed) == 0
            || self.cached_pressure_regime.load(Ordering::Relaxed) != PRESSURE_REGIME_NOMINAL
            || self.cached_risk_bonus_ppm.load(Ordering::Relaxed) != 0
            || self.cohomology.fault_count() != 0
            || self.cached_sos_barrier_state.load(Ordering::Relaxed)
                >= SosBarrierState::Warning as u8
        {
            return None;
        }
        let fast_wcl = TROPICAL_METRICS.fast_wcl_ns.load(Ordering::Relaxed);
        let full_wcl = TROPICAL_METRICS.full_wcl_ns.load(Ordering::Relaxed);
        if fast_wcl > FAST_PATH_BUDGET_NS || full_wcl > FULL_PATH_BUDGET_NS {
            return None;
        }

        let risk_upper_bound_ppm = self.risk.upper_bound_ppm(ctx.family).min(1_000_000);
        if risk_upper_bound_ppm >= 250_000 {
            return None;
        }
        let limits = self.controller.limits(mode);
        let mut profile =
            self.router
                .select_profile(ctx.family, mode, risk_upper_bound_ppm, ctx.contention_hint);
        let pareto_budget_exhausted = self.pareto.is_budget_exhausted(mode, ctx.family);
        let pareto_profile = self.pareto.recommend_profile_with_budget(
            mode,
            ctx.family,
            risk_upper_bound_ppm,
            limits.full_validation_trigger_ppm,
            limits.repair_trigger_ppm,
            pareto_budget_exhausted,
        );
        if matches!(pareto_profile, ValidationProfile::Full) {
            profile = ValidationProfile::Full;
        }
        if matches!(mode, SafetyLevel::Strict)
            && pareto_budget_exhausted
            && risk_upper_bound_ppm < limits.full_validation_trigger_ppm
        {
            profile = pareto_profile;
        }
        if matches!(ctx.family, ApiFamily::Allocator)
            && mode.heals_enabled()
            && risk_upper_bound_ppm >= limits.repair_trigger_ppm / 2
            && self.effective_quarantine_depth() < 128
        {
            profile = ValidationProfile::Full;
        }

        let policy_cell = self.policy_lookup.as_ref().and_then(|pt| {
            pt.lookup(
                mode,
                ctx.family,
                risk_upper_bound_ppm,
                false,
                false,
                pareto_budget_exhausted,
                0,
            )
        });
        if let Some(cell) = policy_cell
            && cell.profile.requires_full()
        {
            profile = ValidationProfile::Full;
        }
        if ConstrainedBanditRouter::requires_full_profile(
            mode,
            risk_upper_bound_ppm,
            ctx.contention_hint,
        ) {
            profile = ValidationProfile::Full;
        }
        if !self
            .barrier
            .admissible(&ctx, mode, profile, risk_upper_bound_ppm, limits)
        {
            return None;
        }

        let policy_escalation = policy_cell.and_then(|cell| match cell.action {
            MembraneAction::Deny if mode.heals_enabled() => Some(MembraneAction::Deny),
            MembraneAction::Repair(heal) if mode.heals_enabled() => {
                Some(MembraneAction::Repair(heal))
            }
            MembraneAction::Deny | MembraneAction::Repair(_) | MembraneAction::FullValidate => {
                Some(MembraneAction::FullValidate)
            }
            MembraneAction::Allow => None,
        });
        if matches!(
            policy_escalation,
            Some(MembraneAction::Deny | MembraneAction::Repair(_))
        ) || (mode.heals_enabled() && risk_upper_bound_ppm >= limits.repair_trigger_ppm)
        {
            // Adverse outcomes always emit an evidence record on the slow path.
            return None;
        }

        let action = if matches!(policy_escalation, Some(MembraneAction::FullValidate))
            || profile.requires_full()
            || risk_upper_bound_ppm >= limits.full_validation_trigger_ppm
        {
            MembraneAction::FullValidate
        } else {
            MembraneAction::Allow
        };

        if self.cached_overload_policy_tag.load(Ordering::Relaxed) != OVERLOAD_POLICY_NONE {
            self.cached_overload_policy_tag
                .store(OVERLOAD_POLICY_NONE, Ordering::Relaxed);
        }
        let policy_id = compute_policy_id(mode, ctx.family, profile, action);
        if risk_upper_bound_ppm < limits.repair_trigger_ppm {
            let profile_bit = u64::from(profile.requires_full()) << 1;
            let action_bit = u64::from(matches!(action, MembraneAction::FullValidate)) << 2;
            let packed_next = (u64::from(tropical_epoch) << 56)
                | (u64::from(policy_id) << 24)
                | (u64::from(risk_upper_bound_ppm & 0xF_FFFF) << 4)
                | action_bit
                | profile_bit
                | 1u64;
            self.cached_core_decision[mode_idx][family_idx].store(packed_next, Ordering::Relaxed);
        }
        let bucket_seq = self.record_decision_telemetry(mode, ctx.family, profile, action);
        let mut decision = RuntimeDecision {
            profile,
            action,
            policy_id,
            risk_upper_bound_ppm,
            evidence_seqno: 0,
        };
        if (bucket_seq & 0x3FF) == 0 {
            self.refresh_core_pressure_sensor(ctx, risk_upper_bound_ppm, fast_wcl, full_wcl);
            if (bucket_seq & 0x3FFF) == 0 && !matches!(mode, SafetyLevel::Off) {
                decision.evidence_seqno = self.record_core_cadence_evidence(mode, ctx, decision);
            }
        }
        Some(decision)
    }

    fn try_strict_nominal_allow_decision(
        &self,
        mode: SafetyLevel,
        sequence: u64,
        ctx: RuntimeContext,
    ) -> Option<RuntimeDecision> {
        if !matches!(mode, SafetyLevel::Strict) {
            return None;
        }
        if observe_feedback_enabled() {
            return None;
        }
        if !matches!(ctx.family, ApiFamily::PointerValidation)
            || ctx.bloom_negative
            || ctx.is_write
            || ctx.requested_bytes != 0
            || ctx.contention_hint != 0
        {
            return None;
        }
        if sequence <= 4
            || sequence.is_multiple_of(16)
            || sequence.is_multiple_of(512)
            || sequence.is_multiple_of(4096)
            || sequence.is_multiple_of(16384)
        {
            return None;
        }
        let family_idx = usize::from(ctx.family as u8);
        if !self.strict_nominal_cached_state_clear(family_idx) {
            return None;
        }

        let fast_wcl = TROPICAL_METRICS.fast_wcl_ns.load(Ordering::Relaxed);
        let full_wcl = TROPICAL_METRICS.full_wcl_ns.load(Ordering::Relaxed);
        if fast_wcl > FAST_PATH_BUDGET_NS || full_wcl > FULL_PATH_BUDGET_NS {
            return None;
        }

        let base_risk_ppm = self.risk.upper_bound_ppm(ctx.family);
        let ident_ppm = self.cached_design_ident_ppm.load(Ordering::Relaxed) as u32;
        let design_bonus = if ident_ppm < 150_000 {
            95_000u32
        } else if ident_ppm < 300_000 {
            40_000u32
        } else {
            0u32
        };
        let risk_upper_bound_ppm =
            (u64::from(base_risk_ppm) + u64::from(design_bonus)).min(1_000_000) as u32;
        let limits = self.controller.limits(mode);
        if risk_upper_bound_ppm >= limits.full_validation_trigger_ppm {
            return None;
        }
        if self.cached_design_selected.load(Ordering::Relaxed) <= 2
            && risk_upper_bound_ppm >= limits.full_validation_trigger_ppm / 2
        {
            return None;
        }
        if self.pareto.is_budget_exhausted(mode, ctx.family) {
            return None;
        }
        if !self.barrier.admissible(
            &ctx,
            mode,
            ValidationProfile::Fast,
            risk_upper_bound_ppm,
            limits,
        ) {
            return None;
        }

        if self.cached_overload_policy_tag.load(Ordering::Relaxed) != OVERLOAD_POLICY_NONE {
            self.cached_overload_policy_tag
                .store(OVERLOAD_POLICY_NONE, Ordering::Relaxed);
        }
        self.record_decision_telemetry(
            mode,
            ctx.family,
            ValidationProfile::Fast,
            MembraneAction::Allow,
        );
        Some(RuntimeDecision {
            profile: ValidationProfile::Fast,
            action: MembraneAction::Allow,
            policy_id: compute_policy_id(
                mode,
                ctx.family,
                ValidationProfile::Fast,
                MembraneAction::Allow,
            ),
            risk_upper_bound_ppm,
            evidence_seqno: 0,
        })
    }

    fn strict_nominal_cached_state_clear(&self, family_idx: usize) -> bool {
        if self.policy_lookup.is_some()
            || self.cached_risk_bonus_ppm.load(Ordering::Relaxed) != 0
            || self.cohomology.fault_count() != 0
            || self.cached_pressure_regime.load(Ordering::Relaxed) != PRESSURE_REGIME_NOMINAL
            || self.cached_pressure_epoch.load(Ordering::Relaxed) == 0
            || self.cached_design_budget_ns.load(Ordering::Relaxed) == 0
            || self.cached_sobol_augmented_mask.load(Ordering::Relaxed) != 0
            || self.cached_fusion_bonus_ppm.load(Ordering::Relaxed) != 0
        {
            return false;
        }

        if self.cached_anytime_state[family_idx].load(Ordering::Relaxed) != 0
            || self.cached_cvar_state[family_idx].load(Ordering::Relaxed) != 0
            || self.cached_ld_state[family_idx].load(Ordering::Relaxed) != 0
        {
            return false;
        }

        self.cached_spectral_phase.load(Ordering::Relaxed) == 0
            && self.cached_signature_state.load(Ordering::Relaxed) == 0
            && self.cached_topological_state.load(Ordering::Relaxed) == 0
            && self.cached_bridge_state.load(Ordering::Relaxed) == 0
            && self.cached_hji_state.load(Ordering::Relaxed) == 0
            && self.cached_mfg_state.load(Ordering::Relaxed) == 0
            && self.cached_padic_state.load(Ordering::Relaxed) == 0
            && self.cached_symplectic_state.load(Ordering::Relaxed) == 0
            && self.cached_sparse_state.load(Ordering::Relaxed) == 0
            && self.cached_equivariant_state.load(Ordering::Relaxed) == 0
            && self.cached_topos_state.load(Ordering::Relaxed) == 0
            && self.cached_audit_state.load(Ordering::Relaxed) == 0
            && self.cached_changepoint_state.load(Ordering::Relaxed) == 0
            && self.cached_conformal_state.load(Ordering::Relaxed) == 0
            && self.cached_loss_minimizer_state.load(Ordering::Relaxed) == 0
            && self.cached_coupling_state.load(Ordering::Relaxed) == 0
            && self.cached_microlocal_state.load(Ordering::Relaxed) == 0
            && self.cached_serre_state.load(Ordering::Relaxed) == 0
            && self.cached_clifford_state.load(Ordering::Relaxed) == 0
            && self.cached_ktheory_state.load(Ordering::Relaxed) == 0
            && self.cached_covering_state.load(Ordering::Relaxed) == 0
            && self.cached_tstructure_state.load(Ordering::Relaxed) == 0
            && self.cached_admm_state.load(Ordering::Relaxed) == 0
            && self.cached_atiyah_bott_state.load(Ordering::Relaxed) == 0
            && self.cached_obstruction_state.load(Ordering::Relaxed) == 0
            && self.cached_operator_norm_state.load(Ordering::Relaxed) == 0
            && self.cached_pomdp_state.load(Ordering::Relaxed) == 0
            && self.cached_sos_state.load(Ordering::Relaxed) == 0
            && self.cached_sos_barrier_state.load(Ordering::Relaxed)
                < SosBarrierState::Warning as u8
            && self.cached_provenance_state.load(Ordering::Relaxed) == 0
            && self.cached_grobner_state.load(Ordering::Relaxed) == 0
            && self.cached_grothendieck_state.load(Ordering::Relaxed) == 0
            && self.cached_info_geometry_state.load(Ordering::Relaxed) == 0
            && self.cached_kernel_mmd_state.load(Ordering::Relaxed) == 0
            && self.cached_malliavin_state.load(Ordering::Relaxed) == 0
            && self
                .cached_matrix_concentration_state
                .load(Ordering::Relaxed)
                == 0
            && self.cached_nerve_state.load(Ordering::Relaxed) == 0
            && self.cached_wasserstein_state.load(Ordering::Relaxed) == 0
            && self.cached_pac_bayes_state.load(Ordering::Relaxed) == 0
            && self.cached_stein_state.load(Ordering::Relaxed) == 0
            && self.cached_lyapunov_state.load(Ordering::Relaxed) == 0
            && self.cached_rademacher_state.load(Ordering::Relaxed) == 0
            && self.cached_transfer_entropy_state.load(Ordering::Relaxed) == 0
            && self.cached_hodge_state.load(Ordering::Relaxed) == 0
            && self.cached_doob_state.load(Ordering::Relaxed) == 0
            && self.cached_fano_state.load(Ordering::Relaxed) == 0
            && self.cached_dobrushin_state.load(Ordering::Relaxed) == 0
            && self.cached_azuma_state.load(Ordering::Relaxed) == 0
            && self.cached_renewal_state.load(Ordering::Relaxed) == 0
            && self.cached_lz_state.load(Ordering::Relaxed) == 0
            && self.cached_spectral_gap_state.load(Ordering::Relaxed) == 0
            && self.cached_submodular_state.load(Ordering::Relaxed) == 0
            && self.cached_bifurcation_state.load(Ordering::Relaxed) == 0
            && self.cached_entropy_rate_state.load(Ordering::Relaxed) == 0
            && self.cached_ito_qv_state.load(Ordering::Relaxed) == 0
            && self.cached_borel_cantelli_state.load(Ordering::Relaxed) == 0
            && self.cached_ou_state.load(Ordering::Relaxed) == 0
            && self.cached_hurst_state.load(Ordering::Relaxed) == 0
            && self.cached_dispersion_state.load(Ordering::Relaxed) == 0
            && self.cached_birkhoff_state.load(Ordering::Relaxed) == 0
            && self.cached_alpha_investing_state.load(Ordering::Relaxed) == 0
            && self.cached_approachability_state.load(Ordering::Relaxed) < 3
            && self.cached_localization_state.load(Ordering::Relaxed) == 0
            && self.cached_localization_arm.load(Ordering::Relaxed) < 2
            && self.cached_redundancy_state.load(Ordering::Relaxed) == 0
    }

    fn try_hardened_nominal_pointer_decision(
        &self,
        mode: SafetyLevel,
        sequence: u64,
        ctx: RuntimeContext,
    ) -> Option<RuntimeDecision> {
        if !matches!(mode, SafetyLevel::Hardened) {
            return None;
        }
        if observe_feedback_enabled() {
            return None;
        }
        if !matches!(ctx.family, ApiFamily::PointerValidation)
            || ctx.bloom_negative
            || ctx.is_write
            || ctx.requested_bytes != 0
            || ctx.contention_hint != 0
        {
            return None;
        }
        if self.policy_lookup.is_some()
            || self.cached_risk_bonus_ppm.load(Ordering::Relaxed) != 0
            || self.cohomology.fault_count() != 0
            || self.cached_pressure_regime.load(Ordering::Relaxed) != PRESSURE_REGIME_NOMINAL
            || self.cached_pressure_epoch.load(Ordering::Relaxed) == 0
            || self.cached_sos_barrier_state.load(Ordering::Relaxed)
                >= SosBarrierState::Violated as u8
            || self.cached_design_budget_ns.load(Ordering::Relaxed) == 0
        {
            return None;
        }
        if sequence <= 4
            || sequence.is_multiple_of(16)
            || sequence.is_multiple_of(512)
            || sequence.is_multiple_of(4096)
            || sequence.is_multiple_of(16384)
        {
            return None;
        }
        let fast_wcl = TROPICAL_METRICS.fast_wcl_ns.load(Ordering::Relaxed);
        let full_wcl = TROPICAL_METRICS.full_wcl_ns.load(Ordering::Relaxed);
        if fast_wcl > FAST_PATH_BUDGET_NS || full_wcl > FULL_PATH_BUDGET_NS {
            return None;
        }

        let base_risk_ppm = self.risk.upper_bound_ppm(ctx.family);
        let ident_ppm = self.cached_design_ident_ppm.load(Ordering::Relaxed) as u32;
        let design_bonus = if ident_ppm < 150_000 {
            95_000u32
        } else if ident_ppm < 300_000 {
            40_000u32
        } else {
            0u32
        };
        let risk_upper_bound_ppm =
            (u64::from(base_risk_ppm) + u64::from(design_bonus)).min(1_000_000) as u32;
        let limits = self.controller.limits(mode);
        if risk_upper_bound_ppm < limits.full_validation_trigger_ppm
            || risk_upper_bound_ppm >= limits.repair_trigger_ppm
        {
            return None;
        }

        if self.cached_overload_policy_tag.load(Ordering::Relaxed) != OVERLOAD_POLICY_NONE {
            self.cached_overload_policy_tag
                .store(OVERLOAD_POLICY_NONE, Ordering::Relaxed);
        }
        self.record_decision_telemetry(
            mode,
            ctx.family,
            ValidationProfile::Full,
            MembraneAction::FullValidate,
        );
        Some(RuntimeDecision {
            profile: ValidationProfile::Full,
            action: MembraneAction::FullValidate,
            policy_id: compute_policy_id(
                mode,
                ctx.family,
                ValidationProfile::Full,
                MembraneAction::FullValidate,
            ),
            risk_upper_bound_ppm,
            evidence_seqno: 0,
        })
    }

    /// Return the current contextual check ordering for a given family/context.
    ///
    /// This is intentionally lightweight and is used by hot validation paths
    /// (notably pointer validation) to execute stage order selected by the
    /// online check oracle.
    #[must_use]
    pub fn check_ordering(
        &self,
        family: ApiFamily,
        aligned: bool,
        recent_page: bool,
    ) -> [CheckStage; 7] {
        if !self.routing_enabled {
            return crate::check_oracle::DEFAULT_ORDER;
        }
        let _ = recent_page;
        let family_idx = (family as usize).min(7);
        let aligned_idx = if aligned { 1 } else { 0 };
        let ctx_idx = (family_idx * 2 + aligned_idx) % 16;
        let packed = self.cached_check_orderings[ctx_idx].load(Ordering::Relaxed);
        crate::check_oracle::unpack_ordering(packed)
    }

    /// Feed exact stage-exit outcomes for the contextual check oracle.
    ///
    /// This closes the loop between runtime-selected ordering and real pipeline
    /// exits so the oracle learns from true hot-path behavior.
    pub fn note_check_order_outcome(
        &self,
        mode: SafetyLevel,
        family: ApiFamily,
        aligned: bool,
        recent_page: bool,
        ordering_used: &[CheckStage; 7],
        exit_stage: Option<usize>,
    ) {
        if !self.routing_enabled {
            return;
        }
        let _floating_environment = floating_environment::Guard::enter();
        let ctx = CheckContext {
            family: family as u8,
            aligned,
            recent_page,
        };
        let mut oracle = self.sampled_oracle.lock();
        oracle.report_outcome(&ctx, ordering_used, exit_stage);
        let refreshed = *oracle.get_ordering(&ctx);
        let bias = oracle_bias_from_ordering(&refreshed, mode);
        self.cached_oracle_bias[usize::from(family as u8)].store(bias, Ordering::Relaxed);
        let family_idx = (family as usize).min(7);
        let aligned_idx = if aligned { 1 } else { 0 };
        let ctx_idx = (family_idx * 2 + aligned_idx) % 16;
        self.cached_check_orderings[ctx_idx].store(
            crate::check_oracle::pack_ordering(&refreshed),
            Ordering::Relaxed,
        );
    }

    /// Returns true when runtime validation observations should update online controllers.
    #[must_use]
    #[inline]
    pub fn validation_feedback_enabled(&self) -> bool {
        self.routing_enabled && observe_feedback_enabled()
    }

    /// Feed observed runtime outcome back into online controllers.
    #[inline]
    pub fn observe_validation_result(
        &self,
        mode: SafetyLevel,
        family: ApiFamily,
        profile: ValidationProfile,
        estimated_cost_ns: u64,
        adverse: bool,
    ) {
        if !self.validation_feedback_enabled() {
            let _ = (mode, family, profile, estimated_cost_ns, adverse);
            return;
        }

        self.observe_validation_result_enabled(mode, family, profile, estimated_cost_ns, adverse);
    }

    #[cold]
    #[inline(never)]
    fn observe_validation_result_enabled(
        &self,
        mode: SafetyLevel,
        family: ApiFamily,
        profile: ValidationProfile,
        estimated_cost_ns: u64,
        adverse: bool,
    ) {
        let probe_mask = if self.advisory_bonuses_enabled {
            self.cached_probe_mask.load(Ordering::Relaxed) as u32
        } else {
            0
        };
        self.risk.observe(family, adverse);
        if self.advisory_bonuses_enabled {
            let _floating_environment = floating_environment::Guard::enter();
            self.router
                .observe(family, profile, estimated_cost_ns, adverse);
        } else {
            self.router
                .observe_fast_converge(family, profile, estimated_cost_ns, adverse);
        }
        let prev_limits = self.controller.limits(mode);
        self.controller.observe(estimated_cost_ns, adverse);
        let risk_bound_ppm = self.risk.upper_bound_ppm(family);
        self.pareto.observe(
            mode,
            family,
            profile,
            estimated_cost_ns,
            adverse,
            risk_bound_ppm,
        );
        if self.controller.limits(mode) != prev_limits {
            self.invalidate_all_core_decisions();
        } else {
            self.invalidate_family_core_decisions(family);
        }

        // Keep allocator provenance/quarantine guard evaluation ahead of the
        // statistical cascade. Generic outcomes carry neither retirement
        // identity nor allocator geometry: the quarantine controller and
        // fragmentation certificate receive their exact operation feedback
        // through observe_allocator_free / observe_allocator_fragmentation.
        if matches!(family, ApiFamily::Allocator) {
            self.observe_allocator_sos(profile, risk_bound_ppm);
        }

        // Everything below -- the probe cascade and the check-order bandit -- is
        // statistical estimation, and consumes a uniform 1-in-CASCADE_STRIDE
        // subsample of observations (adverse or not, so rates stay unbiased).
        // Running it on every validated call was a large share of hardened mode's
        // cost (bd-rc0923-epic-eeuy4f.9); detection latency grows by the stride
        // in events, which at millions of events per second is milliseconds. The
        // core estimators above (risk bound, router, controller, Pareto, and
        // allocator SOS guards) still see every call that reaches observe.
        let tick = self.cascade_ticks.fetch_add(1, Ordering::Relaxed);
        if !tick.wrapping_add(1).is_multiple_of(CASCADE_STRIDE) {
            return;
        }
        let _floating_environment = floating_environment::Guard::enter();

        let mut spectral_anomaly = None;
        let mut rough_anomaly = None;
        let mut persistence_anomaly = None;
        let mut anytime_anomaly = None;
        let mut cvar_anomaly = None;
        let mut bridge_anomaly = None;
        let mut ld_anomaly = None;
        let mut hji_anomaly = None;
        let mut mfg_anomaly = None;
        let mut padic_anomaly = None;
        let mut symplectic_anomaly = None;
        let mut topos_anomaly = None;
        let mut audit_anomaly = None;
        let mut changepoint_anomaly = None;
        let mut conformal_anomaly = None;
        let mut loss_minimizer_anomaly = None;
        let mut coupling_anomaly = None;

        // Feed tropical latency compositor with per-path observations.
        let observe_seq = {
            let path = match profile {
                ValidationProfile::Fast => PipelinePath::FastExit,
                ValidationProfile::Full => PipelinePath::Full,
            };
            let mut tropical = self.tropical.lock();
            tropical.observe_path(path, estimated_cost_ns);
            let observe_seq = tropical.total_observations();
            // Publish metrics every 256 observations.
            if observe_seq.is_multiple_of(256) {
                TROPICAL_METRICS.publish(&tropical);
            }
            observe_seq
        };

        // In default core-causal mode (`!advisory_bonuses_enabled`), stop here
        // instead of acquiring 56 advisory mutexes. All 56 monitors remain
        // intact and active under `FRANKENLIBC_RUNTIME_MATH_OBSERVERS=full`.
        if !self.advisory_bonuses_enabled {
            return;
        }

        // Cadence-gate the expensive meta-controller cascade (PAC-Bayes, fusion, etc.).
        // The core probe set is still selected by the design kernel via `probe_mask`.
        let meta_interval = match mode {
            SafetyLevel::Strict => 32u64,
            SafetyLevel::Hardened => 16u64,
            SafetyLevel::Off => 64u64,
        };
        let run_meta = observe_seq.is_multiple_of(meta_interval);

        // Redundancy tuner: cadence-gated epoch-level loss observation.
        // This is an observe-path controller, so its updates are driven from
        // observe_validation_result() rather than decide().
        if observe_seq.is_multiple_of(4096) && !matches!(mode, SafetyLevel::Off) {
            // Derive approximate epoch loss: if evidence seqno hasn't advanced
            // proportionally, we infer loss from the gap.
            let seqno = self.cached_evidence_seqno.load(Ordering::Relaxed);
            let loss_count = self.cached_evidence_loss.load(Ordering::Relaxed);
            let epoch = self.cached_evidence_max_epoch.load(Ordering::Relaxed);
            let loss_ppm = if seqno > 0 {
                ((loss_count as u128).saturating_mul(1_000_000) / (seqno as u128)) as u32
            } else {
                0
            };
            let mut tuner = self.redundancy_tuner.lock();
            let _ = tuner.observe_epoch(loss_ppm, epoch);
            self.cached_redundancy_state
                .store(tuner.state() as u8, Ordering::Relaxed);
            self.cached_redundancy_overhead_ppm
                .store(u64::from(tuner.overhead_ppm()), Ordering::Relaxed);
        }

        // Feed spectral monitor with multi-dimensional observation.
        if ProbePlan::includes_mask(probe_mask, Probe::Spectral) {
            let contention = f64::from(
                self.cached_oracle_bias[usize::from(family as u8)].load(Ordering::Relaxed),
            ) / 2.0;
            let hit_rate = if adverse { 1.0 } else { 0.0 };
            let risk_score = f64::from(risk_bound_ppm) / 1_000_000.0;
            let latency = crate::util::ln_1p_f64(estimated_cost_ns as f64);
            let mut spectral = self.spectral.lock();
            spectral.observe(risk_score, latency, contention, hit_rate);
            // Cache the phase state for the hot-path decision.
            let phase = spectral.phase();
            let phase_code = match phase {
                PhaseState::Stationary => 0u8,
                PhaseState::Transitioning => 1u8,
                PhaseState::NewRegime => 2u8,
            };
            self.cached_spectral_phase
                .store(phase_code, Ordering::Relaxed);
            spectral_anomaly = Some(!matches!(phase, PhaseState::Stationary));
        }

        // Feed rough-path/persistence monitors with the same 4D observation vector.
        let run_rough = ProbePlan::includes_mask(probe_mask, Probe::RoughPath);
        let run_persistence = ProbePlan::includes_mask(probe_mask, Probe::Persistence);
        if run_rough || run_persistence {
            let rp_risk = f64::from(risk_bound_ppm) / 1_000_000.0;
            let rp_latency = crate::util::ln_1p_f64(estimated_cost_ns as f64);
            let rp_contention = f64::from(
                self.cached_oracle_bias[usize::from(family as u8)].load(Ordering::Relaxed),
            ) / 2.0;
            let rp_hit_rate = if adverse { 1.0 } else { 0.0 };
            let obs = [rp_risk, rp_latency, rp_contention, rp_hit_rate];
            if run_rough {
                let mut rp = self.rough_path.lock();
                rp.observe(obs);
                let state = rp.state();
                let sig_state_code = match state {
                    SignatureState::Calibrating => 0u8,
                    SignatureState::Normal => 1u8,
                    SignatureState::Anomalous => 2u8,
                };
                rough_anomaly = Some(matches!(state, SignatureState::Anomalous));
                self.cached_signature_state
                    .store(sig_state_code, Ordering::Relaxed);
            }
            if run_persistence {
                let mut pd = self.persistence.lock();
                pd.observe(obs);
                let state = pd.state();
                let topo_state_code = match state {
                    TopologicalState::Calibrating => 0u8,
                    TopologicalState::Normal => 1u8,
                    TopologicalState::Anomalous => 2u8,
                };
                persistence_anomaly = Some(matches!(state, TopologicalState::Anomalous));
                self.cached_topological_state
                    .store(topo_state_code, Ordering::Relaxed);
            }
        }

        // Feed lock-free anytime-valid sequential telemetry AND the separate exact
        // integer-capital first-crossing lane (zero mutexes, zero heap allocations).
        if ProbePlan::includes_mask(probe_mask, Probe::Anytime) {
            self.anytime.observe(family, adverse);
            let _ = self.exact_first_crossing.observe(family, adverse);
            let state = self.anytime.state(family);
            anytime_anomaly = Some(matches!(
                state,
                SequentialState::Warning | SequentialState::Alarm
            ));
            let state_code = match state {
                SequentialState::Calibrating => 0u8,
                SequentialState::Normal => 1u8,
                SequentialState::Warning => 2u8,
                SequentialState::Alarm => 3u8,
            };
            self.cached_anytime_state[usize::from(family as u8)]
                .store(state_code, Ordering::Relaxed);
        }

        // Feed robust CVaR tail controller and cache family state.
        if ProbePlan::includes_mask(probe_mask, Probe::Cvar) {
            let state_code = {
                let cvar = self.cvar.lock();
                cvar.observe(family, profile, estimated_cost_ns);
                let state = cvar.family_state(mode, family);
                cvar_anomaly = Some(matches!(state, TailState::Warning | TailState::Alarm));
                match state {
                    TailState::Calibrating => 0u8,
                    TailState::Normal => 1u8,
                    TailState::Warning => 2u8,
                    TailState::Alarm => 3u8,
                }
            };
            self.cached_cvar_state[usize::from(family as u8)].store(state_code, Ordering::Relaxed);
        }

        // Feed Schrödinger bridge with inferred action index.
        // Maps (profile, adverse, mode) to the 4-action simplex:
        //   0 = Allow, 1 = FullValidate, 2 = Repair, 3 = Deny.
        if ProbePlan::includes_mask(probe_mask, Probe::Bridge) {
            let action_idx = match (profile, adverse, mode.heals_enabled()) {
                (ValidationProfile::Fast, false, _) => 0, // Allow
                (ValidationProfile::Full, false, _) => 1, // FullValidate
                (_, true, true) => 2,                     // Repair (hardened)
                (_, true, false) => 3,                    // Deny (strict)
            };
            let bridge_code = {
                let mut br = self.bridge.lock();
                br.observe_action(action_idx);
                let state = br.state();
                bridge_anomaly = Some(matches!(state, BridgeState::Transitioning));
                match state {
                    BridgeState::Calibrating => 0u8,
                    BridgeState::Stable => 1u8,
                    BridgeState::Transitioning => 2u8,
                }
            };
            self.cached_bridge_state
                .store(bridge_code, Ordering::Relaxed);
        }

        // Feed large-deviations monitor with per-family adverse indicator.
        // The Cramér rate function tracks how quickly the empirical adverse
        // frequency deviates from its baseline, giving exact exponential bounds.
        if ProbePlan::includes_mask(probe_mask, Probe::LargeDeviations) {
            let fidx = usize::from(family as u8);
            let ld_code = {
                let mut ld = self.large_dev.lock();
                ld.observe(fidx, adverse);
                let state = ld.state(fidx);
                ld_anomaly = Some(matches!(state, RateState::Elevated | RateState::Critical));
                match state {
                    RateState::Calibrating => 0u8,
                    RateState::Normal => 1u8,
                    RateState::Elevated => 2u8,
                    RateState::Critical => 3u8,
                }
            };
            self.cached_ld_state[fidx].store(ld_code, Ordering::Relaxed);
        }

        // Feed HJI reachability controller with (risk, latency, adverse).
        // The pre-computed value function gives O(1) formal safety lookup.
        if ProbePlan::includes_mask(probe_mask, Probe::Hji) {
            let hji_code = {
                let mut hji = self.hji.lock();
                hji.observe(risk_bound_ppm, estimated_cost_ns, adverse);
                let state = hji.state();
                hji_anomaly = Some(matches!(
                    state,
                    ReachState::Approaching | ReachState::Breached
                ));
                match state {
                    ReachState::Calibrating => 0u8,
                    ReachState::Safe => 1u8,
                    ReachState::Approaching => 2u8,
                    ReachState::Breached => 3u8,
                }
            };
            self.cached_hji_state.store(hji_code, Ordering::Relaxed);
        }

        // Feed mean-field game controller with contention proxy.
        // We use estimated_cost_ns as a contention signal: high validation
        // latency indicates resource contention across families.
        if ProbePlan::includes_mask(probe_mask, Probe::MeanField) {
            let contention_hint = estimated_cost_ns.min(65535) as u16;
            let mfg_code = {
                let mut mfg = self.mfg.lock();
                mfg.observe(contention_hint);
                let state = mfg.state();
                mfg_anomaly = Some(matches!(state, MfgState::Congested | MfgState::Collapsed));
                match state {
                    MfgState::Calibrating => 0u8,
                    MfgState::Equilibrium => 1u8,
                    MfgState::Congested => 2u8,
                    MfgState::Collapsed => 3u8,
                }
            };
            self.cached_mfg_state.store(mfg_code, Ordering::Relaxed);
        }

        // Feed p-adic valuation monitor with risk bound as a floating-point
        // value. The 2-adic exponent structure of the risk metric reveals
        // numerical regime transitions invisible to Archimedean analysis.
        if ProbePlan::includes_mask(probe_mask, Probe::Padic) {
            let risk_f64 = risk_bound_ppm as f64;
            let padic_code = {
                let mut padic = self.padic.lock();
                padic.observe_f64(risk_f64);
                let state = padic.state();
                padic_anomaly = Some(matches!(
                    state,
                    PadicState::DenormalDrift | PadicState::ExceptionalRegime
                ));
                match state {
                    PadicState::Calibrating => 0u8,
                    PadicState::Normal => 1u8,
                    PadicState::DenormalDrift => 2u8,
                    PadicState::ExceptionalRegime => 3u8,
                }
            };
            self.cached_padic_state.store(padic_code, Ordering::Relaxed);
        }

        // Feed symplectic reduction controller with resource lifecycle events.
        // Allocator family maps to SharedMemory acquire/release;
        // Threading maps to Semaphore; others map to FileDescriptor.
        if ProbePlan::includes_mask(probe_mask, Probe::Symplectic) {
            let resource = match family {
                ApiFamily::Allocator => ResourceType::SharedMemory,
                ApiFamily::Threading => ResourceType::Semaphore,
                ApiFamily::Resolver => ResourceType::MessageQueue,
                _ => ResourceType::FileDescriptor,
            };
            let sympl_code = {
                let mut sympl = self.symplectic.lock();
                if adverse {
                    sympl.acquire(resource);
                } else {
                    sympl.release(resource);
                }
                let state = sympl.state();
                symplectic_anomaly = Some(matches!(
                    state,
                    SymplecticState::NearBoundary | SymplecticState::Inadmissible
                ));
                match state {
                    SymplecticState::Calibrating => 0u8,
                    SymplecticState::Admissible => 1u8,
                    SymplecticState::NearBoundary => 2u8,
                    SymplecticState::Inadmissible => 3u8,
                }
            };
            self.cached_symplectic_state
                .store(sympl_code, Ordering::Relaxed);
        }

        // Feed higher-topos descent controller with locale-scope proxies.
        // We map (family, adverse) to a scope/result/depth observation:
        // scope_hash from family index, result_hash from risk_bound_ppm,
        // fallback_depth from profile (Full = deeper fallback).
        if ProbePlan::includes_mask(probe_mask, Probe::HigherTopos) {
            let scope_hash = (family as u64).wrapping_mul(0x9e3779b97f4a7c15) ^ estimated_cost_ns;
            let result_hash = u64::from(risk_bound_ppm).wrapping_mul(0x517cc1b727220a95);
            let fallback_depth = if matches!(profile, ValidationProfile::Full) {
                2u8
            } else {
                0u8
            };
            let topos_code = {
                let mut topos = self.topos.lock();
                topos.observe(scope_hash, result_hash, fallback_depth);
                let state = topos.state();
                topos_anomaly = Some(matches!(
                    state,
                    ToposState::DescentViolation | ToposState::Incoherent
                ));
                match state {
                    ToposState::Calibrating => 0u8,
                    ToposState::Coherent => 1u8,
                    ToposState::DescentViolation => 2u8,
                    ToposState::Incoherent => 3u8,
                }
            };
            self.cached_topos_state.store(topos_code, Ordering::Relaxed);
        }

        // Feed commitment audit controller with session state transitions.
        // We encode (family, profile) as state indices and use risk_bound_ppm
        // XOR'd with estimated_cost_ns as a transition fingerprint.
        if ProbePlan::includes_mask(probe_mask, Probe::CommitmentAudit) {
            let from_state = family as u32;
            let to_state = (family as u32).wrapping_mul(3).wrapping_add(profile as u32);
            let transition_hash =
                u64::from(risk_bound_ppm) ^ estimated_cost_ns.wrapping_mul(0x6c62272e07bb0142);
            let audit_code = {
                let mut audit = self.audit.lock();
                audit.observe_transition(from_state, to_state, transition_hash);
                let state = audit.state();
                audit_anomaly = Some(matches!(
                    state,
                    AuditState::Anomalous | AuditState::TamperDetected
                ));
                match state {
                    AuditState::Calibrating => 0u8,
                    AuditState::Consistent => 1u8,
                    AuditState::Anomalous => 2u8,
                    AuditState::TamperDetected => 3u8,
                }
            };
            self.cached_audit_state.store(audit_code, Ordering::Relaxed);
        }

        // Feed Bayesian change-point detector with adverse indicator.
        // The run-length posterior tracks abrupt shifts in failure rates
        // that gradual EWMA smoothers miss entirely.
        // Every CHANGEPOINT_CADENCE-th observation: one BOCPD update walks all
        // MAX_RUN_LENGTH run-length slots (~1.8us, measured), which the design
        // scheduler's cost table prices at 8ns, so the probe was always
        // selected and was 21% of an uncached hardened validation
        // (bd-rc0923-epic-eeuy4f.9). Uniform subsampling of a Bernoulli
        // stream keeps the detector's rate estimates unbiased; it trades
        // detection lag (in observations) for cost.
        if ProbePlan::includes_mask(probe_mask, Probe::Changepoint)
            && self
                .changepoint_cadence
                .fetch_add(1, Ordering::Relaxed)
                .is_multiple_of(CHANGEPOINT_CADENCE)
        {
            let cp_code = {
                let mut cp = self.changepoint.lock();
                cp.observe(adverse);
                let state = cp.state();
                changepoint_anomaly = Some(matches!(
                    state,
                    ChangepointState::Drift | ChangepointState::ChangePoint
                ));
                match state {
                    ChangepointState::Calibrating => 0u8,
                    ChangepointState::Stable => 1u8,
                    ChangepointState::Drift => 2u8,
                    ChangepointState::ChangePoint => 3u8,
                }
            };
            self.cached_changepoint_state
                .store(cp_code, Ordering::Relaxed);
        }

        // Feed conformal risk controller with risk score as nonconformity score.
        // The distribution-free coverage guarantee detects when the runtime
        // risk distribution has shifted beyond finite-sample bounds.
        if ProbePlan::includes_mask(probe_mask, Probe::Conformal) {
            let conf_code = {
                let score = f64::from(risk_bound_ppm) / 1_000_000.0;
                let mut conf = self.conformal.lock();
                conf.observe(score);
                let state = conf.state();
                conformal_anomaly = Some(matches!(
                    state,
                    ConformalState::Undercoverage | ConformalState::CoverageFailure
                ));
                match state {
                    ConformalState::Calibrating => 0u8,
                    ConformalState::Covered => 1u8,
                    ConformalState::Undercoverage => 2u8,
                    ConformalState::CoverageFailure => 3u8,
                }
            };
            self.cached_conformal_state
                .store(conf_code, Ordering::Relaxed);
        }

        // Feed decision-theoretic loss minimizer with action/outcome data.
        // The proper scoring framework learns which membrane action minimizes
        // expected regret across the current operational regime.
        if ProbePlan::includes_mask(probe_mask, Probe::LossMinimizer) {
            let action_code = match (profile, adverse) {
                (ValidationProfile::Fast, false) => 0u8,  // Allow
                (ValidationProfile::Full, false) => 1u8,  // FullValidate
                (_, true) if mode.heals_enabled() => 2u8, // Repair
                (_, true) => 3u8,                         // Deny
            };
            let lm_code = {
                let mut lm = self.loss_minimizer.lock();
                lm.observe(family, action_code, adverse, estimated_cost_ns);
                let summary = lm.summary();
                let state = summary.state;
                loss_minimizer_anomaly = Some(matches!(
                    state,
                    LossState::DenyBiased | LossState::CostExplosion
                ));
                self.cached_loss_posterior_ppm.store(
                    crate::util::round_f64(
                        summary.posterior_adverse_prob.clamp(0.0, 1.0) * 1_000_000.0,
                    ) as u64,
                    Ordering::Relaxed,
                );
                self.cached_loss_selected_action
                    .store(summary.recommended_action, Ordering::Relaxed);
                self.cached_loss_selected_cost_milli.store(
                    crate::util::round_f64(summary.selected_expected_loss.max(0.0) * 1_000.0)
                        as u64,
                    Ordering::Relaxed,
                );
                self.cached_loss_competing_action
                    .store(summary.competing_action, Ordering::Relaxed);
                self.cached_loss_competing_cost_milli.store(
                    crate::util::round_f64(summary.competing_expected_loss.max(0.0) * 1_000.0)
                        as u64,
                    Ordering::Relaxed,
                );
                match state {
                    LossState::Calibrating => 0u8,
                    LossState::Balanced => 1u8,
                    LossState::RepairBiased => 2u8,
                    LossState::DenyBiased => 3u8,
                    LossState::CostExplosion => 4u8,
                }
            };
            self.cached_loss_minimizer_state
                .store(lm_code, Ordering::Relaxed);
        }

        // Feed probabilistic coupling controller with strict/hardened action pair.
        // We infer the "other mode" action from current risk level to simulate
        // what the opposite mode would have chosen.
        if ProbePlan::includes_mask(probe_mask, Probe::Coupling) {
            let strict_action = if risk_bound_ppm >= 500_000 {
                3u8 // Deny
            } else if risk_bound_ppm >= 200_000 {
                1u8 // FullValidate
            } else {
                0u8 // Allow
            };
            let hardened_action = if risk_bound_ppm >= 500_000 {
                2u8 // Repair (hardened heals instead of deny)
            } else if risk_bound_ppm >= 150_000 {
                1u8 // FullValidate (lower threshold)
            } else {
                0u8 // Allow
            };
            let cp_code = {
                let mut cp = self.coupling.lock();
                cp.observe(strict_action, hardened_action, adverse);
                let state = cp.state();
                coupling_anomaly = Some(matches!(
                    state,
                    CouplingState::Diverged | CouplingState::CertificationFailure
                ));
                match state {
                    CouplingState::Calibrating => 0u8,
                    CouplingState::Coupled => 1u8,
                    CouplingState::Drifting => 2u8,
                    CouplingState::Diverged => 3u8,
                    CouplingState::CertificationFailure => 4u8,
                }
            };
            self.cached_coupling_state.store(cp_code, Ordering::Relaxed);
        }

        if run_meta {
            // Feed microlocal sheaf controller with stratum transition proxy.
            // Signal-heavy families (Threading, Resolver) map to SignalBoundary;
            // StringMemory maps to LongjmpBoundary (longjmp crosses cleanup);
            // others map to NormalFlow.
            {
                let from = Stratum::NormalFlow;
                let to = match family {
                    ApiFamily::Threading => Stratum::SignalBoundary,
                    ApiFamily::Resolver => Stratum::SignalBoundary,
                    ApiFamily::StringMemory if adverse => Stratum::LongjmpBoundary,
                    _ => Stratum::NormalFlow,
                };
                let mc_code = {
                    let mut mc = self.microlocal.lock();
                    mc.observe_and_update(from, to, adverse);
                    match mc.state() {
                        MicrolocalState::Calibrating => 0u8,
                        MicrolocalState::Propagating => 1u8,
                        MicrolocalState::FaultBoundary => 2u8,
                        MicrolocalState::SingularSupport => 3u8,
                    }
                };
                self.cached_microlocal_state
                    .store(mc_code, Ordering::Relaxed);
            }

            // Feed Serre spectral sequence controller with cross-layer lifting proxy.
            // We map (family, adverse) to a layer-pair and invariant-class observation:
            // ABI→Membrane for Allocator/StringMemory; Membrane→Core for others.
            {
                let layer_pair = match family {
                    ApiFamily::Allocator | ApiFamily::StringMemory => LayerPair::AbiToMembrane,
                    ApiFamily::Threading | ApiFamily::Resolver => LayerPair::AbiToCore,
                    _ => LayerPair::MembraneToCore,
                };
                let inv_class = match family {
                    ApiFamily::Allocator => InvariantClass::ResourceLifecycle,
                    ApiFamily::StringMemory => InvariantClass::ReturnSemantics,
                    ApiFamily::Threading => InvariantClass::SideEffectOrder,
                    _ => InvariantClass::ErrorRecovery,
                };
                let serre_code = {
                    let mut serre = self.serre.lock();
                    serre.observe_and_update(layer_pair, inv_class, !adverse);
                    match serre.state() {
                        SpectralSequenceState::Calibrating => 0u8,
                        SpectralSequenceState::Converged => 1u8,
                        SpectralSequenceState::LiftingFailure => 2u8,
                        SpectralSequenceState::Collapsed => 3u8,
                    }
                };
                self.cached_serre_state.store(serre_code, Ordering::Relaxed);
            }

            // Feed Clifford controller with alignment observation proxy.
            // Source/destination alignment inferred from addr_hint and requested_bytes.
            {
                let obs = AlignmentObservation {
                    src_alignment: AlignmentRegime::classify(estimated_cost_ns as usize & 0xFF),
                    dst_alignment: AlignmentRegime::classify(risk_bound_ppm as usize & 0xFF),
                    overlap_fraction: if adverse { 0.5 } else { 0.0 },
                    length_regime: (estimated_cost_ns as f64).clamp(0.0, 200.0) / 200.0,
                };
                let cliff_code = {
                    let mut cliff = self.clifford.lock();
                    cliff.observe_and_update(obs);
                    match cliff.state() {
                        CliffordState::Calibrating => 0u8,
                        CliffordState::Aligned => 1u8,
                        CliffordState::MisalignmentDrift => 2u8,
                        CliffordState::OverlapViolation => 3u8,
                    }
                };
                self.cached_clifford_state
                    .store(cliff_code, Ordering::Relaxed);
            }

            // Feed K-theory transport controller with behavioral contract coordinates.
            // Encodes: (normalized_latency, adverse, profile_depth, risk_level).
            {
                let norm_latency = (estimated_cost_ns as f64).clamp(0.0, 200.0) / 200.0;
                let adverse_f = if adverse { 1.0 } else { 0.0 };
                let prof_depth = if matches!(profile, ValidationProfile::Full) {
                    1.0
                } else {
                    0.0
                };
                let risk_level = f64::from(risk_bound_ppm) / 1_000_000.0;
                let coords = [norm_latency, adverse_f, prof_depth, risk_level];
                let kt_code = {
                    let mut kt = self.ktheory.lock();
                    kt.observe_and_update(family as usize, coords);
                    match kt.state() {
                        KTheoryState::Calibrating => 0u8,
                        KTheoryState::Compatible => 1u8,
                        KTheoryState::Drift => 2u8,
                        KTheoryState::Fractured => 3u8,
                    }
                };
                self.cached_ktheory_state.store(kt_code, Ordering::Relaxed);
            }

            // Feed covering-array matroid conformance scheduler.
            // Binary parameters: family_high, mode_hardened, profile_full, adverse,
            // contention_high, aligned.
            {
                let family_high = if (family as u8) >= 4 { 1u8 } else { 0u8 };
                let mode_hard = if mode.heals_enabled() { 1u8 } else { 0u8 };
                let prof_full = if matches!(profile, ValidationProfile::Full) {
                    1u8
                } else {
                    0u8
                };
                let adverse_b = if adverse { 1u8 } else { 0u8 };
                let contention_high = if estimated_cost_ns > 100 { 1u8 } else { 0u8 };
                let aligned = if estimated_cost_ns <= 16 && !adverse {
                    1u8
                } else {
                    0u8
                };
                let params = [
                    family_high,
                    mode_hard,
                    prof_full,
                    adverse_b,
                    contention_high,
                    aligned,
                ];
                let cov_code = {
                    let mut cov = self.covering.lock();
                    cov.observe_and_update(params);
                    match cov.state() {
                        CoverageState::Calibrating => 0u8,
                        CoverageState::Complete => 1u8,
                        CoverageState::CoverageGap => 2u8,
                        CoverageState::CriticalGap => 3u8,
                    }
                };
                self.cached_covering_state
                    .store(cov_code, Ordering::Relaxed);
            }

            // Feed derived t-structure bootstrap ordering controller.
            // We map family to a stage index (families are loosely ordered by
            // initialization dependency depth) and check predecessors via risk.
            {
                let stage_idx = (family as usize).min(7);
                let predecessors_complete = !adverse && risk_bound_ppm < 200_000;
                let ts_code = {
                    let mut ts = self.tstructure.lock();
                    ts.observe_and_update(stage_idx, predecessors_complete);
                    match ts.state() {
                        TStructureState::Calibrating => 0u8,
                        TStructureState::WellOrdered => 1u8,
                        TStructureState::Disorder => 2u8,
                        TStructureState::OrthogonalityViolation => 3u8,
                    }
                };
                self.cached_tstructure_state
                    .store(ts_code, Ordering::Relaxed);
            }

            // Feed POMDP repair policy controller.
            // Infer approximate action code from profile, mode, and risk.
            {
                let action_code = if risk_bound_ppm >= 500_000 {
                    if mode.heals_enabled() { 2u8 } else { 3u8 } // Repair / Deny
                } else if profile.requires_full() || risk_bound_ppm >= 200_000 {
                    1u8 // FullValidate
                } else if mode.heals_enabled() && risk_bound_ppm >= 100_000 {
                    2u8 // Repair
                } else {
                    0u8 // Allow
                };
                let pomdp_code = {
                    let mut p = self.pomdp.lock();
                    p.observe_and_update(risk_bound_ppm, action_code, adverse);
                    match p.state() {
                        PomdpState::Calibrating => 0u8,
                        PomdpState::Optimal => 1u8,
                        PomdpState::SuboptimalPolicy => 2u8,
                        PomdpState::PolicyDivergence => 3u8,
                    }
                };
                self.cached_pomdp_state.store(pomdp_code, Ordering::Relaxed);
            }

            // Feed ADMM budget allocator with risk/latency/coverage signals.
            {
                let risk_cost = (risk_bound_ppm as f64 / 1_000_000.0).clamp(0.0, 1.0);
                let latency_fraction = (estimated_cost_ns as f64 / 200.0).clamp(0.0, 1.0);
                let coverage_gap = if profile.requires_full() { 0.1 } else { 0.4 };
                let admm_code = {
                    let mut admm = self.admm.lock();
                    admm.observe_and_update(risk_cost, latency_fraction, coverage_gap);
                    match admm.state() {
                        AdmmState::Calibrating => 0u8,
                        AdmmState::Converged => 1u8,
                        AdmmState::DualDrift => 2u8,
                        AdmmState::ConstraintViolation => 3u8,
                    }
                };
                self.cached_admm_state.store(admm_code, Ordering::Relaxed);
            }

            let mut anomaly_vec = [false; Probe::COUNT];
            if let Some(flag) = spectral_anomaly {
                anomaly_vec[Probe::Spectral as usize] = flag;
            }
            if let Some(flag) = rough_anomaly {
                anomaly_vec[Probe::RoughPath as usize] = flag;
            }
            if let Some(flag) = persistence_anomaly {
                anomaly_vec[Probe::Persistence as usize] = flag;
            }
            if let Some(flag) = anytime_anomaly {
                anomaly_vec[Probe::Anytime as usize] = flag;
            }
            if let Some(flag) = cvar_anomaly {
                anomaly_vec[Probe::Cvar as usize] = flag;
            }
            if let Some(flag) = bridge_anomaly {
                anomaly_vec[Probe::Bridge as usize] = flag;
            }
            if let Some(flag) = ld_anomaly {
                anomaly_vec[Probe::LargeDeviations as usize] = flag;
            }
            if let Some(flag) = hji_anomaly {
                anomaly_vec[Probe::Hji as usize] = flag;
            }
            if let Some(flag) = mfg_anomaly {
                anomaly_vec[Probe::MeanField as usize] = flag;
            }
            if let Some(flag) = padic_anomaly {
                anomaly_vec[Probe::Padic as usize] = flag;
            }
            if let Some(flag) = symplectic_anomaly {
                anomaly_vec[Probe::Symplectic as usize] = flag;
            }
            if let Some(flag) = topos_anomaly {
                anomaly_vec[Probe::HigherTopos as usize] = flag;
            }
            if let Some(flag) = audit_anomaly {
                anomaly_vec[Probe::CommitmentAudit as usize] = flag;
            }
            if let Some(flag) = changepoint_anomaly {
                anomaly_vec[Probe::Changepoint as usize] = flag;
            }
            if let Some(flag) = conformal_anomaly {
                anomaly_vec[Probe::Conformal as usize] = flag;
            }
            if let Some(flag) = loss_minimizer_anomaly {
                anomaly_vec[Probe::LossMinimizer as usize] = flag;
            }
            if let Some(flag) = coupling_anomaly {
                anomaly_vec[Probe::Coupling as usize] = flag;
            }

            // Feed sparse-recovery latent controller with executed-probe anomalies.
            {
                let sparse_code = {
                    let mut sparse = self.sparse.lock();
                    sparse.observe(probe_mask, anomaly_vec, adverse);
                    match sparse.state() {
                        SparseState::Calibrating => 0u8,
                        SparseState::Stable => 1u8,
                        SparseState::Focused => 2u8,
                        SparseState::Diffuse => 3u8,
                        SparseState::Critical => 4u8,
                    }
                };
                self.cached_sparse_state
                    .store(sparse_code, Ordering::Relaxed);
            }

            // Feed equivariant transport controller (always-on, O(1)):
            // tracks cross-family symmetry breaking under mode/profile actions.
            let _equivariant_anomaly = {
                let (eq_code, eq_summary) = {
                    let mut eq = self.equivariant.lock();
                    eq.observe(
                        family,
                        mode,
                        profile,
                        estimated_cost_ns,
                        adverse,
                        risk_bound_ppm,
                    );
                    let summary = eq.summary();
                    let code = match summary.state {
                        EquivariantState::Calibrating => 0u8,
                        EquivariantState::Aligned => 1u8,
                        EquivariantState::Drift => 2u8,
                        EquivariantState::Fractured => 3u8,
                    };
                    (code, summary)
                };
                self.cached_equivariant_state
                    .store(eq_code, Ordering::Relaxed);
                self.cached_equivariant_alignment_ppm
                    .store(u64::from(eq_summary.alignment_ppm), Ordering::Relaxed);
                self.cached_equivariant_orbit
                    .store(eq_summary.dominant_orbit, Ordering::Relaxed);
                eq_code >= 2
            };

            // Feed information-theoretic provenance controller with a compact byte
            // derived from call context, risk, and latency.
            {
                let fingerprint_byte = (u64::from(risk_bound_ppm)
                    ^ estimated_cost_ns
                    ^ u64::from(family as u8).wrapping_mul(0x9e)
                    ^ u64::from(profile as u8).wrapping_mul(0x6d))
                    as u8;
                let prov_code = {
                    let mut prov = self.provenance.lock();
                    prov.observe_bytes(&[fingerprint_byte]);
                    match prov.state() {
                        ProvenanceState::Calibrating => 0u8,
                        ProvenanceState::Secure => 1u8,
                        ProvenanceState::EntropyDrift => 2u8,
                        ProvenanceState::CollisionRisk => 3u8,
                    }
                };
                self.cached_provenance_state
                    .store(prov_code, Ordering::Relaxed);
            }

            // Feed Grothendieck glue controller with local-to-global coherence
            // observations mapped from API family + adverse outcome.
            {
                let (query_family, source_i, source_j, is_stack_check) = match family {
                    ApiFamily::Resolver => (
                        QueryFamily::Hostname,
                        DataSource::Files,
                        DataSource::Dns,
                        false,
                    ),
                    ApiFamily::Threading => (
                        QueryFamily::UserGroup,
                        DataSource::Cache,
                        DataSource::Files,
                        false,
                    ),
                    ApiFamily::StringMemory => (
                        QueryFamily::EncodingLookup,
                        DataSource::IconvTables,
                        DataSource::Fallback,
                        true,
                    ),
                    ApiFamily::Stdlib => (
                        QueryFamily::LocaleResolution,
                        DataSource::LocaleFiles,
                        DataSource::Fallback,
                        true,
                    ),
                    ApiFamily::MathFenv => (
                        QueryFamily::Transliteration,
                        DataSource::LocaleFiles,
                        DataSource::IconvTables,
                        true,
                    ),
                    _ => (
                        QueryFamily::Service,
                        DataSource::Files,
                        DataSource::Cache,
                        false,
                    ),
                };
                let glue_code = {
                    let mut glue = self.grothendieck.lock();
                    let obs = CocycleObservation {
                        family: query_family,
                        source_i,
                        source_j,
                        compatible: !adverse,
                        is_stack_check,
                    };
                    glue.observe_cocycle(&obs);
                    match glue.state() {
                        GlueState::Calibrating => 0u8,
                        GlueState::Coherent => 1u8,
                        GlueState::DescentFailure => 2u8,
                        GlueState::StackificationFault => 3u8,
                    }
                };
                self.cached_grothendieck_state
                    .store(glue_code, Ordering::Relaxed);
            }

            // Feed Grobner normalizer with the constrained 16-variable controller
            // severity vector used for canonical consistency checks.
            {
                let risk_state = if risk_bound_ppm >= 500_000 {
                    3u8
                } else if risk_bound_ppm >= 200_000 {
                    2u8
                } else if risk_bound_ppm >= 50_000 {
                    1u8
                } else {
                    0u8
                };
                let state_vec = [
                    risk_state,                                                   // 0 risk
                    self.cached_bridge_state.load(Ordering::Relaxed).min(3),      // 1 bridge
                    self.cached_changepoint_state.load(Ordering::Relaxed).min(3), // 2 changepoint
                    self.cached_hji_state.load(Ordering::Relaxed).min(3),         // 3 hji
                    self.cached_anytime_state[usize::from(family as u8)] // 4 eprocess/padic
                        .load(Ordering::Relaxed)
                        .max(self.cached_padic_state.load(Ordering::Relaxed))
                        .min(3),
                    self.cached_cvar_state[usize::from(family as u8)] // 5 cvar
                        .load(Ordering::Relaxed)
                        .min(3),
                    self.cached_coupling_state.load(Ordering::Relaxed).min(3), // 6 coupling
                    self.cached_mfg_state.load(Ordering::Relaxed).min(3),      // 7 mfg
                    self.cached_equivariant_state.load(Ordering::Relaxed).min(3), // 8 equivariant
                    self.cached_microlocal_state.load(Ordering::Relaxed).min(3), // 9 microlocal
                    self.cached_ktheory_state.load(Ordering::Relaxed).min(3),  // 10 ktheory
                    self.cached_serre_state.load(Ordering::Relaxed).min(3),    // 11 serre
                    self.cached_tstructure_state.load(Ordering::Relaxed).min(3), // 12 tstructure
                    self.cached_clifford_state.load(Ordering::Relaxed).min(3), // 13 clifford
                    self.cached_topos_state.load(Ordering::Relaxed).min(3),    // 14 topos
                    self.cached_audit_state.load(Ordering::Relaxed).min(3),    // 15 audit
                ];
                let grobner_code = {
                    let mut grobner = self.grobner.lock();
                    grobner.check_state_vector(&state_vec);
                    match grobner.state() {
                        GrobnerState::Calibrating => 0u8,
                        GrobnerState::Consistent => 1u8,
                        GrobnerState::MinorInconsistency => 2u8,
                        GrobnerState::StructuralFault => 3u8,
                    }
                };
                self.cached_grobner_state
                    .store(grobner_code, Ordering::Relaxed);
            }

            // Build base 25-element severity vector from cached controller states.
            // This is consumed by Atiyah-Bott (localization), SOS (invariant guard),
            // and the robust fusion controller.
            let base_severity: [u8; BASE_SEVERITY_LEN] = [
                self.cached_spectral_phase.load(Ordering::Relaxed), // 0..2
                self.cached_signature_state.load(Ordering::Relaxed), // 0..2
                self.cached_topological_state.load(Ordering::Relaxed), // 0..2
                self.cached_anytime_state[usize::from(family as u8)].load(Ordering::Relaxed), // 0..3
                self.cached_cvar_state[usize::from(family as u8)].load(Ordering::Relaxed), // 0..3
                self.cached_bridge_state.load(Ordering::Relaxed),                          // 0..2
                self.cached_ld_state[usize::from(family as u8)].load(Ordering::Relaxed),   // 0..3
                self.cached_hji_state.load(Ordering::Relaxed),                             // 0..3
                self.cached_mfg_state.load(Ordering::Relaxed),                             // 0..3
                self.cached_padic_state.load(Ordering::Relaxed),                           // 0..3
                self.cached_symplectic_state.load(Ordering::Relaxed),                      // 0..3
                self.cached_sparse_state.load(Ordering::Relaxed),                          // 0..4
                self.cached_equivariant_state.load(Ordering::Relaxed),                     // 0..3
                self.cached_topos_state.load(Ordering::Relaxed),                           // 0..3
                self.cached_audit_state.load(Ordering::Relaxed),                           // 0..3
                self.cached_changepoint_state.load(Ordering::Relaxed),                     // 0..3
                self.cached_conformal_state.load(Ordering::Relaxed),                       // 0..3
                self.cached_loss_minimizer_state.load(Ordering::Relaxed),                  // 0..4
                self.cached_coupling_state.load(Ordering::Relaxed),                        // 0..4
                self.cached_microlocal_state.load(Ordering::Relaxed),                      // 0..3
                self.cached_serre_state.load(Ordering::Relaxed),                           // 0..3
                self.cached_clifford_state.load(Ordering::Relaxed),                        // 0..3
                self.cached_ktheory_state.load(Ordering::Relaxed),                         // 0..3
                self.cached_covering_state.load(Ordering::Relaxed),                        // 0..3
                self.cached_tstructure_state.load(Ordering::Relaxed),                      // 0..3
            ];

            // Feed Atiyah-Bott fixed-point localization meta-controller.
            // Tracks concentration of anomaly signal across the base controller set.
            {
                let ab_code = {
                    let mut ab = self.atiyah_bott.lock();
                    ab.observe_and_update(&base_severity);
                    match ab.state() {
                        LocalizationState::Calibrating => 0u8,
                        LocalizationState::Distributed => 1u8,
                        LocalizationState::Localized => 2u8,
                        LocalizationState::ConcentratedAnomaly => 3u8,
                    }
                };
                self.cached_atiyah_bott_state
                    .store(ab_code, Ordering::Relaxed);
            }

            // Feed SOS polynomial invariant meta-controller.
            // Checks cross-controller quadratic coherence invariants.
            {
                let sos_code = {
                    let mut sos = self.sos.lock();
                    sos.observe_and_update(&base_severity);
                    match sos.state() {
                        SosState::Calibrating => 0u8,
                        SosState::InvariantSatisfied => 1u8,
                        SosState::InvariantStressed => 2u8,
                        SosState::InvariantViolated => 3u8,
                    }
                };
                self.cached_sos_state.store(sos_code, Ordering::Relaxed);
            }

            // Feed SOS barrier certificate evaluator (cadence-gated).
            // Evaluates provenance + quarantine. Allocator guards were already
            // evaluated above the cascade; allocator geometry and thread
            // ownership cannot be inferred from generic severity.
            if !matches!(family, ApiFamily::Allocator) {
                {
                    let mut barrier = self.sos_barrier.lock();
                    // Provenance barrier: use cached risk and profile.
                    let risk_ppm = risk_bound_ppm;
                    let depth_ppm = if profile.requires_full() {
                        1_000_000u32
                    } else {
                        0u32
                    };
                    let depth = self.effective_quarantine_depth() as u32;
                    let pressure_score_milli =
                        self.cached_pressure_score_milli.load(Ordering::Relaxed);
                    let pressure_raw_score_milli =
                        self.cached_pressure_raw_score_milli.load(Ordering::Relaxed);
                    let arena_pressure_ppm = compose_memory_pressure_ppm(
                        depth,
                        pressure_score_milli,
                        pressure_raw_score_milli,
                    );
                    // Use raw pressure as a conservative proxy for projected demand.
                    let projected_pressure_ppm = u32::try_from(pressure_raw_score_milli)
                        .unwrap_or(u32::MAX)
                        .saturating_mul(10)
                        .min(1_000_000);
                    barrier.evaluate_provenance(
                        risk_ppm,
                        depth_ppm,
                        projected_pressure_ppm,
                        arena_pressure_ppm,
                    );
                    // Quarantine barrier: evaluate on cadence.
                    if barrier.is_quarantine_cadence() {
                        let contention = self.effective_contention_peak();
                        let lambda_latency = self.effective_lambda_latency();
                        barrier.evaluate_quarantine(depth, contention, risk_ppm, lambda_latency);
                    }
                    if matches!(family, ApiFamily::Threading) {
                        let sparse_state =
                            u32::from(self.cached_sparse_state.load(Ordering::Relaxed)).min(4);
                        let mfg_state =
                            u32::from(self.cached_mfg_state.load(Ordering::Relaxed)).min(3);
                        let live_contention = self.effective_contention_peak();
                        let thread_count = if self.use_global_quarantine {
                            crate::ebr::active_registered_threads()
                                .max(live_contention)
                                .max(1)
                        } else {
                            live_contention.max(1)
                        };
                        let concurrent_writers = 1u32
                            .saturating_add(u32::from(adverse))
                            .saturating_add(mfg_state / 2)
                            .max(live_contention);
                        let owner_conflict =
                            adverse && !profile.requires_full() && risk_ppm > 300_000;
                        let free_list_skew_ppm =
                            sparse_state.saturating_mul(200_000).min(1_000_000);
                        let allocation_epoch_lag_ppm = risk_ppm.min(1_000_000);
                        barrier.evaluate_thread_safety(
                            thread_count,
                            concurrent_writers,
                            owner_conflict,
                            free_list_skew_ppm,
                            allocation_epoch_lag_ppm,
                        );
                    }
                    // Fragmentation is supplied by completed arena operations
                    // through observe_allocator_fragmentation.
                    let barrier_code = match barrier.state() {
                        SosBarrierState::Calibrating => 0u8,
                        SosBarrierState::Safe => 1u8,
                        SosBarrierState::Warning => 2u8,
                        SosBarrierState::Violated => 3u8,
                    };
                    // Publish before unlocking: a later allocator fault must
                    // not be overwritten by this observer's older state.
                    self.cached_sos_barrier_state
                        .store(barrier_code, Ordering::Relaxed);
                }
            }

            // Feed spectral-sequence obstruction detector.
            // Tracks d² ≈ 0 (exactness) across tracked controller pairs.
            {
                let obs_code = {
                    let mut obs = self.obstruction.lock();
                    obs.observe_and_update(&base_severity);
                    match obs.state() {
                        ObstructionState::Calibrating => 0u8,
                        ObstructionState::Exact => 1u8,
                        ObstructionState::MinorObstruction => 2u8,
                        ObstructionState::CriticalObstruction => 3u8,
                    }
                };
                self.cached_obstruction_state
                    .store(obs_code, Ordering::Relaxed);
            }

            // Feed operator-norm spectral radius stability monitor.
            // Tracks ensemble dynamics amplification via online power iteration.
            {
                let on_code = {
                    let mut on = self.operator_norm.lock();
                    on.observe_and_update(&base_severity);
                    match on.state() {
                        StabilityState::Calibrating => 0u8,
                        StabilityState::Contractive => 1u8,
                        StabilityState::Marginal => 2u8,
                        StabilityState::Unstable => 3u8,
                    }
                };
                self.cached_operator_norm_state
                    .store(on_code, Ordering::Relaxed);
            }

            // Feed Malliavin sensitivity meta-controller.
            // Tracks sensitivity of aggregate safety decision to per-controller perturbations.
            {
                let malliavin_code = {
                    let mut m = self.malliavin.lock();
                    m.observe_and_update(&base_severity);
                    match m.state() {
                        SensitivityState::Calibrating => 0u8,
                        SensitivityState::Robust => 1u8,
                        SensitivityState::Sensitive => 2u8,
                        SensitivityState::Fragile => 3u8,
                    }
                };
                self.cached_malliavin_state
                    .store(malliavin_code, Ordering::Relaxed);
            }

            // Feed information geometry meta-controller.
            // Tracks Fisher-Rao geodesic distance from baseline state distribution.
            {
                let geo_code = {
                    let mut g = self.info_geometry.lock();
                    g.observe_and_update(&base_severity);
                    match g.state() {
                        GeometryState::Calibrating => 0u8,
                        GeometryState::Stationary => 1u8,
                        GeometryState::Drifting => 2u8,
                        GeometryState::StructuralBreak => 3u8,
                    }
                };
                self.cached_info_geometry_state
                    .store(geo_code, Ordering::Relaxed);
            }

            // Feed matrix concentration meta-controller.
            // Tracks Matrix Bernstein bound on ensemble covariance spectral deviation.
            {
                let conc_code = {
                    let mut c = self.matrix_concentration.lock();
                    c.observe_and_update(&base_severity);
                    match c.state() {
                        ConcentrationState::Calibrating => 0u8,
                        ConcentrationState::WithinBound => 1u8,
                        ConcentrationState::BoundaryApproach => 2u8,
                        ConcentrationState::BoundViolation => 3u8,
                    }
                };
                self.cached_matrix_concentration_state
                    .store(conc_code, Ordering::Relaxed);
            }

            // Feed nerve complex meta-controller.
            // Tracks correlation coherence via Čech nerve Betti numbers.
            {
                let nerve_code = {
                    let mut nc = self.nerve_complex.lock();
                    nc.observe_and_update(&base_severity);
                    match nc.state() {
                        NerveState::Calibrating => 0u8,
                        NerveState::Cohesive => 1u8,
                        NerveState::Weakening => 2u8,
                        NerveState::Fragmented => 3u8,
                    }
                };
                self.cached_nerve_state.store(nerve_code, Ordering::Relaxed);
            }

            // Feed Wasserstein drift meta-controller.
            // Tracks Earth Mover's distance on per-controller severity histograms.
            {
                let wass_code = {
                    let mut w = self.wasserstein.lock();
                    w.observe_and_update(&base_severity);
                    match w.state() {
                        DriftState::Calibrating => 0u8,
                        DriftState::Stable => 1u8,
                        DriftState::Transporting => 2u8,
                        DriftState::Displaced => 3u8,
                    }
                };
                self.cached_wasserstein_state
                    .store(wass_code, Ordering::Relaxed);
            }

            // Feed kernel MMD meta-controller.
            // Tracks Maximum Mean Discrepancy in RKHS for joint distributional shifts.
            {
                let mmd_code = {
                    let mut km = self.kernel_mmd.lock();
                    km.observe_and_update(&base_severity);
                    match km.state() {
                        MmdState::Calibrating => 0u8,
                        MmdState::Conforming => 1u8,
                        MmdState::Drifting => 2u8,
                        MmdState::Anomalous => 3u8,
                    }
                };
                self.cached_kernel_mmd_state
                    .store(mmd_code, Ordering::Relaxed);
            }

            // Feed PAC-Bayes generalization bound monitor.
            // Tracks ensemble trust via finite-sample PAC-Bayes bounds.
            {
                let pb_code = {
                    let mut pb = self.pac_bayes.lock();
                    pb.observe(&base_severity, adverse);
                    match pb.state() {
                        PacBayesState::Calibrating => 0u8,
                        PacBayesState::Tight => 1u8,
                        PacBayesState::Uncertain => 2u8,
                        PacBayesState::Unreliable => 3u8,
                    }
                };
                self.cached_pac_bayes_state
                    .store(pb_code, Ordering::Relaxed);
            }

            // Feed Stein discrepancy goodness-of-fit monitor.
            // Tracks KSD² deviation from calibrated reference model.
            {
                let stein_code = {
                    let mut sd = self.stein.lock();
                    sd.observe_and_update(&base_severity);
                    match sd.state() {
                        SteinState::Calibrating => 0u8,
                        SteinState::Consistent => 1u8,
                        SteinState::Deviant => 2u8,
                        SteinState::Rejected => 3u8,
                    }
                };
                self.cached_stein_state.store(stein_code, Ordering::Relaxed);
            }

            // Feed Lyapunov stability exponent monitor.
            // Tracks trajectory-level divergence for chaotic dynamics detection.
            {
                let lyap_code = {
                    let mut lm = self.lyapunov.lock();
                    lm.observe_and_update(&base_severity);
                    match lm.state() {
                        LyapunovState::Calibrating => 0u8,
                        LyapunovState::Stable => 1u8,
                        LyapunovState::Marginal => 2u8,
                        LyapunovState::Chaotic => 3u8,
                    }
                };
                self.cached_lyapunov_state
                    .store(lyap_code, Ordering::Relaxed);
            }

            // Feed Rademacher complexity monitor.
            // Tracks data-dependent ensemble capacity via random sign vectors.
            {
                let rad_code = {
                    let mut rm = self.rademacher.lock();
                    rm.observe_and_update(&base_severity);
                    match rm.state() {
                        RademacherState::Calibrating => 0u8,
                        RademacherState::Controlled => 1u8,
                        RademacherState::Elevated => 2u8,
                        RademacherState::Overfit => 3u8,
                    }
                };
                self.cached_rademacher_state
                    .store(rad_code, Ordering::Relaxed);
            }

            // Feed transfer entropy causal flow monitor.
            // Tracks directed causal information flow between controllers.
            {
                let te_code = {
                    let mut te = self.transfer_entropy.lock();
                    te.observe_and_update(&base_severity);
                    match te.state() {
                        TransferEntropyState::Calibrating => 0u8,
                        TransferEntropyState::Independent => 1u8,
                        TransferEntropyState::CausalCoupling => 2u8,
                        TransferEntropyState::CascadeRisk => 3u8,
                    }
                };
                self.cached_transfer_entropy_state
                    .store(te_code, Ordering::Relaxed);
            }

            // Feed Hodge decomposition coherence monitor.
            // Tracks cyclic inconsistencies in controller severity ordering.
            {
                let hodge_code = {
                    let mut hm = self.hodge.lock();
                    hm.observe_and_update(&base_severity);
                    match hm.state() {
                        HodgeState::Calibrating => 0u8,
                        HodgeState::Coherent => 1u8,
                        HodgeState::Inconsistent => 2u8,
                        HodgeState::Incoherent => 3u8,
                    }
                };
                self.cached_hodge_state.store(hodge_code, Ordering::Relaxed);
            }

            // Feed Doob decomposition martingale monitor.
            // Tracks systematic (non-random) drift in the severity process.
            {
                let doob_code = {
                    let mut dm = self.doob.lock();
                    dm.observe_and_update(&base_severity);
                    match dm.state() {
                        DoobState::Calibrating => 0u8,
                        DoobState::Stationary => 1u8,
                        DoobState::Drifting => 2u8,
                        DoobState::Runaway => 3u8,
                    }
                };
                self.cached_doob_state.store(doob_code, Ordering::Relaxed);
            }

            // Feed Fano mutual information bound monitor.
            // Tracks information-theoretic error lower bound on severity prediction.
            {
                let fano_code = {
                    let mut fm = self.fano.lock();
                    fm.observe_and_update(&base_severity);
                    match fm.state() {
                        FanoState::Calibrating => 0u8,
                        FanoState::Predictable => 1u8,
                        FanoState::Uncertain => 2u8,
                        FanoState::Opaque => 3u8,
                    }
                };
                self.cached_fano_state.store(fano_code, Ordering::Relaxed);
            }

            // Feed Dobrushin contraction coefficient monitor.
            // Tracks Markov chain mixing/ergodicity of the severity process.
            {
                let dob_code = {
                    let mut dc = self.dobrushin.lock();
                    dc.observe_and_update(&base_severity);
                    match dc.state() {
                        DobrushinState::Calibrating => 0u8,
                        DobrushinState::Ergodic => 1u8,
                        DobrushinState::SlowMixing => 2u8,
                        DobrushinState::NonMixing => 3u8,
                    }
                };
                self.cached_dobrushin_state
                    .store(dob_code, Ordering::Relaxed);
            }

            // Feed Azuma-Hoeffding concentration monitor.
            // Tracks whether severity noise exceeds bounded-difference bounds.
            {
                let azuma_code = {
                    let mut az = self.azuma.lock();
                    az.observe_and_update(&base_severity);
                    match az.state() {
                        AzumaState::Calibrating => 0u8,
                        AzumaState::Concentrated => 1u8,
                        AzumaState::Diffuse => 2u8,
                        AzumaState::Explosive => 3u8,
                    }
                };
                self.cached_azuma_state.store(azuma_code, Ordering::Relaxed);
            }

            // Feed renewal theory monitor.
            // Tracks inter-arrival times of severity recovery events.
            {
                let renewal_code = {
                    let mut rn = self.renewal.lock();
                    rn.observe_and_update(&base_severity);
                    match rn.state() {
                        RenewalState::Calibrating => 0u8,
                        RenewalState::Renewing => 1u8,
                        RenewalState::Aging => 2u8,
                        RenewalState::Stale => 3u8,
                    }
                };
                self.cached_renewal_state
                    .store(renewal_code, Ordering::Relaxed);
            }

            // Feed Lempel-Ziv complexity monitor.
            // Tracks algorithmic complexity of severity sequence.
            {
                let lz_code = {
                    let mut lz = self.lempel_ziv.lock();
                    lz.observe_and_update(&base_severity);
                    match lz.state() {
                        LempelZivState::Calibrating => 0u8,
                        LempelZivState::Structured => 1u8,
                        LempelZivState::Repetitive => 2u8,
                        LempelZivState::Entropic => 3u8,
                    }
                };
                self.cached_lz_state.store(lz_code, Ordering::Relaxed);
            }

            // Feed spectral gap mixing time monitor.
            // Tracks Markov chain spectral gap and mixing time bounds.
            {
                let sg_code = {
                    let mut sg = self.spectral_gap.lock();
                    sg.observe_and_update(&base_severity);
                    match sg.state() {
                        SpectralGapState::Calibrating => 0u8,
                        SpectralGapState::RapidMixing => 1u8,
                        SpectralGapState::SlowMixing => 2u8,
                        SpectralGapState::Metastable => 3u8,
                    }
                };
                self.cached_spectral_gap_state
                    .store(sg_code, Ordering::Relaxed);
            }

            // Feed submodular coverage monitor.
            // Tracks validation stage coverage ratio under budget constraints.
            {
                let sub_code = {
                    let mut sc = self.submodular.lock();
                    sc.observe_and_update(&base_severity);
                    match sc.state() {
                        SubmodularState::Calibrating => 0u8,
                        SubmodularState::Sufficient => 1u8,
                        SubmodularState::Marginal => 2u8,
                        SubmodularState::Insufficient => 3u8,
                    }
                };
                self.cached_submodular_state
                    .store(sub_code, Ordering::Relaxed);
            }

            // Feed bifurcation proximity detector.
            // Tracks critical slowing down via lag-1 autocorrelation.
            {
                let bif_code = {
                    let mut bd = self.bifurcation.lock();
                    bd.observe_and_update(&base_severity);
                    match bd.state() {
                        BifurcationState::Calibrating => 0u8,
                        BifurcationState::Stable => 1u8,
                        BifurcationState::Approaching => 2u8,
                        BifurcationState::Critical => 3u8,
                    }
                };
                self.cached_bifurcation_state
                    .store(bif_code, Ordering::Relaxed);
            }

            // Feed entropy rate complexity monitor.
            // Tracks Shannon entropy rate of the severity process.
            {
                let er_code = {
                    let mut er = self.entropy_rate.lock();
                    er.observe_and_update(&base_severity);
                    match er.state() {
                        EntropyRateState::Calibrating => 0u8,
                        EntropyRateState::LowComplexity => 1u8,
                        EntropyRateState::ModerateComplexity => 2u8,
                        EntropyRateState::HighComplexity => 3u8,
                    }
                };
                self.cached_entropy_rate_state
                    .store(er_code, Ordering::Relaxed);
            }

            // Feed Ito quadratic variation monitor.
            // Tracks realized volatility of the severity martingale component.
            {
                let ito_code = {
                    let mut ito = self.ito_qv.lock();
                    ito.observe_and_update(&base_severity);
                    match ito.state() {
                        ItoQvState::Calibrating => 0u8,
                        ItoQvState::Stable => 1u8,
                        ItoQvState::Frozen => 2u8,
                        ItoQvState::Volatile => 3u8,
                    }
                };
                self.cached_ito_qv_state.store(ito_code, Ordering::Relaxed);
            }

            // Feed Borel-Cantelli recurrence monitor.
            // Classifies whether severity exceedances are transient or recurrent.
            {
                let bc_code = {
                    let mut bc = self.borel_cantelli.lock();
                    bc.observe_and_update(&base_severity);
                    match bc.state() {
                        BorelCantelliState::Calibrating => 0u8,
                        BorelCantelliState::Transient => 1u8,
                        BorelCantelliState::Recurrent => 2u8,
                        BorelCantelliState::Absorbing => 3u8,
                    }
                };
                self.cached_borel_cantelli_state
                    .store(bc_code, Ordering::Relaxed);
            }

            // Feed Ornstein-Uhlenbeck mean reversion monitor.
            // Estimates mean-reversion speed θ of the severity process.
            {
                let ou_code = {
                    let mut ou = self.ornstein_uhlenbeck.lock();
                    ou.observe_and_update(&base_severity);
                    match ou.state() {
                        OuState::Calibrating => 0u8,
                        OuState::Stable => 1u8,
                        OuState::Diffusing => 2u8,
                        OuState::Explosive => 3u8,
                    }
                };
                self.cached_ou_state.store(ou_code, Ordering::Relaxed);
            }

            // Feed Hurst exponent R/S analysis monitor.
            // Detects long-range dependence in severity sequences.
            {
                let hurst_code = {
                    let mut h = self.hurst.lock();
                    h.observe_and_update(&base_severity);
                    match h.state() {
                        HurstState::Calibrating => 0u8,
                        HurstState::Independent => 1u8,
                        HurstState::Persistent => 2u8,
                        HurstState::AntiPersistent => 3u8,
                    }
                };
                self.cached_hurst_state.store(hurst_code, Ordering::Relaxed);
            }

            // Feed index of dispersion alarm clustering monitor.
            // Detects whether alarms are independent, clustered, or regular.
            {
                let disp_code = {
                    let mut d = self.dispersion.lock();
                    d.observe_and_update(&base_severity);
                    match d.state() {
                        DispersionState::Calibrating => 0u8,
                        DispersionState::Poisson => 1u8,
                        DispersionState::Clustered => 2u8,
                        DispersionState::Underdispersed => 3u8,
                    }
                };
                self.cached_dispersion_state
                    .store(disp_code, Ordering::Relaxed);
            }

            // Feed Birkhoff ergodic convergence monitor.
            // Tracks whether time-average of severity converges to ensemble average.
            {
                let birk_code = {
                    let mut b = self.birkhoff.lock();
                    b.observe_and_update(&base_severity);
                    match b.state() {
                        ErgodicState::Calibrating => 0u8,
                        ErgodicState::Ergodic => 1u8,
                        ErgodicState::SlowConvergence => 2u8,
                        ErgodicState::NonErgodic => 3u8,
                    }
                };
                self.cached_birkhoff_state
                    .store(birk_code, Ordering::Relaxed);
            }

            // Alpha-Investing FDR controller: sequential false-discovery control
            // over the monitor alarm ensemble.
            {
                let ai_code = {
                    let mut ai = self.alpha_investing.lock();
                    ai.observe_and_update(&base_severity);
                    match ai.state() {
                        AlphaInvestingState::Calibrating => 0u8,
                        AlphaInvestingState::Normal => 1u8,
                        AlphaInvestingState::Generous => 2u8,
                        AlphaInvestingState::Depleted => 3u8,
                    }
                };
                self.cached_alpha_investing_state
                    .store(ai_code, Ordering::Relaxed);
            }

            // Blackwell approachability: multi-objective (latency, risk, coverage)
            // convergence to a mode-dependent safe set. O(1/√t) guarantee.
            {
                let approachability_code = {
                    let mut appr = self.approachability.lock();
                    let latency_milli =
                        (estimated_cost_ns * 1000 / FULL_PATH_BUDGET_NS.max(1)).min(1000);
                    let risk_milli = (risk_bound_ppm as u64 * 1000 / 1_000_000).min(1000);
                    let coverage_milli = if profile.requires_full() {
                        700u64
                    } else {
                        200u64
                    };
                    appr.observe(latency_milli, risk_milli, coverage_milli);
                    match appr.state() {
                        ApproachabilityState::Calibrating => 0u8,
                        ApproachabilityState::Approaching => 1u8,
                        ApproachabilityState::Drifting => 2u8,
                        ApproachabilityState::Violated => 3u8,
                    }
                };
                self.cached_approachability_state
                    .store(approachability_code, Ordering::Relaxed);
            }

            // Localization fixed-point policy chooser (Atiyah-Bott style).
            // Feeds domain-specific signals: risk, concentration, stability,
            // coverage, and budget pressure from cached controller states.
            {
                let loc_risk_ppm = self.cached_risk_bonus_ppm.load(Ordering::Relaxed) as u32;
                let concentration_state = self.cached_atiyah_bott_state.load(Ordering::Relaxed);
                let stability_state = self
                    .cached_operator_norm_state
                    .load(Ordering::Relaxed)
                    .max(self.cached_lyapunov_state.load(Ordering::Relaxed));
                let coverage_state = self
                    .cached_covering_state
                    .load(Ordering::Relaxed)
                    .max(self.cached_submodular_state.load(Ordering::Relaxed));
                let budget_pressure = {
                    let fast_wcl = TROPICAL_METRICS.fast_wcl_ns.load(Ordering::Relaxed);
                    let full_wcl = TROPICAL_METRICS.full_wcl_ns.load(Ordering::Relaxed);
                    if fast_wcl > FAST_PATH_BUDGET_NS && full_wcl > FULL_PATH_BUDGET_NS {
                        3u8
                    } else if full_wcl > FULL_PATH_BUDGET_NS {
                        2u8
                    } else if fast_wcl > FAST_PATH_BUDGET_NS {
                        1u8
                    } else {
                        0u8
                    }
                };
                let loc_code = {
                    let mut loc = self.localization.lock();
                    loc.observe(
                        loc_risk_ppm,
                        concentration_state,
                        stability_state,
                        coverage_state,
                        budget_pressure,
                    );
                    let arm = loc.selected_arm();
                    self.cached_localization_arm.store(arm, Ordering::Relaxed);
                    match loc.state() {
                        ChooserState::Calibrating => 0u8,
                        ChooserState::Nominal => 1u8,
                        ChooserState::Elevated => 2u8,
                        ChooserState::Intervening => 3u8,
                    }
                };
                self.cached_localization_state
                    .store(loc_code, Ordering::Relaxed);
            }

            // Feed robust fusion controller from extended severity vector.
            // Includes the 25 base controller signals plus META_SEVERITY_LEN meta-controller states.
            {
                let mut severity = [0u8; fusion::SIGNALS];
                severity[..BASE_SEVERITY_LEN].copy_from_slice(&base_severity);
                severity[25] = self.cached_atiyah_bott_state.load(Ordering::Relaxed); // 0..3
                severity[26] = self.cached_pomdp_state.load(Ordering::Relaxed); // 0..3
                severity[27] = self.cached_sos_state.load(Ordering::Relaxed); // 0..3
                severity[28] = self.cached_admm_state.load(Ordering::Relaxed); // 0..3
                severity[29] = self.cached_obstruction_state.load(Ordering::Relaxed); // 0..3
                severity[30] = self.cached_operator_norm_state.load(Ordering::Relaxed); // 0..3
                severity[31] = self.cached_malliavin_state.load(Ordering::Relaxed); // 0..3
                severity[32] = self.cached_info_geometry_state.load(Ordering::Relaxed); // 0..3
                severity[33] = self
                    .cached_matrix_concentration_state
                    .load(Ordering::Relaxed); // 0..3
                severity[34] = self.cached_nerve_state.load(Ordering::Relaxed); // 0..3
                severity[35] = self.cached_wasserstein_state.load(Ordering::Relaxed); // 0..3
                severity[36] = self.cached_kernel_mmd_state.load(Ordering::Relaxed); // 0..3
                severity[37] = self.cached_pac_bayes_state.load(Ordering::Relaxed); // 0..3
                severity[38] = self.cached_stein_state.load(Ordering::Relaxed); // 0..3
                severity[39] = self.cached_lyapunov_state.load(Ordering::Relaxed); // 0..3
                severity[40] = self.cached_rademacher_state.load(Ordering::Relaxed); // 0..3
                severity[41] = self.cached_transfer_entropy_state.load(Ordering::Relaxed); // 0..3
                severity[42] = self.cached_hodge_state.load(Ordering::Relaxed); // 0..3
                severity[43] = self.cached_doob_state.load(Ordering::Relaxed); // 0..3
                severity[44] = self.cached_fano_state.load(Ordering::Relaxed); // 0..3
                severity[45] = self.cached_dobrushin_state.load(Ordering::Relaxed); // 0..3
                severity[46] = self.cached_azuma_state.load(Ordering::Relaxed); // 0..3
                severity[47] = self.cached_renewal_state.load(Ordering::Relaxed); // 0..3
                severity[48] = self.cached_lz_state.load(Ordering::Relaxed); // 0..3
                severity[49] = self.cached_spectral_gap_state.load(Ordering::Relaxed); // 0..3
                severity[50] = self.cached_submodular_state.load(Ordering::Relaxed); // 0..3
                severity[51] = self.cached_bifurcation_state.load(Ordering::Relaxed); // 0..3
                severity[52] = self.cached_entropy_rate_state.load(Ordering::Relaxed); // 0..3
                severity[53] = self.cached_ito_qv_state.load(Ordering::Relaxed); // 0..3
                severity[54] = self.cached_borel_cantelli_state.load(Ordering::Relaxed); // 0..3
                severity[55] = self.cached_ou_state.load(Ordering::Relaxed); // 0..3
                severity[56] = self.cached_hurst_state.load(Ordering::Relaxed); // 0..3
                severity[57] = self.cached_dispersion_state.load(Ordering::Relaxed); // 0..3
                severity[58] = self.cached_birkhoff_state.load(Ordering::Relaxed); // 0..3
                severity[59] = self.cached_alpha_investing_state.load(Ordering::Relaxed); // 0..3
                severity[60] = self.cached_sos_barrier_state.load(Ordering::Relaxed); // 0..3
                severity[61] = self.cached_localization_state.load(Ordering::Relaxed); // 0..3
                severity[62] = self.cached_approachability_state.load(Ordering::Relaxed); // 0..3
                severity[63] = self.cached_redundancy_state.load(Ordering::Relaxed); // 0..3
                let summary = {
                    let mut fusion = self.fusion.lock();
                    fusion.observe(severity, adverse, mode)
                };
                self.cached_fusion_bonus_ppm
                    .store(u64::from(summary.bonus_ppm), Ordering::Relaxed);
                self.cached_fusion_entropy_milli
                    .store(u64::from(summary.entropy_milli), Ordering::Relaxed);
                self.cached_fusion_drift_ppm
                    .store(u64::from(summary.drift_ppm), Ordering::Relaxed);
                self.cached_fusion_dominant_signal
                    .store(summary.dominant_signal, Ordering::Relaxed);
            }
        }

        // Record executed probes into the design kernel for online information updates.
        {
            let mut design = self.design.lock();
            if let Some(flag) = spectral_anomaly {
                design.record_probe(Probe::Spectral, flag);
            }
            if let Some(flag) = rough_anomaly {
                design.record_probe(Probe::RoughPath, flag);
            }
            if let Some(flag) = persistence_anomaly {
                design.record_probe(Probe::Persistence, flag);
            }
            if let Some(flag) = anytime_anomaly {
                design.record_probe(Probe::Anytime, flag);
            }
            if let Some(flag) = cvar_anomaly {
                design.record_probe(Probe::Cvar, flag);
            }
            if let Some(flag) = bridge_anomaly {
                design.record_probe(Probe::Bridge, flag);
            }
            if let Some(flag) = ld_anomaly {
                design.record_probe(Probe::LargeDeviations, flag);
            }
            if let Some(flag) = hji_anomaly {
                design.record_probe(Probe::Hji, flag);
            }
            if let Some(flag) = mfg_anomaly {
                design.record_probe(Probe::MeanField, flag);
            }
            if let Some(flag) = padic_anomaly {
                design.record_probe(Probe::Padic, flag);
            }
            if let Some(flag) = symplectic_anomaly {
                design.record_probe(Probe::Symplectic, flag);
            }
            if let Some(flag) = topos_anomaly {
                design.record_probe(Probe::HigherTopos, flag);
            }
            if let Some(flag) = audit_anomaly {
                design.record_probe(Probe::CommitmentAudit, flag);
            }
            if let Some(flag) = changepoint_anomaly {
                design.record_probe(Probe::Changepoint, flag);
            }
            if let Some(flag) = conformal_anomaly {
                design.record_probe(Probe::Conformal, flag);
            }
            if let Some(flag) = loss_minimizer_anomaly {
                design.record_probe(Probe::LossMinimizer, flag);
            }
            if let Some(flag) = coupling_anomaly {
                design.record_probe(Probe::Coupling, flag);
            }
        }

        // For non-pointer families we only have coarse stage-exit information.
        // PointerValidation feeds exact stage exits via `note_check_order_outcome`.
        if !matches!(family, ApiFamily::PointerValidation) {
            let ctx = CheckContext {
                family: family as u8,
                aligned: estimated_cost_ns <= 16 && !adverse,
                recent_page: !adverse,
            };
            let exit_stage = if adverse {
                Some(3)
            } else if matches!(profile, ValidationProfile::Fast) {
                Some(1)
            } else {
                None
            };
            let mut oracle = self.sampled_oracle.lock();
            let ordering_used = *oracle.get_ordering(&ctx);
            oracle.report_outcome(&ctx, &ordering_used, exit_stage);
            let refreshed = *oracle.get_ordering(&ctx);
            let family_idx = (family as usize).min(7);
            let aligned_idx = if ctx.aligned { 1 } else { 0 };
            let ctx_idx = (family_idx * 2 + aligned_idx) % 16;
            self.cached_check_orderings[ctx_idx].store(
                crate::check_oracle::pack_ordering(&refreshed),
                Ordering::Relaxed,
            );
        }
    }

    #[cold]
    #[inline(never)]
    fn refresh_core_pressure_sensor(
        &self,
        ctx: RuntimeContext,
        risk_upper_bound_ppm: u32,
        fast_wcl: u64,
        full_wcl: u64,
    ) {
        let _floating_environment = floating_environment::Guard::enter();
        let pressure_signals = pressure_signals_from_runtime(
            ctx,
            risk_upper_bound_ppm,
            fast_wcl,
            full_wcl,
            self.cohomology.fault_count(),
        );
        let pressure_snapshot = {
            let mut sensor = self.pressure_sensor.lock();
            let _ = sensor.observe(&pressure_signals);
            sensor.snapshot()
        };
        self.cached_pressure_regime.store(
            pressure_regime_code(pressure_snapshot.regime),
            Ordering::Relaxed,
        );
        self.cached_pressure_score_milli.store(
            score_to_milli(pressure_snapshot.pressure_score),
            Ordering::Relaxed,
        );
        self.cached_pressure_raw_score_milli.store(
            score_to_milli(pressure_snapshot.raw_score),
            Ordering::Relaxed,
        );
        self.cached_pressure_epoch
            .store(pressure_snapshot.epoch, Ordering::Relaxed);
        self.cached_pressure_transitions
            .store(pressure_snapshot.transition_count, Ordering::Relaxed);
        if pressure_snapshot.regime != SystemRegime::Nominal {
            self.invalidate_all_core_decisions();
        }
    }

    #[cold]
    #[inline(never)]
    fn record_core_cadence_evidence(
        &self,
        mode: SafetyLevel,
        ctx: RuntimeContext,
        decision: RuntimeDecision,
    ) -> u64 {
        let loss_evidence = evidence::LossEvidenceV1 {
            posterior_adverse_ppm: self
                .cached_loss_posterior_ppm
                .load(Ordering::Relaxed)
                .min(1_000_000) as u32,
            selected_action: self.cached_loss_selected_action.load(Ordering::Relaxed),
            competing_action: self.cached_loss_competing_action.load(Ordering::Relaxed),
            selected_expected_loss_milli: self
                .cached_loss_selected_cost_milli
                .load(Ordering::Relaxed)
                .min(u64::from(u32::MAX)) as u32,
            competing_expected_loss_milli: self
                .cached_loss_competing_cost_milli
                .load(Ordering::Relaxed)
                .min(u64::from(u32::MAX)) as u32,
        };
        let seqno = self.evidence_log.record_decision(
            mode,
            ctx,
            decision,
            0,
            false,
            Some(loss_evidence),
            0,
            None,
        );
        self.cached_evidence_seqno.store(seqno, Ordering::Relaxed);
        self.cached_evidence_loss.fetch_max(
            self.evidence_log.publication_loss_count(),
            Ordering::Relaxed,
        );
        seqno
    }

    fn observe_allocator_sos(&self, profile: ValidationProfile, risk_bound_ppm: u32) {
        let depth_u32 = self.effective_quarantine_depth().min(u32::MAX as usize) as u32;
        let peak_contention = self.effective_contention_peak();
        {
            let mut barrier = self.sos_barrier.lock();
            let depth_ppm = if profile.requires_full() {
                1_000_000u32
            } else {
                0u32
            };
            let pressure_score_milli = self.cached_pressure_score_milli.load(Ordering::Relaxed);
            let pressure_raw_score_milli =
                self.cached_pressure_raw_score_milli.load(Ordering::Relaxed);
            let arena_pressure_ppm = compose_memory_pressure_ppm(
                depth_u32,
                pressure_score_milli,
                pressure_raw_score_milli,
            );
            let projected_pressure_ppm = u32::try_from(pressure_raw_score_milli)
                .unwrap_or(u32::MAX)
                .saturating_mul(10)
                .min(1_000_000);
            barrier.evaluate_provenance(
                risk_bound_ppm,
                depth_ppm,
                projected_pressure_ppm,
                arena_pressure_ppm,
            );
            if barrier.is_quarantine_cadence() {
                let lambda_latency = self.effective_lambda_latency();
                barrier.evaluate_quarantine(
                    depth_u32,
                    peak_contention,
                    risk_bound_ppm,
                    lambda_latency,
                );
            }
            let barrier_code = match barrier.state() {
                SosBarrierState::Calibrating => 0u8,
                SosBarrierState::Safe => 1u8,
                SosBarrierState::Warning => 2u8,
                SosBarrierState::Violated => 3u8,
            };
            // Publish under the controller lock so a newer sampled allocator
            // fault cannot be overwritten by this observer's older state.
            self.cached_sos_barrier_state
                .store(barrier_code, Ordering::Relaxed);
        }
    }

    /// Detailed SOS barrier controller summary snapshot.
    #[must_use]
    pub fn sos_barrier_summary(&self) -> sos_barrier::SosBarrierSummary {
        self.sos_barrier.lock().summary()
    }

    /// Feed an actual completed arena free into the quarantine controller.
    ///
    /// This bypasses generic ABI observation sampling and certificate shortcuts.
    /// Every successful retirement and every detected double free contributes
    /// once to the rate denominator; only double frees contribute to its hit
    /// numerator. Allocation failures and integrity corruption are not UAF hits.
    /// The fixed-window percentile and depth update run once per 256 attempts.
    pub fn observe_allocator_free(
        &self,
        mode: SafetyLevel,
        result: crate::arena::FreeResult,
        estimated_cost_ns: u64,
    ) {
        if !RUNTIME_MATH_PRODUCTION_ENABLED
            || !matches!(mode, SafetyLevel::Hardened)
            || !self.validation_feedback_enabled()
        {
            return;
        }
        let was_quarantine_hit = match result {
            crate::arena::FreeResult::Freed
            | crate::arena::FreeResult::FreedWithCanaryCorruption
            | crate::arena::FreeResult::FreedWithFingerprintCorruption => false,
            crate::arena::FreeResult::DoubleFree => true,
            crate::arena::FreeResult::ForeignPointer | crate::arena::FreeResult::InvalidPointer => {
                return;
            }
        };
        const HEALTHY_FREE_BATCH_THRESHOLD: u64 = 64;
        const DEFAULT_HEALTHY_FREE_COST_NS: u64 = 20;

        if !was_quarantine_hit && estimated_cost_ns == DEFAULT_HEALTHY_FREE_COST_NS {
            let pending = self.pending_healthy_frees.fetch_add(1, Ordering::Relaxed) + 1;
            if pending < HEALTHY_FREE_BATCH_THRESHOLD {
                return;
            }
            let batch = self.pending_healthy_frees.swap(0, Ordering::AcqRel);
            if batch == 0 {
                return;
            }
            let peak_contention = self.effective_contention_peak();
            let transition = {
                let mut quarantine = self.quarantine.lock();
                let previous_depth = quarantine.depth();
                if quarantine.record_healthy_batch(batch, DEFAULT_HEALTHY_FREE_COST_NS) {
                    let _floating_environment = floating_environment::Guard::enter();
                    self.publish_quarantine_depth(&quarantine);
                    (quarantine.depth() != previous_depth).then(|| {
                        (
                            previous_depth,
                            quarantine.depth(),
                            quarantine.estimated_escape_rate_ppm(),
                            quarantine.epochs(),
                            quarantine.total_hits(),
                        )
                    })
                } else {
                    None
                }
            };
            if let Some((previous_depth, depth, escape_rate_ppm, epochs, hits)) = transition {
                let _floating_environment = floating_environment::Guard::enter();
                emit_quarantine_depth_transition_log(
                    mode,
                    (previous_depth, depth),
                    peak_contention,
                    self.risk.upper_bound_ppm(ApiFamily::Allocator),
                    escape_rate_ppm,
                    epochs,
                    hits,
                );
            }
            return;
        }

        // Flush any queued healthy frees before recording a quarantine hit or
        // custom-latency observation so counts and epoch boundaries stay exact.
        let pending = self.pending_healthy_frees.swap(0, Ordering::AcqRel);
        let peak_contention = self.effective_contention_peak();
        let transition = {
            let mut quarantine = self.quarantine.lock();
            let previous_depth = quarantine.depth();
            let mut crossed = false;
            if pending > 0 {
                crossed |= quarantine.record_healthy_batch(pending, DEFAULT_HEALTHY_FREE_COST_NS);
            }
            crossed |= quarantine.record_free(estimated_cost_ns, was_quarantine_hit);
            if crossed {
                let _floating_environment = floating_environment::Guard::enter();
                self.publish_quarantine_depth(&quarantine);
                (quarantine.depth() != previous_depth).then(|| {
                    (
                        previous_depth,
                        quarantine.depth(),
                        quarantine.estimated_escape_rate_ppm(),
                        quarantine.epochs(),
                        quarantine.total_hits(),
                    )
                })
            } else {
                None
            }
        };
        if let Some((previous_depth, depth, escape_rate_ppm, epochs, hits)) = transition {
            let _floating_environment = floating_environment::Guard::enter();
            emit_quarantine_depth_transition_log(
                mode,
                (previous_depth, depth),
                peak_contention,
                self.risk.upper_bound_ppm(ApiFamily::Allocator),
                escape_rate_ppm,
                epochs,
                hits,
            );
        }
    }

    /// Exact retirement feedback counts and the resulting local controller state.
    #[must_use]
    pub fn quarantine_snapshot(&self) -> QuarantineSnapshot {
        let pending = self.pending_healthy_frees.swap(0, Ordering::AcqRel);
        let mut quarantine = self.quarantine.lock();
        if pending > 0 && quarantine.record_healthy_batch(pending, 20) {
            self.publish_quarantine_depth(&quarantine);
        }
        quarantine.snapshot()
    }

    /// Apply a measured hardened-arena sample after releasing allocator locks.
    /// Busy or reentrant observers never wait for the SOS controller; the
    /// producer retains pending work and retries on a later completed operation.
    /// Integer arithmetic only: no allocation, TLS, errno or fenv side effects.
    /// Samples must belong to one arena's cumulative history; the production
    /// pipeline owns a matching arena/kernel pair. Mixing arenas is unsupported.
    pub fn observe_allocator_fragmentation(
        &self,
        sample: allocator_telemetry::ArenaFragmentationSnapshot,
    ) -> bool {
        if !RUNTIME_MATH_PRODUCTION_ENABLED || !self.validation_feedback_enabled() {
            return true;
        }
        let Some(mut barrier) = self.sos_barrier.try_lock() else {
            return false;
        };
        barrier.evaluate_arena_fragmentation(sample);
        self.cached_sos_barrier_state
            .store(barrier.state() as u8, Ordering::Relaxed);
        true
    }

    /// Record overlap information for cross-shard consistency checks.
    ///
    /// Returns true when overlap is consistent, false when a cocycle fault is detected.
    pub fn note_overlap(&self, left_shard: usize, right_shard: usize, witness_hash: u64) -> bool {
        let ok = self
            .cohomology
            .note_overlap(left_shard, right_shard, witness_hash);
        if !ok {
            self.invalidate_all_core_decisions();
        }
        ok
    }

    /// Apply bounded observations from actual segment class selections.
    ///
    /// An allocator must never wait on a controller already held by interrupted
    /// or reentrant code. A busy controller leaves both mailboxes untouched for
    /// the next sample or kernel lookup. The existing mutex is fork-aware.
    /// This path uses integer arithmetic only and does not allocate or touch TLS.
    pub fn observe_pending_allocator_size_classes(
        &self,
        telemetry: &allocator_telemetry::SegmentSizeClassTelemetry,
    ) -> u32 {
        if !RUNTIME_MATH_PRODUCTION_ENABLED
            || !self.validation_feedback_enabled()
            || !telemetry.has_pending()
        {
            return 0;
        }
        let Some(mut barrier) = self.sos_barrier.try_lock() else {
            return 0;
        };
        let mut consumed = 0;
        // Healthy first, urgent last, under one controller lock: a coalesced
        // healthy sample cannot erase an unconsumed mapping failure.
        for mapping in telemetry.take_pending().into_iter().flatten() {
            barrier.evaluate_size_class(
                usize::from(mapping.requested_size),
                mapping.mapped_class_size as usize,
                mapping.class_membership_valid,
            );
            telemetry.note_consumed(mapping);
            consumed += 1;
        }
        if consumed != 0 {
            let barrier_code = match barrier.state() {
                SosBarrierState::Calibrating => 0,
                SosBarrierState::Safe => 1,
                SosBarrierState::Warning => 2,
                SosBarrierState::Violated => 3,
            };
            self.cached_sos_barrier_state
                .store(barrier_code, Ordering::Relaxed);
        }
        consumed
    }

    /// Report a size-class mapping event to the SOS barrier certificate controller.
    pub fn observe_size_class_mapping(
        &self,
        requested_size: usize,
        mapped_class_size: usize,
        class_membership_valid: bool,
    ) {
        if !RUNTIME_MATH_PRODUCTION_ENABLED {
            return;
        }
        let _floating_environment = floating_environment::Guard::enter();
        let mut barrier = self.sos_barrier.lock();
        barrier.evaluate_size_class(requested_size, mapped_class_size, class_membership_valid);
        let barrier_code = match barrier.state() {
            SosBarrierState::Calibrating => 0u8,
            SosBarrierState::Safe => 1u8,
            SosBarrierState::Warning => 2u8,
            SosBarrierState::Violated => 3u8,
        };
        self.cached_sos_barrier_state
            .store(barrier_code, Ordering::Relaxed);
    }

    /// Publish the current section hash for a cohomology shard.
    ///
    /// Callers use this to keep overlap witnesses grounded in latest stage
    /// observations before invoking `note_overlap`.
    pub fn set_overlap_section_hash(&self, shard: usize, hash: u64) {
        self.cohomology.set_section_hash(shard, hash);
    }

    /// Lock-free reference to the bounded operational e-process telemetry monitor.
    #[must_use]
    pub fn anytime_monitor(&self) -> &AnytimeEProcessMonitor {
        &self.anytime
    }

    /// Lock-free reference to the formally verified exact integer-capital first-crossing bank.
    #[must_use]
    pub fn exact_first_crossing_bank(&self) -> &ExactFirstCrossingFamilyBank {
        &self.exact_first_crossing
    }

    /// Current cached probe bitmask selected by `OptimalDesignController`.
    #[must_use]
    pub fn cached_probe_mask(&self) -> u32 {
        self.cached_probe_mask.load(Ordering::Relaxed) as u32
    }

    /// Uniform cascade subsampling stride (`1`-in-`CASCADE_STRIDE`) for optional observers.
    #[must_use]
    pub const fn cascade_stride() -> u32 {
        CASCADE_STRIDE
    }

    /// Read-only snapshot of the alpha-investing controller summary.
    #[must_use]
    pub fn alpha_investing_summary(
        &self,
    ) -> crate::runtime_math::alpha_investing::AlphaInvestingSummary {
        self.alpha_investing.lock().summary()
    }

    /// Point-in-time pressure sensor snapshot used by overload controllers.
    #[must_use]
    pub fn pressure_snapshot(&self) -> crate::pressure_sensor::PressureSnapshot {
        self.pressure_sensor.lock().snapshot()
    }

    /// Point-in-time kernel snapshot.
    #[must_use]
    pub fn snapshot(&self, mode: SafetyLevel) -> RuntimeKernelSnapshot {
        let _floating_environment = floating_environment::Guard::enter();
        let limits = self.controller.limits(mode);
        let tropical_full_wcl_ns = self.tropical.lock().worst_case_bound(PipelinePath::Full);
        let spectral_sig = self.spectral.lock().signature();
        let rp_summary = self.rough_path.lock().summary();
        let pd = self.persistence.lock();
        let pd_summary = pd.last_summary();
        let pd_anomaly_count = pd.anomaly_count();
        drop(pd);
        let anytime_max_e_value = self.anytime.max_e_value();
        let anytime_alarmed_families = self.anytime.alarmed_family_count();
        let cvar = self.cvar.lock();
        let cvar_max_robust_ns = cvar.max_family_robust_cvar_ns();
        let cvar_alarmed_families = cvar.alarmed_family_count(mode);
        drop(cvar);
        let bridge_summary = self.bridge.lock().summary();
        let ld = self.large_dev.lock();
        let ld_elevated_families = ld.elevated_family_count();
        let ld_max_anomaly_count = ld.max_anomaly_count();
        drop(ld);
        let hji_summary = self.hji.lock().summary();
        let mfg_summary = self.mfg.lock().summary();
        let padic_summary = self.padic.lock().summary();
        let symplectic_summary = self.symplectic.lock().summary();
        let topos_summary = self.topos.lock().summary();
        let audit_summary = self.audit.lock().summary();
        let changepoint_summary = self.changepoint.lock().summary();
        let conformal_summary = self.conformal.lock().summary();
        let design_summary = self.design.lock().summary();
        let sparse_summary = self.sparse.lock().summary();
        let equivariant_summary = self.equivariant.lock().summary();
        let ktheory_summary = self.ktheory.lock().summary();
        let covering_summary = self.covering.lock().summary();
        let tstructure_summary = self.tstructure.lock().summary();
        let atiyah_bott_summary = self.atiyah_bott.lock().summary();
        let pomdp_summary = self.pomdp.lock().summary();
        let sos_summary = self.sos.lock().summary();
        let sos_barrier_summary = self.sos_barrier.lock().summary();
        let admm_summary = self.admm.lock().summary();
        let obstruction_summary = self.obstruction.lock().summary();
        let operator_norm_summary = self.operator_norm.lock().summary();
        let provenance_snapshot = self.provenance.lock().snapshot();
        let grobner_snapshot = self.grobner.lock().snapshot();
        let grothendieck_snapshot = self.grothendieck.lock().snapshot();
        let malliavin_summary = self.malliavin.lock().summary();
        let info_geo_summary = self.info_geometry.lock().summary();
        let matrix_conc_summary = self.matrix_concentration.lock().summary();
        let nerve_summary = self.nerve_complex.lock().summary();
        let wasserstein_summary = self.wasserstein.lock().summary();
        let mmd_summary = self.kernel_mmd.lock().summary();
        let pac_bayes_summary = self.pac_bayes.lock().summary();
        let stein_summary = self.stein.lock().summary();
        let lyapunov_summary = self.lyapunov.lock().summary();
        let rademacher_summary = self.rademacher.lock().summary();
        let transfer_entropy_summary = self.transfer_entropy.lock().summary();
        let hodge_summary = self.hodge.lock().summary();
        let doob_summary = self.doob.lock().summary();
        let fano_summary = self.fano.lock().summary();
        let dobrushin_summary = self.dobrushin.lock().summary();
        let azuma_summary = self.azuma.lock().summary();
        let renewal_summary = self.renewal.lock().summary();
        let lz_summary = self.lempel_ziv.lock().summary();
        let spectral_gap_summary = self.spectral_gap.lock().summary();
        let submodular_summary = self.submodular.lock().summary();
        let bifurcation_summary = self.bifurcation.lock().summary();
        let entropy_rate_summary = self.entropy_rate.lock().summary();
        let ito_qv_summary = self.ito_qv.lock().summary();
        let borel_cantelli_summary = self.borel_cantelli.lock().summary();
        let ou_summary = self.ornstein_uhlenbeck.lock().summary();
        let hurst_summary = self.hurst.lock().summary();
        let dispersion_summary = self.dispersion.lock().summary();
        let birkhoff_summary = self.birkhoff.lock().summary();
        let alpha_investing_summary = self.alpha_investing.lock().summary();
        let approachability_summary = self.approachability.lock().summary();
        let localization_summary = self.localization.lock().summary();
        let coupling_summary = self.coupling.lock().summary();
        let loss_summary = self.loss_minimizer.lock().summary();
        let microlocal_summary = self.microlocal.lock().summary();
        let serre_summary = self.serre.lock().summary();
        let clifford_summary = self.clifford.lock().summary();
        let redundancy_summary = self.redundancy_tuner.lock().summary();
        RuntimeKernelSnapshot {
            schema_version: RUNTIME_KERNEL_SNAPSHOT_SCHEMA_VERSION,
            decisions: self.aggregate_total_decisions(),
            consistency_faults: self.cohomology.fault_count(),
            full_validation_trigger_ppm: limits.full_validation_trigger_ppm,
            repair_trigger_ppm: limits.repair_trigger_ppm,
            sampled_risk_bonus_ppm: self.cached_risk_bonus_ppm.load(Ordering::Relaxed) as u32,
            pareto_cumulative_regret_milli: self.pareto.cumulative_regret_milli(),
            pareto_cap_enforcements: self.pareto.cap_enforcement_count(),
            pareto_exhausted_families: self.pareto.exhausted_family_count(mode),
            quarantine_depth: self.effective_quarantine_depth(),
            pressure_regime_code: self.cached_pressure_regime.load(Ordering::Relaxed),
            pressure_score_milli: self.cached_pressure_score_milli.load(Ordering::Relaxed) as u32,
            pressure_raw_score_milli: self.cached_pressure_raw_score_milli.load(Ordering::Relaxed)
                as u32,
            pressure_epoch: self.cached_pressure_epoch.load(Ordering::Relaxed),
            pressure_transition_count: self.cached_pressure_transitions.load(Ordering::Relaxed),
            overload_policy_count: self.cached_overload_policy_count.load(Ordering::Relaxed),
            overload_policy_tag: self.cached_overload_policy_tag.load(Ordering::Relaxed),
            tropical_full_wcl_ns,
            spectral_edge_ratio: spectral_sig.edge_ratio,
            spectral_phase_transition: spectral_sig.phase != PhaseState::Stationary,
            signature_anomaly_score: rp_summary.anomaly_score,
            signature_anomaly_count: rp_summary.anomaly_count,
            persistence_entropy: pd_summary.persistence_entropy,
            topo_anomaly_count: pd_anomaly_count,
            anytime_max_e_value,
            anytime_alarmed_families,
            cvar_max_robust_ns,
            cvar_alarmed_families,
            bridge_transport_distance: bridge_summary.transport_distance,
            bridge_transitioning: bridge_summary.state == BridgeState::Transitioning,
            ld_elevated_families,
            ld_max_anomaly_count,
            hji_safety_value: hji_summary.value,
            hji_breached: hji_summary.state == ReachState::Breached,
            mfg_mean_contention: mfg_summary.mean_contention,
            mfg_congestion_count: mfg_summary.congestion_count,
            padic_ultrametric_distance: padic_summary.ultrametric_distance,
            padic_drift_count: padic_summary.drift_count,
            symplectic_energy: symplectic_summary.hamiltonian_energy,
            symplectic_violation_count: symplectic_summary.violation_count,
            topos_violation_rate: topos_summary.violation_rate,
            topos_violation_count: topos_summary.violation_count,
            audit_martingale_value: audit_summary.martingale_value,
            audit_replay_count: audit_summary.replay_count,
            changepoint_posterior_short_mass: changepoint_summary.posterior_short_mass,
            changepoint_count: changepoint_summary.change_point_count,
            conformal_empirical_coverage: conformal_summary.empirical_coverage,
            conformal_violation_count: conformal_summary.violation_count,
            design_identifiability_ppm: design_summary.identifiability_ppm,
            design_selected_probes: design_summary.selected_count,
            design_budget_ns: design_summary.budget_ns,
            design_expected_cost_ns: design_summary.expected_cost_ns,
            sparse_support_size: sparse_summary.support_size,
            sparse_l1_energy: sparse_summary.l1_energy,
            sparse_residual_ewma: sparse_summary.residual_ewma,
            sparse_critical_count: sparse_summary.critical_count,
            sparse_canonical_class: sparse_summary.canonical_class,
            sparse_canonical_counts: sparse_summary.canonical_class_counts,
            equivariant_alignment_ppm: equivariant_summary.alignment_ppm,
            equivariant_drift_count: equivariant_summary.drift_count,
            equivariant_fractured_count: equivariant_summary.fractured_count,
            equivariant_dominant_orbit: self.cached_equivariant_orbit.load(Ordering::Relaxed),
            fusion_bonus_ppm: self.cached_fusion_bonus_ppm.load(Ordering::Relaxed) as u32,
            fusion_entropy_milli: self.cached_fusion_entropy_milli.load(Ordering::Relaxed) as u32,
            fusion_drift_ppm: self.cached_fusion_drift_ppm.load(Ordering::Relaxed) as u32,
            fusion_dominant_signal: self.cached_fusion_dominant_signal.load(Ordering::Relaxed),
            microlocal_active_strata: microlocal_summary.active_strata,
            microlocal_failure_rate: microlocal_summary.propagation_failure_rate,
            microlocal_fault_count: microlocal_summary.fault_boundary_count,
            serre_max_differential: serre_summary.max_differential,
            serre_nontrivial_cells: serre_summary.nontrivial_cells,
            serre_lifting_count: serre_summary.lifting_failure_count,
            clifford_grade2_energy: clifford_summary.grade2_energy,
            clifford_parity_imbalance: clifford_summary.parity_imbalance,
            clifford_violation_count: clifford_summary.overlap_violation_count,
            ktheory_max_transport_distance: ktheory_summary.max_transport_distance,
            ktheory_fracture_count: ktheory_summary.fracture_count,
            covering_coverage_fraction: covering_summary.coverage_fraction,
            covering_gap_count: covering_summary.gap_count,
            tstructure_max_violation_rate: tstructure_summary.max_violation_rate,
            tstructure_violation_count: tstructure_summary.orthogonality_violation_count,
            atiyah_bott_euler_weight: atiyah_bott_summary.euler_weight,
            atiyah_bott_concentration_count: atiyah_bott_summary.concentration_count,
            pomdp_optimality_gap: pomdp_summary.optimality_gap,
            pomdp_divergence_count: pomdp_summary.divergence_count,
            sos_max_stress: sos_summary.max_stress_fraction,
            sos_violation_count: sos_summary.violation_event_count,
            sos_barrier_provenance_value: sos_barrier_summary.provenance_value,
            sos_barrier_quarantine_value: sos_barrier_summary.quarantine_value,
            sos_barrier_fragmentation_value: sos_barrier_summary.fragmentation_value,
            sos_barrier_thread_safety_value: sos_barrier_summary.thread_safety_value,
            sos_barrier_fragmentation_evaluations: sos_barrier_summary.fragmentation_evaluations,
            sos_barrier_fragmentation_pressure_events: sos_barrier_summary.fragmentation_violations,
            sos_barrier_thread_safety_evaluations: sos_barrier_summary.thread_safety_evaluations,
            sos_barrier_arena_fragmentation: sos_barrier_summary.last_arena_fragmentation,
            sos_barrier_size_class_value: sos_barrier_summary.size_class_value,
            sos_barrier_violations: sos_barrier_summary.provenance_violations
                + sos_barrier_summary.quarantine_violations
                + sos_barrier_summary.thread_safety_violations
                + sos_barrier_summary.size_class_violations
                + if sos_barrier_summary.fragmentation_hash_valid {
                    0
                } else {
                    1
                }
                + if sos_barrier_summary.thread_safety_hash_valid {
                    0
                } else {
                    1
                }
                + if sos_barrier_summary.size_class_hash_valid {
                    0
                } else {
                    1
                },
            admm_primal_dual_gap: admm_summary.primal_dual_gap,
            admm_violation_count: admm_summary.violation_count,
            obstruction_norm: obstruction_summary.obstruction_norm,
            obstruction_critical_count: obstruction_summary.critical_count,
            operator_norm_spectral_radius: operator_norm_summary.spectral_radius,
            operator_norm_instability_count: operator_norm_summary.instability_count,
            provenance_shannon_entropy: provenance_snapshot.shannon_entropy,
            provenance_renyi_h2: provenance_snapshot.renyi_h2,
            provenance_collision_count: provenance_snapshot.collision_risk_count,
            grobner_violation_rate: grobner_snapshot.violation_rate,
            grobner_fault_count: grobner_snapshot.fault_count,
            grothendieck_violation_rate: grothendieck_snapshot.global_violation_rate,
            grothendieck_stack_fault_count: grothendieck_snapshot.stack_fault_count,
            malliavin_sensitivity_norm: malliavin_summary.sensitivity_norm,
            malliavin_fragility_index: malliavin_summary.fragility_index,
            info_geo_geodesic_distance: info_geo_summary.geodesic_distance,
            info_geo_max_controller_distance: info_geo_summary.max_controller_distance,
            matrix_conc_spectral_deviation: matrix_conc_summary.spectral_deviation,
            matrix_conc_bernstein_bound: matrix_conc_summary.bernstein_bound,
            nerve_betti_0: nerve_summary.betti_0,
            nerve_betti_1: nerve_summary.betti_1,
            wasserstein_aggregate_distance: wasserstein_summary.aggregate_distance,
            wasserstein_max_controller_distance: wasserstein_summary.max_controller_distance,
            mmd_squared: mmd_summary.mmd_squared,
            mmd_mean_shift_norm: mmd_summary.mean_shift_norm,
            pac_bayes_bound: pac_bayes_summary.bound,
            pac_bayes_kl_divergence: pac_bayes_summary.kl_divergence,
            pac_bayes_empirical_error: pac_bayes_summary.empirical_error,
            stein_ksd_squared: stein_summary.ksd_squared,
            stein_max_score_deviation: stein_summary.max_score_deviation,
            lyapunov_exponent: lyapunov_summary.exponent,
            lyapunov_expansion_ratio: lyapunov_summary.expansion_ratio,
            rademacher_complexity: rademacher_summary.complexity,
            rademacher_gen_gap_bound: rademacher_summary.gen_gap_bound,
            transfer_entropy_max_te: transfer_entropy_summary.max_te,
            transfer_entropy_mean_te: transfer_entropy_summary.mean_te,
            hodge_inconsistency_ratio: hodge_summary.inconsistency_ratio,
            hodge_curl_energy: hodge_summary.curl_energy,
            doob_drift_rate: doob_summary.drift_rate,
            doob_max_drift: doob_summary.max_drift,
            fano_mean_mi: fano_summary.mean_mi,
            fano_mean_bound: fano_summary.mean_fano_bound,
            dobrushin_max_contraction: dobrushin_summary.max_contraction,
            dobrushin_mean_contraction: dobrushin_summary.mean_contraction,
            azuma_max_exceedance: azuma_summary.max_exceedance,
            azuma_mean_exceedance: azuma_summary.mean_exceedance,
            renewal_max_age_ratio: renewal_summary.max_age_ratio,
            renewal_mean_time: renewal_summary.mean_renewal_time,
            lz_max_complexity_ratio: lz_summary.max_complexity_ratio,
            lz_mean_complexity_ratio: lz_summary.mean_complexity_ratio,
            ito_qv_max_per_step: ito_qv_summary.max_qv_per_step,
            ito_qv_mean_per_step: ito_qv_summary.mean_qv_per_step,
            borel_cantelli_max_rate: borel_cantelli_summary.max_exceedance_rate,
            borel_cantelli_mean_rate: borel_cantelli_summary.mean_exceedance_rate,
            ou_min_theta: ou_summary.min_theta,
            ou_mean_theta: ou_summary.mean_theta,
            hurst_max: hurst_summary.max_hurst,
            hurst_mean: hurst_summary.mean_hurst,
            dispersion_max: dispersion_summary.max_dispersion,
            dispersion_mean: dispersion_summary.mean_dispersion,
            birkhoff_max_gap: birkhoff_summary.max_convergence_gap,
            birkhoff_mean_gap: birkhoff_summary.mean_convergence_gap,
            coupling_divergence_bound: coupling_summary.divergence_bound,
            coupling_certification_margin: coupling_summary.certification_margin,
            loss_recommended_action: loss_summary.recommended_action,
            loss_posterior_adverse_ppm: self
                .cached_loss_posterior_ppm
                .load(Ordering::Relaxed)
                .min(1_000_000) as u32,
            loss_selected_expected_cost_milli: self
                .cached_loss_selected_cost_milli
                .load(Ordering::Relaxed),
            loss_competing_action: self.cached_loss_competing_action.load(Ordering::Relaxed),
            loss_competing_expected_cost_milli: self
                .cached_loss_competing_cost_milli
                .load(Ordering::Relaxed),
            loss_cost_explosion_count: loss_summary.cost_explosion_count,
            spectral_gap_max_eigenvalue: spectral_gap_summary.max_second_eigenvalue,
            spectral_gap_mean_eigenvalue: spectral_gap_summary.mean_second_eigenvalue,
            submodular_coverage_ratio: submodular_summary.coverage_ratio,
            submodular_selected_stages: submodular_summary.selected_stages,
            bifurcation_max_sensitivity: bifurcation_summary.max_sensitivity,
            bifurcation_mean_sensitivity: bifurcation_summary.mean_sensitivity,
            entropy_rate_bits: entropy_rate_summary.entropy_rate_bits,
            entropy_rate_ratio: entropy_rate_summary.entropy_rate_ratio,
            alpha_investing_wealth_milli: alpha_investing_summary.wealth_milli,
            alpha_investing_rejections: alpha_investing_summary.rejections,
            alpha_investing_empirical_fdr: alpha_investing_summary.empirical_fdr,
            approachability_deviation_sq_milli: approachability_summary.deviation_sq_milli,
            approachability_recommended_arm: approachability_summary.recommended_arm,
            approachability_state: match approachability_summary.state {
                ApproachabilityState::Calibrating => 0,
                ApproachabilityState::Approaching => 1,
                ApproachabilityState::Drifting => 2,
                ApproachabilityState::Violated => 3,
            },
            localization_selected_arm: localization_summary.selected_arm,
            localization_count: localization_summary.count,
            sobol_index: self.cached_sobol_index.load(Ordering::Relaxed) as u32,
            sobol_augmented_mask: self.cached_sobol_augmented_mask.load(Ordering::Relaxed) as u32,
            sobol_augmented_count: (self.cached_sobol_augmented_mask.load(Ordering::Relaxed) as u32)
                .count_ones() as u8,
            policy_hash_prefix: self.cached_policy_hash.load(Ordering::Relaxed),
            policy_action_dist: self.aggregate_policy_action_dist(),
            evidence_seqno: self.cached_evidence_seqno.load(Ordering::Relaxed),
            evidence_loss_count: self.cached_evidence_loss.load(Ordering::Relaxed),
            evidence_max_epoch: self.cached_evidence_max_epoch.load(Ordering::Relaxed),
            redundancy_overhead_ppm: redundancy_summary.overhead_ppm,
            redundancy_loss_rate_ppm: redundancy_summary.loss_rate_ppm,
            redundancy_state: redundancy_summary.state,
            redundancy_adjustments: redundancy_summary.adjustments,
        }
    }

    /// Snapshot evidence-export counters for contract checks and telemetry.
    #[must_use]
    pub fn evidence_contract_snapshot(&self) -> RuntimeEvidenceContractSnapshot {
        RuntimeEvidenceContractSnapshot {
            evidence_seqno: self.cached_evidence_seqno.load(Ordering::Relaxed),
            evidence_loss_count: self.cached_evidence_loss.load(Ordering::Relaxed),
            evidence_max_epoch: self.cached_evidence_max_epoch.load(Ordering::Relaxed),
        }
    }

    /// Snapshot hot-path decision telemetry for overhead-run correlation.
    #[must_use]
    pub fn decision_telemetry_snapshot(&self) -> RuntimeDecisionTelemetrySnapshot {
        let metrics_snapshot = crate::metrics::global_metrics().snapshot();
        let tls_cache_hits = metrics_snapshot.tls_cache_hits;
        let tls_cache_misses = metrics_snapshot.tls_cache_misses;
        let previous_hits = self
            .last_telemetry_tls_cache_hits
            .swap(tls_cache_hits, Ordering::Relaxed);
        let previous_misses = self
            .last_telemetry_tls_cache_misses
            .swap(tls_cache_misses, Ordering::Relaxed);

        let DecisionCubeTotals {
            mode_decision_counts,
            action_counts,
            mode_action_counts,
            family_action_counts,
            mode_profile_counts,
            family_profile_counts,
        } = self.aggregate_decision_cube();

        let total_decisions: u64 = mode_decision_counts.iter().sum();
        RuntimeDecisionTelemetrySnapshot {
            decisions: total_decisions,
            mode_decision_counts,
            action_counts,
            mode_action_counts,
            family_action_counts,
            profile_counts: profile_counts_from_family_counts(&family_profile_counts),
            mode_profile_counts,
            family_profile_counts,
            repair_action_counts: load_atomic_u64_array(&self.cached_repair_action_counts),
            tls_cache_hits,
            tls_cache_misses,
            tls_cache_hit_delta: tls_cache_hits.saturating_sub(previous_hits),
            tls_cache_miss_delta: tls_cache_misses.saturating_sub(previous_misses),
        }
    }

    /// Prepare bounded hot-path storage without manufacturing observations.
    ///
    /// Construction initializes controllers, while evidence rings stay lazy
    /// for callers that never record. Native thread creators reserve those
    /// rings here before a worker can enter policy through its inherited host
    /// TLS. A failed reservation remains retryable on a suitable caller.
    #[must_use]
    pub fn prepare_runtime_storage(&self) -> bool {
        self.evidence_log.prepare_storage()
    }

    /// Check readiness without allocating or changing runtime evidence.
    #[must_use]
    pub fn runtime_storage_ready(&self) -> bool {
        self.evidence_log.storage_ready()
    }

    /// Snapshot reverse-round branch-diversity state for runtime enforcement.
    #[must_use]
    pub fn reverse_round_diversity_snapshot(&self) -> RuntimeReverseRoundDiversitySnapshot {
        let cards = self.evidence_log.decision_cards_snapshot_sorted();
        reverse_round_diversity_snapshot_from_cards(&cards)
    }

    /// Export structured decision-card JSON from the runtime evidence log.
    #[must_use]
    pub fn export_decision_cards_json(&self) -> String {
        let _floating_environment = floating_environment::Guard::enter();
        self.evidence_log.export_decision_cards_json()
    }

    /// Export deterministic JSONL structured logs for runtime-math governance.
    ///
    /// The stream includes:
    /// - per-decision `runtime_decision` rows (TRACE/INFO/WARN/ERROR by action),
    /// - one `runtime_calibration` DEBUG row,
    /// - one `runtime_snapshot` INFO row,
    /// - certificate load/verification rows,
    /// - optional drift/regret WARN alerts when thresholds are exceeded.
    #[must_use]
    pub fn export_runtime_math_log_jsonl(
        &self,
        mode: SafetyLevel,
        bead_id: &str,
        run_id: &str,
    ) -> String {
        let _floating_environment = floating_environment::Guard::enter();
        let cards = self.evidence_log.decision_cards_snapshot_sorted();
        let snapshot_capture_started = std::time::Instant::now();
        let snapshot = self.snapshot(mode);
        let decision_telemetry = self.decision_telemetry_snapshot();
        let snapshot_capture_latency_ns =
            u64::try_from(snapshot_capture_started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let snapshot_violations = snapshot_range_violations(&snapshot);
        let snapshot_validated_field_count = snapshot_validation_field_count();
        let policy_hash_prefix = self.cached_policy_hash.load(Ordering::Relaxed);
        let policy_load_state = self.cached_policy_load_state.load(Ordering::Relaxed);
        let diversity = reverse_round_diversity_snapshot_from_cards(&cards);
        let bead = sanitize_trace_component(bead_id);
        let run = sanitize_trace_component(run_id);
        let timestamp = now_utc_iso_like();
        let mode_label = mode_name(mode);
        let pressure_regime_code = self.cached_pressure_regime.load(Ordering::Relaxed);
        let pressure_regime_label = pressure_regime_name(pressure_regime_code);
        let pressure_score_milli = self.cached_pressure_score_milli.load(Ordering::Relaxed);
        let pressure_raw_score_milli = self.cached_pressure_raw_score_milli.load(Ordering::Relaxed);
        let pressure_epoch = self.cached_pressure_epoch.load(Ordering::Relaxed);
        let pressure_transition_count = self.cached_pressure_transitions.load(Ordering::Relaxed);
        let overload_policy_tag = self.cached_overload_policy_tag.load(Ordering::Relaxed);
        let overload_policy_label = overload_policy_name(overload_policy_tag);
        let overload_policy_count = self.cached_overload_policy_count.load(Ordering::Relaxed);
        let degradation_active = pressure_regime_code == PRESSURE_REGIME_OVERLOADED;
        let mut out = String::with_capacity(cards.len().saturating_mul(512).saturating_add(2048));

        for card in cards {
            let decision_id = DecisionId::from_raw(card.decision_id);
            let policy_id = PolicyId::from_raw(card.decision.policy_id);
            let dispatch_trace_id = decision_id.scoped_trace_id("runtime_math::dispatch");
            let runtime_decision_trace_id = decision_id.scoped_trace_id("runtime_math::decision");
            let runtime_evidence_trace_id = decision_id.scoped_trace_id("runtime_math::evidence");
            let action_name = action_name(card.decision.action);
            let level = level_for_action(card.decision.action);
            let family_name = family_name(card.context.family);
            let decision_name = decision_name(card.decision.action);
            let decision_path = decision_path(card.decision.action);
            let healing_action = healing_action_json(card.decision.action);
            let profile_name = profile_name(card.decision.profile);
            let _ = writeln!(
                &mut out,
                "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":{},\"schema_version\":\"{}\",\"level\":\"trace\",\"event\":\"runtime_mode_dispatch\",\"controller_id\":\"runtime_math_kernel.v1\",\"decision\":\"{decision_name}\",\"decision_action\":\"{action_name}\",\"decision_path\":\"mode->runtime_math_kernel->decision\",\"validation_profile\":\"{profile_name}\",\"mode\":\"{mode_label}\",\"api_family\":\"{family_name}\",\"symbol\":\"runtime_math::dispatch\",\"healing_action\":{healing_action},\"errno\":0,\"latency_ns\":{},\"evidence_seqno\":{},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
                dispatch_trace_id.as_str(),
                decision_id.as_u64(),
                MEMBRANE_SCHEMA_VERSION,
                card.estimated_cost_ns,
                card.decision.evidence_seqno,
            );
            let _ = writeln!(
                &mut out,
                "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"level\":\"{level}\",\"event\":\"runtime_decision\",\"controller_id\":\"runtime_math_kernel.v1\",\"decision\":\"{decision_name}\",\"decision_action\":\"{action_name}\",\"decision_path\":\"{decision_path}\",\"healing_action\":{healing_action},\"decision_id\":{},\"schema_version\":\"{}\",\"mode\":\"{}\",\"api_family\":\"{family_name}\",\"symbol\":\"runtime_math::{family_name}\",\"errno\":0,\"latency_ns\":{},\"policy_id\":{},\"risk_upper_bound_ppm\":{},\"evidence_seqno\":{},\"overload_state\":\"{pressure_regime_label}\",\"degradation_active\":{degradation_active},\"overload_policy\":\"{overload_policy_label}\",\"overload_policy_count\":{overload_policy_count},\"pressure_score_milli\":{pressure_score_milli},\"pressure_raw_score_milli\":{pressure_raw_score_milli},\"risk_inputs\":{{\"requested_bytes\":{},\"bloom_negative\":{},\"is_write\":{},\"contention_hint\":{},\"addr_hint\":{},\"pressure_epoch\":{pressure_epoch},\"pressure_transition_count\":{pressure_transition_count}}},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
                runtime_decision_trace_id.as_str(),
                decision_id.as_u64(),
                MEMBRANE_SCHEMA_VERSION,
                mode_label,
                card.estimated_cost_ns,
                policy_id.as_u32(),
                card.decision.risk_upper_bound_ppm,
                card.decision.evidence_seqno,
                card.context.requested_bytes,
                card.context.bloom_negative,
                card.context.is_write,
                card.context.contention_hint,
                card.context.addr_hint,
            );
            if card.decision.evidence_seqno > 0 {
                let _ = writeln!(
                    &mut out,
                    "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":{},\"schema_version\":\"{}\",\"level\":\"info\",\"event\":\"runtime_evidence_emitted\",\"controller_id\":\"runtime_math_kernel.v1\",\"decision_path\":\"evidence->record_decision\",\"mode\":\"{mode_label}\",\"api_family\":\"{family_name}\",\"symbol\":\"runtime_math::evidence\",\"healing_action\":{healing_action},\"errno\":0,\"latency_ns\":{},\"evidence_seqno\":{},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
                    runtime_evidence_trace_id.as_str(),
                    decision_id.as_u64(),
                    MEMBRANE_SCHEMA_VERSION,
                    card.estimated_cost_ns,
                    card.decision.evidence_seqno,
                );
            }
        }

        let pressure_trace_id = runtime_scope_trace_id("runtime_math::pressure", bead_id, run_id);
        let _ = writeln!(
            &mut out,
            "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"info\",\"event\":\"runtime_pressure_sensor\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::pressure_sensor\",\"decision_path\":\"pressure_sensor::observe\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"overload_state\":\"{pressure_regime_label}\",\"degradation_active\":{degradation_active},\"pressure_score_milli\":{pressure_score_milli},\"pressure_raw_score_milli\":{pressure_raw_score_milli},\"pressure_epoch\":{pressure_epoch},\"pressure_transition_count\":{pressure_transition_count},\"overload_policy\":\"{overload_policy_label}\",\"overload_policy_count\":{overload_policy_count},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
            pressure_trace_id.as_str(),
            MEMBRANE_SCHEMA_VERSION
        );
        if overload_policy_tag != OVERLOAD_POLICY_NONE {
            let overload_trace_id =
                runtime_scope_trace_id("runtime_math::overload_policy", bead_id, run_id);
            let _ = writeln!(
                &mut out,
                "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"warn\",\"event\":\"runtime_overload_policy_applied\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::degradation_policy\",\"decision_path\":\"pressure_sensor::degradation_policy\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"overload_state\":\"{pressure_regime_label}\",\"degradation_active\":{degradation_active},\"overload_policy\":\"{overload_policy_label}\",\"overload_policy_count\":{overload_policy_count},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
                overload_trace_id.as_str(),
                MEMBRANE_SCHEMA_VERSION
            );
        }

        let dominant_family_name = family_name(diversity.dominant_family);
        let reverse_round_selection_trace_id =
            runtime_scope_trace_id("runtime_math::reverse_round::selection", bead_id, run_id);
        let _ = writeln!(
            &mut out,
            "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"debug\",\"event\":\"runtime_reverse_round_math_selection\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::reverse_round\",\"decision_path\":\"reverse_round::math_family_selection\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"active_family_count\":{},\"total_decisions\":{},\"dominant_family\":\"{dominant_family_name}\",\"dominant_family_share_ppm\":{},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
            reverse_round_selection_trace_id.as_str(),
            MEMBRANE_SCHEMA_VERSION,
            diversity.active_family_count,
            diversity.total_decisions,
            diversity.dominant_family_share_ppm,
        );
        let reverse_round_coverage_trace_id =
            runtime_scope_trace_id("runtime_math::reverse_round::coverage", bead_id, run_id);
        let _ = writeln!(
            &mut out,
            "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"info\",\"event\":\"runtime_reverse_round_coverage_milestone\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::reverse_round\",\"decision_path\":\"reverse_round::coverage_milestone\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"active_family_count\":{},\"milestone_target\":{},\"milestone_reached\":{},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
            reverse_round_coverage_trace_id.as_str(),
            MEMBRANE_SCHEMA_VERSION,
            diversity.active_family_count,
            diversity.coverage_milestone_target,
            diversity.coverage_milestone_reached,
        );
        if let Some((event, level)) = diversity.state.event_and_level() {
            let reverse_round_diversity_trace_id =
                runtime_scope_trace_id("runtime_math::reverse_round::diversity", bead_id, run_id);
            let _ = writeln!(
                &mut out,
                "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"{level}\",\"event\":\"{event}\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::reverse_round\",\"decision_path\":\"reverse_round::diversity_constraints\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"dominant_family\":\"{dominant_family_name}\",\"dominant_family_share_ppm\":{},\"warn_threshold_ppm\":{},\"error_threshold_ppm\":{},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
                reverse_round_diversity_trace_id.as_str(),
                MEMBRANE_SCHEMA_VERSION,
                diversity.dominant_family_share_ppm,
                diversity.warn_threshold_ppm,
                diversity.error_threshold_ppm,
            );
        }

        let calibration_trace_id =
            runtime_scope_trace_id("runtime_math::snapshot::calibration", bead_id, run_id);
        let _ = writeln!(
            &mut out,
            "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"debug\",\"event\":\"runtime_calibration\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::kernel\",\"decision_path\":\"snapshot::calibration\",\"healing_action\":null,\"errno\":0,\"latency_ns\":{snapshot_capture_latency_ns},\"snapshot_capture_latency_ns\":{snapshot_capture_latency_ns},\"snapshot_validated_field_count\":{snapshot_validated_field_count},\"full_validation_trigger_ppm\":{},\"repair_trigger_ppm\":{},\"design_selected_probes\":{},\"design_budget_ns\":{},\"sampled_risk_bonus_ppm\":{},\"policy_hash_prefix\":{},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
            calibration_trace_id.as_str(),
            MEMBRANE_SCHEMA_VERSION,
            snapshot.full_validation_trigger_ppm,
            snapshot.repair_trigger_ppm,
            snapshot.design_selected_probes,
            snapshot.design_budget_ns,
            snapshot.sampled_risk_bonus_ppm,
            policy_hash_prefix,
        );

        let snapshot_trace_id = runtime_scope_trace_id("runtime_math::snapshot", bead_id, run_id);
        let arena_utilization_ppm =
            depth_to_arena_utilization_ppm(snapshot.quarantine_depth.min(u32::MAX as usize) as u32);
        let _ = writeln!(
            &mut out,
            "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"info\",\"event\":\"runtime_snapshot\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::kernel\",\"decision_path\":\"snapshot::state\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"decisions\":{},\"consistency_faults\":{},\"pareto_cumulative_regret_milli\":{},\"pareto_cap_enforcements\":{},\"pareto_exhausted_families\":{},\"quarantine_depth\":{},\"arena_utilization_ppm\":{},\"evidence_seqno\":{},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
            snapshot_trace_id.as_str(),
            MEMBRANE_SCHEMA_VERSION,
            snapshot.decisions,
            snapshot.consistency_faults,
            snapshot.pareto_cumulative_regret_milli,
            snapshot.pareto_cap_enforcements,
            snapshot.pareto_exhausted_families,
            snapshot.quarantine_depth,
            arena_utilization_ppm,
            snapshot.evidence_seqno,
        );

        let telemetry_trace_id = runtime_scope_trace_id(
            "runtime_math::snapshot::decision_telemetry",
            bead_id,
            run_id,
        );
        let _ = writeln!(
            &mut out,
            "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"info\",\"event\":\"runtime_decision_telemetry_snapshot\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::decision_telemetry\",\"decision_path\":\"snapshot::decision_telemetry\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"decisions\":{},\"mode_decision_counts\":{},\"action_counts\":{},\"mode_action_counts\":{},\"family_action_counts\":{},\"profile_counts\":{},\"mode_profile_counts\":{},\"family_profile_counts\":{},\"repair_action_counts\":{},\"tls_cache_hits\":{},\"tls_cache_misses\":{},\"tls_cache_hit_delta\":{},\"tls_cache_miss_delta\":{},\"missing_telemetry\":{},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
            telemetry_trace_id.as_str(),
            MEMBRANE_SCHEMA_VERSION,
            decision_telemetry.decisions,
            u64_array_json(&decision_telemetry.mode_decision_counts),
            u64_array_json(&decision_telemetry.action_counts),
            u64_matrix_json(&decision_telemetry.mode_action_counts),
            u64_matrix_json(&decision_telemetry.family_action_counts),
            u64_array_json(&decision_telemetry.profile_counts),
            u64_matrix_json(&decision_telemetry.mode_profile_counts),
            u64_matrix_json(&decision_telemetry.family_profile_counts),
            u64_array_json(&decision_telemetry.repair_action_counts),
            decision_telemetry.tls_cache_hits,
            decision_telemetry.tls_cache_misses,
            decision_telemetry.tls_cache_hit_delta,
            decision_telemetry.tls_cache_miss_delta,
            decision_telemetry.missing_decision_telemetry(),
        );

        let snapshot_range_trace_id =
            runtime_scope_trace_id("runtime_math::snapshot::range", bead_id, run_id);
        for (field, observed, min_allowed, max_allowed) in snapshot_violations {
            let _ = writeln!(
                &mut out,
                "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"warn\",\"event\":\"runtime_snapshot_field_out_of_range\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::kernel\",\"decision_path\":\"snapshot::validate_fields\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"field\":\"{field}\",\"observed\":{observed},\"min_allowed\":{min_allowed},\"max_allowed\":{max_allowed},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
                snapshot_range_trace_id.as_str(),
                MEMBRANE_SCHEMA_VERSION,
            );
        }

        if policy_load_state == POLICY_LOAD_STATE_LOADED {
            let certificate_trace_id =
                runtime_scope_trace_id("runtime_math::certificate", bead_id, run_id);
            let _ = writeln!(
                &mut out,
                "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"info\",\"event\":\"runtime_certificate_loaded\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::kernel\",\"decision_path\":\"certificate::verify\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"policy_hash_prefix\":{},\"verification\":\"pass\",\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
                certificate_trace_id.as_str(),
                MEMBRANE_SCHEMA_VERSION,
                policy_hash_prefix,
            );
        } else if policy_load_state == POLICY_LOAD_STATE_VERIFY_FAILED {
            let certificate_trace_id =
                runtime_scope_trace_id("runtime_math::certificate", bead_id, run_id);
            let _ = writeln!(
                &mut out,
                "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"error\",\"event\":\"runtime_certificate_verification_failed\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::kernel\",\"decision_path\":\"certificate::verify\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"policy_hash_prefix\":{},\"verification\":\"fail\",\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
                certificate_trace_id.as_str(),
                MEMBRANE_SCHEMA_VERSION,
                policy_hash_prefix,
            );
        }

        if snapshot.pareto_cap_enforcements > 0 || snapshot.pareto_exhausted_families > 0 {
            let regret_trace_id = runtime_scope_trace_id("runtime_math::regret", bead_id, run_id);
            let _ = writeln!(
                &mut out,
                "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"warn\",\"event\":\"runtime_regret_alert\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::kernel\",\"decision_path\":\"pareto::regret\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"pareto_cap_enforcements\":{},\"pareto_exhausted_families\":{},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
                regret_trace_id.as_str(),
                MEMBRANE_SCHEMA_VERSION,
                snapshot.pareto_cap_enforcements,
                snapshot.pareto_exhausted_families,
            );
        }

        if snapshot.padic_drift_count > 0
            || snapshot.equivariant_drift_count > 0
            || snapshot.doob_max_drift > f64::EPSILON
            || snapshot.wasserstein_aggregate_distance > f64::EPSILON
        {
            let drift_trace_id = runtime_scope_trace_id("runtime_math::drift", bead_id, run_id);
            let _ = writeln!(
                &mut out,
                "{{\"timestamp\":\"{timestamp}\",\"trace_id\":\"{}\",\"bead_id\":\"{bead}\",\"scenario_id\":\"{run}\",\"decision_id\":0,\"schema_version\":\"{}\",\"level\":\"warn\",\"event\":\"runtime_drift_alert\",\"controller_id\":\"runtime_math_kernel.v1\",\"mode\":\"{mode_label}\",\"api_family\":\"runtime_math\",\"symbol\":\"runtime_math::kernel\",\"decision_path\":\"drift::monitor\",\"healing_action\":null,\"errno\":0,\"latency_ns\":0,\"padic_drift_count\":{},\"equivariant_drift_count\":{},\"doob_max_drift\":{},\"wasserstein_aggregate_distance\":{},\"artifact_refs\":[\"crates/frankenlibc-membrane/src/runtime_math/mod.rs\"]}}",
                drift_trace_id.as_str(),
                MEMBRANE_SCHEMA_VERSION,
                snapshot.padic_drift_count,
                snapshot.equivariant_drift_count,
                snapshot.doob_max_drift,
                snapshot.wasserstein_aggregate_distance,
            );
        }

        out
    }

    fn resample_high_order_kernels(&self, mode: SafetyLevel, ctx: RuntimeContext) {
        let mut sampled_risk = self.sampled_risk.lock();
        let risk_decision = sampled_risk.evaluate(
            map_family(ctx.family),
            ctx.addr_hint,
            ctx.requested_bytes.max(1),
        );
        drop(sampled_risk);

        let bonus_ppm = match risk_decision {
            RiskDecision::AlarmMode => 500_000_u32,
            RiskDecision::FullCheck => 250_000_u32,
            RiskDecision::NormalCheck => 0_u32,
            RiskDecision::FastPath => 0_u32,
        };
        self.cached_risk_bonus_ppm
            .store(u64::from(bonus_ppm), Ordering::Relaxed);

        let oracle_ctx = CheckContext {
            family: ctx.family as u8,
            aligned: ctx.addr_hint & 0x7 == 0,
            recent_page: !ctx.bloom_negative,
        };
        let mut oracle = self.sampled_oracle.lock();
        let ordering = *oracle.get_ordering(&oracle_ctx);
        let exit_stage = match risk_decision {
            RiskDecision::AlarmMode | RiskDecision::FullCheck => Some(3),
            RiskDecision::FastPath if !ctx.bloom_negative => Some(1),
            _ => None,
        };
        oracle.report_outcome(&oracle_ctx, &ordering, exit_stage);

        let refreshed = *oracle.get_ordering(&oracle_ctx);
        let family_idx = (ctx.family as usize).min(7);
        let aligned_idx = if oracle_ctx.aligned { 1 } else { 0 };
        let ctx_idx = (family_idx * 2 + aligned_idx) % 16;
        self.cached_check_orderings[ctx_idx].store(
            crate::check_oracle::pack_ordering(&refreshed),
            Ordering::Relaxed,
        );

        let bias = oracle_bias_from_ordering(&refreshed, mode);
        self.cached_oracle_bias[usize::from(ctx.family as u8)].store(bias, Ordering::Relaxed);
    }
}

impl RuntimeKernelFramework for RuntimeMathKernel {
    type Snapshot = RuntimeKernelSnapshot;

    fn evaluate(&self, mode: SafetyLevel, ctx: RuntimeContext) -> RuntimeDecision {
        RuntimeMathKernel::decide(self, mode, ctx)
    }

    fn calibrate(
        &self,
        mode: SafetyLevel,
        family: ApiFamily,
        profile: ValidationProfile,
        estimated_cost_ns: u64,
        adverse: bool,
    ) {
        RuntimeMathKernel::observe_validation_result(
            self,
            mode,
            family,
            profile,
            estimated_cost_ns,
            adverse,
        );
    }

    fn snapshot(&self, mode: SafetyLevel) -> Self::Snapshot {
        RuntimeMathKernel::snapshot(self, mode)
    }

    fn evidence_contract_snapshot(&self) -> RuntimeEvidenceContractSnapshot {
        RuntimeMathKernel::evidence_contract_snapshot(self)
    }

    fn decision_telemetry_snapshot(&self) -> RuntimeDecisionTelemetrySnapshot {
        RuntimeMathKernel::decision_telemetry_snapshot(self)
    }

    fn reverse_round_diversity_snapshot(&self) -> RuntimeReverseRoundDiversitySnapshot {
        RuntimeMathKernel::reverse_round_diversity_snapshot(self)
    }

    fn export_decision_cards_json(&self) -> String {
        RuntimeMathKernel::export_decision_cards_json(self)
    }

    fn export_runtime_math_log_jsonl(
        &self,
        mode: SafetyLevel,
        bead_id: &str,
        run_id: &str,
    ) -> String {
        RuntimeMathKernel::export_runtime_math_log_jsonl(self, mode, bead_id, run_id)
    }
}

impl Default for RuntimeMathKernel {
    fn default() -> Self {
        Self::new()
    }
}

fn reverse_round_diversity_snapshot_from_cards(
    cards: &[DecisionCardV1],
) -> RuntimeReverseRoundDiversitySnapshot {
    let mut family_counts = [0_u64; ApiFamily::COUNT];
    for card in cards {
        family_counts[card.context.family as usize] =
            family_counts[card.context.family as usize].saturating_add(1);
    }

    let total_decisions = u64::try_from(cards.len()).unwrap_or(u64::MAX);
    let active_family_count = family_counts.iter().filter(|&&count| count > 0).count();
    let mut dominant_family = ApiFamily::PointerValidation;
    let mut dominant_family_count = 0_u64;
    for card in cards {
        let count = family_counts[card.context.family as usize];
        if count > dominant_family_count {
            dominant_family = card.context.family;
            dominant_family_count = count;
        }
    }

    let dominant_family_share_ppm = if total_decisions == 0 {
        0
    } else {
        dominant_family_count
            .saturating_mul(1_000_000)
            .saturating_div(total_decisions)
    };
    let state = if dominant_family_share_ppm >= REVERSE_ROUND_DIVERSITY_ERROR_THRESHOLD_PPM {
        RuntimeReverseRoundDiversityState::Violation
    } else if dominant_family_share_ppm >= REVERSE_ROUND_DIVERSITY_WARN_THRESHOLD_PPM {
        RuntimeReverseRoundDiversityState::NearViolation
    } else {
        RuntimeReverseRoundDiversityState::Healthy
    };

    RuntimeReverseRoundDiversitySnapshot {
        total_decisions,
        active_family_count,
        dominant_family,
        dominant_family_share_ppm,
        warn_threshold_ppm: REVERSE_ROUND_DIVERSITY_WARN_THRESHOLD_PPM,
        error_threshold_ppm: REVERSE_ROUND_DIVERSITY_ERROR_THRESHOLD_PPM,
        coverage_milestone_target: REVERSE_ROUND_COVERAGE_MILESTONE_TARGET,
        coverage_milestone_reached: active_family_count >= REVERSE_ROUND_COVERAGE_MILESTONE_TARGET,
        state,
    }
}

fn action_name(action: MembraneAction) -> &'static str {
    match action {
        MembraneAction::Allow => "Allow",
        MembraneAction::FullValidate => "FullValidate",
        MembraneAction::Repair(_) => "Repair",
        MembraneAction::Deny => "Deny",
    }
}

fn decision_name(action: MembraneAction) -> &'static str {
    match action {
        MembraneAction::Allow => "Allow",
        MembraneAction::FullValidate => "FullValidate",
        MembraneAction::Repair(HealingAction::ClampSize { .. }) => "Repair::ClampSize",
        MembraneAction::Repair(HealingAction::TruncateWithNull { .. }) => {
            "Repair::TruncateWithNull"
        }
        MembraneAction::Repair(HealingAction::IgnoreDoubleFree) => "Repair::IgnoreDoubleFree",
        MembraneAction::Repair(HealingAction::IgnoreForeignFree) => "Repair::IgnoreForeignFree",
        MembraneAction::Repair(HealingAction::ReallocAsMalloc { .. }) => "Repair::ReallocAsMalloc",
        MembraneAction::Repair(HealingAction::ReturnSafeDefault) => "Repair::ReturnSafeDefault",
        MembraneAction::Repair(HealingAction::UpgradeToSafeVariant) => {
            "Repair::UpgradeToSafeVariant"
        }
        MembraneAction::Repair(HealingAction::None) => "Repair::None",
        MembraneAction::Deny => "Deny",
    }
}

fn level_for_action(action: MembraneAction) -> &'static str {
    match action {
        MembraneAction::Allow => "trace",
        MembraneAction::FullValidate => "info",
        MembraneAction::Repair(_) => "warn",
        MembraneAction::Deny => "error",
    }
}

fn decision_path(action: MembraneAction) -> &'static str {
    match action {
        MembraneAction::Allow => "risk->bandit->control->barrier->allow",
        MembraneAction::FullValidate => "risk->bandit->control->barrier->full_validate",
        MembraneAction::Repair(_) => "risk->bandit->control->barrier->repair",
        MembraneAction::Deny => "risk->bandit->control->barrier->deny",
    }
}

fn runtime_scope_trace_id(scope: &'static str, bead_id: &str, run_id: &str) -> TraceId {
    TraceId::new(format!("{scope}::{bead_id}::{run_id}"))
}

fn mode_telemetry_index(mode: SafetyLevel) -> usize {
    match mode {
        SafetyLevel::Strict => 0,
        SafetyLevel::Hardened => 1,
        SafetyLevel::Off => 2,
    }
}

fn profile_telemetry_index(profile: ValidationProfile) -> usize {
    match profile {
        ValidationProfile::Fast => 0,
        ValidationProfile::Full => 1,
    }
}

fn action_telemetry_index(action: MembraneAction) -> usize {
    match action {
        MembraneAction::Allow => 0,
        MembraneAction::FullValidate => 1,
        MembraneAction::Repair(_) => 2,
        MembraneAction::Deny => 3,
    }
}

fn repair_action_telemetry_index(action: HealingAction) -> usize {
    match action {
        HealingAction::ClampSize { .. } => 0,
        HealingAction::TruncateWithNull { .. } => 1,
        HealingAction::IgnoreDoubleFree => 2,
        HealingAction::IgnoreForeignFree => 3,
        HealingAction::ReallocAsMalloc { .. } => 4,
        HealingAction::ReturnSafeDefault => 5,
        HealingAction::UpgradeToSafeVariant => 6,
        HealingAction::None => 7,
    }
}

fn load_atomic_u64_array<const N: usize>(values: &[AtomicU64; N]) -> [u64; N] {
    std::array::from_fn(|idx| values[idx].load(Ordering::Relaxed))
}

#[allow(dead_code)]
fn load_atomic_u64_matrix<const ROWS: usize, const COLS: usize>(
    values: &[[AtomicU64; COLS]; ROWS],
) -> [[u64; COLS]; ROWS] {
    std::array::from_fn(|row| std::array::from_fn(|col| values[row][col].load(Ordering::Relaxed)))
}

fn profile_counts_from_family_counts(
    family_profile_counts: &[[u64; RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT]; ApiFamily::COUNT],
) -> [u64; RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT] {
    let mut counts = [0; RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT];
    for family_counts in family_profile_counts {
        for (idx, value) in family_counts.iter().enumerate() {
            counts[idx] += value;
        }
    }
    counts
}

fn sum_u64_array<const N: usize>(values: &[u64; N]) -> u64 {
    values.iter().copied().sum()
}

fn sum_u64_matrix<const ROWS: usize, const COLS: usize>(values: &[[u64; COLS]; ROWS]) -> u64 {
    values.iter().map(sum_u64_array).sum()
}

fn u64_array_json<const N: usize>(values: &[u64; N]) -> String {
    let mut out = String::from("[");
    for (idx, value) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(&mut out, "{value}");
    }
    out.push(']');
    out
}

fn u64_matrix_json<const ROWS: usize, const COLS: usize>(values: &[[u64; COLS]; ROWS]) -> String {
    let mut out = String::from("[");
    for (idx, row) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&u64_array_json(row));
    }
    out.push(']');
    out
}

fn healing_action_json(action: MembraneAction) -> &'static str {
    match action {
        MembraneAction::Repair(HealingAction::ClampSize { .. }) => "\"ClampSize\"",
        MembraneAction::Repair(HealingAction::TruncateWithNull { .. }) => "\"TruncateWithNull\"",
        MembraneAction::Repair(HealingAction::IgnoreDoubleFree) => "\"IgnoreDoubleFree\"",
        MembraneAction::Repair(HealingAction::IgnoreForeignFree) => "\"IgnoreForeignFree\"",
        MembraneAction::Repair(HealingAction::ReallocAsMalloc { .. }) => "\"ReallocAsMalloc\"",
        MembraneAction::Repair(HealingAction::ReturnSafeDefault) => "\"ReturnSafeDefault\"",
        MembraneAction::Repair(HealingAction::UpgradeToSafeVariant) => "\"UpgradeToSafeVariant\"",
        MembraneAction::Repair(HealingAction::None) => "\"None\"",
        MembraneAction::Allow | MembraneAction::FullValidate | MembraneAction::Deny => "null",
    }
}

fn family_name(family: ApiFamily) -> &'static str {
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

fn mode_name(mode: SafetyLevel) -> &'static str {
    match mode {
        SafetyLevel::Strict => "strict",
        SafetyLevel::Hardened => "hardened",
        SafetyLevel::Off => "off",
    }
}

fn pressure_regime_code(regime: SystemRegime) -> u8 {
    match regime {
        SystemRegime::Nominal => PRESSURE_REGIME_NOMINAL,
        SystemRegime::Pressured => PRESSURE_REGIME_PRESSURED,
        SystemRegime::Overloaded => PRESSURE_REGIME_OVERLOADED,
        SystemRegime::Recovery => PRESSURE_REGIME_RECOVERY,
    }
}

fn pressure_regime_from_code(code: u8) -> SystemRegime {
    match code {
        PRESSURE_REGIME_PRESSURED => SystemRegime::Pressured,
        PRESSURE_REGIME_OVERLOADED => SystemRegime::Overloaded,
        PRESSURE_REGIME_RECOVERY => SystemRegime::Recovery,
        _ => SystemRegime::Nominal,
    }
}

fn pressure_regime_name(code: u8) -> &'static str {
    match code {
        PRESSURE_REGIME_NOMINAL => "Nominal",
        PRESSURE_REGIME_PRESSURED => "Pressured",
        PRESSURE_REGIME_OVERLOADED => "Overloaded",
        PRESSURE_REGIME_RECOVERY => "Recovery",
        _ => "Nominal",
    }
}

fn overload_policy_name(tag: u8) -> &'static str {
    match tag {
        OVERLOAD_POLICY_PRESSURED_FAST_ALLOW => "pressured_fast_allow",
        OVERLOAD_POLICY_OVERLOADED_SAFE_FALLBACK => "overloaded_safe_fallback",
        _ => "none",
    }
}

fn score_to_milli(score: f64) -> u64 {
    if !score.is_finite() || score <= 0.0 {
        return 0;
    }
    crate::util::round_f64(score * 1000.0).clamp(0.0, u64::MAX as f64) as u64
}

fn pressure_signals_from_runtime(
    ctx: RuntimeContext,
    risk_upper_bound_ppm: u32,
    fast_wcl_ns: u64,
    full_wcl_ns: u64,
    consistency_faults: u64,
) -> PressureSignals {
    let scheduler_delay_ns = full_wcl_ns
        .max(fast_wcl_ns)
        .saturating_add(u64::from(ctx.contention_hint).saturating_mul(150_000))
        .min(50_000_000);
    let queue_depth = u32::from(ctx.contention_hint)
        .saturating_mul(8)
        .saturating_add(u32::try_from((ctx.requested_bytes / 256).min(10_000)).unwrap_or(u32::MAX))
        .min(1000);
    let risk_error_bonus = match risk_upper_bound_ppm {
        700_000..=u32::MAX => 10,
        400_000..=699_999 => 4,
        _ => 0,
    };
    let error_burst_count = u32::try_from(consistency_faults.min(40))
        .unwrap_or(u32::MAX)
        .saturating_add(risk_error_bonus)
        .saturating_add(u32::from(ctx.bloom_negative))
        .min(50);
    let latency_envelope_ns = full_wcl_ns
        .max(fast_wcl_ns)
        .saturating_add((ctx.requested_bytes as u64).saturating_mul(16))
        .saturating_add(u64::from(ctx.contention_hint).saturating_mul(250_000))
        .min(50_000_000);
    let resource_pressure_pct = ((f64::from(risk_upper_bound_ppm) / 10_000.0)
        + f64::from(ctx.contention_hint).min(100.0) * 0.5
        + if ctx.is_write { 8.0 } else { 0.0 })
    .clamp(0.0, 100.0);
    PressureSignals {
        scheduler_delay_ns,
        queue_depth,
        error_burst_count,
        latency_envelope_ns,
        resource_pressure_pct,
    }
}

fn profile_name(profile: ValidationProfile) -> &'static str {
    match profile {
        ValidationProfile::Fast => "fast",
        ValidationProfile::Full => "full",
    }
}

fn snapshot_validation_field_count() -> usize {
    13
}

fn snapshot_range_violations(
    snapshot: &RuntimeKernelSnapshot,
) -> Vec<(&'static str, f64, f64, f64)> {
    let mut violations = Vec::new();

    let ppm_limit = 1_000_000.0;
    if f64::from(snapshot.full_validation_trigger_ppm) > ppm_limit {
        violations.push((
            "full_validation_trigger_ppm",
            f64::from(snapshot.full_validation_trigger_ppm),
            0.0,
            ppm_limit,
        ));
    }
    if f64::from(snapshot.repair_trigger_ppm) > ppm_limit {
        violations.push((
            "repair_trigger_ppm",
            f64::from(snapshot.repair_trigger_ppm),
            0.0,
            ppm_limit,
        ));
    }
    if f64::from(snapshot.sampled_risk_bonus_ppm) > ppm_limit {
        violations.push((
            "sampled_risk_bonus_ppm",
            f64::from(snapshot.sampled_risk_bonus_ppm),
            0.0,
            ppm_limit,
        ));
    }
    if f64::from(snapshot.loss_posterior_adverse_ppm) > ppm_limit {
        violations.push((
            "loss_posterior_adverse_ppm",
            f64::from(snapshot.loss_posterior_adverse_ppm),
            0.0,
            ppm_limit,
        ));
    }
    let pressure_score_limit_milli = 100_000.0;
    if f64::from(snapshot.pressure_regime_code) > f64::from(PRESSURE_REGIME_RECOVERY) {
        violations.push((
            "pressure_regime_code",
            f64::from(snapshot.pressure_regime_code),
            0.0,
            f64::from(PRESSURE_REGIME_RECOVERY),
        ));
    }
    if f64::from(snapshot.pressure_score_milli) > pressure_score_limit_milli {
        violations.push((
            "pressure_score_milli",
            f64::from(snapshot.pressure_score_milli),
            0.0,
            pressure_score_limit_milli,
        ));
    }
    if f64::from(snapshot.pressure_raw_score_milli) > pressure_score_limit_milli {
        violations.push((
            "pressure_raw_score_milli",
            f64::from(snapshot.pressure_raw_score_milli),
            0.0,
            pressure_score_limit_milli,
        ));
    }
    if f64::from(snapshot.overload_policy_tag) > f64::from(OVERLOAD_POLICY_OVERLOADED_SAFE_FALLBACK)
    {
        violations.push((
            "overload_policy_tag",
            f64::from(snapshot.overload_policy_tag),
            0.0,
            f64::from(OVERLOAD_POLICY_OVERLOADED_SAFE_FALLBACK),
        ));
    }

    let unit_interval = 1.0;
    if !(0.0..=unit_interval).contains(&snapshot.conformal_empirical_coverage) {
        violations.push((
            "conformal_empirical_coverage",
            snapshot.conformal_empirical_coverage,
            0.0,
            unit_interval,
        ));
    }
    if !(0.0..=unit_interval).contains(&snapshot.alpha_investing_empirical_fdr) {
        violations.push((
            "alpha_investing_empirical_fdr",
            snapshot.alpha_investing_empirical_fdr,
            0.0,
            unit_interval,
        ));
    }

    if !snapshot.spectral_edge_ratio.is_finite() || snapshot.spectral_edge_ratio < 0.0 {
        violations.push((
            "spectral_edge_ratio",
            snapshot.spectral_edge_ratio,
            0.0,
            f64::MAX,
        ));
    }
    if !snapshot.doob_max_drift.is_finite() || snapshot.doob_max_drift < 0.0 {
        violations.push(("doob_max_drift", snapshot.doob_max_drift, 0.0, f64::MAX));
    }
    if !snapshot.wasserstein_aggregate_distance.is_finite()
        || snapshot.wasserstein_aggregate_distance < 0.0
    {
        violations.push((
            "wasserstein_aggregate_distance",
            snapshot.wasserstein_aggregate_distance,
            0.0,
            f64::MAX,
        ));
    }

    violations
}

fn sanitize_trace_component(raw: &str) -> String {
    raw.chars()
        .map(|ch| match ch {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' => ch,
            _ => '_',
        })
        .collect()
}

fn compute_policy_id(
    mode: SafetyLevel,
    family: ApiFamily,
    profile: ValidationProfile,
    action: MembraneAction,
) -> u32 {
    let mode_bits: u32 = match mode {
        SafetyLevel::Strict => 1,
        SafetyLevel::Hardened => 2,
        SafetyLevel::Off => 3,
    };
    let profile_bits: u32 = match profile {
        ValidationProfile::Fast => 1,
        ValidationProfile::Full => 2,
    };
    let action_bits: u32 = match action {
        MembraneAction::Allow => 1,
        MembraneAction::FullValidate => 2,
        MembraneAction::Repair(_) => 3,
        MembraneAction::Deny => 4,
    };

    (mode_bits << 28)
        | ((u32::from(family as u8) & 0xFF) << 16)
        | ((profile_bits & 0xF) << 8)
        | (action_bits & 0xF)
}

fn map_family(family: ApiFamily) -> CallFamily {
    match family {
        ApiFamily::PointerValidation => CallFamily::Memory,
        ApiFamily::Allocator => CallFamily::Alloc,
        ApiFamily::StringMemory => CallFamily::String,
        ApiFamily::Stdio => CallFamily::Stdio,
        ApiFamily::Threading => CallFamily::Thread,
        ApiFamily::Resolver => CallFamily::Socket,
        ApiFamily::MathFenv => CallFamily::Other,
        ApiFamily::Loader => CallFamily::Other,
        ApiFamily::Stdlib => CallFamily::String,
        ApiFamily::Ctype => CallFamily::String,
        ApiFamily::Time => CallFamily::Other,
        ApiFamily::Signal => CallFamily::Other,
        ApiFamily::IoFd => CallFamily::Stdio,
        ApiFamily::Socket | ApiFamily::Inet => CallFamily::Socket,
        ApiFamily::Locale => CallFamily::Other,
        ApiFamily::Termios => CallFamily::Stdio,
        ApiFamily::Process => CallFamily::Other,
        ApiFamily::VirtualMemory => CallFamily::Memory,
        ApiFamily::Poll => CallFamily::Stdio,
    }
}

/// 0 => full-bias, 1 => neutral, 2 => fast-bias.
fn oracle_bias_from_ordering(ordering: &[CheckStage; 7], mode: SafetyLevel) -> u8 {
    let first = ordering[0];
    let second = ordering[1];

    if matches!(first, CheckStage::Null)
        && matches!(
            second,
            CheckStage::Arena | CheckStage::Fingerprint | CheckStage::Canary
        )
    {
        return 0;
    }
    if matches!(first, CheckStage::Null)
        && matches!(second, CheckStage::TlsCache)
        && !mode.heals_enabled()
    {
        return 2;
    }
    1
}

impl RuntimeMathKernel {
    /// Return the per-family conformal empirical error upper bound (in ppm),
    /// uncontaminated by global non-randomness/ergodicity bonuses on zero-adverse streams.
    #[inline]
    #[must_use]
    pub fn family_conformal_risk_ppm(&self, family: ApiFamily) -> u32 {
        self.risk.upper_bound_ppm(family)
    }
}

#[derive(Default)]
struct DecisionCubeTotals {
    mode_decision_counts: [u64; RUNTIME_DECISION_TELEMETRY_MODE_COUNT],
    action_counts: [u64; RUNTIME_DECISION_TELEMETRY_ACTION_COUNT],
    mode_action_counts:
        [[u64; RUNTIME_DECISION_TELEMETRY_ACTION_COUNT]; RUNTIME_DECISION_TELEMETRY_MODE_COUNT],
    family_action_counts: [[u64; RUNTIME_DECISION_TELEMETRY_ACTION_COUNT]; ApiFamily::COUNT],
    mode_profile_counts:
        [[u64; RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT]; RUNTIME_DECISION_TELEMETRY_MODE_COUNT],
    family_profile_counts: [[u64; RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT]; ApiFamily::COUNT],
}

impl CoreCausalKernel {
    #[must_use]
    pub fn new(routing_enabled: bool) -> Self {
        Self {
            risk: ConformalRiskEngine::new(20_000, 3.0),
            router: ConstrainedBanditRouter::new(),
            controller: PrimalDualController::new(),
            barrier: BarrierOracle::new(),
            pareto: ParetoController::new(),
            policy_lookup: None,
            decisions: AtomicU64::new(0),
            routing_enabled,
        }
    }

    pub fn load_policy_table(
        &mut self,
        artifact: &[u8],
    ) -> Result<(), policy_table::PolicyTableError> {
        let lookup = policy_table::PolicyTableLookup::from_artifact(artifact)?;
        self.policy_lookup = Some(lookup);
        Ok(())
    }

    #[must_use]
    pub fn decision_count(&self) -> u64 {
        self.decisions.load(Ordering::Relaxed)
    }

    #[must_use]
    #[inline]
    pub fn decide(&self, mode: SafetyLevel, ctx: RuntimeContext) -> RuntimeDecision {
        if !self.routing_enabled {
            return RuntimeDecision {
                action: MembraneAction::FullValidate,
                profile: ValidationProfile::Full,
                policy_id: 0,
                risk_upper_bound_ppm: 0,
                evidence_seqno: 0,
            };
        }
        let _ = self.decisions.fetch_add(1, Ordering::Relaxed);
        let risk_upper_bound_ppm = self.risk.upper_bound_ppm(ctx.family).min(1_000_000);
        let limits = self.controller.limits(mode);
        let mut profile =
            self.router
                .select_profile(ctx.family, mode, risk_upper_bound_ppm, ctx.contention_hint);
        let pareto_profile = self.pareto.recommend_profile(
            mode,
            ctx.family,
            risk_upper_bound_ppm,
            limits.full_validation_trigger_ppm,
            limits.repair_trigger_ppm,
        );
        if matches!(pareto_profile, ValidationProfile::Full) {
            profile = ValidationProfile::Full;
        }
        let policy_cell = self.policy_lookup.as_ref().and_then(|pt| {
            pt.lookup(
                mode,
                ctx.family,
                risk_upper_bound_ppm,
                false,
                false,
                self.pareto.is_budget_exhausted(mode, ctx.family),
                0,
            )
        });
        if let Some(cell) = policy_cell
            && cell.profile.requires_full()
        {
            profile = ValidationProfile::Full;
        }
        if ConstrainedBanditRouter::requires_full_profile(
            mode,
            risk_upper_bound_ppm,
            ctx.contention_hint,
        ) {
            profile = ValidationProfile::Full;
        }
        let admissible = self
            .barrier
            .admissible(&ctx, mode, profile, risk_upper_bound_ppm, limits);
        let policy_escalation = policy_cell.and_then(|cell| match cell.action {
            MembraneAction::Deny if mode.heals_enabled() => Some(MembraneAction::Deny),
            MembraneAction::Repair(heal) if mode.heals_enabled() => {
                Some(MembraneAction::Repair(heal))
            }
            MembraneAction::Deny | MembraneAction::Repair(_) | MembraneAction::FullValidate => {
                Some(MembraneAction::FullValidate)
            }
            MembraneAction::Allow => None,
        });
        let action = if !admissible {
            if mode.heals_enabled() {
                MembraneAction::Repair(HealingAction::ReturnSafeDefault)
            } else {
                MembraneAction::Deny
            }
        } else if let Some(escalated @ (MembraneAction::Deny | MembraneAction::Repair(_))) =
            policy_escalation
        {
            escalated
        } else if mode.heals_enabled() && risk_upper_bound_ppm >= limits.repair_trigger_ppm {
            profile = ValidationProfile::Full;
            MembraneAction::Repair(HealingAction::UpgradeToSafeVariant)
        } else if matches!(policy_escalation, Some(MembraneAction::FullValidate))
            || profile.requires_full()
            || risk_upper_bound_ppm >= limits.full_validation_trigger_ppm
        {
            MembraneAction::FullValidate
        } else {
            MembraneAction::Allow
        };
        RuntimeDecision {
            profile,
            action,
            policy_id: compute_policy_id(mode, ctx.family, profile, action),
            risk_upper_bound_ppm,
            evidence_seqno: 0,
        }
    }

    pub fn observe(
        &self,
        mode: SafetyLevel,
        family: ApiFamily,
        profile: ValidationProfile,
        estimated_cost_ns: u64,
        adverse: bool,
    ) {
        if !self.routing_enabled {
            return;
        }
        self.risk.observe(family, adverse);
        self.router
            .observe_fast_converge(family, profile, estimated_cost_ns, adverse);
        self.controller.observe(estimated_cost_ns, adverse);
        let risk_bound_ppm = self.risk.upper_bound_ppm(family);
        self.pareto.observe(
            mode,
            family,
            profile,
            estimated_cost_ns,
            adverse,
            risk_bound_ppm,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::collections::{BTreeSet, HashMap};

    #[test]
    fn allocator_class_feedback_defers_without_losing_a_fault_when_sos_is_busy() {
        use allocator_telemetry::{SegmentSizeClassMapping, SegmentSizeClassTelemetry};
        let kernel = RuntimeMathKernel::new_for_mode(SafetyLevel::Strict);
        let telemetry = SegmentSizeClassTelemetry::new();
        let invalid = SegmentSizeClassMapping {
            requested_size: 64,
            mapped_class_size: 32,
            class_membership_valid: true,
        };
        assert!(telemetry.record(invalid));
        let controller = kernel.sos_barrier.lock();
        assert_eq!(kernel.observe_pending_allocator_size_classes(&telemetry), 0);
        assert_eq!(telemetry.snapshot().pending_urgent, Some(invalid));
        assert_eq!(telemetry.snapshot().consumed_samples, 0);
        drop(controller);
        assert_eq!(kernel.observe_pending_allocator_size_classes(&telemetry), 1);
        assert!(!telemetry.has_pending());
        assert_eq!(kernel.cached_sos_barrier_state.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn arena_fragmentation_feedback_defers_and_rejects_stale_snapshots() {
        let arena = crate::arena::AllocationArena::new();
        let first = arena.allocate(64).expect("first allocation");
        let older = arena.try_fragmentation_snapshot().expect("first snapshot");
        let _second = arena.allocate(1024).expect("second allocation");
        let newer = arena.try_fragmentation_snapshot().expect("second snapshot");
        let kernel = RuntimeMathKernel::new_for_mode(SafetyLevel::Hardened);
        let controller = kernel.sos_barrier.lock();
        assert!(!kernel.observe_allocator_fragmentation(newer));
        assert_eq!(controller.summary().fragmentation_evaluations, 0);
        drop(controller);
        assert!(kernel.observe_allocator_fragmentation(newer));
        assert!(kernel.observe_allocator_fragmentation(older));
        let summary = kernel.sos_barrier.lock().summary();
        assert_eq!(summary.fragmentation_evaluations, 1);
        assert_eq!(summary.last_arena_fragmentation, Some(newer));
        assert_eq!(summary.thread_safety_evaluations, 0);

        assert_eq!(arena.free(first.ptr).0, crate::arena::FreeResult::Freed);
        let retired = arena
            .try_fragmentation_snapshot()
            .expect("retirement snapshot");
        assert!(kernel.observe_allocator_fragmentation(retired));
        let summary = kernel.sos_barrier.lock().summary();
        assert_eq!(summary.fragmentation_evaluations, 2);
        assert_eq!(summary.last_arena_fragmentation, Some(retired));
    }

    #[test]
    fn generic_allocator_outcomes_preserve_measured_retirement_and_geometry() {
        let arena = crate::arena::AllocationArena::new();
        let _allocation = arena.allocate(64).expect("allocation");
        let sample = arena.try_fragmentation_snapshot().expect("sample");
        let kernel = RuntimeMathKernel::new_for_mode(SafetyLevel::Hardened);
        assert!(kernel.observe_allocator_fragmentation(sample));
        let retirement = kernel.quarantine_snapshot();

        // An adverse allocation/validation result is not a free, a double
        // free, a size-distribution sample, or a conflicting arena writer.
        for adverse in [false, true] {
            for _ in 0..256 {
                kernel.observe_validation_result(
                    SafetyLevel::Hardened,
                    ApiFamily::Allocator,
                    ValidationProfile::Full,
                    20,
                    adverse,
                );
            }
        }
        assert_eq!(kernel.quarantine_snapshot(), retirement);
        let summary = kernel.sos_barrier_summary();
        assert_eq!(summary.total_observations, 512);
        assert_eq!(summary.fragmentation_evaluations, 1);
        assert_eq!(summary.last_arena_fragmentation, Some(sample));
        assert_eq!(summary.thread_safety_evaluations, 0);
    }

    fn snapshot_struct_field_names(source: &str) -> Vec<String> {
        let struct_start = source
            .find("pub struct RuntimeKernelSnapshot {")
            .expect("RuntimeKernelSnapshot definition must exist");
        let after_struct = &source[struct_start..];
        let struct_end = after_struct
            .find("\n}\n\n/// Online control kernel for strict/hardened runtime decisions.")
            .expect("RuntimeKernelSnapshot end marker must exist");
        let struct_block = &after_struct[..struct_end];

        struct_block
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim();
                let rest = trimmed.strip_prefix("pub ")?;
                let (name, _) = rest.split_once(':')?;
                Some(name.trim().to_string())
            })
            .collect()
    }

    fn snapshot_schema_field_names(schema_doc: &str) -> Vec<String> {
        schema_doc
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim_start();
                if !trimmed.starts_with("| `") {
                    return None;
                }
                let mut parts = trimmed.split('`');
                let _ = parts.next();
                parts.next().map(std::string::ToString::to_string)
            })
            .collect()
    }

    fn snapshot_literal_field_counts(snapshot_src: &str) -> HashMap<String, usize> {
        let struct_start = snapshot_src
            .find("RuntimeKernelSnapshot {\n            schema_version:")
            .expect("snapshot must build RuntimeKernelSnapshot struct literal");
        let literal_tail = &snapshot_src[struct_start..];
        let open_brace = literal_tail
            .find('{')
            .expect("snapshot struct literal must contain an opening brace");

        let mut depth = 0usize;
        let mut close_brace = None;
        for (idx, ch) in literal_tail.char_indices().skip(open_brace) {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        close_brace = Some(idx);
                        break;
                    }
                }
                _ => {}
            }
        }
        let close_brace = close_brace.expect("snapshot struct literal must terminate");
        let struct_literal = &literal_tail[..=close_brace];

        let mut counts = HashMap::new();
        for line in struct_literal.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed == "RuntimeKernelSnapshot {"
                || trimmed.starts_with("//")
                || trimmed == "}"
            {
                continue;
            }
            let name = if let Some(colon_idx) = trimmed.find(':') {
                if trimmed[colon_idx..].starts_with("::") {
                    continue;
                }
                &trimmed[..colon_idx]
            } else if let Some(name) = trimmed.strip_suffix(',') {
                name
            } else {
                continue;
            };

            let name = name.trim();
            let mut chars = name.chars();
            let Some(first) = chars.next() else {
                continue;
            };
            if !(first == '_' || first.is_ascii_alphabetic())
                || !chars.all(|ch| ch == '_' || ch.is_ascii_alphanumeric())
            {
                continue;
            }
            *counts.entry(name.to_string()).or_insert(0) += 1;
        }
        counts
    }

    fn extreme_pressure_signals() -> PressureSignals {
        PressureSignals {
            scheduler_delay_ns: 50_000_000,
            queue_depth: 1000,
            error_burst_count: 50,
            latency_envelope_ns: 50_000_000,
            resource_pressure_pct: 100.0,
        }
    }

    fn drive_pressure_sensor_to(kernel: &RuntimeMathKernel, target: SystemRegime) {
        let mut sensor = kernel.pressure_sensor.lock();
        for _ in 0..32 {
            if sensor.observe(&extreme_pressure_signals()) == target {
                return;
            }
        }
        panic!("failed to drive pressure sensor into {target:?}");
    }

    #[test]
    fn runtime_math_feature_flags_are_consistent() {
        if !RUNTIME_MATH_PRODUCTION_ENABLED {
            panic!("runtime-math-production must be enabled for membrane builds");
        }
        if RUNTIME_MATH_RESEARCH_ENABLED && !RUNTIME_MATH_PRODUCTION_ENABLED {
            panic!("runtime-math-research requires runtime-math-production");
        }
    }

    #[test]
    fn runtime_kernel_snapshot_schema_doc_matches_constant() {
        let doc = include_str!("runtime_kernel_snapshot_schema.md");
        let needle = "Schema version constant:";
        let line = doc
            .lines()
            .find(|line| line.contains(needle))
            .expect("schema doc must include a schema version constant line");
        let expected = format!(
            "RUNTIME_KERNEL_SNAPSHOT_SCHEMA_VERSION = {}",
            RUNTIME_KERNEL_SNAPSHOT_SCHEMA_VERSION
        );
        assert!(
            line.contains(&expected),
            "schema doc drift: expected `{expected}` line, got: {line}"
        );
    }

    #[test]
    fn disabled_routing_preserves_basic_validation_without_feedback() {
        for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
            let kernel = RuntimeMathKernel::new_with_routing(mode, false);
            let before = kernel.snapshot(mode);
            assert!(!kernel.validation_feedback_enabled());
            for _ in 0..1024 {
                let decision =
                    kernel.decide(mode, RuntimeContext::pointer_validation(0x1000, false));
                assert!(decision.requires_full_validation());
                assert_eq!(decision.action, MembraneAction::FullValidate);
                let order = kernel.check_ordering(ApiFamily::PointerValidation, true, true);
                assert_eq!(order, crate::check_oracle::DEFAULT_ORDER);
                kernel.note_check_order_outcome(
                    mode,
                    ApiFamily::PointerValidation,
                    true,
                    true,
                    &order,
                    Some(2),
                );
                kernel.observe_validation_result(
                    mode,
                    ApiFamily::PointerValidation,
                    ValidationProfile::Full,
                    100_000,
                    true,
                );
            }
            assert_eq!(kernel.decision_count(), 0);
            assert_eq!(kernel.snapshot(mode), before);

            let enabled = RuntimeMathKernel::new_with_routing(mode, true);
            let _ = enabled.decide(mode, RuntimeContext::pointer_validation(0x1000, false));
            assert_eq!(enabled.decision_count(), 1);
        }
    }

    #[test]
    fn hardened_can_escalate_to_full() {
        let kernel = RuntimeMathKernel::new();
        let decision = kernel.decide(
            SafetyLevel::Hardened,
            RuntimeContext {
                family: ApiFamily::Allocator,
                addr_hint: 0x2000,
                requested_bytes: 8192,
                is_write: true,
                contention_hint: 128,
                bloom_negative: true,
            },
        );
        assert!(decision.requires_full_validation());
    }

    #[test]
    fn strict_decision_is_policy_tagged() {
        let kernel = RuntimeMathKernel::new();
        let decision = kernel.decide(
            SafetyLevel::Strict,
            RuntimeContext::pointer_validation(0x1000, false),
        );
        assert_ne!(decision.policy_id, 0);
    }

    #[test]
    fn observe_updates_snapshot() {
        let kernel = RuntimeMathKernel::new();
        let mode = SafetyLevel::Hardened;
        kernel.observe_validation_result(
            mode,
            ApiFamily::PointerValidation,
            ValidationProfile::Fast,
            7,
            false,
        );
        kernel.observe_validation_result(
            mode,
            ApiFamily::PointerValidation,
            ValidationProfile::Full,
            45,
            true,
        );
        let snap = kernel.snapshot(mode);
        assert!(snap.decisions <= 2);
        assert!(snap.full_validation_trigger_ppm > 0);
    }

    #[test]
    fn hji_snapshot_fields_respond_to_adverse_signal_feedback() {
        // Feed the HJI monitor directly via lock rather than through
        // observe_validation_result (which is gated by OBSERVE_FEEDBACK_STATE,
        // a global static that is unsafe to mutate in parallel tests).
        let kernel = RuntimeMathKernel::new();
        let mode = SafetyLevel::Hardened;

        let before = kernel.snapshot(mode);
        for _ in 0..128 {
            let mut hji = kernel.hji.lock();
            hji.observe(900_000, 100_000, true);
        }

        let after = kernel.snapshot(mode);
        assert!(
            after.hji_safety_value <= before.hji_safety_value,
            "HJI safety value should not improve under sustained adverse signal feedback"
        );
        assert!(
            after.hji_breached || after.hji_safety_value < before.hji_safety_value,
            "adverse signal feedback should change HJI snapshot state"
        );
    }

    #[test]
    fn explicit_oracle_feedback_updates_bias_cache() {
        let kernel = RuntimeMathKernel::new();
        let mode = SafetyLevel::Strict;
        let ordering = kernel.check_ordering(ApiFamily::PointerValidation, true, true);
        kernel.note_check_order_outcome(
            mode,
            ApiFamily::PointerValidation,
            true,
            true,
            &ordering,
            Some(1),
        );
        let bias = kernel.cached_oracle_bias[usize::from(ApiFamily::PointerValidation as u8)]
            .load(Ordering::Relaxed);
        assert!(bias <= 2);
    }

    #[test]
    fn runtime_kernel_framework_roundtrip_exposes_snapshot_and_contract() {
        let kernel = RuntimeMathKernel::new();
        let mode = SafetyLevel::Hardened;
        let ctx = RuntimeContext {
            family: ApiFamily::Allocator,
            addr_hint: 0x2000,
            requested_bytes: 8192,
            is_write: true,
            contention_hint: 128,
            bloom_negative: true,
        };

        let decision = RuntimeKernelFramework::evaluate(&kernel, mode, ctx);
        RuntimeKernelFramework::calibrate(
            &kernel,
            mode,
            ApiFamily::Allocator,
            decision.profile,
            64,
            !matches!(decision.action, MembraneAction::Allow),
        );

        let snap = RuntimeKernelFramework::snapshot(&kernel, mode);
        let evidence = RuntimeKernelFramework::evidence_contract_snapshot(&kernel);

        assert!(snap.decisions >= 1);
        assert_eq!(evidence.evidence_seqno, snap.evidence_seqno);
        assert_eq!(evidence.evidence_loss_count, snap.evidence_loss_count);
        assert_eq!(evidence.evidence_max_epoch, snap.evidence_max_epoch);
    }

    #[test]
    fn runtime_kernel_framework_exposes_reverse_round_diversity_snapshot() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        for _ in 0..16385 {
            let _ = RuntimeKernelFramework::evaluate(&kernel, SafetyLevel::Hardened, ctx);
        }

        let diversity = RuntimeKernelFramework::reverse_round_diversity_snapshot(&kernel);
        assert!(diversity.total_decisions >= 1);
        assert_eq!(diversity.active_family_count, 1);
        assert_eq!(diversity.dominant_family, ApiFamily::PointerValidation);
        assert_eq!(
            diversity.state,
            RuntimeReverseRoundDiversityState::Violation
        );
        assert!(!diversity.coverage_milestone_reached);
    }

    #[test]
    fn runtime_kernel_framework_exports_structured_decision_card_json() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        // Evidence recording follows the existing cadence contract.
        for _ in 0..16385 {
            let _ = kernel.decide(SafetyLevel::Hardened, ctx);
        }

        let export = RuntimeKernelFramework::export_decision_cards_json(&kernel);
        let parsed: Value =
            serde_json::from_str(&export).expect("decision card export must be valid JSON");

        assert_eq!(
            parsed.get("schema").and_then(Value::as_str),
            Some("decision_cards.v1")
        );
        assert_eq!(
            parsed.get("schema_version").and_then(Value::as_str),
            Some("1.0")
        );
        let cards = parsed
            .get("cards")
            .and_then(Value::as_array)
            .expect("cards array must be present");
        assert!(!cards.is_empty(), "at least one decision card is expected");
        assert_eq!(
            parsed.get("count").and_then(Value::as_u64),
            Some(cards.len() as u64)
        );
        let first = cards[0]
            .as_object()
            .expect("decision card entries must be JSON objects");
        for key in [
            "trace_id",
            "decision_id",
            "decision_type",
            "timestamp_mono_ns",
            "family",
            "mode",
            "api_family",
            "symbol",
            "decision_path",
            "profile",
            "action",
            "policy_id",
            "risk_upper_bound_ppm",
            "artifact_refs",
            "context",
        ] {
            assert!(
                first.contains_key(key),
                "decision card must contain required key `{key}`"
            );
        }
        assert!(
            first
                .get("trace_id")
                .and_then(Value::as_str)
                .is_some_and(|trace_id| trace_id.starts_with("runtime_math::decision_card::")),
            "decision card trace_id must use canonical runtime_math::decision_card scope"
        );
        assert!(
            first
                .get("api_family")
                .and_then(Value::as_str)
                .is_some_and(|value| !value.is_empty()),
            "decision card api_family must be populated"
        );
        assert!(
            first
                .get("symbol")
                .and_then(Value::as_str)
                .is_some_and(|value| value.starts_with("runtime_math::")),
            "decision card symbol must use canonical runtime_math namespace"
        );
        assert!(
            first
                .get("decision_path")
                .and_then(Value::as_str)
                .is_some_and(|value| value.starts_with("mode->runtime_math_kernel->")),
            "decision card decision_path must use canonical runtime path"
        );
        assert_eq!(
            first
                .get("artifact_refs")
                .and_then(Value::as_array)
                .and_then(|refs| refs.first())
                .and_then(Value::as_str),
            Some("crates/frankenlibc-membrane/src/runtime_math/evidence.rs")
        );
        assert!(
            first
                .get("decision_id")
                .and_then(Value::as_u64)
                .is_some_and(|value| value > 0),
            "decision card decision_id must be assigned"
        );
        assert!(
            first
                .get("policy_id")
                .and_then(Value::as_u64)
                .is_some_and(|value| value > 0),
            "decision card policy_id must be assigned"
        );
    }

    #[test]
    fn runtime_kernel_framework_exports_runtime_math_jsonl_logs() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext {
            family: ApiFamily::Allocator,
            addr_hint: 0x1000,
            requested_bytes: 4096,
            is_write: true,
            contention_hint: 16,
            bloom_negative: false,
        };
        for _ in 0..16385 {
            let _ = RuntimeKernelFramework::evaluate(&kernel, SafetyLevel::Hardened, ctx);
        }

        let export = RuntimeKernelFramework::export_runtime_math_log_jsonl(
            &kernel,
            SafetyLevel::Hardened,
            "bd-5vr.1",
            "framework-log",
        );
        let rows: Vec<Value> = export
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<Value>(line).expect("framework log line must parse"))
            .collect();
        let runtime_decision_row = rows
            .iter()
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_decision")
            })
            .expect("framework export must include runtime_decision rows");
        assert_eq!(runtime_decision_row["bead_id"].as_str(), Some("bd-5vr.1"));
        assert_eq!(
            runtime_decision_row["scenario_id"].as_str(),
            Some("framework-log")
        );
        assert_eq!(runtime_decision_row["schema_version"].as_str(), Some("1.0"));
        assert_eq!(
            runtime_decision_row["api_family"].as_str(),
            Some("allocator")
        );
        assert!(
            runtime_decision_row["trace_id"]
                .as_str()
                .is_some_and(|trace_id| trace_id.starts_with("runtime_math::decision::"))
        );
        assert_eq!(
            runtime_decision_row["artifact_refs"]
                .as_array()
                .and_then(|refs| refs.first())
                .and_then(Value::as_str),
            Some("crates/frankenlibc-membrane/src/runtime_math/mod.rs")
        );

        let reverse_round_selection_row = rows
            .iter()
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_reverse_round_math_selection")
            })
            .expect("framework export must include reverse-round selection rows");
        assert_eq!(
            reverse_round_selection_row["bead_id"].as_str(),
            Some("bd-5vr.1")
        );
        assert_eq!(
            reverse_round_selection_row["scenario_id"].as_str(),
            Some("framework-log")
        );
        assert_eq!(
            reverse_round_selection_row["schema_version"].as_str(),
            Some("1.0")
        );
        assert_eq!(
            reverse_round_selection_row["api_family"].as_str(),
            Some("runtime_math")
        );
        assert_eq!(
            reverse_round_selection_row["symbol"].as_str(),
            Some("runtime_math::reverse_round")
        );
        assert_eq!(
            reverse_round_selection_row["decision_path"].as_str(),
            Some("reverse_round::math_family_selection")
        );
        assert!(
            reverse_round_selection_row["trace_id"]
                .as_str()
                .is_some_and(|trace_id| {
                    trace_id.starts_with("runtime_math::reverse_round::selection::")
                })
        );
        assert_eq!(
            reverse_round_selection_row["artifact_refs"]
                .as_array()
                .and_then(|refs| refs.first())
                .and_then(Value::as_str),
            Some("crates/frankenlibc-membrane/src/runtime_math/mod.rs")
        );
    }

    #[test]
    fn reverse_round_diversity_snapshot_reaches_coverage_milestone_with_multi_family_evidence() {
        let kernel = RuntimeMathKernel::new();
        let scenarios = [
            RuntimeContext::pointer_validation(0x1000, false),
            RuntimeContext {
                family: ApiFamily::Allocator,
                addr_hint: 0x2200,
                requested_bytes: 2048,
                is_write: true,
                contention_hint: 8,
                bloom_negative: false,
            },
            RuntimeContext {
                family: ApiFamily::StringMemory,
                addr_hint: 0x3300,
                requested_bytes: 128,
                is_write: false,
                contention_hint: 1,
                bloom_negative: true,
            },
        ];
        for ctx in scenarios {
            for _ in 0..16385 {
                let _ = RuntimeKernelFramework::evaluate(&kernel, SafetyLevel::Hardened, ctx);
            }
        }

        let diversity = RuntimeKernelFramework::reverse_round_diversity_snapshot(&kernel);
        assert!(
            diversity.active_family_count >= 3,
            "expected at least 3 active families, got {}",
            diversity.active_family_count
        );
        assert!(
            diversity.coverage_milestone_reached,
            "coverage milestone should be reached once multiple families emit evidence"
        );
        assert!(
            diversity.total_decisions >= 3,
            "diversity snapshot should aggregate multi-family evidence decisions"
        );
    }

    #[test]
    fn reverse_round_diversity_snapshot_matches_jsonl_contract_rows() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        for _ in 0..16385 {
            let _ = RuntimeKernelFramework::evaluate(&kernel, SafetyLevel::Hardened, ctx);
        }

        let diversity = RuntimeKernelFramework::reverse_round_diversity_snapshot(&kernel);
        let jsonl = RuntimeKernelFramework::export_runtime_math_log_jsonl(
            &kernel,
            SafetyLevel::Hardened,
            "bd-5vr.6",
            "diversity-contract",
        );

        let mut saw_selection = false;
        let mut saw_coverage = false;
        let mut saw_diversity_state = false;
        for line in jsonl.lines().filter(|line| !line.trim().is_empty()) {
            let parsed: Value =
                serde_json::from_str(line).expect("each runtime log line must be valid JSON");
            match parsed.get("event").and_then(Value::as_str) {
                Some("runtime_reverse_round_math_selection") => {
                    saw_selection = true;
                    assert!(parsed.get("trace_id").and_then(Value::as_str).is_some_and(
                        |trace_id| {
                            trace_id.starts_with("runtime_math::reverse_round::selection::")
                        }
                    ));
                    assert_eq!(
                        parsed.get("schema_version").and_then(Value::as_str),
                        Some("1.0")
                    );
                    assert_eq!(
                        parsed.get("bead_id").and_then(Value::as_str),
                        Some("bd-5vr.6")
                    );
                    assert_eq!(
                        parsed.get("scenario_id").and_then(Value::as_str),
                        Some("diversity-contract")
                    );
                    assert_eq!(
                        parsed.get("api_family").and_then(Value::as_str),
                        Some("runtime_math")
                    );
                    assert_eq!(
                        parsed.get("symbol").and_then(Value::as_str),
                        Some("runtime_math::reverse_round")
                    );
                    assert_eq!(
                        parsed.get("decision_path").and_then(Value::as_str),
                        Some("reverse_round::math_family_selection")
                    );
                    assert_eq!(
                        parsed.get("active_family_count").and_then(Value::as_u64),
                        Some(u64::try_from(diversity.active_family_count).unwrap_or(u64::MAX))
                    );
                    assert_eq!(
                        parsed.get("total_decisions").and_then(Value::as_u64),
                        Some(diversity.total_decisions)
                    );
                    assert_eq!(
                        parsed
                            .get("dominant_family_share_ppm")
                            .and_then(Value::as_u64),
                        Some(diversity.dominant_family_share_ppm)
                    );
                }
                Some("runtime_reverse_round_coverage_milestone") => {
                    saw_coverage = true;
                    assert!(parsed.get("trace_id").and_then(Value::as_str).is_some_and(
                        |trace_id| {
                            trace_id.starts_with("runtime_math::reverse_round::coverage::")
                        }
                    ));
                    assert_eq!(
                        parsed.get("schema_version").and_then(Value::as_str),
                        Some("1.0")
                    );
                    assert_eq!(
                        parsed.get("bead_id").and_then(Value::as_str),
                        Some("bd-5vr.6")
                    );
                    assert_eq!(
                        parsed.get("scenario_id").and_then(Value::as_str),
                        Some("diversity-contract")
                    );
                    assert_eq!(
                        parsed.get("api_family").and_then(Value::as_str),
                        Some("runtime_math")
                    );
                    assert_eq!(
                        parsed.get("symbol").and_then(Value::as_str),
                        Some("runtime_math::reverse_round")
                    );
                    assert_eq!(
                        parsed.get("decision_path").and_then(Value::as_str),
                        Some("reverse_round::coverage_milestone")
                    );
                    assert_eq!(
                        parsed.get("milestone_target").and_then(Value::as_u64),
                        Some(
                            u64::try_from(diversity.coverage_milestone_target).unwrap_or(u64::MAX)
                        )
                    );
                    assert_eq!(
                        parsed.get("milestone_reached").and_then(Value::as_bool),
                        Some(diversity.coverage_milestone_reached)
                    );
                }
                Some(
                    event @ ("runtime_reverse_round_diversity_near_violation"
                    | "runtime_reverse_round_diversity_violation"),
                ) => {
                    saw_diversity_state = true;
                    assert_eq!(
                        Some(event),
                        diversity.state.event_and_level().map(|(event, _)| event)
                    );
                    assert!(parsed.get("trace_id").and_then(Value::as_str).is_some_and(
                        |trace_id| {
                            trace_id.starts_with("runtime_math::reverse_round::diversity::")
                        }
                    ));
                    assert_eq!(
                        parsed.get("schema_version").and_then(Value::as_str),
                        Some("1.0")
                    );
                    assert_eq!(
                        parsed.get("bead_id").and_then(Value::as_str),
                        Some("bd-5vr.6")
                    );
                    assert_eq!(
                        parsed.get("scenario_id").and_then(Value::as_str),
                        Some("diversity-contract")
                    );
                    assert_eq!(
                        parsed.get("api_family").and_then(Value::as_str),
                        Some("runtime_math")
                    );
                    assert_eq!(
                        parsed.get("symbol").and_then(Value::as_str),
                        Some("runtime_math::reverse_round")
                    );
                    assert_eq!(
                        parsed.get("decision_path").and_then(Value::as_str),
                        Some("reverse_round::diversity_constraints")
                    );
                }
                _ => {}
            }
        }

        assert!(saw_selection, "selection contract row must be present");
        assert!(saw_coverage, "coverage milestone row must be present");
        assert_eq!(
            saw_diversity_state,
            diversity.state.event_and_level().is_some(),
            "jsonl export must emit diversity state rows iff the snapshot state requests them"
        );
    }

    #[test]
    fn runtime_math_log_jsonl_export_contains_required_runtime_decision_fields() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext {
            family: ApiFamily::Allocator,
            addr_hint: 0x4000,
            requested_bytes: 4096,
            is_write: true,
            contention_hint: 64,
            bloom_negative: false,
        };
        for _ in 0..16385 {
            let _ = kernel.decide(SafetyLevel::Hardened, ctx);
        }

        let jsonl =
            kernel.export_runtime_math_log_jsonl(SafetyLevel::Hardened, "bd-5vr.8", "smoke-1");
        let snapshot = kernel.snapshot(SafetyLevel::Hardened);
        let lines: Vec<&str> = jsonl
            .lines()
            .filter(|line| !line.trim().is_empty())
            .collect();
        assert!(
            !lines.is_empty(),
            "jsonl export must emit at least one line"
        );

        let parsed_rows: Vec<Value> = lines
            .iter()
            .map(|line| {
                serde_json::from_str::<Value>(line)
                    .expect("each runtime log line must be valid JSON")
            })
            .collect();

        let mut saw_runtime_decision = false;
        for parsed in &parsed_rows {
            for required in [
                "timestamp",
                "trace_id",
                "bead_id",
                "scenario_id",
                "decision_id",
                "schema_version",
                "level",
                "event",
                "controller_id",
                "mode",
                "api_family",
                "symbol",
                "decision_path",
                "healing_action",
                "errno",
                "latency_ns",
                "artifact_refs",
            ] {
                assert!(
                    parsed.get(required).is_some(),
                    "runtime log line missing `{required}`"
                );
            }
            assert!(
                parsed
                    .get("trace_id")
                    .and_then(Value::as_str)
                    .is_some_and(|trace_id| trace_id.starts_with("runtime_math::")),
                "trace_id must use canonical runtime_math scope"
            );
            assert_eq!(
                parsed.get("bead_id").and_then(Value::as_str),
                Some("bd-5vr.8"),
                "bead_id should round-trip through structured logs"
            );
            assert_eq!(
                parsed.get("scenario_id").and_then(Value::as_str),
                Some("smoke-1"),
                "scenario_id should round-trip through structured logs"
            );
            assert_eq!(
                parsed.get("schema_version").and_then(Value::as_str),
                Some("1.0"),
                "runtime log export should use the membrane schema version"
            );
            assert_eq!(
                parsed.get("errno").and_then(Value::as_i64),
                Some(0),
                "runtime log export should use deterministic errno placeholder"
            );
            assert!(
                parsed.get("latency_ns").and_then(Value::as_u64).is_some(),
                "latency_ns must be included as integer"
            );
            if parsed
                .get("event")
                .and_then(Value::as_str)
                .is_some_and(|event| event == "runtime_decision")
            {
                saw_runtime_decision = true;
                for required in ["decision", "decision_action", "decision_id", "risk_inputs"] {
                    assert!(
                        parsed.get(required).is_some(),
                        "runtime_decision line missing `{required}`"
                    );
                }
                let decision_action = parsed
                    .get("decision_action")
                    .and_then(Value::as_str)
                    .expect("decision_action must be string");
                assert!(
                    matches!(
                        decision_action,
                        "Allow" | "FullValidate" | "Repair" | "Deny"
                    ),
                    "decision_action must match schema enum, got {decision_action}"
                );
                assert!(
                    parsed
                        .get("decision_path")
                        .and_then(Value::as_str)
                        .is_some_and(|path| {
                            path.starts_with("risk->bandit->control->barrier->")
                        }),
                    "decision_path must include deterministic kernel pipeline prefix"
                );
                assert!(
                    parsed
                        .get("trace_id")
                        .and_then(Value::as_str)
                        .is_some_and(|trace_id| {
                            trace_id.starts_with("runtime_math::decision::")
                        }),
                    "runtime_decision rows must use canonical decision trace scope"
                );
                if decision_action == "Repair" {
                    assert!(
                        parsed
                            .get("healing_action")
                            .and_then(Value::as_str)
                            .is_some(),
                        "repair decisions must include healing_action string"
                    );
                }
            }
        }
        assert!(
            saw_runtime_decision,
            "jsonl export must include runtime_decision rows"
        );
        let assert_common_row_contract =
            |row: &Value,
             expected_event: &str,
             expected_api_family: &str,
             expected_symbol: &str,
             expected_decision_path: &str,
             expected_trace_prefix: &str| {
                assert_eq!(row["event"].as_str(), Some(expected_event));
                assert!(
                    row["trace_id"]
                        .as_str()
                        .is_some_and(|trace_id| trace_id.starts_with(expected_trace_prefix))
                );
                assert_eq!(row["schema_version"].as_str(), Some("1.0"));
                assert_eq!(row["bead_id"].as_str(), Some("bd-5vr.8"));
                assert_eq!(row["scenario_id"].as_str(), Some("smoke-1"));
                assert_eq!(row["api_family"].as_str(), Some(expected_api_family));
                assert_eq!(row["symbol"].as_str(), Some(expected_symbol));
                assert_eq!(row["decision_path"].as_str(), Some(expected_decision_path));
                assert_eq!(
                    row["artifact_refs"]
                        .as_array()
                        .and_then(|refs| refs.first())
                        .and_then(Value::as_str),
                    Some("crates/frankenlibc-membrane/src/runtime_math/mod.rs")
                );
            };
        let dispatch_row = parsed_rows
            .iter()
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_mode_dispatch")
            })
            .expect("jsonl export must include per-decision runtime_mode_dispatch trace rows");
        assert_common_row_contract(
            dispatch_row,
            "runtime_mode_dispatch",
            "allocator",
            "runtime_math::dispatch",
            "mode->runtime_math_kernel->decision",
            "runtime_math::dispatch::",
        );

        let evidence_row = parsed_rows
            .iter()
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_evidence_emitted")
            })
            .expect("jsonl export must include runtime_evidence_emitted info rows");
        assert_common_row_contract(
            evidence_row,
            "runtime_evidence_emitted",
            "allocator",
            "runtime_math::evidence",
            "evidence->record_decision",
            "runtime_math::evidence::",
        );

        let calibration_row = parsed_rows
            .iter()
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_calibration")
            })
            .expect("runtime_calibration row must be present");
        assert_common_row_contract(
            calibration_row,
            "runtime_calibration",
            "runtime_math",
            "runtime_math::kernel",
            "snapshot::calibration",
            "runtime_math::snapshot::calibration::",
        );
        assert!(
            calibration_row["snapshot_capture_latency_ns"]
                .as_u64()
                .is_some(),
            "runtime_calibration row must include snapshot capture timing"
        );
        assert!(
            calibration_row["snapshot_validated_field_count"]
                .as_u64()
                .is_some_and(|count| count == snapshot_validation_field_count() as u64),
            "runtime_calibration row must report the validated snapshot field count"
        );
        assert_eq!(
            calibration_row["full_validation_trigger_ppm"].as_u64(),
            Some(u64::from(snapshot.full_validation_trigger_ppm))
        );
        assert_eq!(
            calibration_row["repair_trigger_ppm"].as_u64(),
            Some(u64::from(snapshot.repair_trigger_ppm))
        );
        assert_eq!(
            calibration_row["design_selected_probes"].as_u64(),
            Some(u64::from(snapshot.design_selected_probes))
        );
        assert_eq!(
            calibration_row["design_budget_ns"].as_u64(),
            Some(snapshot.design_budget_ns)
        );
        assert_eq!(
            calibration_row["sampled_risk_bonus_ppm"].as_u64(),
            Some(u64::from(snapshot.sampled_risk_bonus_ppm))
        );
        assert_eq!(
            calibration_row["policy_hash_prefix"].as_u64(),
            Some(snapshot.policy_hash_prefix)
        );

        let reverse_round_selection_row = parsed_rows
            .iter()
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_reverse_round_math_selection")
            })
            .expect("jsonl export must include reverse-round math selection debug rows");
        assert_common_row_contract(
            reverse_round_selection_row,
            "runtime_reverse_round_math_selection",
            "runtime_math",
            "runtime_math::reverse_round",
            "reverse_round::math_family_selection",
            "runtime_math::reverse_round::selection::",
        );

        let reverse_round_coverage_row = parsed_rows
            .iter()
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_reverse_round_coverage_milestone")
            })
            .expect("jsonl export must include reverse-round coverage milestone info rows");
        assert_common_row_contract(
            reverse_round_coverage_row,
            "runtime_reverse_round_coverage_milestone",
            "runtime_math",
            "runtime_math::reverse_round",
            "reverse_round::coverage_milestone",
            "runtime_math::reverse_round::coverage::",
        );

        let diversity_row = parsed_rows
            .iter()
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_reverse_round_diversity_violation")
            })
            .expect(
                "single-family exports should trigger reverse-round diversity violation errors",
            );
        assert_common_row_contract(
            diversity_row,
            "runtime_reverse_round_diversity_violation",
            "runtime_math",
            "runtime_math::reverse_round",
            "reverse_round::diversity_constraints",
            "runtime_math::reverse_round::diversity::",
        );
    }

    #[test]
    fn pressured_regime_can_apply_fast_allow_overload_policy() {
        let kernel = RuntimeMathKernel::new_for_causal_ablation(SafetyLevel::Strict, true, true);
        drive_pressure_sensor_to(&kernel, SystemRegime::Pressured);
        // Force the pre-policy action path through FullValidate so the pressured
        // policy branch can deterministically downshift to fast/allow.
        kernel.cached_localization_arm.store(2, Ordering::Relaxed);
        let count_before = kernel.cached_overload_policy_count.load(Ordering::Relaxed);

        let decision = kernel.decide(
            SafetyLevel::Strict,
            RuntimeContext {
                family: ApiFamily::PointerValidation,
                addr_hint: 0x1000,
                requested_bytes: 128,
                is_write: false,
                contention_hint: 80,
                bloom_negative: false,
            },
        );

        assert_eq!(decision.profile, ValidationProfile::Fast);
        assert_eq!(decision.action, MembraneAction::Allow);
        assert_eq!(
            kernel.cached_overload_policy_tag.load(Ordering::Relaxed),
            OVERLOAD_POLICY_PRESSURED_FAST_ALLOW
        );
        assert_eq!(
            kernel.cached_overload_policy_count.load(Ordering::Relaxed),
            count_before + 1
        );
    }

    #[test]
    fn overloaded_regime_applies_mode_specific_safe_fallback() {
        let strict_kernel = RuntimeMathKernel::new();
        drive_pressure_sensor_to(&strict_kernel, SystemRegime::Overloaded);
        strict_kernel
            .cached_localization_arm
            .store(2, Ordering::Relaxed);
        let strict_decision = strict_kernel.decide(
            SafetyLevel::Strict,
            RuntimeContext {
                family: ApiFamily::Allocator,
                addr_hint: 0x2200,
                requested_bytes: 256,
                is_write: false,
                contention_hint: 80,
                bloom_negative: false,
            },
        );
        assert_eq!(strict_decision.profile, ValidationProfile::Fast);
        assert_eq!(strict_decision.action, MembraneAction::Deny);
        assert_eq!(
            strict_kernel
                .cached_overload_policy_tag
                .load(Ordering::Relaxed),
            OVERLOAD_POLICY_OVERLOADED_SAFE_FALLBACK
        );

        let hardened_kernel = RuntimeMathKernel::new();
        drive_pressure_sensor_to(&hardened_kernel, SystemRegime::Overloaded);
        hardened_kernel
            .cached_localization_arm
            .store(2, Ordering::Relaxed);
        let hardened_decision = hardened_kernel.decide(
            SafetyLevel::Hardened,
            RuntimeContext {
                family: ApiFamily::Allocator,
                addr_hint: 0x3300,
                requested_bytes: 256,
                is_write: false,
                contention_hint: 80,
                bloom_negative: false,
            },
        );
        assert_eq!(hardened_decision.profile, ValidationProfile::Fast);
        assert_eq!(
            hardened_decision.action,
            MembraneAction::Repair(HealingAction::ReturnSafeDefault)
        );
        assert_eq!(
            hardened_kernel
                .cached_overload_policy_tag
                .load(Ordering::Relaxed),
            OVERLOAD_POLICY_OVERLOADED_SAFE_FALLBACK
        );
    }

    #[test]
    fn runtime_math_log_jsonl_exports_pressure_and_overload_policy_events() {
        let kernel = RuntimeMathKernel::new();
        drive_pressure_sensor_to(&kernel, SystemRegime::Overloaded);
        kernel.cached_localization_arm.store(2, Ordering::Relaxed);
        let decision = kernel.decide(
            SafetyLevel::Hardened,
            RuntimeContext {
                family: ApiFamily::Allocator,
                addr_hint: 0x4400,
                requested_bytes: 256,
                is_write: false,
                contention_hint: 80,
                bloom_negative: false,
            },
        );
        assert_eq!(
            decision.action,
            MembraneAction::Repair(HealingAction::ReturnSafeDefault)
        );

        let jsonl = kernel.export_runtime_math_log_jsonl(
            SafetyLevel::Hardened,
            "bd-w2c3.7",
            "pressure-overload",
        );
        let mut saw_pressure_sensor = false;
        let mut saw_overload_policy = false;
        for line in jsonl.lines().filter(|line| !line.trim().is_empty()) {
            let parsed: Value =
                serde_json::from_str(line).expect("each runtime log line must be valid JSON");
            match parsed.get("event").and_then(Value::as_str) {
                Some("runtime_pressure_sensor") => {
                    saw_pressure_sensor = true;
                    assert!(
                        parsed
                            .get("trace_id")
                            .and_then(Value::as_str)
                            .is_some_and(|trace_id| {
                                trace_id.starts_with("runtime_math::pressure::")
                            }),
                        "runtime_pressure_sensor trace_id must use canonical pressure scope"
                    );
                    assert_eq!(
                        parsed.get("schema_version").and_then(Value::as_str),
                        Some("1.0")
                    );
                    assert_eq!(
                        parsed.get("bead_id").and_then(Value::as_str),
                        Some("bd-w2c3.7")
                    );
                    assert_eq!(
                        parsed.get("scenario_id").and_then(Value::as_str),
                        Some("pressure-overload")
                    );
                    assert_eq!(
                        parsed.get("api_family").and_then(Value::as_str),
                        Some("runtime_math")
                    );
                    assert_eq!(
                        parsed.get("symbol").and_then(Value::as_str),
                        Some("runtime_math::pressure_sensor")
                    );
                    assert_eq!(
                        parsed.get("decision_path").and_then(Value::as_str),
                        Some("pressure_sensor::observe")
                    );
                    assert_eq!(
                        parsed
                            .get("artifact_refs")
                            .and_then(Value::as_array)
                            .and_then(|refs| refs.first())
                            .and_then(Value::as_str),
                        Some("crates/frankenlibc-membrane/src/runtime_math/mod.rs")
                    );
                    for required in [
                        "overload_state",
                        "degradation_active",
                        "pressure_score_milli",
                        "pressure_raw_score_milli",
                        "pressure_epoch",
                        "pressure_transition_count",
                        "overload_policy",
                        "overload_policy_count",
                    ] {
                        assert!(
                            parsed.get(required).is_some(),
                            "runtime_pressure_sensor missing `{required}`"
                        );
                    }
                    assert_eq!(
                        parsed.get("overload_policy").and_then(Value::as_str),
                        Some("overloaded_safe_fallback")
                    );
                }
                Some("runtime_overload_policy_applied") => {
                    saw_overload_policy = true;
                    assert!(
                        parsed
                            .get("trace_id")
                            .and_then(Value::as_str)
                            .is_some_and(|trace_id| {
                                trace_id.starts_with("runtime_math::overload_policy::")
                            }),
                        "runtime_overload_policy_applied trace_id must use canonical overload_policy scope"
                    );
                    assert_eq!(
                        parsed.get("schema_version").and_then(Value::as_str),
                        Some("1.0")
                    );
                    assert_eq!(
                        parsed.get("bead_id").and_then(Value::as_str),
                        Some("bd-w2c3.7")
                    );
                    assert_eq!(
                        parsed.get("scenario_id").and_then(Value::as_str),
                        Some("pressure-overload")
                    );
                    assert_eq!(
                        parsed.get("api_family").and_then(Value::as_str),
                        Some("runtime_math")
                    );
                    assert_eq!(
                        parsed.get("symbol").and_then(Value::as_str),
                        Some("runtime_math::degradation_policy")
                    );
                    assert_eq!(
                        parsed.get("decision_path").and_then(Value::as_str),
                        Some("pressure_sensor::degradation_policy")
                    );
                    assert_eq!(
                        parsed
                            .get("artifact_refs")
                            .and_then(Value::as_array)
                            .and_then(|refs| refs.first())
                            .and_then(Value::as_str),
                        Some("crates/frankenlibc-membrane/src/runtime_math/mod.rs")
                    );
                    assert_eq!(
                        parsed.get("overload_policy").and_then(Value::as_str),
                        Some("overloaded_safe_fallback")
                    );
                    assert!(
                        parsed
                            .get("overload_policy_count")
                            .and_then(Value::as_u64)
                            .is_some_and(|count| count > 0),
                        "overload policy application count must be positive"
                    );
                }
                _ => {}
            }
        }
        assert!(
            saw_pressure_sensor,
            "runtime log export must include runtime_pressure_sensor"
        );
        assert!(
            saw_overload_policy,
            "runtime log export must include runtime_overload_policy_applied when policy is active"
        );
    }

    #[test]
    fn runtime_math_log_jsonl_export_reports_certificate_load_outcomes() {
        let mut success_kernel = RuntimeMathKernel::new();
        let valid_artifact = policy_table::build_test_pcpt(&[]);
        success_kernel
            .load_policy_table(&valid_artifact)
            .expect("valid pcpt must load");
        let success_jsonl =
            success_kernel.export_runtime_math_log_jsonl(SafetyLevel::Strict, "bd-5vr.8", "ok");
        let success_row = success_jsonl
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<Value>(line).expect("runtime log line must parse"))
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_certificate_loaded")
            })
            .expect("successful load must emit runtime_certificate_loaded");
        assert!(
            success_row["trace_id"]
                .as_str()
                .is_some_and(|trace_id| trace_id.starts_with("runtime_math::certificate::"))
        );
        assert_eq!(success_row["schema_version"].as_str(), Some("1.0"));
        assert_eq!(success_row["bead_id"].as_str(), Some("bd-5vr.8"));
        assert_eq!(success_row["scenario_id"].as_str(), Some("ok"));
        assert_eq!(success_row["api_family"].as_str(), Some("runtime_math"));
        assert_eq!(success_row["symbol"].as_str(), Some("runtime_math::kernel"));
        assert_eq!(
            success_row["decision_path"].as_str(),
            Some("certificate::verify")
        );
        assert_eq!(success_row["verification"].as_str(), Some("pass"));
        assert_eq!(
            success_row["artifact_refs"]
                .as_array()
                .and_then(|refs| refs.first())
                .and_then(Value::as_str),
            Some("crates/frankenlibc-membrane/src/runtime_math/mod.rs")
        );

        let mut failure_kernel = RuntimeMathKernel::new();
        let mut invalid_artifact = policy_table::build_test_pcpt(&[]);
        invalid_artifact[120] ^= 0xFF;
        assert!(
            failure_kernel.load_policy_table(&invalid_artifact).is_err(),
            "tampered artifact must fail verification"
        );
        let failure_jsonl =
            failure_kernel.export_runtime_math_log_jsonl(SafetyLevel::Strict, "bd-5vr.8", "fail");
        let failure_row = failure_jsonl
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<Value>(line).expect("runtime log line must parse"))
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_certificate_verification_failed")
            })
            .expect("failed load must emit runtime_certificate_verification_failed");
        assert!(
            failure_row["trace_id"]
                .as_str()
                .is_some_and(|trace_id| trace_id.starts_with("runtime_math::certificate::"))
        );
        assert_eq!(failure_row["schema_version"].as_str(), Some("1.0"));
        assert_eq!(failure_row["bead_id"].as_str(), Some("bd-5vr.8"));
        assert_eq!(failure_row["scenario_id"].as_str(), Some("fail"));
        assert_eq!(failure_row["level"].as_str(), Some("error"));
        assert_eq!(failure_row["api_family"].as_str(), Some("runtime_math"));
        assert_eq!(failure_row["symbol"].as_str(), Some("runtime_math::kernel"));
        assert_eq!(
            failure_row["decision_path"].as_str(),
            Some("certificate::verify")
        );
        assert_eq!(failure_row["verification"].as_str(), Some("fail"));
        assert_eq!(
            failure_row["artifact_refs"]
                .as_array()
                .and_then(|refs| refs.first())
                .and_then(Value::as_str),
            Some("crates/frankenlibc-membrane/src/runtime_math/mod.rs")
        );
    }

    #[test]
    fn runtime_math_log_jsonl_exports_snapshot_regret_and_drift_alerts() {
        let kernel = RuntimeMathKernel::new();

        for _ in 0..20_000 {
            kernel.pareto.observe(
                SafetyLevel::Hardened,
                ApiFamily::Allocator,
                ValidationProfile::Fast,
                20_000,
                true,
                100_000,
            );
        }
        assert!(
            kernel.pareto.cap_enforcement_count() > 0,
            "pareto setup must saturate the regret budget"
        );

        {
            let mut padic = kernel.padic.lock();
            for _ in 0..(128 * 4) {
                padic.observe_f64(1.0);
            }
            for _ in 0..128 {
                padic.observe_f64(f64::INFINITY);
            }
            assert!(
                padic.drift_count() > 0,
                "padic setup must produce at least one drift event"
            );
        }

        let jsonl = kernel.export_runtime_math_log_jsonl(
            SafetyLevel::Hardened,
            "bd-epeg",
            "snapshot-regret-drift",
        );
        let rows: Vec<Value> = jsonl
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<Value>(line).expect("runtime log line must parse"))
            .collect();

        let snapshot_row = rows
            .iter()
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_snapshot")
            })
            .expect("runtime log export must include a runtime_snapshot row");
        assert_eq!(snapshot_row["bead_id"].as_str(), Some("bd-epeg"));
        assert_eq!(
            snapshot_row["scenario_id"].as_str(),
            Some("snapshot-regret-drift")
        );
        assert_eq!(snapshot_row["schema_version"].as_str(), Some("1.0"));
        assert_eq!(snapshot_row["api_family"].as_str(), Some("runtime_math"));
        assert_eq!(
            snapshot_row["symbol"].as_str(),
            Some("runtime_math::kernel")
        );
        assert_eq!(
            snapshot_row["decision_path"].as_str(),
            Some("snapshot::state")
        );
        assert!(
            snapshot_row["quarantine_depth"].as_u64().is_some(),
            "runtime snapshot must export allocator quarantine depth"
        );
        assert!(
            snapshot_row["arena_utilization_ppm"].as_u64().is_some(),
            "runtime snapshot must export allocator arena utilization"
        );
        assert!(
            snapshot_row["trace_id"]
                .as_str()
                .is_some_and(|trace_id| trace_id.starts_with("runtime_math::snapshot::"))
        );
        assert_eq!(
            snapshot_row["artifact_refs"]
                .as_array()
                .and_then(|refs| refs.first())
                .and_then(Value::as_str),
            Some("crates/frankenlibc-membrane/src/runtime_math/mod.rs")
        );

        let regret_row = rows
            .iter()
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_regret_alert")
            })
            .expect(
                "runtime log export must include runtime_regret_alert when pareto is saturated",
            );
        assert_eq!(regret_row["bead_id"].as_str(), Some("bd-epeg"));
        assert_eq!(
            regret_row["scenario_id"].as_str(),
            Some("snapshot-regret-drift")
        );
        assert_eq!(regret_row["schema_version"].as_str(), Some("1.0"));
        assert_eq!(regret_row["api_family"].as_str(), Some("runtime_math"));
        assert_eq!(regret_row["symbol"].as_str(), Some("runtime_math::kernel"));
        assert_eq!(regret_row["decision_path"].as_str(), Some("pareto::regret"));
        assert!(
            regret_row["trace_id"]
                .as_str()
                .is_some_and(|trace_id| trace_id.starts_with("runtime_math::regret::"))
        );
        assert_eq!(
            regret_row["artifact_refs"]
                .as_array()
                .and_then(|refs| refs.first())
                .and_then(Value::as_str),
            Some("crates/frankenlibc-membrane/src/runtime_math/mod.rs")
        );
        assert!(
            regret_row["pareto_cap_enforcements"]
                .as_u64()
                .is_some_and(|count| count > 0),
            "runtime_regret_alert must report positive cap enforcement count"
        );
        assert!(
            regret_row["pareto_exhausted_families"]
                .as_u64()
                .is_some_and(|count| count > 0),
            "runtime_regret_alert must report at least one exhausted family"
        );

        let drift_row = rows
            .iter()
            .find(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_drift_alert")
            })
            .expect(
                "runtime log export must include runtime_drift_alert when padic drift is active",
            );
        assert_eq!(drift_row["bead_id"].as_str(), Some("bd-epeg"));
        assert_eq!(
            drift_row["scenario_id"].as_str(),
            Some("snapshot-regret-drift")
        );
        assert_eq!(drift_row["schema_version"].as_str(), Some("1.0"));
        assert_eq!(drift_row["api_family"].as_str(), Some("runtime_math"));
        assert_eq!(drift_row["symbol"].as_str(), Some("runtime_math::kernel"));
        assert_eq!(drift_row["decision_path"].as_str(), Some("drift::monitor"));
        assert!(
            drift_row["trace_id"]
                .as_str()
                .is_some_and(|trace_id| trace_id.starts_with("runtime_math::drift::"))
        );
        assert_eq!(
            drift_row["artifact_refs"]
                .as_array()
                .and_then(|refs| refs.first())
                .and_then(Value::as_str),
            Some("crates/frankenlibc-membrane/src/runtime_math/mod.rs")
        );
        assert!(
            drift_row["padic_drift_count"]
                .as_u64()
                .is_some_and(|count| count > 0),
            "runtime_drift_alert must report positive padic drift count"
        );
    }

    #[test]
    fn snapshot_range_violations_identify_out_of_contract_fields() {
        let kernel = RuntimeMathKernel::new();
        let mut snapshot = kernel.snapshot(SafetyLevel::Strict);
        snapshot.full_validation_trigger_ppm = 1_200_000;
        snapshot.conformal_empirical_coverage = 1.2;
        snapshot.spectral_edge_ratio = -1.0;

        let violations = snapshot_range_violations(&snapshot);
        let fields: Vec<&str> = violations.iter().map(|(field, ..)| *field).collect();
        assert!(
            fields.contains(&"full_validation_trigger_ppm"),
            "must flag out-of-range full_validation_trigger_ppm"
        );
        assert!(
            fields.contains(&"conformal_empirical_coverage"),
            "must flag out-of-range conformal coverage"
        );
        assert!(
            fields.contains(&"spectral_edge_ratio"),
            "must flag negative spectral edge ratio"
        );
    }

    #[test]
    fn snapshot_range_violations_identify_pressure_and_policy_contract_drift() {
        let kernel = RuntimeMathKernel::new();
        let mut snapshot = kernel.snapshot(SafetyLevel::Strict);
        snapshot.pressure_regime_code = 99;
        snapshot.pressure_score_milli = 200_000;
        snapshot.pressure_raw_score_milli = 200_000;
        snapshot.overload_policy_tag = 99;

        let violations = snapshot_range_violations(&snapshot);
        let fields: Vec<&str> = violations.iter().map(|(field, ..)| *field).collect();
        assert!(
            fields.contains(&"pressure_regime_code"),
            "must flag out-of-range pressure_regime_code"
        );
        assert!(
            fields.contains(&"pressure_score_milli"),
            "must flag out-of-range pressure_score_milli"
        );
        assert!(
            fields.contains(&"pressure_raw_score_milli"),
            "must flag out-of-range pressure_raw_score_milli"
        );
        assert!(
            fields.contains(&"overload_policy_tag"),
            "must flag out-of-range overload_policy_tag"
        );
    }

    #[test]
    fn runtime_math_log_jsonl_exports_snapshot_field_range_violations() {
        let kernel = RuntimeMathKernel::new();
        kernel.cached_pressure_regime.store(99, Ordering::Relaxed);
        kernel
            .cached_pressure_score_milli
            .store(200_000, Ordering::Relaxed);
        kernel
            .cached_pressure_raw_score_milli
            .store(200_000, Ordering::Relaxed);
        kernel
            .cached_overload_policy_tag
            .store(99, Ordering::Relaxed);

        let jsonl = kernel.export_runtime_math_log_jsonl(
            SafetyLevel::Strict,
            "bd-epeg",
            "snapshot-range-violations",
        );

        let violation_rows: Vec<Value> = jsonl
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<Value>(line).expect("runtime log line must parse"))
            .filter(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_snapshot_field_out_of_range")
            })
            .collect();

        assert_eq!(
            violation_rows.len(),
            4,
            "expected one warning row per invalid snapshot field"
        );

        let mut seen_fields = BTreeSet::new();
        for row in &violation_rows {
            assert_eq!(row["bead_id"].as_str(), Some("bd-epeg"));
            assert_eq!(
                row["scenario_id"].as_str(),
                Some("snapshot-range-violations")
            );
            assert_eq!(row["schema_version"].as_str(), Some("1.0"));
            assert_eq!(row["level"].as_str(), Some("warn"));
            assert_eq!(row["api_family"].as_str(), Some("runtime_math"));
            assert_eq!(row["symbol"].as_str(), Some("runtime_math::kernel"));
            assert_eq!(
                row["decision_path"].as_str(),
                Some("snapshot::validate_fields")
            );
            assert!(
                row["trace_id"].as_str().is_some_and(|trace_id| {
                    trace_id.starts_with("runtime_math::snapshot::range::")
                }),
                "snapshot violation trace_id must use canonical range scope"
            );
            assert_eq!(
                row["artifact_refs"]
                    .as_array()
                    .and_then(|refs| refs.first())
                    .and_then(Value::as_str),
                Some("crates/frankenlibc-membrane/src/runtime_math/mod.rs")
            );
            let field = row["field"]
                .as_str()
                .expect("violation row must include field name");
            seen_fields.insert(field.to_string());
            match field {
                "pressure_regime_code" => {
                    assert_eq!(row["observed"].as_u64(), Some(99));
                    assert_eq!(row["min_allowed"].as_f64(), Some(0.0));
                    assert_eq!(
                        row["max_allowed"].as_f64(),
                        Some(f64::from(PRESSURE_REGIME_RECOVERY))
                    );
                }
                "pressure_score_milli" | "pressure_raw_score_milli" => {
                    assert_eq!(row["observed"].as_u64(), Some(200_000));
                    assert_eq!(row["min_allowed"].as_f64(), Some(0.0));
                    assert_eq!(row["max_allowed"].as_f64(), Some(100_000.0));
                }
                "overload_policy_tag" => {
                    assert_eq!(row["observed"].as_u64(), Some(99));
                    assert_eq!(row["min_allowed"].as_f64(), Some(0.0));
                    assert_eq!(
                        row["max_allowed"].as_f64(),
                        Some(f64::from(OVERLOAD_POLICY_OVERLOADED_SAFE_FALLBACK))
                    );
                }
                other => panic!("unexpected snapshot violation field {other}"),
            }
        }

        assert_eq!(
            seen_fields,
            BTreeSet::from([
                "overload_policy_tag".to_string(),
                "pressure_raw_score_milli".to_string(),
                "pressure_regime_code".to_string(),
                "pressure_score_milli".to_string(),
            ])
        );
    }

    #[test]
    fn snapshot_literal_never_relocks_summary_mutexes() {
        let src = include_str!("mod.rs");
        let snapshot_fn_start = src
            .find("pub fn snapshot(&self, mode: SafetyLevel) -> RuntimeKernelSnapshot")
            .expect("snapshot function signature must exist");
        let snapshot_tail = &src[snapshot_fn_start..];
        let resample_fn_start = snapshot_tail
            .find("fn resample_high_order_kernels(&self, mode: SafetyLevel, ctx: RuntimeContext) {")
            .expect("resample function must follow snapshot");
        let snapshot_src = &snapshot_tail[..resample_fn_start];

        let struct_start = snapshot_src
            .find("RuntimeKernelSnapshot {\n            schema_version:")
            .expect("snapshot must build RuntimeKernelSnapshot struct literal");
        let struct_literal = &snapshot_src[struct_start..];
        assert!(
            !struct_literal.contains(".lock()"),
            "snapshot struct literal must only read cached locals; direct mutex locking in the literal can deadlock"
        );

        for needle in [
            "let tropical_full_wcl_ns = self.tropical.lock().worst_case_bound(PipelinePath::Full);",
            "let spectral_sig = self.spectral.lock().signature();",
            "let rp_summary = self.rough_path.lock().summary();",
            "let bridge_summary = self.bridge.lock().summary();",
            "let hji_summary = self.hji.lock().summary();",
            "let mfg_summary = self.mfg.lock().summary();",
            "let padic_summary = self.padic.lock().summary();",
            "let symplectic_summary = self.symplectic.lock().summary();",
            "let topos_summary = self.topos.lock().summary();",
            "let audit_summary = self.audit.lock().summary();",
            "let changepoint_summary = self.changepoint.lock().summary();",
            "let conformal_summary = self.conformal.lock().summary();",
            "let design_summary = self.design.lock().summary();",
            "let sparse_summary = self.sparse.lock().summary();",
            "let equivariant_summary = self.equivariant.lock().summary();",
            "let ktheory_summary = self.ktheory.lock().summary();",
            "let covering_summary = self.covering.lock().summary();",
            "let tstructure_summary = self.tstructure.lock().summary();",
            "let atiyah_bott_summary = self.atiyah_bott.lock().summary();",
            "let pomdp_summary = self.pomdp.lock().summary();",
            "let sos_summary = self.sos.lock().summary();",
            "let admm_summary = self.admm.lock().summary();",
            "let obstruction_summary = self.obstruction.lock().summary();",
            "let operator_norm_summary = self.operator_norm.lock().summary();",
            "let provenance_snapshot = self.provenance.lock().snapshot();",
            "let grobner_snapshot = self.grobner.lock().snapshot();",
            "let grothendieck_snapshot = self.grothendieck.lock().snapshot();",
            "let malliavin_summary = self.malliavin.lock().summary();",
            "let info_geo_summary = self.info_geometry.lock().summary();",
            "let matrix_conc_summary = self.matrix_concentration.lock().summary();",
            "let nerve_summary = self.nerve_complex.lock().summary();",
            "let wasserstein_summary = self.wasserstein.lock().summary();",
            "let mmd_summary = self.kernel_mmd.lock().summary();",
            "let microlocal_summary = self.microlocal.lock().summary();",
            "let serre_summary = self.serre.lock().summary();",
            "let clifford_summary = self.clifford.lock().summary();",
            "let coupling_summary = self.coupling.lock().summary();",
            "let loss_summary = self.loss_minimizer.lock().summary();",
        ] {
            assert_eq!(
                snapshot_src.matches(needle).count(),
                1,
                "snapshot must cache exactly one local for `{needle}` before struct construction"
            );
        }
    }

    #[test]
    fn runtime_kernel_snapshot_schema_and_literal_cover_all_fields() {
        let src = include_str!("mod.rs");
        let schema_doc = include_str!("runtime_kernel_snapshot_schema.md");
        let struct_fields = snapshot_struct_field_names(src);
        let expected_fields = struct_fields.len();
        assert!(
            expected_fields >= 154,
            "RuntimeKernelSnapshot must include at least the 154 baseline fields"
        );

        let snapshot_fn_start = src
            .find("pub fn snapshot(&self, mode: SafetyLevel) -> RuntimeKernelSnapshot")
            .expect("snapshot function signature must exist");
        let snapshot_tail = &src[snapshot_fn_start..];
        let resample_fn_start = snapshot_tail
            .find("fn resample_high_order_kernels(&self, mode: SafetyLevel, ctx: RuntimeContext) {")
            .expect("resample function must follow snapshot");
        let snapshot_src = &snapshot_tail[..resample_fn_start];
        let literal_fields = snapshot_literal_field_counts(snapshot_src);

        let struct_field_set: BTreeSet<_> = struct_fields.iter().cloned().collect();
        let literal_field_set: BTreeSet<_> = literal_fields.keys().cloned().collect();
        let missing_in_literal: Vec<_> = struct_field_set
            .difference(&literal_field_set)
            .cloned()
            .collect();
        let extra_in_literal: Vec<_> = literal_field_set
            .difference(&struct_field_set)
            .cloned()
            .collect();
        assert!(
            missing_in_literal.is_empty() && extra_in_literal.is_empty(),
            "snapshot literal field mismatch; missing={missing_in_literal:?}, extra={extra_in_literal:?}"
        );

        for field in &struct_field_set {
            assert_eq!(
                literal_fields.get(field),
                Some(&1usize),
                "snapshot literal must assign `{field}` exactly once"
            );
        }

        let schema_field_set: BTreeSet<_> = snapshot_schema_field_names(schema_doc)
            .into_iter()
            .collect();
        for field in &schema_field_set {
            assert!(
                struct_field_set.contains(field),
                "schema references unknown RuntimeKernelSnapshot field `{field}`"
            );
        }
    }

    #[test]
    fn snapshot_contract_ranges_are_sane_for_fresh_kernel() {
        let kernel = RuntimeMathKernel::new();
        let snap = kernel.snapshot(SafetyLevel::Strict);

        assert_eq!(snap.schema_version, RUNTIME_KERNEL_SNAPSHOT_SCHEMA_VERSION);
        assert!(snap.full_validation_trigger_ppm <= 1_000_000);
        assert!(snap.repair_trigger_ppm <= 1_000_000);
        assert!(snap.sampled_risk_bonus_ppm <= 1_000_000);
        assert!(snap.pressure_regime_code <= PRESSURE_REGIME_RECOVERY);
        assert!(snap.pressure_score_milli <= 100_000);
        assert!(snap.pressure_raw_score_milli <= 100_000);
        assert!(snap.overload_policy_tag <= OVERLOAD_POLICY_OVERLOADED_SAFE_FALLBACK);
        assert!(snap.overload_policy_count <= snap.decisions);
        assert!(snap.design_identifiability_ppm <= 1_000_000);
        assert!(snap.fusion_bonus_ppm <= 1_000_000);
        assert!(snap.fusion_drift_ppm <= 1_000_000);
        assert!(snap.fusion_entropy_milli <= 1_000);
        assert!(snap.loss_posterior_adverse_ppm <= 1_000_000);
        assert!(snap.loss_recommended_action <= 3);
        assert!(snap.loss_competing_action <= 3);
        assert!((0.0..=1.0).contains(&snap.topos_violation_rate));
        assert!((0.0..=1.0).contains(&snap.covering_coverage_fraction));
        assert!((0.0..=1.0).contains(&snap.pac_bayes_bound));
        assert!((0.0..=1.0).contains(&snap.dobrushin_max_contraction));
        assert!((0.0..=1.0).contains(&snap.dobrushin_mean_contraction));
        assert!((0.0..=1.0).contains(&snap.submodular_coverage_ratio));
        assert!((0.0..=1.0).contains(&snap.bifurcation_max_sensitivity));
        assert!((0.0..=1.0).contains(&snap.bifurcation_mean_sensitivity));
        assert!((0.0..=1.0).contains(&snap.entropy_rate_ratio));
        assert!(snap.sobol_augmented_mask & !Probe::all_mask() == 0);

        for value in [
            snap.spectral_edge_ratio,
            snap.persistence_entropy,
            snap.bridge_transport_distance,
            snap.hji_safety_value,
            snap.padic_ultrametric_distance,
            snap.audit_martingale_value,
            snap.info_geo_geodesic_distance,
            snap.info_geo_max_controller_distance,
            snap.matrix_conc_spectral_deviation,
            snap.matrix_conc_bernstein_bound,
        ] {
            assert!(value.is_finite(), "snapshot values must remain finite");
        }
    }

    #[test]
    fn snapshot_decision_and_evidence_counters_are_monotone() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext::pointer_validation(0x1000, false);

        let snap0 = kernel.snapshot(SafetyLevel::Hardened);
        for _ in 0..8193 {
            let _ = kernel.decide(SafetyLevel::Hardened, ctx);
        }
        let snap1 = kernel.snapshot(SafetyLevel::Hardened);
        for _ in 0..8193 {
            let _ = kernel.decide(SafetyLevel::Hardened, ctx);
        }
        let snap2 = kernel.snapshot(SafetyLevel::Hardened);

        assert!(snap1.decisions >= snap0.decisions);
        assert!(snap2.decisions >= snap1.decisions);
        assert!(snap1.evidence_seqno >= snap0.evidence_seqno);
        assert!(snap2.evidence_seqno >= snap1.evidence_seqno);
        assert!(snap2.evidence_max_epoch >= snap1.evidence_max_epoch);
    }

    #[test]
    fn decision_telemetry_snapshot_empty_has_consistent_zero_counts() {
        let kernel = RuntimeMathKernel::new();
        let telemetry = kernel.decision_telemetry_snapshot();

        assert_eq!(telemetry.decisions, 0);
        assert_eq!(sum_u64_array(&telemetry.mode_decision_counts), 0);
        assert_eq!(sum_u64_array(&telemetry.action_counts), 0);
        assert_eq!(sum_u64_array(&telemetry.profile_counts), 0);
        assert_eq!(sum_u64_matrix(&telemetry.mode_action_counts), 0);
        assert_eq!(sum_u64_matrix(&telemetry.family_action_counts), 0);
        assert_eq!(sum_u64_matrix(&telemetry.mode_profile_counts), 0);
        assert_eq!(sum_u64_matrix(&telemetry.family_profile_counts), 0);
        assert_eq!(sum_u64_array(&telemetry.repair_action_counts), 0);
        assert!(!telemetry.missing_decision_telemetry());

        let mut missing = RuntimeDecisionTelemetrySnapshot::empty();
        missing.decisions = 1;
        assert!(missing.missing_decision_telemetry());
    }

    #[test]
    fn decision_telemetry_tracks_mode_family_profile_action_and_repair() {
        let kernel = RuntimeMathKernel::new();
        let strict_ctx = RuntimeContext::pointer_validation(0x1000, false);
        let strict_decision = kernel.decide(SafetyLevel::Strict, strict_ctx);
        assert_eq!(strict_decision.action, MembraneAction::Allow);

        drive_pressure_sensor_to(&kernel, SystemRegime::Overloaded);
        kernel.cached_localization_arm.store(2, Ordering::Relaxed);
        let hardened_ctx = RuntimeContext {
            family: ApiFamily::Allocator,
            addr_hint: 0x3300,
            requested_bytes: 256,
            is_write: false,
            contention_hint: 80,
            bloom_negative: false,
        };
        let hardened_decision = kernel.decide(SafetyLevel::Hardened, hardened_ctx);
        assert_eq!(
            hardened_decision.action,
            MembraneAction::Repair(HealingAction::ReturnSafeDefault)
        );

        let telemetry = kernel.decision_telemetry_snapshot();
        let strict_idx = mode_telemetry_index(SafetyLevel::Strict);
        let hardened_idx = mode_telemetry_index(SafetyLevel::Hardened);
        let strict_action_idx = action_telemetry_index(strict_decision.action);
        let hardened_action_idx = action_telemetry_index(hardened_decision.action);
        let strict_profile_idx = profile_telemetry_index(strict_decision.profile);
        let hardened_profile_idx = profile_telemetry_index(hardened_decision.profile);
        let repair_idx = repair_action_telemetry_index(HealingAction::ReturnSafeDefault);

        assert_eq!(telemetry.decisions, 2);
        assert_eq!(telemetry.mode_decision_counts[strict_idx], 1);
        assert_eq!(telemetry.mode_decision_counts[hardened_idx], 1);
        assert_eq!(telemetry.action_counts[strict_action_idx], 1);
        assert_eq!(telemetry.action_counts[hardened_action_idx], 1);
        assert_eq!(
            telemetry.family_action_counts[ApiFamily::PointerValidation as usize]
                [strict_action_idx],
            1
        );
        assert_eq!(
            telemetry.family_action_counts[ApiFamily::Allocator as usize][hardened_action_idx],
            1
        );
        assert_eq!(
            telemetry.mode_profile_counts[strict_idx][strict_profile_idx],
            1
        );
        assert_eq!(
            telemetry.mode_profile_counts[hardened_idx][hardened_profile_idx],
            1
        );
        assert_eq!(
            sum_u64_array(&telemetry.profile_counts),
            telemetry.decisions
        );
        assert_eq!(
            telemetry.profile_counts[strict_profile_idx],
            u64::from(strict_profile_idx == hardened_profile_idx) + 1
        );
        assert_eq!(telemetry.repair_action_counts[repair_idx], 1);
        assert!(!telemetry.missing_decision_telemetry());
    }

    #[test]
    fn decision_telemetry_reports_tls_cache_deltas_without_decisions() {
        let kernel = RuntimeMathKernel::new();
        let _ = kernel.decision_telemetry_snapshot();
        crate::metrics::MembraneMetrics::inc(&crate::metrics::global_metrics().tls_cache_hits);
        crate::metrics::MembraneMetrics::inc(&crate::metrics::global_metrics().tls_cache_misses);

        let telemetry = kernel.decision_telemetry_snapshot();

        assert_eq!(telemetry.decisions, 0);
        assert!(telemetry.tls_cache_hit_delta >= 1);
        assert!(telemetry.tls_cache_miss_delta >= 1);
        assert!(!telemetry.missing_decision_telemetry());
    }

    #[test]
    fn runtime_math_log_jsonl_exports_decision_telemetry_snapshot() {
        let kernel = RuntimeMathKernel::new();
        let _ = kernel.decide(
            SafetyLevel::Strict,
            RuntimeContext::pointer_validation(0x1000, false),
        );

        let jsonl =
            kernel.export_runtime_math_log_jsonl(SafetyLevel::Strict, "bd-pplfu", "telemetry");
        let rows: Vec<Value> = jsonl
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| serde_json::from_str::<Value>(line).expect("runtime log line must parse"))
            .filter(|row| {
                row.get("event")
                    .and_then(Value::as_str)
                    .is_some_and(|event| event == "runtime_decision_telemetry_snapshot")
            })
            .collect();

        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row["bead_id"].as_str(), Some("bd-pplfu"));
        assert_eq!(row["scenario_id"].as_str(), Some("telemetry"));
        assert_eq!(
            row["decision_path"].as_str(),
            Some("snapshot::decision_telemetry")
        );
        assert_eq!(row["missing_telemetry"].as_bool(), Some(false));
        assert_eq!(row["decisions"].as_u64(), Some(1));
        assert_eq!(
            row["mode_decision_counts"]
                .as_array()
                .map(std::vec::Vec::len),
            Some(RUNTIME_DECISION_TELEMETRY_MODE_COUNT)
        );
        assert_eq!(
            row["action_counts"].as_array().map(std::vec::Vec::len),
            Some(RUNTIME_DECISION_TELEMETRY_ACTION_COUNT)
        );
        assert_eq!(
            row["family_action_counts"]
                .as_array()
                .map(std::vec::Vec::len),
            Some(ApiFamily::COUNT)
        );
        assert_eq!(
            row["profile_counts"].as_array().map(std::vec::Vec::len),
            Some(RUNTIME_DECISION_TELEMETRY_PROFILE_COUNT)
        );
        assert!(row.get("tls_cache_hit_delta").is_some());
        assert!(row.get("tls_cache_miss_delta").is_some());
    }

    #[test]
    fn decision_card_export_json_roundtrip_preserves_payload() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        for _ in 0..16385 {
            let _ = kernel.decide(SafetyLevel::Hardened, ctx);
        }

        let export = RuntimeKernelFramework::export_decision_cards_json(&kernel);
        let parsed: Value =
            serde_json::from_str(&export).expect("decision card export must be valid JSON");
        let cards = parsed
            .get("cards")
            .and_then(Value::as_array)
            .expect("decision cards export must contain `cards` array");
        assert!(!cards.is_empty(), "decision card export must not be empty");
        assert!(
            cards.iter().all(|card| card.get("loss_evidence").is_some()),
            "every decision card must include loss_evidence (object or null)"
        );

        let roundtrip = serde_json::to_string(&parsed).expect("roundtrip JSON should serialize");
        let reparsed: Value =
            serde_json::from_str(&roundtrip).expect("roundtrip JSON should parse");
        assert_eq!(
            parsed, reparsed,
            "decision card JSON roundtrip must be lossless"
        );
    }

    #[test]
    fn deterministic_replay_produces_identical_decisions_and_evidence() {
        let k1 = RuntimeMathKernel::new();
        let k2 = RuntimeMathKernel::new();

        let script = [
            (
                SafetyLevel::Strict,
                RuntimeContext::pointer_validation(0x1000, false),
                32u64,
                false,
            ),
            (
                SafetyLevel::Hardened,
                RuntimeContext {
                    family: ApiFamily::Allocator,
                    addr_hint: 0x2200,
                    requested_bytes: 96,
                    is_write: true,
                    contention_hint: 2,
                    bloom_negative: false,
                },
                48u64,
                true,
            ),
            (
                SafetyLevel::Hardened,
                RuntimeContext {
                    family: ApiFamily::StringMemory,
                    addr_hint: 0x3300,
                    requested_bytes: 64,
                    is_write: false,
                    contention_hint: 1,
                    bloom_negative: true,
                },
                20u64,
                false,
            ),
            (
                SafetyLevel::Strict,
                RuntimeContext {
                    family: ApiFamily::IoFd,
                    addr_hint: 0x4400,
                    requested_bytes: 4096,
                    is_write: true,
                    contention_hint: 0,
                    bloom_negative: false,
                },
                75u64,
                true,
            ),
        ];

        let mut trace1 = Vec::new();
        let mut trace2 = Vec::new();
        for round in 0..512 {
            let (mode, ctx, estimated_cost_ns, adverse) = script[round % script.len()];
            let d1 = k1.decide(mode, ctx);
            let d2 = k2.decide(mode, ctx);
            trace1.push(d1);
            trace2.push(d2);

            k1.observe_validation_result(mode, ctx.family, d1.profile, estimated_cost_ns, adverse);
            k2.observe_validation_result(mode, ctx.family, d2.profile, estimated_cost_ns, adverse);
        }

        assert_eq!(
            trace1, trace2,
            "same (mode,input,event) replay must produce identical decisions"
        );
        assert_eq!(
            RuntimeKernelFramework::evidence_contract_snapshot(&k1),
            RuntimeKernelFramework::evidence_contract_snapshot(&k2),
            "same replay must produce identical evidence counters"
        );
    }

    #[test]
    fn raptorq_redundancy_budget_survives_target_loss_fraction() {
        const K_SOURCE: u16 = 256;
        const OVERHEAD_PERCENT: u16 = 20;
        const TARGET_LOSS_PPM: u32 = 100_000; // 10%

        let repair_count = evidence::derive_repair_symbol_count_v1(K_SOURCE, OVERHEAD_PERCENT);
        assert!(
            repair_count >= evidence::SLACK_DECODE_V1,
            "repair count must include at least decode slack"
        );

        let tolerated_loss_ppm = evidence::loss_fraction_max_ppm_v1(K_SOURCE, repair_count);
        assert!(
            tolerated_loss_ppm >= TARGET_LOSS_PPM,
            "expected >= {}ppm tolerated loss; got {}ppm (K={}, overhead={}%, R={})",
            TARGET_LOSS_PPM,
            tolerated_loss_ppm,
            K_SOURCE,
            OVERHEAD_PERCENT,
            repair_count
        );

        let epoch_seed = 0x0BAD_F00D_DEAD_BEEFu64;
        let mut source_payloads = vec![[0u8; evidence::EVIDENCE_SYMBOL_SIZE_T]; K_SOURCE as usize];
        for (idx, payload) in source_payloads.iter_mut().enumerate() {
            *payload = [idx as u8; evidence::EVIDENCE_SYMBOL_SIZE_T];
        }

        let repairs =
            evidence::generate_repair_payloads_v1(epoch_seed, &source_payloads, OVERHEAD_PERCENT);
        let repairs_again =
            evidence::generate_repair_payloads_v1(epoch_seed, &source_payloads, OVERHEAD_PERCENT);
        assert_eq!(
            repairs, repairs_again,
            "repair payload generation must be deterministic"
        );
        assert_eq!(
            repairs.len(),
            repair_count as usize,
            "repair payload count must match derive_repair_symbol_count_v1"
        );
        assert_eq!(
            repairs.first().map(|(esi, _)| *esi),
            Some(K_SOURCE),
            "first repair ESI must start at K_source"
        );
        assert_eq!(
            repairs.last().map(|(esi, _)| *esi),
            Some(K_SOURCE + repair_count - 1),
            "last repair ESI must end at K_source + R - 1"
        );
    }

    #[test]
    fn observe_validation_result_records_all_probe_anomalies() {
        let src = include_str!("mod.rs");
        let observe_start = src
            .find("pub fn observe_validation_result(")
            .expect("observe_validation_result must exist");
        let observe_tail = &src[observe_start..];
        let observe_end = observe_tail
            .find("/// Record overlap information for cross-shard consistency checks.")
            .expect("observe_validation_result end marker must exist");
        let observe_src = &observe_tail[..observe_end];

        for needle in [
            "if let Some(flag) = spectral_anomaly {\n                design.record_probe(Probe::Spectral, flag);",
            "if let Some(flag) = rough_anomaly {\n                design.record_probe(Probe::RoughPath, flag);",
            "if let Some(flag) = persistence_anomaly {\n                design.record_probe(Probe::Persistence, flag);",
            "if let Some(flag) = anytime_anomaly {\n                design.record_probe(Probe::Anytime, flag);",
            "if let Some(flag) = cvar_anomaly {\n                design.record_probe(Probe::Cvar, flag);",
            "if let Some(flag) = bridge_anomaly {\n                design.record_probe(Probe::Bridge, flag);",
            "if let Some(flag) = ld_anomaly {\n                design.record_probe(Probe::LargeDeviations, flag);",
            "if let Some(flag) = hji_anomaly {\n                design.record_probe(Probe::Hji, flag);",
            "if let Some(flag) = mfg_anomaly {\n                design.record_probe(Probe::MeanField, flag);",
            "if let Some(flag) = padic_anomaly {\n                design.record_probe(Probe::Padic, flag);",
            "if let Some(flag) = symplectic_anomaly {\n                design.record_probe(Probe::Symplectic, flag);",
            "if let Some(flag) = topos_anomaly {\n                design.record_probe(Probe::HigherTopos, flag);",
            "if let Some(flag) = audit_anomaly {\n                design.record_probe(Probe::CommitmentAudit, flag);",
            "if let Some(flag) = changepoint_anomaly {\n                design.record_probe(Probe::Changepoint, flag);",
            "if let Some(flag) = conformal_anomaly {\n                design.record_probe(Probe::Conformal, flag);",
            "if let Some(flag) = loss_minimizer_anomaly {\n                design.record_probe(Probe::LossMinimizer, flag);",
            "if let Some(flag) = coupling_anomaly {\n                design.record_probe(Probe::Coupling, flag);",
        ] {
            assert!(
                observe_src.contains(needle),
                "observe_validation_result must feed design kernel with `{needle}`"
            );
        }
    }

    #[test]
    fn high_risk_aggregation_literals_are_lock_free() {
        let src = include_str!("mod.rs");
        let observe_start = src
            .find("pub fn observe_validation_result(")
            .expect("observe_validation_result must exist");
        let observe_tail = &src[observe_start..];
        let observe_end = observe_tail
            .find("/// Record overlap information for cross-shard consistency checks.")
            .expect("observe_validation_result end marker must exist");
        let observe_src = &observe_tail[..observe_end];

        let base_start = observe_src
            .find("let base_severity: [u8; BASE_SEVERITY_LEN] = [")
            .expect("base_severity literal must exist");
        let base_tail = &observe_src[base_start..];
        let base_end = base_tail
            .find("];")
            .expect("base_severity literal must terminate");
        let base_literal = &base_tail[..base_end + 2];
        assert!(
            !base_literal.contains(".lock()"),
            "base_severity aggregation must use cached atomics only (no locking in literal)"
        );

        let fusion_start = observe_src
            .find("let mut severity = [0u8; fusion::SIGNALS];")
            .expect("fusion severity buffer must exist");
        let fusion_tail = &observe_src[fusion_start..];
        let fusion_end = fusion_tail
            .find("let summary = {")
            .expect("fusion summary acquisition block must exist");
        let fusion_literal = &fusion_tail[..fusion_end];
        assert!(
            !fusion_literal.contains(".lock()"),
            "fusion severity aggregation must use cached atomics only (no locking in literal)"
        );
    }

    #[test]
    fn grobner_state_vector_literal_is_lock_free() {
        let src = include_str!("mod.rs");
        let observe_start = src
            .find("pub fn observe_validation_result(")
            .expect("observe_validation_result must exist");
        let observe_tail = &src[observe_start..];
        let observe_end = observe_tail
            .find("/// Record overlap information for cross-shard consistency checks.")
            .expect("observe_validation_result end marker must exist");
        let observe_src = &observe_tail[..observe_end];

        let state_vec_start = observe_src
            .find("let state_vec = [")
            .expect("grobner state_vec literal must exist");
        let state_vec_tail = &observe_src[state_vec_start..];
        let state_vec_end = state_vec_tail
            .find("];")
            .expect("grobner state_vec literal must terminate");
        let state_vec_literal = &state_vec_tail[..state_vec_end + 2];

        assert!(
            !state_vec_literal.contains(".lock()"),
            "grobner state_vec aggregation must use cached atomics only (no locking in literal)"
        );
    }

    #[test]
    fn resample_high_order_kernels_has_no_multi_lock_statements() {
        let src = include_str!("mod.rs");
        let resample_start = src
            .find("fn resample_high_order_kernels(&self, mode: SafetyLevel, ctx: RuntimeContext) {")
            .expect("resample_high_order_kernels must exist");
        let resample_tail = &src[resample_start..];
        let resample_end = resample_tail
            .find("\n}\n\nimpl Default for RuntimeMathKernel")
            .expect("resample_high_order_kernels end marker must exist");
        let resample_src = &resample_tail[..resample_end];

        for (idx, line) in resample_src.lines().enumerate() {
            let lock_count = line.matches(".lock()").count();
            assert!(
                lock_count <= 1,
                "resample_high_order_kernels line {} contains multiple lock() calls: `{}`",
                idx + 1,
                line.trim()
            );
        }
    }

    #[test]
    fn decide_pre_design_aggregation_is_lock_free() {
        let src = include_str!("mod.rs");
        let decide_start = src
            .find(
                "pub fn decide(&self, mode: SafetyLevel, ctx: RuntimeContext) -> RuntimeDecision {",
            )
            .expect("decide must exist");
        let decide_tail = &src[decide_start..];
        let decide_end = decide_tail
            .find("/// Return the current contextual check ordering for a given family/context.")
            .expect("decide end marker must exist");
        let decide_src = &decide_tail[..decide_end];
        let pre_design_start = decide_src
            .find("let base_risk_ppm = self.risk.upper_bound_ppm(ctx.family);")
            .expect("base risk aggregation start must exist");
        let pre_design_tail = &decide_src[pre_design_start..];
        let pre_design_end = pre_design_tail
            .find("let design_bonus = {")
            .expect("design bonus block must exist");
        let pre_design_src = &pre_design_tail[..pre_design_end];

        assert!(
            !pre_design_src.contains(".lock()"),
            "pre-design risk aggregation must only consume cached atomics; no mutex locking allowed"
        );
    }

    #[test]
    fn decide_and_observe_critical_regions_avoid_multi_lock_statements() {
        let src = include_str!("mod.rs");

        let decide_start = src
            .find(
                "pub fn decide(&self, mode: SafetyLevel, ctx: RuntimeContext) -> RuntimeDecision {",
            )
            .expect("decide must exist");
        let decide_tail = &src[decide_start..];
        let decide_end = decide_tail
            .find("/// Return the current contextual check ordering for a given family/context.")
            .expect("decide end marker must exist");
        let decide_src = &decide_tail[..decide_end];

        let observe_start = src
            .find("pub fn observe_validation_result(")
            .expect("observe_validation_result must exist");
        let observe_tail = &src[observe_start..];
        let observe_end = observe_tail
            .find("/// Record overlap information for cross-shard consistency checks.")
            .expect("observe_validation_result end marker must exist");
        let observe_src = &observe_tail[..observe_end];

        for (label, body) in [
            ("decide", decide_src),
            ("observe_validation_result", observe_src),
        ] {
            for (idx, line) in body.lines().enumerate() {
                let lock_count = line.matches(".lock()").count();
                assert!(
                    lock_count <= 1,
                    "{label} line {} contains multiple lock() calls: `{}`",
                    idx + 1,
                    line.trim()
                );
            }
        }
    }

    /// Decision-law invariant: the hard-gate cascade in decide() must follow
    /// strict descending-severity order:
    /// barrier (!admissible) → repair_trigger → full_validation_trigger → Allow.
    ///
    /// This preserves the lattice severity hierarchy (`Deny/SafeDefault >=
    /// UpgradeToSafeVariant >= FullValidate >= Allow`) so `UpgradeToSafeVariant`
    /// is never shadowed by the lower `full_validation_trigger` threshold.
    #[test]
    fn decide_hard_gate_cascade_order_is_invariant() {
        let src = include_str!("mod.rs");
        let decide_start = src
            .find(
                "pub fn decide(&self, mode: SafetyLevel, ctx: RuntimeContext) -> RuntimeDecision {",
            )
            .expect("decide must exist");
        let decide_tail = &src[decide_start..];
        let decide_end = decide_tail
            .find("/// Return the current contextual check ordering for a given family/context.")
            .expect("decide end marker must exist");
        let decide_src = &decide_tail[..decide_end];

        // The action determination block must appear after the barrier check.
        let barrier_pos = decide_src
            .find("let admissible = self")
            .expect("barrier admissibility check must exist");
        let action_block = &decide_src[barrier_pos..];

        // Hard gate 1: barrier non-admissible is checked FIRST.
        let gate1 = action_block
            .find("if !admissible {")
            .expect("barrier hard gate must exist");

        // Hard gate 2: hardened repair_trigger_ppm checked second.
        let gate2 = action_block
            .find("risk_upper_bound_ppm >= limits.repair_trigger_ppm")
            .expect("repair_trigger hard gate must exist");

        // Hard gate 3: full_validation_trigger_ppm checked third.
        let gate3 = action_block
            .find("risk_upper_bound_ppm >= limits.full_validation_trigger_ppm")
            .expect("full_validation_trigger hard gate must exist");

        // Hard gate 4: Allow is the final else (lowest priority).
        let gate4 = action_block
            .find("MembraneAction::Allow")
            .expect("Allow fallthrough must exist");

        assert!(
            gate1 < gate2,
            "barrier gate must precede repair_trigger gate"
        );
        assert!(
            gate2 < gate3,
            "repair_trigger gate must precede full_validation_trigger gate"
        );
        assert!(
            gate3 < gate4,
            "full_validation_trigger gate must precede Allow fallthrough"
        );

        // No `.lock()` calls between barrier check and action determination.
        let hard_gate_region = &action_block[..gate4 + "MembraneAction::Allow".len()];
        assert!(
            !hard_gate_region.contains(".lock()"),
            "hard-gate action cascade must not acquire any mutex locks"
        );
    }

    /// Hard rule audit (bd-3dv): verify decide() contains no forbidden
    /// operations on the strict fast path — no transcendentals, no floats,
    /// no heap allocation, no matrix operations.
    #[test]
    fn decide_no_forbidden_math_on_strict_fast_path() {
        let src = include_str!("mod.rs");
        let decide_start = src
            .find(
                "pub fn decide(&self, mode: SafetyLevel, ctx: RuntimeContext) -> RuntimeDecision {",
            )
            .expect("decide must exist");
        let decide_tail = &src[decide_start..];
        let decide_end = decide_tail
            .find("/// Return the current contextual check ordering for a given family/context.")
            .expect("decide end marker must exist");
        let decide_src = &decide_tail[..decide_end];

        // Strip comments to avoid false positives from documentation.
        let non_comment_lines: Vec<&str> = decide_src
            .lines()
            .filter(|l| {
                let trimmed = l.trim();
                !trimmed.starts_with("//") && !trimmed.starts_with("///")
            })
            .collect();
        let code = non_comment_lines.join("\n");

        // Forbidden transcendental functions (would each take >20ns alone).
        for forbidden in &[
            ".exp(", ".ln(", ".log(", ".log2(", ".log10(", ".pow(", ".powf(", ".powi(", ".sqrt(",
            ".sin(", ".cos(", ".tan(", ".asin(", ".acos(", ".atan(",
        ] {
            assert!(
                !code.contains(forbidden),
                "decide() must not contain transcendental `{}` on strict fast path",
                forbidden
            );
        }

        // Forbidden float types in variable bindings/annotations.
        // (AtomicU8 → u32 match is fine; f32/f64 arithmetic is not.)
        assert!(
            !code.contains(": f32")
                && !code.contains(": f64")
                && !code.contains("as f32")
                && !code.contains("as f64"),
            "decide() must not use floating-point types on strict fast path"
        );

        // Forbidden heap allocation.
        for forbidden in &[
            "Vec::new",
            "Vec::with_capacity",
            "Box::new",
            "String::new",
            "String::from",
            "vec![",
            ".to_vec()",
            ".to_string()",
            ".to_owned()",
        ] {
            assert!(
                !code.contains(forbidden),
                "decide() must not heap-allocate via `{}` on strict fast path",
                forbidden
            );
        }

        // Forbidden matrix/linear algebra.
        for forbidden in &[
            "inverse(",
            "eigenvalue(",
            "decompose(",
            "solve_linear(",
            "lu_decomp(",
            "cholesky(",
        ] {
            assert!(
                !code.contains(forbidden),
                "decide() must not perform matrix operations via `{}`",
                forbidden
            );
        }
    }

    /// Decision-law invariant (behavioral): barrier non-admissibility always
    /// produces Deny (strict) or Repair(ReturnSafeDefault) (hardened), never
    /// Allow or FullValidate, regardless of risk level or soft heuristic state.
    #[test]
    fn decide_barrier_non_admissible_always_denies_or_repairs() {
        let kernel = RuntimeMathKernel::new();

        // Trigger barrier failure via oversized request.
        // Strict max = 128 MiB, hardened max = 256 MiB; use 512 MiB to exceed both.
        let oversized_ctx = RuntimeContext {
            family: ApiFamily::Allocator,
            addr_hint: 0x1000,
            requested_bytes: 512 * 1024 * 1024,
            is_write: false,
            contention_hint: 0,
            bloom_negative: false,
        };

        // Strict mode: barrier fail -> Deny.
        let strict_decision = kernel.decide(SafetyLevel::Strict, oversized_ctx);
        assert_eq!(
            strict_decision.action,
            MembraneAction::Deny,
            "barrier non-admissible in strict mode must produce Deny"
        );

        // Hardened mode: barrier fail -> Repair(ReturnSafeDefault).
        let hardened_decision = kernel.decide(SafetyLevel::Hardened, oversized_ctx);
        assert_eq!(
            hardened_decision.action,
            MembraneAction::Repair(HealingAction::ReturnSafeDefault),
            "barrier non-admissible in hardened mode must produce Repair(ReturnSafeDefault)"
        );
    }

    /// Decision-law invariant (behavioral): SOS barrier certificate violation
    /// must enforce hardened repair or strict denial, even on otherwise
    /// low-risk/admissible requests.
    #[test]
    fn decide_sos_barrier_violation_enforces_guard_action() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext::pointer_validation(0x1000, false);

        kernel
            .cached_sos_barrier_state
            .store(SosBarrierState::Violated as u8, Ordering::Relaxed);
        let strict = kernel.decide(SafetyLevel::Strict, ctx);
        assert_eq!(
            strict.action,
            MembraneAction::Deny,
            "SOS barrier violation in strict mode must deny"
        );

        kernel
            .cached_sos_barrier_state
            .store(SosBarrierState::Violated as u8, Ordering::Relaxed);
        let hardened = kernel.decide(SafetyLevel::Hardened, ctx);
        assert_eq!(
            hardened.action,
            MembraneAction::Repair(HealingAction::ReturnSafeDefault),
            "SOS barrier violation in hardened mode must repair with safe default"
        );
    }

    /// Decision-law invariant (behavioral): when risk is driven above
    /// full_validation_trigger_ppm, the action is never Allow.
    #[test]
    fn decide_high_risk_never_allows() {
        let kernel = RuntimeMathKernel::new();

        // Pump cached risk bonus to maximum to force risk above all thresholds.
        kernel
            .cached_risk_bonus_ppm
            .store(950_000, Ordering::Relaxed);

        let ctx = RuntimeContext {
            family: ApiFamily::PointerValidation,
            addr_hint: 0x1000,
            requested_bytes: 64,
            is_write: false,
            contention_hint: 0,
            bloom_negative: false,
        };

        for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
            let decision = kernel.decide(mode, ctx);
            assert_ne!(
                decision.action,
                MembraneAction::Allow,
                "high risk ({} ppm) in {mode:?} must not produce Allow",
                decision.risk_upper_bound_ppm,
            );
        }
    }

    #[test]
    fn decide_hardened_upgrade_after_public_feedback_and_warm_routing() {
        let kernel = RuntimeMathKernel::new_for_mode(SafetyLevel::Hardened);
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        for _ in 0..4 {
            let _ = kernel.decide(SafetyLevel::Hardened, ctx);
        }
        assert!(kernel.validation_feedback_enabled());
        for i in 0..64 {
            kernel.observe_validation_result(
                SafetyLevel::Hardened,
                ApiFamily::PointerValidation,
                ValidationProfile::Full,
                20,
                i % 16 == 0,
            );
        }
        let before = kernel.snapshot(SafetyLevel::Hardened);
        let decision = kernel.decide(SafetyLevel::Hardened, ctx);
        assert!(decision.risk_upper_bound_ppm >= before.repair_trigger_ppm);
        assert!(decision.risk_upper_bound_ppm < 900_000);
        assert_eq!(decision.profile, ValidationProfile::Full);
        assert_eq!(
            decision.action,
            MembraneAction::Repair(HealingAction::UpgradeToSafeVariant)
        );
        assert!(decision.requires_full_validation());
        assert_ne!(decision.evidence_seqno, 0);
        let after = kernel.snapshot(SafetyLevel::Hardened);
        assert_eq!(
            after.policy_action_dist[2],
            before.policy_action_dist[2] + 1
        );
    }

    #[test]
    fn decide_upgrade_thresholds_preserve_full_validation() {
        let mut below_repair = 0;
        let mut above_repair = 0;
        for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
            for prior in [0, 79_999, 80_000, 139_999, 140_000, 299_999, 300_000] {
                let mut kernel = RuntimeMathKernel::new_for_causal_ablation(mode, true, true);
                kernel.risk = ConformalRiskEngine::new(prior, 3.0);
                kernel
                    .cached_design_ident_ppm
                    .store(1_000_000, Ordering::Relaxed);
                // Every case previously requested Full; repair may strengthen it.
                kernel.cached_localization_arm.store(2, Ordering::Relaxed);
                let limits = kernel.controller.limits(mode);
                let decision =
                    kernel.decide(mode, RuntimeContext::pointer_validation(0x1000, false));
                assert!(decision.requires_full_validation());
                assert_eq!(decision.profile, ValidationProfile::Full);
                if mode.heals_enabled()
                    && decision.risk_upper_bound_ppm >= limits.repair_trigger_ppm
                {
                    above_repair += 1;
                    assert_eq!(
                        decision.action,
                        MembraneAction::Repair(HealingAction::UpgradeToSafeVariant)
                    );
                } else {
                    if mode.heals_enabled() {
                        below_repair += 1;
                    }
                    assert_eq!(decision.action, MembraneAction::FullValidate);
                }
            }
        }
        assert!(below_repair > 0);
        assert!(above_repair > 0);
    }

    #[test]
    fn pressured_regime_preserves_hard_validation_requirements() {
        for (mode, prior, contention_hint, fault, warning) in [
            (SafetyLevel::Strict, 220_000, 80, false, false),
            (SafetyLevel::Hardened, 80_000, 80, false, false),
            (SafetyLevel::Hardened, 0, 96, false, false),
            (SafetyLevel::Hardened, 0, 80, true, false),
            (SafetyLevel::Strict, 0, 80, false, true),
        ] {
            let mut kernel = RuntimeMathKernel::new_for_mode(mode);
            kernel.risk = ConformalRiskEngine::new(prior, 3.0);
            kernel
                .cached_design_ident_ppm
                .store(1_000_000, Ordering::Relaxed);
            kernel.cached_localization_arm.store(2, Ordering::Relaxed);
            if fault {
                assert!(!kernel.cohomology.note_overlap(0, 1, 1));
            }
            if warning {
                kernel
                    .cached_sos_barrier_state
                    .store(SosBarrierState::Warning as u8, Ordering::Relaxed);
            }
            drive_pressure_sensor_to(&kernel, SystemRegime::Pressured);
            let decision = kernel.decide(
                mode,
                RuntimeContext {
                    contention_hint,
                    ..RuntimeContext::pointer_validation(0x1000, false)
                },
            );
            assert_eq!(
                kernel.cached_pressure_regime.load(Ordering::Relaxed),
                PRESSURE_REGIME_PRESSURED
            );
            assert_ne!(decision.action, MembraneAction::Allow);
            assert!(decision.requires_full_validation());
            assert_eq!(decision.profile, ValidationProfile::Full);
            assert_eq!(
                kernel.cached_overload_policy_tag.load(Ordering::Relaxed),
                OVERLOAD_POLICY_NONE
            );
        }
    }

    #[test]
    fn pressured_regime_preserves_alarm_and_allocator_guards() {
        const CHILD_ENV: &str = "FRANKENLIBC_TEST_PRESSURE_HARD_GUARDS";
        // Quarantine depth and tropical metrics are process-global. Run these
        // boundary cases alone so concurrent controller tests cannot publish
        // unrelated state or observe our deliberately shallow quarantine.
        if std::env::var_os(CHILD_ENV).is_none() {
            let output = std::process::Command::new(
                std::env::current_exe().expect("test executable"),
            )
            .args([
                "--exact",
                "runtime_math::tests::pressured_regime_preserves_alarm_and_allocator_guards",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, "1")
            .output()
            .expect("run isolated pressure regression");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "isolated pressure regression did not pass: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        for alarm in 0..3 {
            let mut kernel =
                RuntimeMathKernel::new_for_causal_ablation(SafetyLevel::Strict, true, true);
            kernel.risk = ConformalRiskEngine::new(0, 3.0);
            kernel
                .cached_design_ident_ppm
                .store(1_000_000, Ordering::Relaxed);
            match alarm {
                0 => kernel.cached_sparse_state.store(4, Ordering::Relaxed),
                1 => kernel.cached_equivariant_state.store(3, Ordering::Relaxed),
                _ => kernel.cached_cvar_state[ApiFamily::PointerValidation as usize]
                    .store(3, Ordering::Relaxed),
            }
            drive_pressure_sensor_to(&kernel, SystemRegime::Pressured);
            let decision = kernel.decide(
                SafetyLevel::Strict,
                RuntimeContext {
                    contention_hint: 80,
                    ..RuntimeContext::pointer_validation(0x1000, false)
                },
            );
            assert_eq!(
                kernel.cached_pressure_regime.load(Ordering::Relaxed),
                PRESSURE_REGIME_PRESSURED
            );
            assert!(
                decision.risk_upper_bound_ppm
                    < kernel
                        .controller
                        .limits(SafetyLevel::Strict)
                        .full_validation_trigger_ppm
            );
            assert_eq!(decision.profile, ValidationProfile::Full, "alarm {alarm}");
            assert_eq!(
                decision.action,
                MembraneAction::FullValidate,
                "alarm {alarm}"
            );
            assert_eq!(
                kernel.cached_overload_policy_tag.load(Ordering::Relaxed),
                OVERLOAD_POLICY_NONE
            );
        }

        for depth in [64, 127, 128] {
            crate::quarantine_controller::QUARANTINE_DEPTH.store(depth, Ordering::Release);
            let mut kernel = RuntimeMathKernel::new_for_mode(SafetyLevel::Hardened);
            kernel.risk = ConformalRiskEngine::new(70_000, 3.0);
            kernel
                .cached_design_ident_ppm
                .store(1_000_000, Ordering::Relaxed);
            drive_pressure_sensor_to(&kernel, SystemRegime::Pressured);
            let decision = kernel.decide(
                SafetyLevel::Hardened,
                RuntimeContext {
                    family: ApiFamily::Allocator,
                    requested_bytes: 64,
                    contention_hint: 80,
                    ..RuntimeContext::pointer_validation(0x1000, false)
                },
            );
            assert_eq!(
                kernel.cached_pressure_regime.load(Ordering::Relaxed),
                PRESSURE_REGIME_PRESSURED
            );
            assert_eq!(decision.risk_upper_bound_ppm, 70_000);
            let (profile, action, tag) = if depth < 128 {
                (
                    ValidationProfile::Full,
                    MembraneAction::FullValidate,
                    OVERLOAD_POLICY_NONE,
                )
            } else {
                (
                    ValidationProfile::Fast,
                    MembraneAction::Allow,
                    OVERLOAD_POLICY_PRESSURED_FAST_ALLOW,
                )
            };
            assert_eq!(decision.profile, profile, "quarantine depth {depth}");
            assert_eq!(decision.action, action, "quarantine depth {depth}");
            assert_eq!(
                kernel.cached_overload_policy_tag.load(Ordering::Relaxed),
                tag
            );
        }
    }

    #[test]
    fn pressured_regime_preserves_policy_table_requirements() {
        let per_family = policy_table::RISK_BUCKETS_V1
            * policy_table::BUDGET_BUCKETS_V1
            * policy_table::CONSISTENCY_BUCKETS_V1;
        let per_mode = ApiFamily::COUNT * per_family;
        for (action, repair, hardened_action) in [
            (0, 0, MembraneAction::FullValidate),
            (1, 0, MembraneAction::FullValidate),
            (
                2,
                6,
                MembraneAction::Repair(HealingAction::ReturnSafeDefault),
            ),
            (3, 0, MembraneAction::Deny),
        ] {
            let mut overrides = Vec::new();
            for i in 0..per_family {
                let strict_action = if action == 2 { 1 } else { action };
                overrides.push((i, 1, strict_action, 0));
                overrides.push((per_mode + i, 1, action, repair));
            }
            let artifact = policy_table::build_test_pcpt(&overrides);
            for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
                let mut kernel = RuntimeMathKernel::new_for_mode(mode);
                kernel.risk = ConformalRiskEngine::new(0, 3.0);
                kernel
                    .cached_design_ident_ppm
                    .store(1_000_000, Ordering::Relaxed);
                kernel
                    .load_policy_table(&artifact)
                    .expect("load policy table");
                drive_pressure_sensor_to(&kernel, SystemRegime::Pressured);
                let decision = kernel.decide(
                    mode,
                    RuntimeContext {
                        contention_hint: 80,
                        ..RuntimeContext::pointer_validation(0x1000, false)
                    },
                );
                assert_eq!(decision.profile, ValidationProfile::Full);
                assert_eq!(
                    decision.action,
                    if mode.heals_enabled() {
                        hardened_action
                    } else {
                        MembraneAction::FullValidate
                    }
                );
                assert_eq!(
                    kernel.cached_overload_policy_tag.load(Ordering::Relaxed),
                    OVERLOAD_POLICY_NONE
                );
            }
        }
    }

    #[test]
    fn decide_upgrade_preserves_policy_and_barrier_precedence() {
        let per_family = policy_table::RISK_BUCKETS_V1
            * policy_table::BUDGET_BUCKETS_V1
            * policy_table::CONSISTENCY_BUCKETS_V1;
        let per_mode = ApiFamily::COUNT * per_family;
        for (action, repair, expected) in [
            (
                1,
                0,
                MembraneAction::Repair(HealingAction::UpgradeToSafeVariant),
            ),
            (
                2,
                6,
                MembraneAction::Repair(HealingAction::ReturnSafeDefault),
            ),
            (3, 0, MembraneAction::Deny),
        ] {
            let mut overrides = Vec::new();
            for i in 0..per_family {
                let strict_action = if action == 2 { 1 } else { action };
                overrides.push((i, 1, strict_action, 0));
                overrides.push((per_mode + i, 1, action, repair));
            }
            let artifact = policy_table::build_test_pcpt(&overrides);
            let mut kernel = RuntimeMathKernel::new_for_mode(SafetyLevel::Hardened);
            kernel.risk = ConformalRiskEngine::new(300_000, 3.0);
            kernel
                .load_policy_table(&artifact)
                .expect("load policy table");
            let ctx = RuntimeContext::pointer_validation(0x1000, false);
            let decision = kernel.decide(SafetyLevel::Hardened, ctx);
            assert!(decision.risk_upper_bound_ppm >= 300_000);
            assert_eq!(decision.action, expected);
            assert_eq!(decision.profile, ValidationProfile::Full);
            let blocked = kernel.decide(
                SafetyLevel::Hardened,
                RuntimeContext {
                    requested_bytes: 512 * 1024 * 1024,
                    ..ctx
                },
            );
            assert_eq!(
                blocked.action,
                MembraneAction::Repair(HealingAction::ReturnSafeDefault)
            );
        }
    }

    #[test]
    fn overloaded_regime_keeps_safe_fallback_above_repair_threshold() {
        let mut kernel = RuntimeMathKernel::new_for_mode(SafetyLevel::Hardened);
        kernel.risk = ConformalRiskEngine::new(300_000, 3.0);
        drive_pressure_sensor_to(&kernel, SystemRegime::Overloaded);
        let decision = kernel.decide(
            SafetyLevel::Hardened,
            RuntimeContext::pointer_validation(0x1000, false),
        );
        assert!(decision.risk_upper_bound_ppm >= 300_000);
        assert_eq!(
            decision.action,
            MembraneAction::Repair(HealingAction::ReturnSafeDefault)
        );
        assert_eq!(
            kernel.cached_overload_policy_tag.load(Ordering::Relaxed),
            OVERLOAD_POLICY_OVERLOADED_SAFE_FALLBACK
        );
    }

    /// Decision-law invariant (behavioral): in hardened mode, risk above
    /// repair_trigger_ppm produces Repair or stronger, never Allow.
    #[test]
    fn decide_hardened_repair_trigger_never_allows() {
        let kernel = RuntimeMathKernel::new();

        // Use a moderate bonus that exceeds hardened repair_trigger (140k base)
        // while keeping the request admissible.
        kernel
            .cached_risk_bonus_ppm
            .store(200_000, Ordering::Relaxed);

        let ctx = RuntimeContext {
            family: ApiFamily::StringMemory,
            addr_hint: 0x2000,
            requested_bytes: 128,
            is_write: true,
            contention_hint: 0,
            bloom_negative: false,
        };

        let decision = kernel.decide(SafetyLevel::Hardened, ctx);
        assert_eq!(decision.profile, ValidationProfile::Full);
        assert_eq!(
            decision.action,
            MembraneAction::Repair(HealingAction::UpgradeToSafeVariant),
            "hardened mode with risk {} ppm (above repair_trigger) must emit UpgradeToSafeVariant",
            decision.risk_upper_bound_ppm,
        );
    }

    #[test]
    fn hardened_nominal_pointer_shortcut_preserves_visible_state() {
        let kernel = RuntimeMathKernel::new_for_causal_ablation(SafetyLevel::Hardened, true, true);
        let ctx = RuntimeContext::pointer_validation(0x1000, false);

        for _ in 0..4 {
            let _ = kernel.decide(SafetyLevel::Hardened, ctx);
        }

        let before = kernel.snapshot(SafetyLevel::Hardened);
        let decision = kernel.decide(SafetyLevel::Hardened, ctx);
        let after = kernel.snapshot(SafetyLevel::Hardened);

        assert_eq!(decision.profile, ValidationProfile::Full);
        assert_eq!(decision.action, MembraneAction::FullValidate);
        assert_eq!(decision.evidence_seqno, 0);
        assert!(decision.risk_upper_bound_ppm >= before.full_validation_trigger_ppm);
        assert!(decision.risk_upper_bound_ppm < before.repair_trigger_ppm);
        assert_eq!(after.decisions, before.decisions + 1);
        assert_eq!(
            after.policy_action_dist[1],
            before.policy_action_dist[1] + 1,
            "shortcut must preserve FullValidate action accounting"
        );
        assert_eq!(after.overload_policy_tag, OVERLOAD_POLICY_NONE);
        assert_eq!(after.evidence_seqno, before.evidence_seqno);
    }

    #[test]
    fn strict_nominal_pointer_shortcut_preserves_visible_state() {
        let kernel = RuntimeMathKernel::new_for_mode(SafetyLevel::Strict);
        let ctx = RuntimeContext::pointer_validation(0x1000, false);

        for _ in 0..4 {
            let _ = kernel.decide(SafetyLevel::Strict, ctx);
        }

        let before = kernel.snapshot(SafetyLevel::Strict);
        let decision = kernel.decide(SafetyLevel::Strict, ctx);
        let after = kernel.snapshot(SafetyLevel::Strict);

        assert_eq!(decision.profile, ValidationProfile::Fast);
        assert_eq!(decision.action, MembraneAction::Allow);
        assert_eq!(decision.evidence_seqno, 0);
        assert!(decision.risk_upper_bound_ppm < before.full_validation_trigger_ppm);
        assert_eq!(after.decisions, before.decisions + 1);
        assert_eq!(
            after.policy_action_dist[0],
            before.policy_action_dist[0] + 1,
            "shortcut must preserve Allow action accounting"
        );
        assert_eq!(after.overload_policy_tag, OVERLOAD_POLICY_NONE);
        assert_eq!(after.evidence_seqno, before.evidence_seqno);
    }

    #[test]
    fn strict_nominal_pointer_shortcut_yields_to_high_risk() {
        let kernel = RuntimeMathKernel::new_for_mode(SafetyLevel::Strict);
        let ctx = RuntimeContext::pointer_validation(0x1000, false);

        for _ in 0..4 {
            let _ = kernel.decide(SafetyLevel::Strict, ctx);
        }

        kernel
            .cached_risk_bonus_ppm
            .store(400_000, Ordering::Relaxed);

        let decision = kernel.decide(SafetyLevel::Strict, ctx);
        assert_ne!(
            decision.action,
            MembraneAction::Allow,
            "high-risk nominal strict context must not take the Allow shortcut"
        );
    }

    /// Fusion SIGNALS consistency: the number of severity vector slots assigned
    /// in observe_validation_result() must exactly equal fusion::SIGNALS.
    ///
    /// The severity vector has BASE_SEVERITY_LEN elements from base_severity
    /// (copied via copy_from_slice) plus META_SEVERITY_LEN individually assigned
    /// meta-controller slots. This test counts the individual `severity[N]`
    /// assignments and verifies the total matches fusion::SIGNALS.
    #[test]
    fn fusion_signals_matches_severity_vector_assignments() {
        let src = include_str!("mod.rs");
        let observe_start = src
            .find("pub fn observe_validation_result(")
            .expect("observe_validation_result must exist");
        let observe_tail = &src[observe_start..];
        let observe_end = observe_tail
            .find("/// Record overlap information for cross-shard consistency checks.")
            .expect("observe_validation_result end marker must exist");
        let observe_src = &observe_tail[..observe_end];

        // Find the fusion severity block.
        let fusion_start = observe_src
            .find("let mut severity = [0u8; fusion::SIGNALS];")
            .expect("fusion severity buffer must exist");
        let fusion_tail = &observe_src[fusion_start..];
        let fusion_end = fusion_tail
            .find("let summary = {")
            .expect("fusion summary acquisition block must exist");
        let fusion_block = &fusion_tail[..fusion_end];

        // Count `severity[N] = ` assignment lines (meta-controller slots).
        let meta_count = fusion_block
            .lines()
            .filter(|line| {
                let trimmed = line.trim();
                trimmed.starts_with("severity[") && trimmed.contains("] =")
            })
            .count();

        assert_eq!(
            meta_count, META_SEVERITY_LEN,
            "number of severity[N] assignments ({meta_count}) must equal META_SEVERITY_LEN ({META_SEVERITY_LEN})"
        );

        // Cross-check: BASE + META == SIGNALS.
        assert_eq!(
            BASE_SEVERITY_LEN + META_SEVERITY_LEN,
            fusion::SIGNALS,
            "BASE_SEVERITY_LEN + META_SEVERITY_LEN must equal fusion::SIGNALS"
        );
    }

    /// Compile-time const assertion is already in place; this test documents
    /// that changing SIGNALS, BASE_SEVERITY_LEN, or META_SEVERITY_LEN
    /// without updating all three will cause a compilation failure.
    #[test]
    fn fusion_signals_const_assertion_exists() {
        let src = include_str!("mod.rs");
        assert!(
            src.contains("fusion::SIGNALS == BASE_SEVERITY_LEN + META_SEVERITY_LEN"),
            "const assertion for fusion::SIGNALS consistency must exist in mod.rs"
        );
    }

    #[test]
    fn sobol_scheduler_advances_after_decide() {
        let kernel = RuntimeMathKernel::new_for_causal_ablation(SafetyLevel::Hardened, true, true);
        // Initial state: sobol index is 0, no augmented mask.
        let snap0 = kernel.snapshot(SafetyLevel::Hardened);
        assert_eq!(snap0.sobol_index, 0);

        // Drive enough decide() calls to trigger the design cadence gate (every 4096).
        let ctx = RuntimeContext {
            family: ApiFamily::PointerValidation,
            is_write: false,
            requested_bytes: 64,
            contention_hint: 0,
            bloom_negative: false,
            addr_hint: 0x1000,
        };
        for _ in 0..4097 {
            let _ = kernel.decide(SafetyLevel::Hardened, ctx);
        }

        let snap1 = kernel.snapshot(SafetyLevel::Hardened);
        // Sobol index should have advanced (at least one cadence-gated step).
        assert!(
            snap1.sobol_index > 0,
            "sobol_index should advance after decide cadence"
        );
    }

    #[test]
    fn sobol_augmented_mask_respects_budget() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext {
            family: ApiFamily::PointerValidation,
            is_write: false,
            requested_bytes: 64,
            contention_hint: 0,
            bloom_negative: false,
            addr_hint: 0x1000,
        };
        // Drive past design cadence gate (every 4096).
        for _ in 0..4097 {
            let _ = kernel.decide(SafetyLevel::Strict, ctx);
        }
        let snap = kernel.snapshot(SafetyLevel::Strict);
        // Augmented probe count must be non-negative (field is u8, always true)
        // and the total mask must be a subset of all probes.
        assert!(
            snap.sobol_augmented_mask & !Probe::all_mask() == 0,
            "augmented mask has bits outside valid probe range"
        );
    }

    #[test]
    fn sobol_deterministic_across_kernels() {
        // Two fresh kernels driven identically must produce the same Sobol index.
        let k1 = RuntimeMathKernel::new();
        let k2 = RuntimeMathKernel::new();
        let ctx = RuntimeContext {
            family: ApiFamily::Allocator,
            is_write: true,
            requested_bytes: 128,
            contention_hint: 0,
            bloom_negative: false,
            addr_hint: 0x2000,
        };
        // Drive past design cadence gate (every 4096) so sobol_index > 0.
        for _ in 0..4097 {
            let _ = k1.decide(SafetyLevel::Hardened, ctx);
            let _ = k2.decide(SafetyLevel::Hardened, ctx);
        }
        let s1 = k1.snapshot(SafetyLevel::Hardened);
        let s2 = k2.snapshot(SafetyLevel::Hardened);
        assert_eq!(
            s1.sobol_index, s2.sobol_index,
            "two identical kernels must have the same sobol index"
        );
        assert_eq!(
            s1.sobol_augmented_mask, s2.sobol_augmented_mask,
            "two identical kernels must produce the same augmented mask"
        );
    }

    // --- bd-3kh: Proof-carrying policy table integration tests ---

    #[test]
    fn pcpt_no_table_same_as_default() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        let d = kernel.decide(SafetyLevel::Strict, ctx);
        // Without a table loaded, decisions follow built-in risk logic.
        assert!(
            matches!(
                d.action,
                MembraneAction::Allow | MembraneAction::FullValidate
            ),
            "default strict decision without PCPT should be Allow or FullValidate"
        );
    }

    #[test]
    fn pcpt_load_and_snapshot_hash() {
        let mut kernel = RuntimeMathKernel::new();
        let artifact = policy_table::build_test_pcpt(&[]);
        kernel
            .load_policy_table(&artifact)
            .expect("load valid pcpt");
        let snap = kernel.snapshot(SafetyLevel::Strict);
        assert_ne!(
            snap.policy_hash_prefix, 0,
            "policy hash should be non-zero after load"
        );
    }

    #[test]
    fn pcpt_strict_profile_escalation() {
        // Build a PCPT where ALL PointerValidation strict cells are Full.
        // This satisfies risk monotonicity (all buckets same level) and mode
        // refinement (hardened default Allow ≥ strict Full is fine because
        // strict is more restrictive on profile, not action).
        let per_family = policy_table::RISK_BUCKETS_V1
            * policy_table::BUDGET_BUCKETS_V1
            * policy_table::CONSISTENCY_BUCKETS_V1;
        let mut overrides = Vec::new();
        // Set all strict PointerValidation cells to (Full, Allow).
        for i in 0..per_family {
            overrides.push((i, 1, 0, 0)); // Full, Allow, None
        }
        // Mode refinement: hardened must be >= strict. Since strict has Allow
        // action and hardened defaults to Allow, this passes. The profile
        // refinement check only fails if hardened=Fast and strict=Full, so
        // set hardened PointerValidation cells to Full too.
        let per_mode = ApiFamily::COUNT * per_family;
        for i in 0..per_family {
            overrides.push((per_mode + i, 1, 0, 0)); // Full, Allow, None
        }
        let artifact = policy_table::build_test_pcpt(&overrides);
        let mut kernel = RuntimeMathKernel::new();
        kernel.load_policy_table(&artifact).expect("load");
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        let d = kernel.decide(SafetyLevel::Strict, ctx);
        // PCPT escalated profile to Full → action should be FullValidate.
        assert!(
            matches!(d.action, MembraneAction::FullValidate),
            "strict PCPT Full profile should produce FullValidate, got {:?}",
            d.action
        );
    }

    #[test]
    fn pcpt_strict_deny_clamped_to_full_validate() {
        // Build a PCPT where PointerValidation under both modes has Deny.
        // Must satisfy: risk monotonicity (all cells same) + mode refinement
        // (hardened >= strict). Setting both to (Full, Deny) works.
        let per_family = policy_table::RISK_BUCKETS_V1
            * policy_table::BUDGET_BUCKETS_V1
            * policy_table::CONSISTENCY_BUCKETS_V1;
        let per_mode = ApiFamily::COUNT * per_family;
        let mut overrides = Vec::new();
        // Strict PointerValidation: (Full, Deny, None)
        for i in 0..per_family {
            overrides.push((i, 1, 3, 0));
        }
        // Hardened PointerValidation: (Full, Deny, None) — must match or exceed.
        for i in 0..per_family {
            overrides.push((per_mode + i, 1, 3, 0));
        }
        let artifact = policy_table::build_test_pcpt(&overrides);
        let mut kernel = RuntimeMathKernel::new();
        kernel.load_policy_table(&artifact).expect("load");
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        let d = kernel.decide(SafetyLevel::Strict, ctx);
        // Strict mode: Deny clamped to FullValidate.
        assert!(
            matches!(d.action, MembraneAction::FullValidate),
            "strict PCPT Deny should clamp to FullValidate, got {:?}",
            d.action
        );
    }

    #[test]
    fn pcpt_hardened_repair_action() {
        // Build a PCPT where PointerValidation under hardened mode has Repair.
        // Must satisfy: strict cells ≤ hardened. Set strict to FullValidate,
        // hardened to Repair (which is stricter in hardened action ordering).
        let per_family = policy_table::RISK_BUCKETS_V1
            * policy_table::BUDGET_BUCKETS_V1
            * policy_table::CONSISTENCY_BUCKETS_V1;
        let per_mode = ApiFamily::COUNT * per_family;
        let mut overrides = Vec::new();
        // Strict PointerValidation: (Full, FullValidate, None)
        for i in 0..per_family {
            overrides.push((i, 1, 1, 0));
        }
        // Hardened PointerValidation: (Full, Repair, ReturnSafeDefault)
        for i in 0..per_family {
            overrides.push((per_mode + i, 1, 2, 6));
        }
        // Mode refinement: hardened Repair (rank 2) ≥ strict FullValidate (rank 1). OK.
        let artifact = policy_table::build_test_pcpt(&overrides);
        let mut kernel = RuntimeMathKernel::new();
        kernel.load_policy_table(&artifact).expect("load");
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        let d = kernel.decide(SafetyLevel::Hardened, ctx);
        assert!(
            matches!(d.action, MembraneAction::Repair(_)),
            "hardened PCPT Repair should produce Repair, got {:?}",
            d.action
        );
    }

    #[test]
    fn pcpt_action_distribution_tracked() {
        let mut kernel = RuntimeMathKernel::new();
        let artifact = policy_table::build_test_pcpt(&[]);
        kernel.load_policy_table(&artifact).expect("load");
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        for _ in 0..10 {
            let _ = kernel.decide(SafetyLevel::Strict, ctx);
        }
        let snap = kernel.snapshot(SafetyLevel::Strict);
        let total: u64 = snap.policy_action_dist.iter().sum();
        assert!(
            total >= 10,
            "action distribution should track at least 10 decisions, got {total}"
        );
    }

    // --- bd-abi: hash mismatch fallback + perf tests ---

    #[test]
    fn pcpt_hash_mismatch_falls_back_to_default() {
        let mut kernel = RuntimeMathKernel::new();
        // Create corrupted artifact.
        let mut artifact = policy_table::build_test_pcpt(&[]);
        artifact[120] ^= 0xFF; // corrupt table data
        // load_policy_table should fail.
        assert!(kernel.load_policy_table(&artifact).is_err());
        // Kernel still works — falls back to no-table default.
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        let d = kernel.decide(SafetyLevel::Strict, ctx);
        assert_eq!(d.action, MembraneAction::Allow);
        let snap = kernel.snapshot(SafetyLevel::Strict);
        assert_eq!(snap.policy_hash_prefix, 0, "no table loaded → hash=0");
    }

    #[test]
    fn pcpt_lookup_deterministic_across_calls() {
        let mut kernel = RuntimeMathKernel::new();
        let artifact = policy_table::build_test_pcpt(&[]);
        kernel.load_policy_table(&artifact).expect("load");
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        // Run many decisions and verify all produce same action.
        let decisions: Vec<_> = (0..100)
            .map(|_| kernel.decide(SafetyLevel::Strict, ctx).action)
            .collect();
        // All should be Allow (default table, low risk).
        assert!(
            decisions.iter().all(|a| *a == MembraneAction::Allow),
            "deterministic table should produce consistent actions"
        );
    }

    #[test]
    fn pcpt_lookup_o1_cost_no_allocation() {
        // Structural test: the lookup path is O(1) array indexing.
        // We verify this indirectly by running many lookups in tight loop
        // and checking the time is bounded. This is a smoke test, not a
        // bench — we just ensure it completes quickly.
        let mut kernel = RuntimeMathKernel::new();
        let artifact = policy_table::build_test_pcpt(&[]);
        kernel.load_policy_table(&artifact).expect("load");
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        let start = std::time::Instant::now();
        for _ in 0..10_000 {
            let _ = kernel.decide(SafetyLevel::Strict, ctx);
        }
        let elapsed = start.elapsed();
        // 10k full kernel decisions should take < 50ms in release builds
        // (and < 500ms in unoptimized debug builds on shared CI workers).
        let max_ms = if cfg!(debug_assertions) { 500 } else { 50 };
        assert!(
            elapsed.as_millis() < max_ms,
            "10k decisions took {}ms — expected < {}ms",
            elapsed.as_millis(),
            max_ms
        );
    }

    // --- bd-3ku: evidence integration tests ---

    #[test]
    fn evidence_seqno_advances_on_hardened_decide() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        let snap_before = kernel.snapshot(SafetyLevel::Hardened);
        assert_eq!(snap_before.evidence_seqno, 0);
        // Evidence recording is cadence-gated (every 16384 calls) plus adverse
        // decisions are always recorded.  Drive past the cadence boundary.
        for _ in 0..16385 {
            let _ = kernel.decide(SafetyLevel::Hardened, ctx);
        }
        let snap_after = kernel.snapshot(SafetyLevel::Hardened);
        assert!(
            snap_after.evidence_seqno >= 1,
            "evidence seqno should advance, got {}",
            snap_after.evidence_seqno
        );
    }

    #[test]
    fn evidence_strict_records_on_cadence() {
        let kernel = RuntimeMathKernel::new();
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        // Strict mode records on evidence cadence (every 16384 calls).
        // Run 16385 calls — the first record happens at sequence=16384.
        for _ in 0..16385 {
            let _ = kernel.decide(SafetyLevel::Strict, ctx);
        }
        let snap = kernel.snapshot(SafetyLevel::Strict);
        assert!(
            snap.evidence_seqno >= 1,
            "strict mode should record at least 1 evidence on cadence, got seqno={}",
            snap.evidence_seqno
        );
    }

    #[test]
    fn evidence_snapshot_fields_present() {
        let kernel = RuntimeMathKernel::new();
        let snap = kernel.snapshot(SafetyLevel::Strict);
        // Verify evidence fields exist and have default values.
        assert_eq!(snap.evidence_seqno, 0);
        assert_eq!(snap.evidence_loss_count, 0);
        assert_eq!(snap.evidence_max_epoch, 0);
        assert!(snap.loss_posterior_adverse_ppm <= 1_000_000);
        assert!(snap.loss_recommended_action <= 3);
        assert!(snap.loss_competing_action <= 3);
    }

    #[test]
    fn core_causal_kernel_fits_in_4kib_and_reaches_all_four_actions() {
        assert!(
            std::mem::size_of::<CoreCausalKernel>() <= 4096,
            "CoreCausalKernel must fit within 4 KiB for PTHREAD_STACK_MIN safety, got {} bytes",
            std::mem::size_of::<CoreCausalKernel>()
        );
        let mut core = CoreCausalKernel::new(true);
        let ctx = RuntimeContext::pointer_validation(0x1000, false);
        // 1. Benign Allow
        let d_allow = core.decide(SafetyLevel::Hardened, ctx);
        assert_eq!(d_allow.action, MembraneAction::Allow);
        // 2. Adverse burst escalates to Repair
        for i in 0..64 {
            core.observe(
                SafetyLevel::Hardened,
                ApiFamily::PointerValidation,
                ValidationProfile::Full,
                20,
                i % 4 == 0,
            );
        }
        let d_repair = core.decide(SafetyLevel::Hardened, ctx);
        assert!(matches!(d_repair.action, MembraneAction::Repair(_)));
        // 3. Verified .pcpt Deny rule produces Deny in hardened mode and FullValidate in strict
        let mut overrides = Vec::new();
        for risk_b in 0..policy_table::RISK_BUCKETS_V1 as u8 {
            for budget_b in 0..policy_table::BUDGET_BUCKETS_V1 as u8 {
                for cons_b in 0..policy_table::CONSISTENCY_BUCKETS_V1 as u8 {
                    let strict_idx = policy_table::key_v1_index(
                        SafetyLevel::Strict,
                        ApiFamily::Threading,
                        risk_b,
                        budget_b,
                        cons_b,
                    );
                    overrides.push((strict_idx, 1, 1, 0)); // Full, FullValidate
                    let hard_idx = policy_table::key_v1_index(
                        SafetyLevel::Hardened,
                        ApiFamily::Threading,
                        risk_b,
                        budget_b,
                        cons_b,
                    );
                    overrides.push((hard_idx, 1, 3, 0)); // Full, Deny
                }
            }
        }
        let pcpt = policy_table::build_pcpt_v1(&overrides);
        core.load_policy_table(&pcpt)
            .expect("valid BLAKE3 PCPT artifact must load");
        let thread_ctx = RuntimeContext {
            family: ApiFamily::Threading,
            addr_hint: 0x2000,
            requested_bytes: 0,
            is_write: false,
            contention_hint: 0,
            bloom_negative: false,
        };
        assert_eq!(
            core.decide(SafetyLevel::Strict, thread_ctx).action,
            MembraneAction::FullValidate
        );
        assert_eq!(
            core.decide(SafetyLevel::Hardened, thread_ctx).action,
            MembraneAction::Deny
        );
        // Negative control: single flipped byte in .pcpt must fail closed.
        let mut tampered = pcpt;
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(core.load_policy_table(&tampered).is_err());
    }

    #[test]
    fn core_causal_benign_steady_state_deescalates_and_stays_below_5pct_escalation() {
        for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
            let kernel = RuntimeMathKernel::new_for_causal_ablation(mode, true, false);
            let ctx = RuntimeContext::pointer_validation(0x1000, false);
            let mut escalated = 0u32;
            let mut saw_escalated = false;
            let mut deescalated = false;
            for _ in 0..512 {
                let d = kernel.decide(mode, ctx);
                if d.action != MembraneAction::Allow {
                    escalated += 1;
                    saw_escalated = true;
                } else if saw_escalated {
                    deescalated = true;
                }
                kernel.observe_validation_result(
                    mode,
                    ctx.family,
                    d.profile,
                    if d.profile.requires_full() { 80 } else { 12 },
                    false,
                );
            }
            assert!(
                escalated * 20 < 512,
                "{mode:?} benign steady state false escalation too high: {escalated}/512"
            );
            assert!(
                deescalated,
                "{mode:?} benign steady state must observe de-escalation back to Allow"
            );
        }
    }
}
