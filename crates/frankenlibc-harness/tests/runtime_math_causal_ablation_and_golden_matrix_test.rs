//! Integration tests for bd-reality-202609-lx578q.25 & .26:
//! - 70-module runtime_math causal ablation & complete submodule accounting
//! - 6-regime deterministic golden matrix & SHA-256 verification
//! - `FRANKENLIBC_RUNTIME_MATH=off` (`routing_enabled=false`) kill-switch contract

use frankenlibc_harness::kernel_snapshot::{
    CanonicalRegime, SnapshotMode, build_regime_snapshot_fixture, run_causal_ablation_matrix,
};
use frankenlibc_membrane::runtime_math::RUNTIME_MATH_SUBMODULES;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const MATRIX_SEED: u64 = 0xD15E_A5E5_2026_1126;
const MATRIX_STEPS: u32 = 512;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn all_70_runtime_math_submodules_are_classified_without_omissions() {
    let root = workspace_root();
    let mod_rs =
        std::fs::read_to_string(root.join("crates/frankenlibc-membrane/src/runtime_math/mod.rs"))
            .expect("runtime_math/mod.rs readable");

    let mut declared = BTreeSet::new();
    for line in mod_rs.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pub mod ")
            && let Some(name) = rest.strip_suffix(';')
        {
            declared.insert(name.to_string());
        }
    }
    assert_eq!(
        declared.len(),
        70,
        "expected exactly 70 pub mod submodules in runtime_math/mod.rs"
    );

    let mut classified = BTreeSet::new();
    for &(name, class) in RUNTIME_MATH_SUBMODULES {
        assert!(
            matches!(class, "causal_decision_driver" | "advisory_telemetry"),
            "unexpected classification {class:?} for {name}"
        );
        assert!(
            classified.insert(name.to_string()),
            "duplicate submodule {name} in RUNTIME_MATH_SUBMODULES"
        );
    }
    assert_eq!(
        declared, classified,
        "RUNTIME_MATH_SUBMODULES must match all 70 pub mod declarations in runtime_math/mod.rs"
    );
}

#[test]
fn multi_regime_golden_matrix_replays_bit_for_bit_and_matches_sha256_manifest() {
    let root = workspace_root();
    let golden_dir = root.join("tests/runtime_math/golden");
    let manifest_path = golden_dir.join("regime_matrix_sha256sums.txt");
    let regen = std::env::var("FRANKENLIBC_REGEN_REGIME_GOLDENS")
        .ok()
        .as_deref()
        == Some("1");

    let mut manifest_lines = Vec::new();
    let smoke_path = golden_dir.join("kernel_snapshot_smoke.v1.json");
    let smoke_bytes = std::fs::read(&smoke_path).expect("kernel_snapshot_smoke.v1.json exists");
    manifest_lines.push(format!(
        "{}  kernel_snapshot_smoke.v1.json",
        hex_lower(&Sha256::digest(&smoke_bytes))
    ));

    for &regime in CanonicalRegime::ALL {
        let first =
            build_regime_snapshot_fixture(regime, MATRIX_SEED, MATRIX_STEPS, SnapshotMode::Both);
        let second =
            build_regime_snapshot_fixture(regime, MATRIX_SEED, MATRIX_STEPS, SnapshotMode::Both);
        assert_eq!(
            first,
            second,
            "regime {} must replay bit-for-bit deterministically",
            regime.id()
        );

        let serialized = format!(
            "{}\n",
            serde_json::to_string_pretty(&first).expect("serialize regime fixture")
        );
        let digest = hex_lower(&Sha256::digest(serialized.as_bytes()));
        let file_path = golden_dir.join(regime.golden_filename());

        if regen {
            std::fs::write(&file_path, &serialized).expect("write regime golden");
        } else {
            let committed = std::fs::read_to_string(&file_path).unwrap_or_else(|e| {
                panic!(
                    "missing committed regime golden {}: {e}",
                    file_path.display()
                )
            });
            assert_eq!(
                committed,
                serialized,
                "regime golden {} drifted from deterministic replay",
                regime.golden_filename()
            );
        }
        manifest_lines.push(format!("{}  {}", digest, regime.golden_filename()));
    }

    let expected_manifest = format!("{}\n", manifest_lines.join("\n"));
    if regen {
        std::fs::write(&manifest_path, &expected_manifest)
            .expect("write regime_matrix_sha256sums.txt");
    } else {
        let actual_manifest =
            std::fs::read_to_string(&manifest_path).expect("regime_matrix_sha256sums.txt exists");
        assert_eq!(
            actual_manifest, expected_manifest,
            "regime_matrix_sha256sums.txt must match all 7 golden snapshots"
        );
    }
}

#[test]
fn causal_ablation_proves_controller_influence_and_runtime_math_off_killswitch() {
    let root = workspace_root();
    let report = run_causal_ablation_matrix(MATRIX_SEED, MATRIX_STEPS);
    assert_eq!(report.total_submodules, 70);
    assert!(
        report.causal_decision_driver_count >= 10,
        "expected >= 10 causal decision drivers"
    );
    assert_eq!(
        report.causal_decision_driver_count + report.advisory_telemetry_count,
        70
    );

    // Burst spatial overflow & sustained UAF must show real causal feedback deltas
    // (disabling adverse feedback measurably reduces risk/escalation or quarantine depth).
    let burst_hardened = report
        .regimes
        .iter()
        .find(|r| r.regime_id == "burst_spatial_overflow" && r.mode == "hardened")
        .expect("burst_spatial_overflow hardened row");
    assert!(
        burst_hardened.causal_feedback_max_risk_delta_ppm > 0
            || burst_hardened.causal_feedback_action_delta > 0,
        "burst_spatial_overflow must show nonzero causal feedback shift: {burst_hardened:?}"
    );
    assert!(
        burst_hardened.full_70.first_escalation_step.is_some(),
        "burst_spatial_overflow must escalate"
    );

    let uaf_hardened = report
        .regimes
        .iter()
        .find(|r| r.regime_id == "sustained_uaf_double_free" && r.mode == "hardened")
        .expect("sustained_uaf_double_free hardened row");
    assert!(
        uaf_hardened.causal_feedback_max_risk_delta_ppm > 0
            || uaf_hardened.causal_feedback_action_delta > 0
            || uaf_hardened.full_70.final_quarantine_depth
                != uaf_hardened.no_adverse_feedback.final_quarantine_depth,
        "sustained_uaf_double_free must show measurable causal shift: {uaf_hardened:?}"
    );

    // RuntimeMathOff must execute zero kernel decisions while returning deterministic FullValidate.
    let off_hardened = report
        .regimes
        .iter()
        .find(|r| r.regime_id == "runtime_math_off" && r.mode == "hardened")
        .expect("runtime_math_off hardened row");
    assert_eq!(off_hardened.full_70.decisions_recorded, 0);
    assert_eq!(off_hardened.full_70.full_validate_count, MATRIX_STEPS);
    assert_eq!(off_hardened.full_70.allow_count, 0);

    let serialized = format!(
        "{}\n",
        serde_json::to_string_pretty(&report).expect("serialize causal ablation report")
    );
    let report_path = root.join("tests/runtime_math/causal_ablation_70_modules.v1.json");
    if std::env::var("FRANKENLIBC_REGEN_REGIME_GOLDENS")
        .ok()
        .as_deref()
        == Some("1")
    {
        std::fs::write(&report_path, &serialized)
            .expect("write causal_ablation_70_modules.v1.json");
    } else {
        let committed = std::fs::read_to_string(&report_path)
            .expect("causal_ablation_70_modules.v1.json committed");
        assert_eq!(
            committed, serialized,
            "causal_ablation_70_modules.v1.json must match deterministic replay"
        );
    }
}

#[test]
fn core_causal_kernel_budget_four_actions_and_live_pcpt_enforcement() {
    use frankenlibc_membrane::config::SafetyLevel;
    use frankenlibc_membrane::runtime_math::policy_table::{
        PolicyTableLookup, build_pcpt_v1, key_v1_index,
    };
    use frankenlibc_membrane::runtime_math::{
        ApiFamily, CoreCausalKernel, MembraneAction, RuntimeContext, RuntimeMathKernel,
        ValidationProfile, full_observers_enabled,
    };

    // 1. Default runtime posture keeps advisory observers opt-in and compact core <= 4 KiB.
    if std::env::var_os("FRANKENLIBC_RUNTIME_MATH_OBSERVERS").is_none() {
        assert!(
            !full_observers_enabled(),
            "advisory observers must remain opt-in by default"
        );
    }
    assert!(
        std::mem::size_of::<CoreCausalKernel>() <= 4096,
        "CoreCausalKernel must fit in <= 4 KiB, got {} bytes",
        std::mem::size_of::<CoreCausalKernel>()
    );

    // 2. CoreCausalKernel stays below 5% escalation under benign steady-state and de-escalates.
    for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
        let core = CoreCausalKernel::new(true);
        let ctx = RuntimeContext::pointer_validation(0x4000, false);
        let mut full_count = 0u32;
        let mut saw_full = false;
        let mut saw_allow_after_full = false;
        for _ in 0..512 {
            let d = core.decide(mode, ctx);
            if matches!(d.action, MembraneAction::FullValidate) {
                full_count += 1;
                saw_full = true;
            } else if saw_full && matches!(d.action, MembraneAction::Allow) {
                saw_allow_after_full = true;
            }
            core.observe(mode, ctx.family, d.profile, 15, false);
        }
        assert!(
            full_count * 100 < 512 * 5,
            "mode={mode:?} benign steady-state escalation {full_count}/512 exceeded 5%"
        );
        assert!(
            saw_allow_after_full,
            "mode={mode:?} CoreCausalKernel must de-escalate back to Allow"
        );
    }

    // 3. Live BLAKE3-verified .pcpt artifact enforces FullValidate and Deny in RuntimeMathKernel,
    //    strict mode downgrades Deny -> FullValidate, and tampered bytes fail closed.
    let mut overrides = Vec::new();
    for rb in 0..16u8 {
        for bb in 0..8u8 {
            for cb in 0..4u8 {
                let th_strict = key_v1_index(SafetyLevel::Strict, ApiFamily::Threading, rb, bb, cb);
                overrides.push((th_strict, 1u8, 3u8, 0u8)); // Strict: Full + Deny (downgraded to FullValidate)
                let th_hardened =
                    key_v1_index(SafetyLevel::Hardened, ApiFamily::Threading, rb, bb, cb);
                overrides.push((th_hardened, 1u8, 3u8, 0u8)); // Hardened: Full + Deny
                let sm_strict =
                    key_v1_index(SafetyLevel::Strict, ApiFamily::StringMemory, rb, bb, cb);
                overrides.push((sm_strict, 1u8, 1u8, 0u8)); // Strict: Full + FullValidate
                let sm_hardened =
                    key_v1_index(SafetyLevel::Hardened, ApiFamily::StringMemory, rb, bb, cb);
                overrides.push((sm_hardened, 1u8, 1u8, 0u8)); // Hardened: Full + FullValidate
            }
        }
    }
    let valid_pcpt = build_pcpt_v1(&overrides);
    let mut tampered_pcpt = valid_pcpt.clone();
    let last = tampered_pcpt.len() - 1;
    tampered_pcpt[last] ^= 0xFF;

    let mut kernel = RuntimeMathKernel::new();
    assert!(
        kernel.load_policy_table(&tampered_pcpt).is_err(),
        "tampered .pcpt must fail BLAKE3 verification"
    );
    let lookup = PolicyTableLookup::from_artifact(&valid_pcpt).expect("valid .pcpt lookup parses");
    let expected_mask =
        (1u32 << (ApiFamily::Threading as u8)) | (1u32 << (ApiFamily::StringMemory as u8));
    assert_eq!(lookup.non_allow_family_mask(), expected_mask);
    kernel
        .load_policy_table(&valid_pcpt)
        .expect("valid .pcpt must verify and install");

    let th_ctx = RuntimeContext {
        family: ApiFamily::Threading,
        addr_hint: 0x8000,
        requested_bytes: 64,
        is_write: true,
        contention_hint: 0,
        bloom_negative: false,
    };
    let sm_ctx = RuntimeContext {
        family: ApiFamily::StringMemory,
        addr_hint: 0x9000,
        requested_bytes: 64,
        is_write: false,
        contention_hint: 0,
        bloom_negative: false,
    };
    let th_hardened = kernel.decide(SafetyLevel::Hardened, th_ctx);
    assert_eq!(th_hardened.action, MembraneAction::Deny);
    assert_eq!(th_hardened.profile, ValidationProfile::Full);

    let th_strict = kernel.decide(SafetyLevel::Strict, th_ctx);
    assert_eq!(th_strict.action, MembraneAction::FullValidate);
    assert_eq!(th_strict.profile, ValidationProfile::Full);

    let sm_hardened = kernel.decide(SafetyLevel::Hardened, sm_ctx);
    assert_eq!(sm_hardened.action, MembraneAction::FullValidate);
    assert_eq!(sm_hardened.profile, ValidationProfile::Full);
}
