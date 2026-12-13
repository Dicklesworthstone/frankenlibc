//! Integration test: Anytime-valid monitor standard (bd-182)
//!
//! Validates that:
//! 1. The monitor spec JSON exists and is valid.
//! 2. E-process parameters are internally consistent.
//! 3. Alpha-investing FDR bound is correctly computed.
//! 4. Alert budget contracts are complete.
//! 5. Companion monitors match governance production_monitor list.
//! 6. API family count matches eprocess.rs implementation.
//! 7. Summary statistics are consistent.
//! 8. Gate script exists and is executable.
//!
//! Run: cargo test -p frankenlibc-harness --test anytime_valid_monitor_test

use std::collections::HashSet;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    let manifest = env!("CARGO_MANIFEST_DIR");
    Path::new(manifest)
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_spec() -> serde_json::Value {
    let path = workspace_root().join("tests/conformance/anytime_valid_monitor_spec.json");
    let content =
        std::fs::read_to_string(&path).expect("anytime_valid_monitor_spec.json should exist");
    serde_json::from_str(&content).expect("anytime_valid_monitor_spec.json should be valid JSON")
}

fn load_governance() -> serde_json::Value {
    let path = workspace_root().join("tests/conformance/math_governance.json");
    let content = std::fs::read_to_string(&path).expect("math_governance.json should exist");
    serde_json::from_str(&content).expect("math_governance.json should be valid JSON")
}

#[test]
fn spec_exists_and_valid() {
    let s = load_spec();
    assert!(s["schema_version"].is_number(), "Missing schema_version");
    assert!(s["eprocess_policy"].is_object(), "Missing eprocess_policy");
    assert!(
        s["alpha_investing_policy"].is_object(),
        "Missing alpha_investing_policy"
    );
    assert!(
        s["alert_budget_contracts"].is_object(),
        "Missing alert_budget_contracts"
    );
    assert!(
        s["companion_monitors"].is_object(),
        "Missing companion_monitors"
    );
    assert!(
        s["false_alarm_calibration"].is_object(),
        "Missing false_alarm_calibration"
    );
    assert!(s["summary"].is_object(), "Missing summary");
}

#[test]
fn eprocess_parameters_consistent() {
    let s = load_spec();
    let params = &s["eprocess_policy"]["parameters"];

    let p0 = params["null_budget_p0"]["value"].as_f64().unwrap();
    let q1 = params["alternative_q1"]["value"].as_f64().unwrap();
    let warn_e = params["warning_threshold_e"]["value"].as_f64().unwrap();
    let alarm_e = params["alarm_threshold_e"]["value"].as_f64().unwrap();
    let warmup = params["warmup_calls"]["value"].as_u64().unwrap();

    assert!(p0 > 0.0 && p0 < 1.0, "p0 must be in (0,1)");
    assert!(q1 > p0 && q1 < 1.0, "q1 must be in (p0,1)");
    assert!(warn_e > 1.0, "warning_e must be > 1");
    assert!(alarm_e > warn_e, "alarm_e must be > warning_e");
    assert!(warmup >= 1, "warmup_calls must be >= 1");

    // Check states
    let states: HashSet<&str> = s["eprocess_policy"]["states"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["state"].as_str())
        .collect();

    for expected in &["Calibrating", "Normal", "Warning", "Alarm"] {
        assert!(states.contains(expected), "Missing state: {expected}");
    }
}

#[test]
fn alpha_investing_fdr_bound_correct() {
    let s = load_spec();
    let ai = &s["alpha_investing_policy"];
    let params = &ai["parameters"];

    let w0 = params["initial_wealth_milli"]["value"].as_u64().unwrap();
    let reward = params["reward_milli"]["value"].as_u64().unwrap();
    let depleted = params["depleted_threshold_milli"]["value"]
        .as_u64()
        .unwrap();
    let generous = params["generous_threshold_milli"]["value"]
        .as_u64()
        .unwrap();

    // FDR bound = W(0) / reward
    let expected_bound = w0 / reward;
    let claimed_bound = ai["fdr_guarantee"]["bound"].as_u64().unwrap();
    assert_eq!(
        claimed_bound, expected_bound,
        "FDR bound: claimed={claimed_bound} expected=W(0)/reward={expected_bound}"
    );

    // Threshold ordering
    assert!(
        depleted < generous && generous < w0,
        "Ordering: depleted({depleted}) < generous({generous}) < initial({w0})"
    );

    // Check states
    let states: HashSet<&str> = ai["states"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["state"].as_str())
        .collect();

    for expected in &["Calibrating", "Normal", "Generous", "Depleted"] {
        assert!(states.contains(expected), "Missing state: {expected}");
    }
}

#[test]
fn alert_budget_contracts_complete() {
    let s = load_spec();
    let contracts = s["alert_budget_contracts"]["contracts"].as_array().unwrap();

    assert!(
        contracts.len() >= 4,
        "Need at least 4 contracts, got {}",
        contracts.len()
    );

    let mut ids = HashSet::new();
    for c in contracts {
        let id = c["id"].as_str().unwrap();
        assert!(ids.insert(id), "Duplicate contract ID: {id}");
        assert!(
            c["name"].is_string() && !c["name"].as_str().unwrap().is_empty(),
            "{id}: missing name"
        );
        assert!(
            c["invariant"].is_string() && !c["invariant"].as_str().unwrap().is_empty(),
            "{id}: missing invariant"
        );
        assert!(
            c["enforcement"].is_string() && !c["enforcement"].as_str().unwrap().is_empty(),
            "{id}: missing enforcement"
        );
    }

    // Must include anytime validity and wealth contracts
    let names: Vec<String> = contracts
        .iter()
        .filter_map(|c| c["name"].as_str().map(|s| s.to_lowercase()))
        .collect();

    assert!(
        names.iter().any(|n| n.contains("anytime")),
        "Must have an anytime validity contract"
    );
    assert!(
        names.iter().any(|n| n.contains("wealth")),
        "Must have a wealth non-negativity contract"
    );
}

#[test]
fn companion_monitors_match_governance() {
    let s = load_spec();
    let gov = load_governance();

    let spec_monitors: HashSet<String> = s["companion_monitors"]["modules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["module"].as_str().map(String::from))
        .collect();

    let gov_monitors: HashSet<String> = gov["classifications"]["production_monitor"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|m| m["module"].as_str().map(String::from))
        .collect();

    let missing: HashSet<_> = gov_monitors.difference(&spec_monitors).collect();
    let extra: HashSet<_> = spec_monitors.difference(&gov_monitors).collect();

    assert!(
        missing.is_empty(),
        "Monitors in governance but not in spec: {missing:?}"
    );
    assert!(
        extra.is_empty(),
        "Monitors in spec but not in governance: {extra:?}"
    );

    let claimed = s["companion_monitors"]["total_production_monitors"]
        .as_u64()
        .unwrap() as usize;
    assert_eq!(
        claimed,
        spec_monitors.len(),
        "total_production_monitors mismatch"
    );
}

#[test]
fn api_family_count_matches_implementation() {
    let s = load_spec();
    let families = s["eprocess_policy"]["api_family_list"].as_array().unwrap();
    let claimed = s["eprocess_policy"]["api_families_monitored"]
        .as_u64()
        .unwrap() as usize;

    assert_eq!(
        families.len(),
        claimed,
        "api_family_list length != api_families_monitored"
    );
    // Implementation has ApiFamily::COUNT = 20
    assert_eq!(
        families.len(),
        20,
        "Must monitor 20 API families (ApiFamily::COUNT)"
    );
}

#[test]
fn summary_consistent() {
    let s = load_spec();
    let summary = &s["summary"];

    let ep = &s["eprocess_policy"];
    let ai = &s["alpha_investing_policy"];
    let abc = s["alert_budget_contracts"]["contracts"].as_array().unwrap();
    let cm = s["companion_monitors"]["modules"].as_array().unwrap();
    let cal = &s["false_alarm_calibration"]["targets"];

    assert_eq!(
        summary["eprocess_parameters"].as_u64().unwrap() as usize,
        ep["parameters"].as_object().unwrap().len(),
        "eprocess_parameters mismatch"
    );
    assert_eq!(
        summary["eprocess_states"].as_u64().unwrap() as usize,
        ep["states"].as_array().unwrap().len(),
        "eprocess_states mismatch"
    );
    assert_eq!(
        summary["alpha_investing_parameters"].as_u64().unwrap() as usize,
        ai["parameters"].as_object().unwrap().len(),
        "alpha_investing_parameters mismatch"
    );
    assert_eq!(
        summary["alpha_investing_states"].as_u64().unwrap() as usize,
        ai["states"].as_array().unwrap().len(),
        "alpha_investing_states mismatch"
    );
    assert_eq!(
        summary["alert_budget_contracts"].as_u64().unwrap() as usize,
        abc.len(),
        "alert_budget_contracts mismatch"
    );
    assert_eq!(
        summary["companion_monitors"].as_u64().unwrap() as usize,
        cm.len(),
        "companion_monitors mismatch"
    );
    assert_eq!(
        summary["api_families_monitored"].as_u64().unwrap() as usize,
        ep["api_families_monitored"].as_u64().unwrap() as usize,
        "api_families_monitored mismatch"
    );
    assert_eq!(
        summary["fdr_bound"].as_u64().unwrap(),
        ai["fdr_guarantee"]["bound"].as_u64().unwrap(),
        "fdr_bound mismatch"
    );
    assert_eq!(
        summary["calibration_targets"].as_u64().unwrap() as usize,
        cal.as_object().unwrap().len(),
        "calibration_targets mismatch"
    );
}

#[test]
fn gate_script_exists_and_executable() {
    let root = workspace_root();
    let script = root.join("scripts/check_anytime_valid_monitor.sh");
    assert!(script.exists(), "check_anytime_valid_monitor.sh must exist");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::metadata(&script).unwrap().permissions();
        assert!(
            perms.mode() & 0o111 != 0,
            "check_anytime_valid_monitor.sh must be executable"
        );
    }
}

#[test]
fn reflected_floor_witness_disproves_clamped_telemetry_supermartingale() {
    use frankenlibc_membrane::runtime_math::eprocess::{
        AnytimeEProcessMonitor, witness_reflected_floor_supermartingale_violation,
    };

    assert!(
        !AnytimeEProcessMonitor::formal_supermartingale_certified(),
        "reflected-floor telemetry must NOT claim formal supermartingale certification"
    );
    let w = witness_reflected_floor_supermartingale_violation();
    assert_eq!(w.clean_steps_to_floor, 99);
    assert_eq!(w.floor_log_e_scaled, -20_000_000);
    assert_eq!(w.clean_next_log_e_scaled, -20_000_000);
    assert!(w.adverse_next_log_e_scaled > -20_000_000);
    assert!(
        w.violates_supermartingale && w.conditional_mean_ratio_at_floor > 1.17,
        "expected conditional mean ratio ~1.18 > 1.0 at reflected floor, got {}",
        w.conditional_mean_ratio_at_floor
    );
}

#[test]
fn exact_first_crossing_exhaustive_1_000_001_states_and_independent_reference() {
    use frankenlibc_membrane::runtime_math::eprocess::{
        EXACT_CAPITAL_DEFAULT_CAP, ExactCapitalStatus, ExactFirstCrossingFamilyBank,
        ExactFirstCrossingStream, exact_crossing_threshold, step_exact_capital,
        verify_exact_supermartingale_all_states,
    };

    // 1. Exhaustive verification over all 1,000,001 states 0..=1_000_000
    let proof = verify_exact_supermartingale_all_states(EXACT_CAPITAL_DEFAULT_CAP)
        .expect("exact integer transition must satisfy supermartingale for all 1,000,001 states");
    assert_eq!(proof.states_checked, 1_000_001);
    assert!(proof.absorbing_zero_verified);
    assert!(proof.monotone_in_p_verified);
    assert!(proof.max_lhs_minus_rhs <= 0);

    // 2. Independent rational reference check on exact boundaries (including saturation, rounding, zero)
    for &k in &[
        0u64, 1, 2, 48, 49, 50, 999, 1_000, 99_999, 100_000, 100_001, 400_000, 999_999, 1_000_000,
    ] {
        let clean = step_exact_capital(k, false, EXACT_CAPITAL_DEFAULT_CAP);
        let adv = step_exact_capital(k, true, EXACT_CAPITAL_DEFAULT_CAP);
        let ref_clean = if k == 0 {
            0
        } else {
            ((k as u128) * 40 / 49) as u64
        };
        let ref_adv = if k == 0 {
            0
        } else {
            ((k as u128) * 10).min(EXACT_CAPITAL_DEFAULT_CAP as u128) as u64
        };
        assert_eq!(clean, ref_clean, "clean transition mismatch at k={k}");
        assert_eq!(adv, ref_adv, "adverse transition mismatch at k={k}");
        assert!(
            49u128 * (clean as u128) + (adv as u128) <= 50u128 * (k as u128),
            "supermartingale inequality failed at k={k}"
        );
    }

    // 3. Reject unreachable thresholds, overflow, unbudgeted reset, and uncalibrated state
    assert_eq!(exact_crossing_threshold(u64::MAX, 1, u64::MAX), None);
    let unreachable = ExactFirstCrossingStream::new(1_000, 1_000_000, 1, 5_000);
    assert_eq!(
        unreachable.status(),
        ExactCapitalStatus::UnreachableThreshold
    );
    assert!(!unreachable.certification_valid());

    let reset_stream = ExactFirstCrossingStream::new(1_000, 1_000_000, 1, 400);
    assert!(reset_stream.certification_valid());
    reset_stream.mark_unbudgeted_reset();
    assert_eq!(reset_stream.status(), ExactCapitalStatus::UnbudgetedReset);
    assert!(!reset_stream.certification_valid());

    let bank = ExactFirstCrossingFamilyBank::new_default();
    assert!(bank.verify_union_bound());
    assert!(bank.all_streams_certified());
}

#[test]
fn alpha_investing_prior_vs_revised_witness_and_mfdr_separation() {
    use frankenlibc_membrane::runtime_math::alpha_investing::{
        AlphaInvestingController, AlphaInvestingState, witness_legacy_alpha_investing_defects,
    };

    // Finite witness of prior defects: 74 onsets -> W=19 spend=1 > 0.95 (ABC-3); 83 onsets -> W=10 accepts sev-3 -> 19 (ABC-4).
    let legacy = witness_legacy_alpha_investing_defects();
    assert_eq!(legacy.wealth_after_74_onsets, 19);
    assert_eq!(legacy.legacy_spend_at_74_onsets, 1);
    assert!(legacy.legacy_violates_abc3_at_74);
    assert_eq!(legacy.wealth_after_83_onsets, 10);
    assert!(legacy.legacy_accepts_sev3_at_depleted_10);
    assert_eq!(legacy.legacy_wealth_after_depleted_sev3, 19);
    assert!(legacy.legacy_violates_abc4_at_83);

    // Revised controller satisfies ABC-3 at every onset and strictly suppresses at W <= 10 (ABC-4).
    let mut c = AlphaInvestingController::new();
    for _ in 0..64 {
        c.observe_and_update(&[0u8; 25]);
    }
    let mut weak = [0u8; 25];
    weak[0] = 2;
    let mut strong = [0u8; 25];
    strong[0] = 3;
    for _ in 0..85 {
        let pre = c.wealth_micro();
        for _ in 0..7 {
            c.observe_and_update(&[0u8; 25]);
        }
        assert_eq!(c.observe_and_update(&weak), 0);
        let post = c.wealth_micro();
        let spent = pre.saturating_sub(post);
        assert!(spent.saturating_mul(1000) <= pre.saturating_mul(50));
    }
    assert_eq!(c.state(), AlphaInvestingState::Depleted);
    let depleted_micro = c.wealth_micro();
    assert!(c.wealth_milli() <= 10);
    for _ in 0..7 {
        c.observe_and_update(&[0u8; 25]);
    }
    assert_eq!(
        c.observe_and_update(&strong),
        0,
        "ABC-4: depleted controller must suppress severity-3 onset"
    );
    assert_eq!(c.wealth_micro(), depleted_micro);

    // Distinguish accepted/tests = 1/100 (false alarm vs true alarm) from mFDR = E[V]/E[R+1].
    let mut c_false = AlphaInvestingController::new();
    let mut c_true = AlphaInvestingController::new();
    for _ in 0..64 {
        c_false.observe_and_update(&[0u8; 25]);
        c_true.observe_and_update(&[0u8; 25]);
    }
    let out_f = c_false.test_alarm_with_evidence(3, 500.0, Some(false));
    let out_t = c_true.test_alarm_with_evidence(3, 500.0, Some(true));
    assert!(out_f.accepted && out_f.reward_applied_micro == 0);
    assert!(out_t.accepted && out_t.reward_applied_micro == 10_000);
    for _ in 0..99 {
        assert!(
            !c_false
                .test_alarm_with_evidence(2, 1.0, Some(false))
                .accepted
        );
        assert!(
            !c_true
                .test_alarm_with_evidence(2, 1.0, Some(false))
                .accepted
        );
    }
    let sf = c_false.summary();
    let st = c_true.summary();
    assert!((sf.acceptance_rate - 0.01).abs() < 1e-12);
    assert!((st.acceptance_rate - 0.01).abs() < 1e-12);
    assert!((sf.observed_mfdr_proxy.unwrap() - 0.5).abs() < 1e-12);
    assert!((st.observed_mfdr_proxy.unwrap() - 0.0).abs() < 1e-12);
}

#[test]
fn runtime_kernel_lockfree_monitor_matches_offline_reference_and_preserves_safety() {
    use frankenlibc_membrane::config::SafetyLevel;
    use frankenlibc_membrane::runtime_math::design::{Probe, ProbePlan};
    use frankenlibc_membrane::runtime_math::eprocess::{
        ExactCapitalStatus, ExactFirstCrossingFamilyBank, SequentialState,
    };
    use frankenlibc_membrane::runtime_math::{
        ApiFamily, RuntimeContext, RuntimeMathKernel, ValidationProfile,
    };

    let families = [
        ApiFamily::PointerValidation,
        ApiFamily::Allocator,
        ApiFamily::StringMemory,
        ApiFamily::Resolver,
    ];
    let stride = u64::from(RuntimeMathKernel::cascade_stride());

    // 1. Disabled optional observers (default core-causal mode): zero optional monitor updates,
    //    zero mutex blocking on Probe::Anytime/alpha_investing, mandatory validation intact.
    let disabled_kernel =
        RuntimeMathKernel::new_for_causal_ablation(SafetyLevel::Hardened, true, false);
    assert!(!disabled_kernel.advisory_bonuses_enabled());
    for step in 0..128u64 {
        let fam = families[(step as usize) % families.len()];
        disabled_kernel.observe_validation_result(
            SafetyLevel::Hardened,
            fam,
            ValidationProfile::Fast,
            25,
            step.is_multiple_of(17),
        );
    }
    for &fam in &families {
        assert_eq!(
            disabled_kernel
                .exact_first_crossing_bank()
                .stream(fam)
                .observations(),
            0,
            "disabled optional observers must not feed exact_first_crossing_bank"
        );
        assert_eq!(
            disabled_kernel.anytime_monitor().state(fam),
            SequentialState::Calibrating
        );
    }

    // 2. Enabled optional observers with fixed seeds, changed order, and changing families:
    //    exact subsampled Probe::Anytime stream MUST match independent offline bank bit-for-bit.
    let mut seq_forward: Vec<(ApiFamily, bool)> = Vec::new();
    let mut seed = 0x5EED_0080_u64;
    for step in 0..256u64 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let fam = families[((step as usize) + ((seed >> 58) as usize)) % families.len()];
        let adverse = (seed >> 60) == 0;
        seq_forward.push((fam, adverse));
    }
    let mut seq_reversed = seq_forward.clone();
    seq_reversed.reverse();

    for (label, sequence) in [
        ("forward_seed", &seq_forward),
        ("reversed_order", &seq_reversed),
    ] {
        let kernel = RuntimeMathKernel::new_for_causal_ablation(SafetyLevel::Hardened, true, true);
        let offline = ExactFirstCrossingFamilyBank::new_default();
        let offline_dropped = ExactFirstCrossingFamilyBank::new_default();
        let mut subsampled_hits = 0u64;

        for (step_idx, &(fam, adverse)) in sequence.iter().enumerate() {
            let pre_mask = kernel.cached_probe_mask();
            kernel.observe_validation_result(
                SafetyLevel::Hardened,
                fam,
                ValidationProfile::Fast,
                25,
                adverse,
            );
            let is_cascade_tick = ((step_idx as u64) + 1).is_multiple_of(stride);
            if is_cascade_tick && ProbePlan::includes_mask(pre_mask, Probe::Anytime) {
                subsampled_hits += 1;
                let _ = offline.observe(fam, adverse);
                // Negative control: drop the 1st cadence event in offline_dropped -> MUST diverge!
                if subsampled_hits > 1 {
                    let _ = offline_dropped.observe(fam, adverse);
                }
            }
        }
        assert!(
            subsampled_hits > 0,
            "{label}: expected enabled observers to exercise Probe::Anytime at least once"
        );
        assert!(kernel.exact_first_crossing_bank().verify_union_bound());

        let mut dropped_diverged = false;
        for &fam in &families {
            let ks = kernel.exact_first_crossing_bank().stream(fam);
            let os = offline.stream(fam);
            let ds = offline_dropped.stream(fam);
            assert_eq!(
                ks.capital(),
                os.capital(),
                "{label}: kernel vs offline exact capital mismatch for {fam:?}"
            );
            assert_eq!(
                ks.observations(),
                os.observations(),
                "{label}: kernel vs offline observation count mismatch for {fam:?}"
            );
            assert_eq!(
                ks.status(),
                os.status(),
                "{label}: kernel vs offline status mismatch for {fam:?}"
            );
            if ks.observations() != ds.observations() || ks.capital() != ds.capital() {
                dropped_diverged = true;
            }
        }
        assert!(
            dropped_diverged,
            "{label}: lost cadence event negative control must produce detectable divergence"
        );
    }

    // 3. Exhausting or revoking statistical certification must NOT disable conservative safety checks!
    for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
        let kernel = RuntimeMathKernel::new_for_causal_ablation(mode, true, true);
        // Feed 64 adverse observations (matching ConformalRiskEngine's RECOMPUTE_CADENCE=64)
        // so core risk requires full conservative validation in both Strict and Hardened modes.
        for _ in 0..64 {
            kernel.observe_validation_result(
                mode,
                ApiFamily::PointerValidation,
                ValidationProfile::Full,
                25,
                true,
            );
        }
        let baseline = kernel.decide(mode, RuntimeContext::pointer_validation(0, true));
        assert!(
            baseline.profile.requires_full()
                || baseline.action != frankenlibc_membrane::runtime_math::MembraneAction::Allow,
            "expected elevated adverse risk to require conservative full validation in {mode:?}"
        );

        kernel
            .exact_first_crossing_bank()
            .stream(ApiFamily::PointerValidation)
            .mark_unbudgeted_reset();
        assert_eq!(
            kernel
                .exact_first_crossing_bank()
                .stream(ApiFamily::PointerValidation)
                .status(),
            ExactCapitalStatus::UnbudgetedReset
        );
        assert!(
            !kernel
                .exact_first_crossing_bank()
                .stream(ApiFamily::PointerValidation)
                .certification_valid()
        );

        let after_revoke = kernel.decide(mode, RuntimeContext::pointer_validation(0, true));
        assert_eq!(
            after_revoke.profile, baseline.profile,
            "revoked statistical certification must NOT alter conservative profile in {mode:?}"
        );
        assert_eq!(
            after_revoke.action, baseline.action,
            "revoked statistical certification must NOT weaken conservative action in {mode:?}"
        );
        assert!(
            after_revoke.profile.requires_full()
                || after_revoke.action != frankenlibc_membrane::runtime_math::MembraneAction::Allow,
            "revoked statistical certification must NEVER weaken mandatory conservative safety decisions in {mode:?}"
        );
    }

    // 4. Verify PO-04 remains preserved as deferred/outstanding in proof_obligations_binder.v1.json
    let binder: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            workspace_root().join("tests/conformance/proof_obligations_binder.v1.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let po04 = binder["obligations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["id"].as_str() == Some("PO-04"))
        .expect("PO-04 must exist in proof_obligations_binder.v1.json");
    assert_eq!(
        po04["status"].as_str(),
        Some("deferred"),
        "PO-04 must remain deferred/outstanding until machine-checked proof artifact is committed"
    );
}
