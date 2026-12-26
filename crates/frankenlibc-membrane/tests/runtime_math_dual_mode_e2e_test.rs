use frankenlibc_membrane::config::SafetyLevel;
use frankenlibc_membrane::heal::HealingAction;
use frankenlibc_membrane::runtime_math::allocator_telemetry::{
    SegmentSizeClassMapping, SegmentSizeClassTelemetry,
};
use frankenlibc_membrane::runtime_math::evidence::{LossEvidenceV1, SystematicEvidenceLog};
use frankenlibc_membrane::runtime_math::{
    ApiFamily, MembraneAction, RUNTIME_KERNEL_SNAPSHOT_SCHEMA_VERSION,
    RUNTIME_MATH_PRODUCTION_ENABLED, RuntimeContext, RuntimeDecision, RuntimeKernelFramework,
    RuntimeMathKernel, RuntimeReverseRoundDiversityState, ValidationProfile,
};
use serde_json::Value;

fn oversized_allocator_ctx() -> RuntimeContext {
    RuntimeContext {
        family: ApiFamily::Allocator,
        addr_hint: 0xABCD,
        requested_bytes: 512 * 1024 * 1024,
        is_write: true,
        contention_hint: 3,
        bloom_negative: false,
    }
}

fn scripted_ctx(step: usize) -> RuntimeContext {
    let script = [
        RuntimeContext::pointer_validation(0x1000, false),
        RuntimeContext {
            family: ApiFamily::StringMemory,
            addr_hint: 0x2000,
            requested_bytes: 128,
            is_write: false,
            contention_hint: 1,
            bloom_negative: true,
        },
        oversized_allocator_ctx(),
        RuntimeContext {
            family: ApiFamily::IoFd,
            addr_hint: 0x3000,
            requested_bytes: 4096,
            is_write: true,
            contention_hint: 0,
            bloom_negative: false,
        },
    ];
    script[step % script.len()]
}

fn parse_jsonl_rows(jsonl: &str) -> Vec<Value> {
    jsonl
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("JSONL line must parse"))
        .collect()
}

fn strip_nondeterministic_fields(rows: &mut [Value]) {
    for row in rows {
        let obj = row.as_object_mut().expect("row must be object");
        obj.remove("timestamp");
        // The runtime_calibration row embeds measured wall-clock latency that
        // varies between runs even with identical inputs.
        if obj.get("event").and_then(Value::as_str) == Some("runtime_calibration") {
            obj.remove("snapshot_capture_latency_ns");
            obj.remove("latency_ns");
        }
    }
}

fn runtime_decision_rows(rows: &[Value]) -> Vec<&Value> {
    rows.iter()
        .filter(|row| {
            row.get("event")
                .and_then(Value::as_str)
                .is_some_and(|event| event == "runtime_decision")
        })
        .collect()
}

#[test]
fn e2e_cold_sos_violation_enforces_both_modes_and_recovers() {
    const { assert!(RUNTIME_MATH_PRODUCTION_ENABLED) };
    let ctx = RuntimeContext::pointer_validation(0x1234, false);
    for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
        let kernel = RuntimeMathKernel::new_for_mode(mode);
        kernel.observe_size_class_mapping(64, 64, true);
        let healthy = kernel.decide(mode, ctx);
        assert!(!matches!(
            healthy.action,
            MembraneAction::Deny | MembraneAction::Repair(HealingAction::ReturnSafeDefault)
        ));
        assert!(kernel.snapshot(mode).sos_barrier_size_class_value > 0);

        // A valid class that is smaller than the request is a concrete mapping
        // failure. No provenance observations have warmed this fresh kernel.
        kernel.observe_size_class_mapping(64, 32, true);
        let violated = kernel.snapshot(mode);
        assert!(violated.sos_barrier_size_class_value < 0);
        assert_eq!(violated.sos_barrier_violations, 1);
        let enforced = kernel.decide(mode, ctx);
        let expected = match mode {
            SafetyLevel::Strict => MembraneAction::Deny,
            SafetyLevel::Hardened => MembraneAction::Repair(HealingAction::ReturnSafeDefault),
            SafetyLevel::Off => unreachable!(),
        };
        assert_eq!(enforced.action, expected, "mode {mode:?}");
        assert_eq!(enforced.profile, ValidationProfile::Full);
        assert!(enforced.evidence_seqno > 0);

        // A later valid mapping restores ordinary routing, while the earlier
        // violation remains visible in telemetry.
        kernel.observe_size_class_mapping(64, 64, true);
        let restored = kernel.snapshot(mode);
        assert!(restored.sos_barrier_size_class_value > 0);
        assert_eq!(restored.sos_barrier_violations, 1);
        let recovered = kernel.decide(mode, ctx);
        assert!(!matches!(
            recovered.action,
            MembraneAction::Deny | MembraneAction::Repair(HealingAction::ReturnSafeDefault)
        ));
    }
}

#[test]
fn e2e_real_allocation_pressure_remains_advisory_in_both_modes() {
    let arena = frankenlibc_membrane::arena::AllocationArena::new();
    let allocation = arena.allocate(4096).expect("valid allocation");
    let sample = arena
        .try_fragmentation_snapshot()
        .expect("uncontended arena");
    for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
        let kernel = RuntimeMathKernel::new_for_mode(mode);
        assert!(kernel.observe_allocator_fragmentation(sample));
        let snapshot = kernel.snapshot(mode);
        assert_eq!(snapshot.sos_barrier_fragmentation_evaluations, 1);
        assert_eq!(snapshot.sos_barrier_arena_fragmentation, Some(sample));
        assert!(snapshot.sos_barrier_fragmentation_value < 0);
        assert_eq!(snapshot.sos_barrier_fragmentation_pressure_events, 1);
        assert_eq!(snapshot.sos_barrier_violations, 0);
        assert_eq!(snapshot.sos_barrier_thread_safety_evaluations, 0);
        let ctx = RuntimeContext::pointer_validation(allocation.user_base, false);
        assert!(!matches!(
            kernel.decide(mode, ctx).action,
            MembraneAction::Deny | MembraneAction::Repair(HealingAction::ReturnSafeDefault)
        ));

        // A genuine mapping violation still changes admission in both modes;
        // making utilization advisory must not bypass independent safety checks.
        kernel.observe_size_class_mapping(64, 32, true);
        let decision = kernel.decide(mode, ctx);
        assert!(matches!(
            decision.action,
            MembraneAction::Deny | MembraneAction::Repair(HealingAction::ReturnSafeDefault)
        ));
    }
}

#[test]
fn e2e_segment_class_samples_retain_cold_faults_and_recover() {
    const { assert!(RUNTIME_MATH_PRODUCTION_ENABLED) };
    let healthy = SegmentSizeClassMapping {
        requested_size: 64,
        mapped_class_size: 64,
        class_membership_valid: true,
    };
    let invalid = SegmentSizeClassMapping {
        mapped_class_size: 32,
        ..healthy
    };
    for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
        let telemetry = SegmentSizeClassTelemetry::new();
        for _ in 0..255 {
            assert!(!telemetry.record(healthy));
        }
        assert!(!telemetry.has_pending());
        assert!(telemetry.record(healthy));
        assert!(telemetry.record(invalid));
        // A later healthy sample may coalesce with a healthy sample, but must
        // never overwrite the urgent mapping waiting for initialization.
        for _ in 0..256 {
            telemetry.record(healthy);
        }
        let queued = telemetry.snapshot();
        assert_eq!(queued.selections, 513);
        assert_eq!(queued.sampled_selections, 2);
        assert_eq!(queued.urgent_selections, 1);
        assert_eq!(queued.coalesced_samples, 1);
        assert_eq!(queued.consumed_samples, 0);
        assert_eq!(queued.pending_urgent, Some(invalid));

        let kernel = RuntimeMathKernel::new_for_mode(mode);
        assert_eq!(kernel.observe_pending_allocator_size_classes(&telemetry), 2);
        assert!(!telemetry.has_pending());
        assert_eq!(telemetry.snapshot().last_consumed, Some(invalid));
        let violated = kernel.snapshot(mode);
        assert!(violated.sos_barrier_size_class_value < 0);
        assert_eq!(violated.sos_barrier_violations, 1);
        let ctx = RuntimeContext::pointer_validation(0x1234, false);
        let expected = match mode {
            SafetyLevel::Strict => MembraneAction::Deny,
            SafetyLevel::Hardened => MembraneAction::Repair(HealingAction::ReturnSafeDefault),
            SafetyLevel::Off => unreachable!(),
        };
        assert_eq!(kernel.decide(mode, ctx).action, expected);

        for _ in 0..256 {
            telemetry.record(healthy);
        }
        assert_eq!(kernel.observe_pending_allocator_size_classes(&telemetry), 1);
        let recovered = kernel.snapshot(mode);
        assert!(recovered.sos_barrier_size_class_value > 0);
        assert_eq!(recovered.sos_barrier_violations, 1);
        assert_eq!(telemetry.snapshot().consumed_samples, 3);
        assert!(!matches!(
            kernel.decide(mode, ctx).action,
            MembraneAction::Deny | MembraneAction::Repair(HealingAction::ReturnSafeDefault)
        ));
    }
}

#[test]
fn e2e_segment_class_mailboxes_count_concurrent_producers_exactly() {
    const THREADS: u64 = 8;
    const SELECTIONS_PER_THREAD: u64 = 2048;
    let telemetry = SegmentSizeClassTelemetry::new();
    std::thread::scope(|scope| {
        for index in 0..THREADS {
            let telemetry = &telemetry;
            scope.spawn(move || {
                let mapping = SegmentSizeClassMapping {
                    requested_size: 64 + index as u16,
                    mapped_class_size: 80,
                    class_membership_valid: true,
                };
                for _ in 0..SELECTIONS_PER_THREAD {
                    telemetry.record(mapping);
                }
            });
        }
    });
    let snapshot = telemetry.snapshot();
    assert_eq!(snapshot.selections, THREADS * SELECTIONS_PER_THREAD);
    assert_eq!(snapshot.sampled_selections, snapshot.selections / 256);
    assert_eq!(snapshot.urgent_selections, 0);
    assert_eq!(snapshot.coalesced_samples, snapshot.sampled_selections - 1);
    assert_eq!(snapshot.consumed_samples, 0);
    let pending = snapshot.pending_healthy.expect("real healthy sample");
    assert!((64..64 + THREADS as u16).contains(&pending.requested_size));
    assert_eq!(pending.mapped_class_size, 80);
    assert!(pending.class_membership_valid);
    let kernel = RuntimeMathKernel::new();
    assert_eq!(kernel.observe_pending_allocator_size_classes(&telemetry), 1);
    let consumed = telemetry.snapshot();
    assert_eq!(consumed.last_consumed, Some(pending));
    assert_eq!(consumed.consumed_samples, 1);
    assert!(!telemetry.has_pending());
}

#[test]
fn e2e_segment_class_concurrent_drain_never_replays_an_older_healthy_sample() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let telemetry = SegmentSizeClassTelemetry::new();
    let kernel = RuntimeMathKernel::new();
    let finished = AtomicBool::new(false);
    let mut latest_applied_fault = 0;
    std::thread::scope(|scope| {
        scope.spawn(|| {
            // One producer gives the published mappings an unambiguous order.
            // Compete with the consumer specifically at the two mailbox swaps.
            for iteration in 0..2048u16 {
                let healthy_size = 32 + 2 * iteration;
                for _ in 0..256 {
                    telemetry.record(SegmentSizeClassMapping {
                        requested_size: healthy_size,
                        mapped_class_size: u32::from(healthy_size),
                        class_membership_valid: true,
                    });
                }
                telemetry.record(SegmentSizeClassMapping {
                    requested_size: healthy_size + 1,
                    mapped_class_size: 0,
                    class_membership_valid: true,
                });
                std::thread::yield_now();
            }
            finished.store(true, Ordering::Release);
        });
        while !finished.load(Ordering::Acquire) || telemetry.has_pending() {
            if kernel.observe_pending_allocator_size_classes(&telemetry) != 0 {
                let applied = telemetry.snapshot().last_consumed.expect("applied sample");
                if applied.mapped_class_size == 0 {
                    latest_applied_fault = applied.requested_size;
                } else {
                    assert!(
                        applied.requested_size > latest_applied_fault,
                        "an older healthy sample cleared a newer mapping fault"
                    );
                }
            }
            std::hint::spin_loop();
        }
    });
    assert_eq!(latest_applied_fault, 32 + 2 * 2047 + 1);
    assert!(!telemetry.has_pending());
}

#[test]
fn e2e_segment_class_negative_mappings_never_wait_for_sampling() {
    use frankenlibc_membrane::runtime_math::sos_barrier::evaluate_size_class_barrier;
    // Adjacent waste values straddle the actual artifact's negative boundary.
    for (mapped_class_size, urgent) in [(2287, false), (2288, true)] {
        let telemetry = SegmentSizeClassTelemetry::new();
        assert_eq!(
            telemetry.record(SegmentSizeClassMapping {
                requested_size: 1000,
                mapped_class_size,
                class_membership_valid: true,
            }),
            urgent
        );
    }
    let mut negative_mappings = 0;
    for requested_size in [1u16, 16, 17, 64, 4097, 32768, u16::MAX] {
        for mapped_class_size in [
            0u32,
            15,
            16,
            32,
            64,
            80,
            1024,
            8192,
            65535,
            65536,
            65537,
            u32::MAX,
        ] {
            for class_membership_valid in [true, false] {
                let mapping = SegmentSizeClassMapping {
                    requested_size,
                    mapped_class_size,
                    class_membership_valid,
                };
                let telemetry = SegmentSizeClassTelemetry::new();
                let queued = telemetry.record(mapping);
                if evaluate_size_class_barrier(
                    usize::from(requested_size),
                    mapped_class_size as usize,
                    class_membership_valid,
                ) < 0
                {
                    negative_mappings += 1;
                    assert!(queued, "negative mapping was sampled away: {mapping:?}");
                    assert_eq!(telemetry.snapshot().pending_urgent, Some(mapping));
                }
            }
        }
    }
    assert!(negative_mappings > 0, "negative cases must execute");
}

#[test]
fn e2e_deterministic_replay_emits_identical_decisions_and_logs() {
    let k1 = RuntimeMathKernel::new();
    let k2 = RuntimeMathKernel::new();

    let mut d1 = Vec::new();
    let mut d2 = Vec::new();
    for step in 0..96 {
        let ctx = scripted_ctx(step);

        let decision1 = k1.decide(SafetyLevel::Hardened, ctx);
        let adverse1 = !matches!(decision1.action, MembraneAction::Allow);
        k1.observe_validation_result(
            SafetyLevel::Hardened,
            ctx.family,
            decision1.profile,
            25 + (step as u64 % 17),
            adverse1,
        );
        d1.push(decision1);

        let decision2 = k2.decide(SafetyLevel::Hardened, ctx);
        let adverse2 = !matches!(decision2.action, MembraneAction::Allow);
        k2.observe_validation_result(
            SafetyLevel::Hardened,
            ctx.family,
            decision2.profile,
            25 + (step as u64 % 17),
            adverse2,
        );
        d2.push(decision2);
    }
    assert_eq!(
        d1, d2,
        "deterministic replay must produce identical decision streams"
    );

    let mut rows1 = parse_jsonl_rows(&k1.export_runtime_math_log_jsonl(
        SafetyLevel::Hardened,
        "bd-oai.5",
        "replay",
    ));
    let mut rows2 = parse_jsonl_rows(&k2.export_runtime_math_log_jsonl(
        SafetyLevel::Hardened,
        "bd-oai.5",
        "replay",
    ));
    strip_nondeterministic_fields(&mut rows1);
    strip_nondeterministic_fields(&mut rows2);
    assert_eq!(
        rows1, rows2,
        "deterministic replay must emit identical structured log payloads"
    );
}

#[test]
fn e2e_mode_behavioral_divergence_is_stable_and_structured() {
    let strict_kernel = RuntimeMathKernel::new();
    let hardened_kernel = RuntimeMathKernel::new();
    let ctx = oversized_allocator_ctx();

    for _ in 0..64 {
        let strict_decision = strict_kernel.decide(SafetyLevel::Strict, ctx);
        assert_eq!(
            strict_decision.action,
            MembraneAction::Deny,
            "strict oversized allocation must deny"
        );
        strict_kernel.observe_validation_result(
            SafetyLevel::Strict,
            ctx.family,
            strict_decision.profile,
            40,
            true,
        );

        let hardened_decision = hardened_kernel.decide(SafetyLevel::Hardened, ctx);
        assert_eq!(
            hardened_decision.action,
            MembraneAction::Repair(HealingAction::ReturnSafeDefault),
            "hardened oversized allocation must repair"
        );
        hardened_kernel.observe_validation_result(
            SafetyLevel::Hardened,
            ctx.family,
            hardened_decision.profile,
            40,
            true,
        );
    }

    let strict_rows = parse_jsonl_rows(&strict_kernel.export_runtime_math_log_jsonl(
        SafetyLevel::Strict,
        "bd-oai.5",
        "strict-divergence",
    ));
    let hardened_rows = parse_jsonl_rows(&hardened_kernel.export_runtime_math_log_jsonl(
        SafetyLevel::Hardened,
        "bd-oai.5",
        "hardened-divergence",
    ));

    let strict_decisions = runtime_decision_rows(&strict_rows);
    let hardened_decisions = runtime_decision_rows(&hardened_rows);
    assert_eq!(strict_decisions.len(), 64);
    assert_eq!(hardened_decisions.len(), 64);

    for row in strict_decisions {
        assert_eq!(
            row.get("decision_action").and_then(Value::as_str),
            Some("Deny"),
            "strict mode must stay on deny action for oversized scenario"
        );
        for field in [
            "trace_id",
            "mode",
            "api_family",
            "symbol",
            "decision_path",
            "healing_action",
            "errno",
            "latency_ns",
            "artifact_refs",
        ] {
            assert!(row.get(field).is_some(), "strict row missing `{field}`");
        }
    }

    for row in hardened_decisions {
        assert_eq!(
            row.get("decision_action").and_then(Value::as_str),
            Some("Repair"),
            "hardened mode must stay on repair action for oversized scenario"
        );
        assert_eq!(
            row.get("healing_action").and_then(Value::as_str),
            Some("ReturnSafeDefault"),
            "hardened repair row must report healing action"
        );
    }
}

#[test]
fn e2e_hardened_repair_evidence_chain_is_complete_and_gapless() {
    const N: usize = 96;
    let kernel = RuntimeMathKernel::new();
    let ctx = oversized_allocator_ctx();

    for _ in 0..N {
        let decision = kernel.decide(SafetyLevel::Hardened, ctx);
        assert_eq!(
            decision.action,
            MembraneAction::Repair(HealingAction::ReturnSafeDefault),
            "hardened oversized path must produce repair"
        );
        kernel.observe_validation_result(
            SafetyLevel::Hardened,
            ctx.family,
            decision.profile,
            55,
            true,
        );
    }

    let rows = parse_jsonl_rows(&kernel.export_runtime_math_log_jsonl(
        SafetyLevel::Hardened,
        "bd-oai.5",
        "repair-chain",
    ));
    let repair_rows: Vec<&Value> = runtime_decision_rows(&rows)
        .into_iter()
        .filter(|row| row.get("decision_action").and_then(Value::as_str) == Some("Repair"))
        .collect();
    assert_eq!(
        repair_rows.len(),
        N,
        "every hardened repair decision must emit a structured evidence row"
    );

    let seqnos: Vec<u64> = repair_rows
        .iter()
        .map(|row| {
            row.get("evidence_seqno")
                .and_then(Value::as_u64)
                .expect("repair row must include evidence_seqno")
        })
        .collect();
    for pair in seqnos.windows(2) {
        assert_eq!(
            pair[1],
            pair[0] + 1,
            "evidence sequence must be gapless and monotone"
        );
    }

    let snapshot = kernel.evidence_contract_snapshot();
    assert_eq!(
        snapshot.evidence_seqno,
        *seqnos.last().expect("non-empty repair seq stream"),
        "snapshot evidence_seqno must track the latest emitted seqno"
    );
    assert_eq!(
        snapshot.evidence_loss_count, 0,
        "bounded ring should not lose evidence in this scenario"
    );
}

#[test]
fn e2e_hash_linked_repair_chain_verifies_record_integrity() {
    const N: usize = 64;
    let log: SystematicEvidenceLog<256> = SystematicEvidenceLog::new(0xC0BA_1A7E);
    let ctx = oversized_allocator_ctx();

    for i in 0..N {
        let decision = RuntimeDecision {
            profile: ValidationProfile::Full,
            action: MembraneAction::Repair(HealingAction::ReturnSafeDefault),
            policy_id: 0xA500 + i as u32,
            risk_upper_bound_ppm: 900_000,
            evidence_seqno: 0,
        };
        let seq = log.record_decision(
            SafetyLevel::Hardened,
            ctx,
            decision,
            77,
            true,
            Some(LossEvidenceV1 {
                posterior_adverse_ppm: 800_000,
                selected_action: 2,
                competing_action: 1,
                selected_expected_loss_milli: 600,
                competing_expected_loss_milli: 900,
            }),
            0,
            None,
        );
        assert_eq!(seq, (i + 1) as u64);
    }

    let records = log.snapshot_sorted();
    assert_eq!(records.len(), N);
    let mut prev_chain_hash = 0u64;
    let mut prev_seqno = 0u64;
    for record in records {
        assert_eq!(
            record.seqno(),
            prev_seqno + 1,
            "record sequence numbers must be gapless"
        );
        assert!(
            record.verify_payload_hash_v1(),
            "payload hash verification must hold"
        );
        assert!(
            record.verify_chain_hash_v1(prev_chain_hash),
            "chain hash verification must hold against predecessor"
        );
        prev_seqno = record.seqno();
        prev_chain_hash = record.chain_hash();
    }
}

// ---------------------------------------------------------------------------
// Branch-diversity enforcement E2E tests
// ---------------------------------------------------------------------------

/// Build oversized contexts that trigger adverse decisions (Repair in Hardened,
/// Deny in Strict) across 5 distinct API families. Evidence is only recorded
/// for adverse decisions, so the diversity snapshot requires these.
const OVERSIZED: usize = 512 * 1024 * 1024;

fn adverse_diverse_contexts() -> [RuntimeContext; 5] {
    [
        RuntimeContext {
            family: ApiFamily::PointerValidation,
            addr_hint: 0x1000,
            requested_bytes: OVERSIZED,
            is_write: true,
            contention_hint: 3,
            bloom_negative: false,
        },
        RuntimeContext {
            family: ApiFamily::StringMemory,
            addr_hint: 0x2000,
            requested_bytes: OVERSIZED,
            is_write: true,
            contention_hint: 2,
            bloom_negative: false,
        },
        RuntimeContext {
            family: ApiFamily::IoFd,
            addr_hint: 0x3000,
            requested_bytes: OVERSIZED,
            is_write: true,
            contention_hint: 1,
            bloom_negative: false,
        },
        RuntimeContext {
            family: ApiFamily::Stdio,
            addr_hint: 0x4000,
            requested_bytes: OVERSIZED,
            is_write: true,
            contention_hint: 1,
            bloom_negative: false,
        },
        RuntimeContext {
            family: ApiFamily::Time,
            addr_hint: 0x5000,
            requested_bytes: OVERSIZED,
            is_write: true,
            contention_hint: 0,
            bloom_negative: false,
        },
    ]
}

#[test]
fn e2e_branch_diversity_healthy_with_balanced_family_mix() {
    let kernel = RuntimeMathKernel::new();
    let contexts = adverse_diverse_contexts();

    // Evenly distribute 100 adverse decisions across 5 families (20 each = 20%).
    // Oversized requests trigger Repair in Hardened mode, which always gets
    // recorded as a decision card (adverse decisions bypass cadence gating).
    for step in 0..100 {
        let ctx = contexts[step % contexts.len()];
        let decision = kernel.decide(SafetyLevel::Hardened, ctx);
        assert!(
            matches!(
                decision.action,
                MembraneAction::Repair(_) | MembraneAction::Deny
            ),
            "oversized context must produce adverse decision"
        );
        kernel.observe_validation_result(
            SafetyLevel::Hardened,
            ctx.family,
            decision.profile,
            30,
            true,
        );
    }

    let diversity = kernel.reverse_round_diversity_snapshot();
    assert!(
        diversity.active_family_count >= 3,
        "balanced mix must reach coverage milestone (got {} active families)",
        diversity.active_family_count
    );
    assert!(
        diversity.coverage_milestone_reached,
        "coverage milestone must be reached"
    );
    assert_eq!(
        diversity.state,
        RuntimeReverseRoundDiversityState::Healthy,
        "even distribution must be Healthy (dominant share = {} ppm)",
        diversity.dominant_family_share_ppm
    );
    // Each family gets ~200_000 ppm (20%); dominant must be well under 350_000.
    assert!(
        diversity.dominant_family_share_ppm < 350_000,
        "dominant share {ppm} ppm must be below warn threshold 350_000",
        ppm = diversity.dominant_family_share_ppm
    );
}

#[test]
fn e2e_branch_diversity_violation_with_single_family_dominance() {
    let kernel = RuntimeMathKernel::new();
    // Use oversized allocator context → always adverse → always recorded as card.
    let ctx = oversized_allocator_ctx();

    // All decisions to a single family → 100% dominance.
    for _ in 0..64 {
        let decision = kernel.decide(SafetyLevel::Hardened, ctx);
        kernel.observe_validation_result(
            SafetyLevel::Hardened,
            ctx.family,
            decision.profile,
            25,
            true,
        );
    }

    let diversity = kernel.reverse_round_diversity_snapshot();
    assert_eq!(
        diversity.active_family_count, 1,
        "single-family must show 1 active"
    );
    assert_eq!(diversity.dominant_family, ApiFamily::Allocator);
    assert_eq!(diversity.dominant_family_share_ppm, 1_000_000);
    assert_eq!(
        diversity.state,
        RuntimeReverseRoundDiversityState::Violation,
        "single-family dominance must trigger Violation"
    );
    assert!(
        !diversity.coverage_milestone_reached,
        "single family cannot reach coverage milestone"
    );
}

#[test]
fn e2e_branch_diversity_near_violation_at_boundary() {
    let kernel = RuntimeMathKernel::new();

    // All contexts must be oversized (>256MB) to trigger adverse decisions,
    // which are always recorded as decision cards.
    // 37 decisions to Allocator, 63 to others (3 families, ~21 each).
    // Allocator share = 37/100 = 370_000 ppm → NearViolation (350k..400k).
    let allocator_ctx = oversized_allocator_ctx();
    let others = [
        RuntimeContext {
            family: ApiFamily::StringMemory,
            addr_hint: 0x2000,
            requested_bytes: OVERSIZED,
            is_write: true,
            contention_hint: 0,
            bloom_negative: false,
        },
        RuntimeContext {
            family: ApiFamily::IoFd,
            addr_hint: 0x3000,
            requested_bytes: OVERSIZED,
            is_write: true,
            contention_hint: 0,
            bloom_negative: false,
        },
        RuntimeContext {
            family: ApiFamily::Stdio,
            addr_hint: 0x4000,
            requested_bytes: OVERSIZED,
            is_write: true,
            contention_hint: 0,
            bloom_negative: false,
        },
    ];

    for _ in 0..37 {
        let d = kernel.decide(SafetyLevel::Hardened, allocator_ctx);
        kernel.observe_validation_result(
            SafetyLevel::Hardened,
            allocator_ctx.family,
            d.profile,
            20,
            true,
        );
    }
    for i in 0..63 {
        let ctx = others[i % others.len()];
        let d = kernel.decide(SafetyLevel::Hardened, ctx);
        kernel.observe_validation_result(SafetyLevel::Hardened, ctx.family, d.profile, 20, true);
    }

    let diversity = kernel.reverse_round_diversity_snapshot();
    assert!(
        diversity.active_family_count >= 3,
        "must have >= 3 active families"
    );
    assert_eq!(diversity.dominant_family, ApiFamily::Allocator);
    // 37% share → NearViolation.
    assert!(
        diversity.dominant_family_share_ppm >= 350_000,
        "dominant share must be at or above warn threshold"
    );
    assert!(
        diversity.dominant_family_share_ppm < 400_000,
        "dominant share must be below error threshold for NearViolation"
    );
    assert_eq!(
        diversity.state,
        RuntimeReverseRoundDiversityState::NearViolation,
        "37% dominance must be NearViolation"
    );
}

// ---------------------------------------------------------------------------
// Full RuntimeKernelSnapshot capture E2E tests
// ---------------------------------------------------------------------------

#[test]
fn e2e_snapshot_captures_schema_version_and_core_fields() {
    let kernel = RuntimeMathKernel::new();
    let contexts = adverse_diverse_contexts();

    for step in 0..48 {
        let ctx = contexts[step % contexts.len()];
        let decision = kernel.decide(SafetyLevel::Hardened, ctx);
        let adverse = !matches!(decision.action, MembraneAction::Allow);
        kernel.observe_validation_result(
            SafetyLevel::Hardened,
            ctx.family,
            decision.profile,
            30 + (step as u64 % 11),
            adverse,
        );
    }

    let snap = kernel.snapshot(SafetyLevel::Hardened);
    assert_eq!(
        snap.schema_version, RUNTIME_KERNEL_SNAPSHOT_SCHEMA_VERSION,
        "snapshot schema_version must match the published constant"
    );
    assert!(
        snap.decisions >= 48,
        "decisions counter must account for all evaluate calls"
    );
    // Thresholds must be within valid ppm range.
    assert!(snap.full_validation_trigger_ppm <= 1_000_000);
    assert!(snap.repair_trigger_ppm <= 1_000_000);
    // Pressure regime must be a valid code.
    assert!(snap.pressure_regime_code <= 3);
}

#[test]
fn e2e_snapshot_deterministic_replay_produces_identical_snapshots() {
    let k1 = RuntimeMathKernel::new();
    let k2 = RuntimeMathKernel::new();

    for step in 0..64 {
        let ctx = scripted_ctx(step);
        let d1 = k1.decide(SafetyLevel::Strict, ctx);
        let adv1 = !matches!(d1.action, MembraneAction::Allow);
        k1.observe_validation_result(SafetyLevel::Strict, ctx.family, d1.profile, 40, adv1);

        let d2 = k2.decide(SafetyLevel::Strict, ctx);
        let adv2 = !matches!(d2.action, MembraneAction::Allow);
        k2.observe_validation_result(SafetyLevel::Strict, ctx.family, d2.profile, 40, adv2);
    }

    let snap1 = k1.snapshot(SafetyLevel::Strict);
    let snap2 = k2.snapshot(SafetyLevel::Strict);

    // Core decision counters must be identical under deterministic replay.
    assert_eq!(snap1.decisions, snap2.decisions);
    assert_eq!(
        snap1.full_validation_trigger_ppm,
        snap2.full_validation_trigger_ppm
    );
    assert_eq!(snap1.repair_trigger_ppm, snap2.repair_trigger_ppm);
    assert_eq!(
        snap1.pareto_cumulative_regret_milli,
        snap2.pareto_cumulative_regret_milli
    );
    assert_eq!(snap1.consistency_faults, snap2.consistency_faults);
    assert_eq!(snap1.pressure_regime_code, snap2.pressure_regime_code);
    assert_eq!(snap1.pressure_score_milli, snap2.pressure_score_milli);
    assert_eq!(snap1.quarantine_depth, snap2.quarantine_depth);
}

#[test]
fn e2e_snapshot_strict_vs_hardened_mode_independence() {
    let kernel = RuntimeMathKernel::new();
    let ctx = oversized_allocator_ctx();

    // Drive exclusively with Hardened mode.
    for _ in 0..32 {
        let d = kernel.decide(SafetyLevel::Hardened, ctx);
        kernel.observe_validation_result(SafetyLevel::Hardened, ctx.family, d.profile, 50, true);
    }

    let hardened_snap = kernel.snapshot(SafetyLevel::Hardened);
    let strict_snap = kernel.snapshot(SafetyLevel::Strict);

    // Both snapshots report from the same kernel (shared decision counter).
    assert_eq!(hardened_snap.decisions, strict_snap.decisions);
    assert_eq!(hardened_snap.schema_version, strict_snap.schema_version);
    // But mode-dependent thresholds may differ.
    // (Both are valid; we just confirm the snapshot captures the kernel state for each mode.)
    assert!(hardened_snap.full_validation_trigger_ppm <= 1_000_000);
    assert!(strict_snap.full_validation_trigger_ppm <= 1_000_000);
}

// ---------------------------------------------------------------------------
// Multi-kernel interaction E2E tests
// ---------------------------------------------------------------------------

#[test]
fn e2e_independent_kernels_produce_consistent_results_under_concurrent_scenario() {
    // Simulate two independent kernels processing the same workload.
    // Each must converge to identical decisions because the input stream is identical.
    let k_a = RuntimeMathKernel::new();
    let k_b = RuntimeMathKernel::new();
    let contexts = adverse_diverse_contexts();

    let mut decisions_a = Vec::with_capacity(128);
    let mut decisions_b = Vec::with_capacity(128);

    for step in 0..128 {
        let ctx = contexts[step % contexts.len()];

        let da = k_a.decide(SafetyLevel::Hardened, ctx);
        let adv_a = !matches!(da.action, MembraneAction::Allow);
        k_a.observe_validation_result(
            SafetyLevel::Hardened,
            ctx.family,
            da.profile,
            20 + (step as u64 % 13),
            adv_a,
        );
        decisions_a.push(da);

        let db = k_b.decide(SafetyLevel::Hardened, ctx);
        let adv_b = !matches!(db.action, MembraneAction::Allow);
        k_b.observe_validation_result(
            SafetyLevel::Hardened,
            ctx.family,
            db.profile,
            20 + (step as u64 % 13),
            adv_b,
        );
        decisions_b.push(db);
    }

    assert_eq!(
        decisions_a, decisions_b,
        "independent kernels with identical inputs must produce identical decision streams"
    );

    // Snapshots must agree on all deterministic fields.
    let snap_a = k_a.snapshot(SafetyLevel::Hardened);
    let snap_b = k_b.snapshot(SafetyLevel::Hardened);
    assert_eq!(snap_a.decisions, snap_b.decisions);
    assert_eq!(
        snap_a.pareto_cumulative_regret_milli,
        snap_b.pareto_cumulative_regret_milli
    );
    assert_eq!(snap_a.consistency_faults, snap_b.consistency_faults);

    // Diversity must match.
    let div_a = k_a.reverse_round_diversity_snapshot();
    let div_b = k_b.reverse_round_diversity_snapshot();
    assert_eq!(div_a.active_family_count, div_b.active_family_count);
    assert_eq!(
        div_a.dominant_family_share_ppm,
        div_b.dominant_family_share_ppm
    );
    assert_eq!(div_a.state, div_b.state);
}

#[test]
fn e2e_kernel_isolation_divergent_inputs_produce_independent_state() {
    // Two kernels with different workloads must accumulate independent state.
    let k_safe = RuntimeMathKernel::new();
    let k_adverse = RuntimeMathKernel::new();

    let safe_ctx = RuntimeContext::pointer_validation(0x1000, false);
    let adverse_ctx = oversized_allocator_ctx();

    for _ in 0..64 {
        let ds = k_safe.decide(SafetyLevel::Hardened, safe_ctx);
        k_safe.observe_validation_result(
            SafetyLevel::Hardened,
            safe_ctx.family,
            ds.profile,
            15,
            false,
        );

        let da = k_adverse.decide(SafetyLevel::Hardened, adverse_ctx);
        k_adverse.observe_validation_result(
            SafetyLevel::Hardened,
            adverse_ctx.family,
            da.profile,
            50,
            true,
        );
    }

    let snap_safe = k_safe.snapshot(SafetyLevel::Hardened);
    let snap_adverse = k_adverse.snapshot(SafetyLevel::Hardened);

    // Both processed 64 decisions.
    assert_eq!(snap_safe.decisions, 64);
    assert_eq!(snap_adverse.decisions, 64);

    // The adverse kernel should have accumulated evidence; the safe one should not.
    let ev_safe = k_safe.evidence_contract_snapshot();
    let ev_adverse = k_adverse.evidence_contract_snapshot();
    // Adverse kernel has repair decisions with evidence; safe kernel has allow decisions.
    assert!(
        ev_adverse.evidence_seqno >= ev_safe.evidence_seqno,
        "adverse kernel must have more evidence records"
    );
}

// ---------------------------------------------------------------------------
// Regression: golden snapshot field presence
// ---------------------------------------------------------------------------

#[test]
fn e2e_snapshot_serialization_contains_all_core_fields() {
    let kernel = RuntimeMathKernel::new();
    let ctx = scripted_ctx(0);
    let _ = kernel.decide(SafetyLevel::Hardened, ctx);

    let snap = kernel.snapshot(SafetyLevel::Hardened);
    let json = serde_json::to_value(snap).expect("snapshot must serialize to JSON");
    let obj = json.as_object().expect("snapshot must be a JSON object");

    // Verify presence of critical fields that golden snapshot diffing depends on.
    let core_fields = [
        "schema_version",
        "decisions",
        "consistency_faults",
        "full_validation_trigger_ppm",
        "repair_trigger_ppm",
        "sampled_risk_bonus_ppm",
        "pareto_cumulative_regret_milli",
        "pareto_cap_enforcements",
        "pareto_exhausted_families",
        "quarantine_depth",
        "pressure_regime_code",
        "pressure_score_milli",
        "tropical_full_wcl_ns",
        "spectral_edge_ratio",
        "spectral_phase_transition",
        "signature_anomaly_score",
    ];
    for field in core_fields {
        assert!(
            obj.contains_key(field),
            "snapshot JSON must contain field `{field}`"
        );
    }

    // schema_version value check.
    assert_eq!(
        obj.get("schema_version").and_then(Value::as_u64),
        Some(u64::from(RUNTIME_KERNEL_SNAPSHOT_SCHEMA_VERSION))
    );
}

#[test]
fn e2e_snapshot_golden_replay_field_stability() {
    // Two kernels with identical input produce identical snapshot JSON (minus any
    // timing-dependent fields). This is the golden-snapshot regression gate.
    let k1 = RuntimeMathKernel::new();
    let k2 = RuntimeMathKernel::new();

    for step in 0..48 {
        let ctx = scripted_ctx(step);
        let d1 = k1.decide(SafetyLevel::Hardened, ctx);
        let adv = !matches!(d1.action, MembraneAction::Allow);
        k1.observe_validation_result(SafetyLevel::Hardened, ctx.family, d1.profile, 35, adv);

        let d2 = k2.decide(SafetyLevel::Hardened, ctx);
        let adv2 = !matches!(d2.action, MembraneAction::Allow);
        k2.observe_validation_result(SafetyLevel::Hardened, ctx.family, d2.profile, 35, adv2);
    }

    let snap1 = serde_json::to_value(k1.snapshot(SafetyLevel::Hardened)).expect("snap1 serializes");
    let snap2 = serde_json::to_value(k2.snapshot(SafetyLevel::Hardened)).expect("snap2 serializes");

    assert_eq!(
        snap1, snap2,
        "golden-snapshot replay must produce identical JSON under deterministic inputs"
    );
}

// ---------------------------------------------------------------------------
// Framework trait E2E tests
// ---------------------------------------------------------------------------

#[test]
fn e2e_framework_trait_evaluate_calibrate_snapshot_cycle() {
    let kernel = RuntimeMathKernel::new();
    // Use oversized context to generate adverse (Repair) decisions that get
    // recorded as decision cards.
    let ctx = oversized_allocator_ctx();

    for _ in 0..32 {
        let d = RuntimeKernelFramework::evaluate(&kernel, SafetyLevel::Hardened, ctx);
        RuntimeKernelFramework::calibrate(
            &kernel,
            SafetyLevel::Hardened,
            ctx.family,
            d.profile,
            25,
            true,
        );
    }

    let snap = RuntimeKernelFramework::snapshot(&kernel, SafetyLevel::Hardened);
    assert!(snap.decisions >= 32);
    assert_eq!(snap.schema_version, RUNTIME_KERNEL_SNAPSHOT_SCHEMA_VERSION);

    let ev = RuntimeKernelFramework::evidence_contract_snapshot(&kernel);
    assert_eq!(ev.evidence_loss_count, 0);

    let div = RuntimeKernelFramework::reverse_round_diversity_snapshot(&kernel);
    assert_eq!(div.active_family_count, 1);
    assert_eq!(div.dominant_family, ApiFamily::Allocator);
}

#[test]
fn e2e_framework_decision_cards_export_contains_all_decisions() {
    let kernel = RuntimeMathKernel::new();
    let contexts = adverse_diverse_contexts();

    // Oversized contexts produce adverse decisions that are always recorded.
    for step in 0..40 {
        let ctx = contexts[step % contexts.len()];
        let d = kernel.decide(SafetyLevel::Hardened, ctx);
        kernel.observe_validation_result(SafetyLevel::Hardened, ctx.family, d.profile, 20, true);
    }

    let export = RuntimeKernelFramework::export_decision_cards_json(&kernel);
    let parsed: Value =
        serde_json::from_str(&export).expect("decision card export must parse as JSON");
    assert_eq!(
        parsed.get("schema").and_then(Value::as_str),
        Some("decision_cards.v1"),
        "export schema must be decision_cards.v1"
    );
    let cards = parsed
        .get("cards")
        .and_then(Value::as_array)
        .expect("cards array must exist");
    assert!(
        !cards.is_empty(),
        "at least one decision card must be present"
    );
    // Each card must have required fields.
    for card in cards {
        let obj = card.as_object().expect("card must be object");
        for key in ["decision_id", "decision_type", "family", "mode"] {
            assert!(obj.contains_key(key), "card missing field `{key}`");
        }
    }
}

// ---------------------------------------------------------------------------
// Wave 3 (bd-reality-202609-lx578q.4.1 / .4.2):
// Causal reachability of UpgradeToSafeVariant, live QuarantineController
// adaptation, FRANKENLIBC_LOG JSONL emission, and ELF GOT libm zero-call gate.
// ---------------------------------------------------------------------------

const FORBIDDEN_LIBM_SYMBOLS: &[&str] = &[
    "acos", "acosf", "acosh", "acoshf", "asin", "asinf", "asinh", "asinhf", "atan", "atanf",
    "atan2", "atan2f", "atanh", "atanhf", "cbrt", "cbrtf", "cos", "cosf", "cosh", "coshf", "erf",
    "erff", "erfc", "erfcf", "exp", "expf", "exp2", "exp2f", "exp10", "exp10f", "expm1", "expm1f",
    "hypot", "hypotf", "lgamma", "lgammaf", "log", "logf", "log10", "log10f", "log1p", "log1pf",
    "log2", "log2f", "pow", "powf", "sin", "sinf", "sincos", "sincosf", "sinh", "sinhf", "sqrt",
    "sqrtf", "tan", "tanf", "tanh", "tanhf", "tgamma", "tgammaf",
];

fn normalize_elf_symbol_name(raw: &str) -> &str {
    let trimmed = raw.trim().trim_start_matches('<').trim_end_matches('>');
    let without_plt = trimmed.split("@plt").next().unwrap_or(trimmed);
    let without_ver = without_plt.split('@').next().unwrap_or(without_plt);
    without_ver.split('+').next().unwrap_or(without_ver).trim()
}

fn is_forbidden_libm_target(sym: &str) -> bool {
    let base = normalize_elf_symbol_name(sym);
    FORBIDDEN_LIBM_SYMBOLS.contains(&base) || base.contains("frankenlibc_abi::math_abi::")
}

fn parse_got_relocations(readelf_relocs: &str) -> std::collections::HashMap<u64, String> {
    let mut map = std::collections::HashMap::new();
    for line in readelf_relocs.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 5 {
            continue;
        }
        let Ok(offset) = u64::from_str_radix(tokens[0], 16) else {
            continue;
        };
        if !tokens[2].starts_with("R_X86_64_") && !tokens[2].starts_with("R_AARCH64_") {
            continue;
        }
        let sym = normalize_elf_symbol_name(tokens[4]);
        if !sym.is_empty() {
            map.insert(offset, sym.to_string());
        }
    }
    map
}

/// Scans `objdump -d -C` text paired with `readelf -rW` GOT relocation offsets
/// and returns `(membrane_function_count, violations)`.
fn scan_membrane_disassembly_for_libm_calls(
    objdump_text: &str,
    got_relocs: &std::collections::HashMap<u64, String>,
) -> (usize, Vec<String>) {
    let mut in_membrane_fn = false;
    let mut current_fn = String::new();
    let mut membrane_fn_count = 0usize;
    let mut violations = Vec::new();

    for line in objdump_text.lines() {
        let trimmed = line.trim();
        // Function header in `objdump -d -C`: `0000000000123450 <symbol_name>:`
        if !line.starts_with(' ')
            && !line.starts_with('\t')
            && trimmed.ends_with(">:")
            && let Some(open) = trimmed.find('<')
        {
            let header_sym = &trimmed[open + 1..trimmed.len() - 2];
            in_membrane_fn = header_sym.contains("frankenlibc_membrane::");
            if in_membrane_fn {
                membrane_fn_count += 1;
                current_fn = header_sym.to_string();
            } else {
                current_fn.clear();
            }
            continue;
        }

        if !in_membrane_fn {
            continue;
        }

        // Only inspect call / tail-jump instructions inside `frankenlibc_membrane::*`.
        let Some((_addr_col, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let insn = rest.trim();
        let is_branch_or_call = insn.starts_with("call")
            || insn.contains("\tcall")
            || insn.contains(" call")
            || insn.starts_with("jmp")
            || insn.contains("\tjmp")
            || insn.contains(" jmp");
        if !is_branch_or_call {
            continue;
        }

        // 1. Direct or PLT symbol target `<sym>` at end of instruction (excluding `<current_fn+0x...>` intra-fn jumps).
        if let (Some(lt), Some(gt)) = (insn.rfind('<'), insn.rfind('>'))
            && lt < gt
        {
            let target_raw = &insn[lt + 1..gt];
            // Intra-function local branch targets look like `frankenlibc_membrane::...+0x42`.
            if !target_raw.starts_with("frankenlibc_membrane::")
                && is_forbidden_libm_target(target_raw)
            {
                violations.push(format!(
                    "{current_fn} -> direct/PLT `{target_raw}` ({trimmed})"
                ));
                continue;
            }
        }

        // 2. RIP-relative GOT indirect call/jmp: `# 2a8f10` comment in objdump output.
        if let Some(hash_idx) = insn.find('#') {
            let comment = insn[hash_idx + 1..].trim();
            if let Some(hex_tok) = comment.split_whitespace().next()
                && let Ok(got_addr) = u64::from_str_radix(hex_tok, 16)
                && let Some(got_sym) = got_relocs.get(&got_addr)
                && is_forbidden_libm_target(got_sym)
            {
                violations.push(format!(
                    "{current_fn} -> GOT 0x{got_addr:x} `{got_sym}` ({trimmed})"
                ));
            }
        }
    }

    (membrane_fn_count, violations)
}

#[test]
fn elf_got_disassembly_detector_catches_direct_and_indirect_libm_calls() {
    let synthetic_readelf = "\
00000000003f9a10  0000001200000006 R_X86_64_GLOB_DAT      0000000000081200 log@@GLIBC_2.2.5 + 0
00000000003f9a18  0000001300000006 R_X86_64_GLOB_DAT      0000000000090000 memcpy@@GLIBC_2.14 + 0
";
    let synthetic_objdump = "\
0000000000081200 <log@@GLIBC_2.2.5>:
   81200:\tff 25 0a 88 37 00    \tjmp    *0x37880a(%rip)        # 3f9a10 <log@@GLIBC_2.2.5+0x378810>

00000000001a4000 <frankenlibc_membrane::runtime_math::design::DesignController::update>:
  1a4000:\t50                   \tpush   %rax
  1a4001:\tff 15 09 5a 25 00    \tcall   *0x255a09(%rip)        # 3f9a10 <_DYNAMIC+0x210>
  1a4007:\te8 f4 d1 ed ff       \tcall   81200 <exp@plt>
  1a400c:\tff 15 06 5a 25 00    \tcall   *0x255a06(%rip)        # 3f9a18 <_DYNAMIC+0x218>
  1a4012:\t75 ee                \tjne    1a4002 <frankenlibc_membrane::runtime_math::design::DesignController::update+0x2>
  1a4014:\t58                   \tpop    %rax
  1a4015:\tc3                   \tret
";
    let relocs = parse_got_relocations(synthetic_readelf);
    let (fn_count, violations) =
        scan_membrane_disassembly_for_libm_calls(synthetic_objdump, &relocs);
    assert_eq!(fn_count, 1);
    assert_eq!(
        violations.len(),
        2,
        "detector must catch both GOT-indirect `log` and PLT `exp` while ignoring `memcpy` and non-membrane functions: {violations:?}"
    );
    assert!(violations[0].contains("log"));
    assert!(violations[1].contains("exp"));
}

fn locate_release_cdylib() -> Option<std::path::PathBuf> {
    if let Some(explicit) = std::env::var_os("FRANKENLIBC_RELEASE_SO") {
        let p = std::path::PathBuf::from(explicit);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(profile_dir) = exe.parent().and_then(|p| p.parent())
    {
        let sibling = profile_dir.join("libfrankenlibc_abi.so");
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    let workspace_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())?;
    let default_release = workspace_root.join("target/release/libfrankenlibc_abi.so");
    if default_release.is_file() {
        return Some(default_release);
    }
    let shared_tmp_release =
        std::path::Path::new("/data/tmp/cargo-target/release/libfrankenlibc_abi.so");
    if shared_tmp_release.is_file() {
        return Some(shared_tmp_release.to_path_buf());
    }
    if let Ok(entries) = std::fs::read_dir(workspace_root) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(".rch-target-") {
                let candidate = entry.path().join("release/libfrankenlibc_abi.so");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

#[test]
fn release_libfrankenlibc_abi_has_zero_membrane_to_libm_calls() {
    let so_path = locate_release_cdylib().unwrap_or_else(|| {
        panic!(
            "release libfrankenlibc_abi.so not found; build `-p frankenlibc-abi --release` before running ELF GOT audit"
        )
    });

    let readelf_out = std::process::Command::new("readelf")
        .args(["-rW"])
        .arg(&so_path)
        .output()
        .expect("readelf -rW must execute");
    assert!(
        readelf_out.status.success(),
        "readelf -rW failed on {}",
        so_path.display()
    );
    let got_relocs = parse_got_relocations(&String::from_utf8_lossy(&readelf_out.stdout));

    let objdump_out = std::process::Command::new("objdump")
        .args(["-d", "-C"])
        .arg(&so_path)
        .output()
        .expect("objdump -d -C must execute");
    assert!(
        objdump_out.status.success(),
        "objdump -d -C failed on {}",
        so_path.display()
    );
    let (membrane_fns, violations) = scan_membrane_disassembly_for_libm_calls(
        &String::from_utf8_lossy(&objdump_out.stdout),
        &got_relocs,
    );

    assert!(
        membrane_fns >= 50,
        "expected >= 50 demangled frankenlibc_membrane::* functions in {}, found {membrane_fns}",
        so_path.display()
    );
    assert!(
        violations.is_empty(),
        "found {} forbidden membrane -> libm/math_abi calls in {}:\n{}",
        violations.len(),
        so_path.display(),
        violations.join("\n")
    );
}

#[test]
fn e2e_hardened_upgrade_to_safe_variant_and_quarantine_adaptation_emit_jsonl() {
    if std::env::var_os("FRANKENLIBC_WAVE3_LOG_CHILD").is_some() {
        frankenlibc_membrane::heal::initialize_runtime_log();
        let kernel = RuntimeMathKernel::new();
        let probe_ctx = RuntimeContext::pointer_validation(0x4000, false);

        // Drive adverse observations on PointerValidation so conformal risk exceeds repair_trigger_ppm.
        let mut saw_upgrade = false;
        for _ in 0..64 {
            kernel.observe_validation_result(
                SafetyLevel::Hardened,
                ApiFamily::PointerValidation,
                ValidationProfile::Full,
                35,
                true,
            );
            let decision = kernel.decide(SafetyLevel::Hardened, probe_ctx);
            if decision.action == MembraneAction::Repair(HealingAction::UpgradeToSafeVariant) {
                assert_eq!(decision.profile, ValidationProfile::Full);
                assert!(decision.evidence_seqno > 0);
                saw_upgrade = true;
                break;
            }
        }
        assert!(
            saw_upgrade,
            "hardened kernel must reach MembraneAction::Repair(HealingAction::UpgradeToSafeVariant) under elevated conformal risk"
        );

        // Generic allocation/validation outcomes are not completed frees or
        // confirmed double frees, so they cannot train the retirement controller.
        frankenlibc_membrane::quarantine_controller::CONTENTION.free_begin();
        frankenlibc_membrane::quarantine_controller::CONTENTION.free_end();
        let initial_depth = frankenlibc_membrane::quarantine_controller::current_depth();
        assert_eq!(initial_depth, 8192);
        let initial_retirement = kernel.quarantine_snapshot();
        for step in 0..300 {
            kernel.observe_validation_result(
                SafetyLevel::Hardened,
                ApiFamily::Allocator,
                ValidationProfile::Full,
                150_000 + (step % 16) * 5_000,
                step % 4 == 0,
            );
        }
        assert_eq!(kernel.quarantine_snapshot(), initial_retirement);
        assert_eq!(
            frankenlibc_membrane::quarantine_controller::current_depth(),
            initial_depth
        );

        // Train one complete epoch with actual arena results. Every operation
        // contributes once; only a confirmed repeated free contributes a hit.
        let arena = frankenlibc_membrane::arena::AllocationArena::new();
        for step in 0..300 {
            let ptr = arena.allocate(16).expect("quarantine epoch allocation").ptr;
            let (result, drained) = arena.free(ptr);
            assert_eq!(result, frankenlibc_membrane::arena::FreeResult::Freed);
            assert!(drained.is_empty());
            kernel.observe_allocator_free(SafetyLevel::Hardened, result, 20);
            if step % 4 == 0 {
                let (result, drained) = arena.free(ptr);
                assert_eq!(result, frankenlibc_membrane::arena::FreeResult::DoubleFree);
                assert!(drained.is_empty());
                kernel.observe_allocator_free(SafetyLevel::Hardened, result, 20);
            }
        }
        let retirement = kernel.quarantine_snapshot();
        assert_eq!(retirement.retirement_attempts, 375);
        assert_eq!(retirement.successful_frees, 300);
        assert_eq!(retirement.quarantine_hits, 75);
        assert_eq!(retirement.epochs, 1);
        let adapted_depth = frankenlibc_membrane::quarantine_controller::current_depth();
        assert_ne!(
            adapted_depth, initial_depth,
            "QuarantineController must dynamically adapt depth across epoch boundary"
        );
        return;
    }

    // Parent creates an in-memory memfd (no MFD_CLOEXEC so child inherits it via /proc/<pid>/fd/<fd>).
    // SAFETY: valid NUL-terminated name, flags = 0.
    let memfd = unsafe { libc::memfd_create(c"wave3_runtime_math_log".as_ptr(), 0) };
    assert!(memfd >= 0, "memfd_create failed");
    let log_path = format!("/proc/{}/fd/{memfd}", std::process::id());

    let child = std::process::Command::new(std::env::current_exe().expect("current_exe"))
        .args([
            "--exact",
            "e2e_hardened_upgrade_to_safe_variant_and_quarantine_adaptation_emit_jsonl",
            "--nocapture",
        ])
        .env("FRANKENLIBC_WAVE3_LOG_CHILD", "1")
        // The kernel above explicitly chooses Hardened. A logger that reads
        // the ambient setting instead of the decision would report Strict.
        .env("FRANKENLIBC_MODE", "strict")
        .env("FRANKENLIBC_LOG", &log_path)
        .output()
        .expect("child test process must execute");

    // Read JSONL bytes from memfd at offset 0, then close memfd.
    // SAFETY: memfd is valid and owned by this test.
    unsafe {
        libc::lseek(memfd, 0, libc::SEEK_SET);
    }
    let mut raw_bytes = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        // SAFETY: valid fd and stack buffer.
        let n = unsafe { libc::read(memfd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        raw_bytes.extend_from_slice(&buf[..n as usize]);
    }
    // SAFETY: closing owned memfd.
    unsafe {
        libc::close(memfd);
    }

    assert!(
        child.status.success(),
        "child failed: stdout={}\nstderr={}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );

    let log_text = String::from_utf8(raw_bytes).expect("FRANKENLIBC_LOG must be valid UTF-8");
    let rows = parse_jsonl_rows(&log_text);
    for row in &rows {
        if matches!(
            row.get("event").and_then(Value::as_str),
            Some("runtime_math_upgrade_to_safe_variant" | "quarantine_depth_transition")
        ) {
            assert_eq!(
                row.get("runtime_mode").and_then(Value::as_str),
                Some("hardened"),
                "diagnostic must identify its decision mode: {row}"
            );
        }
    }
    let has_upgrade = rows.iter().any(|row| {
        row.get("event").and_then(Value::as_str) == Some("runtime_math_upgrade_to_safe_variant")
            && row.get("action").and_then(Value::as_str) == Some("UpgradeToSafeVariant")
            && row.get("risk_ppm").and_then(Value::as_u64).is_some()
            && row
                .get("repair_trigger_ppm")
                .and_then(Value::as_u64)
                .is_some()
    });
    let has_quarantine = rows.iter().any(|row| {
        row.get("event").and_then(Value::as_str) == Some("quarantine_depth_transition")
            && row.get("from_depth").and_then(Value::as_u64) == Some(8192)
            && row
                .get("to_depth")
                .and_then(Value::as_u64)
                .is_some_and(|d| d != 8192)
            && row
                .get("epochs")
                .and_then(Value::as_u64)
                .is_some_and(|e| e >= 1)
    });
    assert!(
        has_upgrade,
        "FRANKENLIBC_LOG must contain structured upgrade_to_safe_variant JSONL record; got:\n{log_text}"
    );
    assert!(
        has_quarantine,
        "FRANKENLIBC_LOG must contain structured quarantine_depth_transition JSONL record; got:\n{log_text}"
    );
}

// These symbols are deliberate interposers in this test executable only. The
// integration target links the ordinary (cfg(not(test))) membrane library, so
// an accidental f64 intrinsic -> C libm call cannot hide behind a unit-test
// implementation. Real Rust libm computes the result while the spy poisons
// errno, reproducing the deployed self-interposition failure deterministically.
#[cfg(target_os = "linux")]
mod math_abi_isolation {
    use super::*;
    use std::cell::Cell;
    use std::hint::black_box;

    thread_local! {
        static ACTIVE: Cell<bool> = const { Cell::new(false) };
        static CALLS: Cell<usize> = const { Cell::new(0) };
        static SEEN: Cell<u8> = const { Cell::new(0) };
    }

    fn record_call(symbol: u8) {
        if ACTIVE.get() {
            CALLS.set(CALLS.get() + 1);
            SEEN.set(SEEN.get() | symbol);
            // SAFETY: __errno_location returns this thread's live errno slot.
            unsafe { *libc::__errno_location() = libc::EDOM };
        }
    }

    macro_rules! unary_interposer {
        ($name:ident, $symbol:literal, $bit:literal, $implementation:path) => {
            #[unsafe(export_name = $symbol)]
            pub extern "C" fn $name(value: f64) -> f64 {
                let result = $implementation(value);
                record_call($bit);
                result
            }
        };
    }

    unary_interposer!(interposed_log, "log", 1, libm::log);
    unary_interposer!(interposed_log1p, "log1p", 2, libm::log1p);
    unary_interposer!(interposed_log2, "log2", 4, libm::log2);
    unary_interposer!(interposed_exp, "exp", 8, libm::exp);
    unary_interposer!(interposed_acos, "acos", 16, libm::acos);

    #[unsafe(export_name = "pow")]
    pub extern "C" fn interposed_pow(base: f64, exponent: f64) -> f64 {
        let result = libm::pow(base, exponent);
        record_call(32);
        result
    }

    struct Spy {
        saved_errno: libc::c_int,
    }

    impl Spy {
        fn enter() -> Self {
            assert!(!ACTIVE.replace(true), "math spies must not nest");
            CALLS.set(0);
            SEEN.set(0);
            // SAFETY: the slot belongs to the current test thread.
            let saved_errno = unsafe { *libc::__errno_location() };
            Self { saved_errno }
        }
    }

    impl Drop for Spy {
        fn drop(&mut self) {
            ACTIVE.set(false);
            // SAFETY: restore the same thread's errno, including on panic.
            unsafe { *libc::__errno_location() = self.saved_errno };
        }
    }

    fn isolated<T>(caller_errno: libc::c_int, operation: impl FnOnce() -> T) -> T {
        CALLS.set(0);
        SEEN.set(0);
        // SAFETY: seed and inspect only this thread's errno slot.
        unsafe { *libc::__errno_location() = caller_errno };
        let result = operation();
        let observed_errno = unsafe { *libc::__errno_location() };
        let calls = CALLS.get();
        assert_eq!(
            calls,
            0,
            "membrane computation called interposable C math (symbol mask={})",
            SEEN.get()
        );
        assert_eq!(
            observed_errno, caller_errno,
            "membrane computation changed caller errno"
        );
        result
    }

    #[test]
    fn e2e_math_spies_detect_every_real_c_abi_symbol() {
        unsafe extern "C" {
            #[link_name = "log"]
            fn linked_log(value: f64) -> f64;
            #[link_name = "log1p"]
            fn linked_log1p(value: f64) -> f64;
            #[link_name = "log2"]
            fn linked_log2(value: f64) -> f64;
            #[link_name = "exp"]
            fn linked_exp(value: f64) -> f64;
            #[link_name = "acos"]
            fn linked_acos(value: f64) -> f64;
            #[link_name = "pow"]
            fn linked_pow(base: f64, exponent: f64) -> f64;
        }
        let _spy = Spy::enter();
        let unary: [(unsafe extern "C" fn(f64) -> f64, u8); 5] = [
            (linked_log, 1),
            (linked_log1p, 2),
            (linked_log2, 4),
            (linked_exp, 8),
            (linked_acos, 16),
        ];
        for (function, symbol) in unary {
            CALLS.set(0);
            SEEN.set(0);
            // SAFETY: every linked function has the declared C signature.
            // Opaque pointers keep these controls from being constant-folded;
            // referencing each symbol also prevents linker garbage collection.
            let value = unsafe { black_box(function)(black_box(0.5)) };
            assert!(value.is_finite());
            assert_eq!(
                CALLS.get(),
                1,
                "the control must reach exactly one interposer"
            );
            assert_eq!(SEEN.get(), symbol);
            assert_eq!(unsafe { *libc::__errno_location() }, libc::EDOM);
        }
        CALLS.set(0);
        SEEN.set(0);
        let power: unsafe extern "C" fn(f64, f64) -> f64 = linked_pow;
        // SAFETY: pow is called through its declared two-argument C signature.
        let value = unsafe { black_box(power)(black_box(2.0), black_box(3.0)) };
        assert_eq!(value, 8.0);
        assert_eq!(CALLS.get(), 1);
        assert_eq!(SEEN.get(), 32);
        assert_eq!(unsafe { *libc::__errno_location() }, libc::EDOM);
    }

    #[test]
    fn e2e_runtime_math_avoids_c_abi_and_preserves_errno() {
        use frankenlibc_membrane::runtime_math::kernel_mmd::KernelMmdMonitor;

        let _spy = Spy::enter();
        for caller_errno in [0, libc::EACCES] {
            for mode in [SafetyLevel::Strict, SafetyLevel::Hardened] {
                let kernel = isolated(caller_errno, || RuntimeMathKernel::new_for_mode(mode));
                isolated(caller_errno, || {
                    // Cross the design-plan and sampled-controller cadences
                    // using the public API of the production library.
                    for step in 0..8192 {
                        let context = scripted_ctx(step);
                        let decision = kernel.decide(mode, context);
                        kernel.observe_validation_result(
                            mode,
                            context.family,
                            decision.profile,
                            25 + (step as u64 % 257),
                            step % 17 == 0,
                        );
                    }
                });
                let snapshot = isolated(caller_errno, || kernel.snapshot(mode));
                assert_eq!(snapshot.decisions, 8192);
            }

            // Force the RBF exponential below the normal and subnormal ranges.
            // The old C exp path sets ERANGE on this legitimate internal input.
            isolated(caller_errno, || {
                let mut monitor = KernelMmdMonitor::new();
                for _ in 0..64 {
                    monitor.observe_and_update(&[0; 25]);
                }
                for _ in 0..256 {
                    monitor.observe_and_update(&[u8::MAX; 25]);
                }
                black_box(monitor);
            });

            let pipeline = isolated(caller_errno, frankenlibc_membrane::ValidationPipeline::new);
            let allocation = isolated(caller_errno, || pipeline.allocate(256))
                .expect("small membrane allocation");
            isolated(caller_errno, || {
                for _ in 0..64 {
                    for offset in [0, 64, 255] {
                        black_box(pipeline.validate(allocation as usize + offset));
                    }
                }
                black_box(pipeline.free(allocation));
            });
        }
    }
}
