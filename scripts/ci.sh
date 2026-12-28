#!/usr/bin/env bash
# CI quality gates for frankenlibc.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
CI_EIK_LOG="${FRANKENLIBC_EIK_CI_LOG:-$ROOT/target/conformance/evidence_integrity_ci.log.jsonl}"
CI_EIK_TRACE_ID="${FRANKENLIBC_EIK_TRACE_ID:-ci-eik-$(date -u +%Y%m%dT%H%M%SZ)-$$}"

run_benchmark_gate() {
    # Both paths evaluate policy locally. Use the same entry point so a
    # failed baseline always invalidates a previous run's report.
    if [[ "${FRANKENLIBC_FORCE_LOCAL_BENCHMARK_GATE:-0}" == "1" ]]; then
        echo "Running baseline validation locally. Benchmark builds still require RCH."
    fi
    scripts/check_benchmark_gate.sh
}

run_remote_cargo() {
    if ! command -v rch >/dev/null 2>&1; then
        echo "ERROR: rch is required for cargo-backed CI validation" >&2
        return 1
    fi

    local -x RCH_REQUIRE_REMOTE=1 RCH_VISIBILITY="${RCH_VISIBILITY:-summary}"
    if [[ "$1" == build ]]; then
        # The measured driver owns the locked ABI build and its isolated
        # worker target. Never silently discard other package or profile flags.
        if [[ $# != 5 || "$*" != "build -p frankenlibc-abi --release --locked" ]]; then
            echo "Unsupported CI release build: $*" >&2
            return 2
        fi
        "$ROOT/scripts/rch_build_preflight.sh" --build-interpose "$abi_result"
        return
    fi
    local target_dir="${FRANKENLIBC_CI_RCH_TARGET_DIR:-/data/tmp/rch_target_frankenlibc_ci}"
    rch exec -- env CARGO_TARGET_DIR="${target_dir}" cargo "$@"
}

test_release_callers() {
    local build="$1" reports="${2:-}" driver="$ROOT/scripts/rch_build_preflight.sh"
    local library="$build/cargo-target/release/libfrankenlibc_abi.so"
    local before after sha rc=0
    if ! before="$("$driver" --verify-interpose "$build")"; then
        echo "Cannot test interpose release: $before" >&2
        return 2
    fi
    if [[ -z "$reports" ]]; then
        mkdir -p "$ROOT/target"
        reports="$(mktemp -d "$ROOT/target/abi-callers-XXXXXXXX")"
    fi
    sha="$(python3 -B -c 'import json, sys; print(json.load(sys.stdin)["elf_sha256"])' <<<"$before")"
    printf '%s  %s\n' "$sha" "$library" > "$reports/library.sha256"
    sha256sum --check --strict "$reports/library.sha256"
    echo "--- release caller and promotion checks ($reports) ---"
    # Keep the observer unpreloaded and run both suites in full.
    env -u PYTEST_ADDOPTS -u LD_PRELOAD -u LD_AUDIT FRANKENLIBC_TEST_LIBRARY="$library" \
        python3 -B -m pytest -q --tb=short --junitxml="$reports/callers.xml" \
        tests/integration/test_preload_release.py scripts/test_provenance_dag.py || rc=$?
    if [[ "$rc" == 0 && "${FRANKENLIBC_EXTENDED_GATES:-0}" == "1" ]]; then
        echo "--- ABI symbol taxonomy drift check ---"
        scripts/abi_audit.sh --library "$library" || rc=$?
        if [[ "$rc" == 0 && "${3:-}" == --with-c-fixture ]]; then
            # Only the full invocation compiles a C caller. Replaying a
            # measured release must work without reserving another worker.
            echo "--- versioned integer and C23 fromfp callers ---"
            scripts/check_fromfp_versions.sh "$library" || rc=$?
            if [[ "$rc" == 0 ]]; then
                echo "--- glibc differential with strict and hardened symbol bindings ---"
                env -u LD_PRELOAD -u LD_AUDIT FRANKENLIBC_TEST_LIBRARY="$library" \
                    E2E_EXPECTED_LIBRARY_SHA256="$sha" scripts/check_differential_glibc.sh || rc=$?
            fi
            if [[ "$rc" == 0 ]]; then
                echo "--- C and C++ fixture imports and baseline x86-64 execution ---"
                scripts/check_c_fixture_suite.sh --build-dir "$reports/fixtures" || rc=$?
            fi
            if [[ "$rc" == 0 ]]; then
                env -u LD_PRELOAD -u LD_AUDIT KEEP_ISA_ARTIFACTS=1 TMPDIR="$reports" \
                    scripts/check_baseline_isa.sh --measured "$build" 1 --reuse-dir "$reports/fixtures" || rc=$?
            fi
            if [[ "$rc" == 0 ]]; then
                echo "--- host FILE line-buffer handoff in strict and hardened modes ---"
                env -u LD_PRELOAD -u LD_AUDIT FRANKENLIBC_TEST_LIBRARY="$library" \
                    E2E_EXPECTED_LIBRARY_SHA256="$sha" FRANKENLIBC_STDIO_OUT_DIR="$reports/stdio" \
                    scripts/check_stdio_native.sh --fmemopen || rc=$?
            fi
        fi
    fi
    sha256sum --check --strict "$reports/library.sha256"
    if ! after="$("$driver" --verify-interpose "$build")" || [[ "$before" != "$after" ]]; then
        echo "Interpose release changed during verification: $after" >&2
        return 1
    fi
    return "$rc"
}

emit_eik_gate_event() {
    local gate="$1"
    local outcome="$2"
    local exit_code="$3"
    shift 3
    mkdir -p "$(dirname "$CI_EIK_LOG")"
    python3 - "$CI_EIK_LOG" "$CI_EIK_TRACE_ID" "$gate" "$outcome" "$exit_code" "$@" <<'PY'
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone

log_path, trace_id, gate, outcome, exit_code, *command = sys.argv[1:]
entry = {
    "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "trace_id": trace_id,
    "event": "evidence_integrity_ci_gate",
    "gate": gate,
    "outcome": outcome,
    "exit_code": int(exit_code),
    "command": command,
}
with open(log_path, "a", encoding="utf-8") as handle:
    handle.write(json.dumps(entry, sort_keys=True) + "\n")
PY
}

run_eik_gate() {
    local gate="$1"
    shift
    local timeout_seconds="${FRANKENLIBC_EIK_GATE_TIMEOUT_SECONDS:-900}"
    local status

    echo "--- evidence integrity: $gate ---"
    emit_eik_gate_event "$gate" "start" 0 "$@"
    if timeout "${timeout_seconds}s" "$@"; then
        emit_eik_gate_event "$gate" "pass" 0 "$@"
        echo "PASS"
        echo ""
        return 0
    else
        status=$?
        emit_eik_gate_event "$gate" "fail" "$status" "$@"
        return "$status"
    fi
}

if [[ "${1:-}" == --test-interpose ]]; then
    if [[ $# != 2 || ! -d "$2" ]]; then
        echo "usage: $0 --test-interpose MEASURED_RUN_DIR" >&2
        exit 2
    fi
    abi_result="$(cd "$2" && pwd -P)"
    cd "$ROOT" || exit 2
    test_release_callers "$abi_result"
    exit 0
fi

echo "=== frankenlibc CI ==="
echo ""

echo "--- main-only branch/worktree guard ---"
bash scripts/check_main_only_worktree_guard.sh --validate-only
echo "PASS"
echo ""

echo "--- CI RCH cargo policy gate ---"
bash scripts/check_ci_rch_cargo_policy.sh --validate-only
echo "PASS"
echo ""

# Guards the construct that let a failing gate report success: a status taken
# from the wrong command. Runs early and costs nothing, because everything after
# it in this file is only as trustworthy as its own exit status. (bd-5n7ks2)
echo "--- pipeline exit-status gate ---"
bash scripts/check_pipeline_exit_status.sh
echo "PASS"
echo ""

run_eik_gate "evidence ledger chain" scripts/check_evidence_ledger.sh
run_eik_gate "evidence freshness e-process" scripts/check_evidence_freshness.sh
run_eik_gate "gate drift changepoint" scripts/check_gate_drift.sh
run_eik_gate "regenerate then diff" scripts/check_regenerate_then_diff_gate.sh
run_eik_gate "bead closure freshness" scripts/check_bead_closure_freshness.sh

echo "--- cargo fmt --check ---"
cargo fmt --check
echo "PASS"
echo ""

echo "--- separation logic annotation gate ---"
scripts/check_separation_logic_annotations.sh --strict
echo "PASS"
echo ""

echo "--- test extern-symbol & zz_ probe static audit ---"
bash scripts/check_test_extern_symbols.sh
echo "PASS"
echo ""

# --keep-going is load-bearing: without it cargo stops at the FIRST failing
# target and reports a fraction of the damage. Measured 2026-08-06 — bare
# --all-targets reported 2 broken targets, --keep-going found 68.
echo "--- cargo check --workspace --all-targets --keep-going ---"
run_remote_cargo check --workspace --all-targets --keep-going
echo "PASS"
echo ""

# The workspace check above cannot see the A/B perf harnesses: frankenlibc-abi
# is an optional dependency of frankenlibc-bench, so every harness that uses it
# is `required-features = ["abi-bench"]` and cargo SKIPS it unless the feature is
# on. A configuration nobody builds is a configuration nobody tests. (bd-25bzch)
echo "--- abi-bench feature build gate ---"
bash scripts/check_abi_bench_feature_build.sh
echo "PASS"
echo ""

echo "--- cargo clippy --workspace --all-targets --keep-going -- -D warnings ---"
run_remote_cargo clippy --workspace --all-targets --keep-going -- -D warnings
echo "PASS"
echo ""

echo "--- cargo build -p frankenlibc-abi --release ---"
abi_result="$(mktemp -d "$ROOT/target/abi-release-XXXXXXXX")"
echo "Measured ABI build: $abi_result"
run_remote_cargo build -p frankenlibc-abi --release --locked
test_release_callers "$abi_result" "$abi_result" --with-c-fixture
echo "PASS"
echo ""

# RCH excludes target/ from source transfers. Give the worker a content-addressed
# input and let Cargo resolve it from the worker workspace. The E2E tests must
# never dispatch a second build from inside the remote test process.
echo "--- cargo test --workspace --all-targets --no-fail-fast ---"
read -r abi_sha _ < "$abi_result/library.sha256"
abi_library="$abi_result/cargo-target/release/libfrankenlibc_abi.so"
healing_inputs="$(FRANKENLIBC_TEST_LIBRARY="$abi_library" E2E_EXPECTED_LIBRARY_SHA256="$abi_sha" \
    scripts/check_healing_oracle.sh --prepare)"
read -r healing_sha probe_sha <<< "$healing_inputs"
[[ "$healing_sha" == "$abi_sha" && "$probe_sha" =~ ^[0-9a-f]{64}$ ]]
abi_pin="ci-artifacts/${abi_sha}.elf"
probe_pin="ci-artifacts/${probe_sha}.elf"
printf '%s  %s\n' "$abi_sha" "$ROOT/$abi_pin" "$probe_sha" "$ROOT/$probe_pin" | sha256sum --check --strict
# Both healing test binaries need the unoptimized C probe. Force the paths
# and hashes together so inherited worker settings cannot select an older pair.
run_remote_cargo test --workspace --all-targets --no-fail-fast --locked \
    --config "env.FRANKENLIBC_E2E_LIB_PATH.value=\"$abi_pin\"" \
    --config env.FRANKENLIBC_E2E_LIB_PATH.relative=true \
    --config env.FRANKENLIBC_E2E_LIB_PATH.force=true \
    --config env.E2E_EXPECTED_LIBRARY_SHA256.force=true \
    --config "env.E2E_EXPECTED_LIBRARY_SHA256.value=\"$abi_sha\"" \
    --config "env.FRANKENLIBC_HEALING_LIBRARY.value=\"$abi_pin\"" \
    --config env.FRANKENLIBC_HEALING_LIBRARY.relative=true \
    --config env.FRANKENLIBC_HEALING_LIBRARY.force=true \
    --config "env.FRANKENLIBC_HEALING_PROBE.value=\"$probe_pin\"" \
    --config env.FRANKENLIBC_HEALING_PROBE.relative=true \
    --config env.FRANKENLIBC_HEALING_PROBE.force=true \
    --config env.E2E_EXPECTED_HEALING_PROBE_SHA256.force=true \
    --config "env.E2E_EXPECTED_HEALING_PROBE_SHA256.value=\"$probe_sha\""
sha256sum --check --strict "$abi_result/library.sha256"
echo "PASS"
echo ""

if [[ "${FRANKENLIBC_EXTENDED_GATES:-0}" == "1" ]]; then
    echo "--- hard rule audit (no forbidden math on strict fast path) ---"
    scripts/hard_rule_audit.sh
    echo "PASS"
    echo ""

    echo "--- module inventory drift check ---"
    scripts/check_module_inventory.sh
    echo "PASS"
    echo ""

    echo "--- runtime_math decision linkage ledger check ---"
    scripts/check_runtime_math_linkage.sh
    echo "PASS"
    echo ""

    echo "--- runtime_math decision-law linkage proofs (production controllers) ---"
    scripts/check_runtime_math_linkage_proofs.sh
    echo "PASS"
    echo ""

    echo "--- runtime_math HJI viability proofs ---"
    scripts/check_runtime_math_hji_viability_proofs.sh
    echo "PASS"
    echo ""

    echo "--- runtime_math determinism + invariant proofs (decide+observe) ---"
    scripts/check_runtime_math_determinism_proofs.sh
    echo "PASS"
    echo ""

    echo "--- runtime_math strict-vs-hardened divergence bounds ---"
    scripts/check_runtime_math_divergence_bounds.sh
    echo "PASS"
    echo ""

    echo "--- runtime_math production kernel manifest check ---"
    scripts/check_runtime_math_manifest.sh
    echo "PASS"
    echo ""

    echo "--- runtime_math profile gates (production vs research) ---"
    scripts/check_runtime_math_profile_gates.sh
    echo "PASS"
    echo ""

    echo "--- runtime_math risk+pareto calibration gate ---"
    scripts/check_runtime_math_risk_pareto_calibration.sh
    echo "PASS"
    echo ""

    echo "--- expected-loss matrix policy artifact check ---"
    scripts/check_expected_loss_matrix.sh
    echo "PASS"
    echo ""

    echo "--- module wiring checklist ---"
    scripts/check_module_wiring.sh || echo "WARN: wiring gaps found (non-blocking)"
    echo ""

    echo "--- snapshot+test coverage matrix ---"
    scripts/check_snapshot_coverage.sh
    echo "PASS"
    echo ""

    echo "--- conformance golden gate (strict+hardened fixture verify) ---"
    scripts/conformance_golden_gate.sh
    echo "PASS"
    echo ""

    echo "--- snapshot gate (runtime_math golden) ---"
    scripts/snapshot_gate.sh
    echo "PASS"
    echo ""

    echo "--- benchmark gate (symbol latency + runtime_math/membrane perf) ---"
    run_benchmark_gate
    echo "PASS"
    echo ""

    echo "--- elimination backoff gate ---"
    scripts/check_elimination_backoff.sh
    echo "PASS"
    echo ""

    echo "--- support matrix/docs reality drift check ---"
    scripts/check_support_matrix_drift.sh
    echo "PASS"
    echo ""

    echo "--- semantic contract fallback/no-op drift scanner ---"
    scripts/check_semantic_contract_drift.sh
    echo "PASS"
    echo ""

    echo "--- support semantic overlay schema gate ---"
    scripts/check_support_semantic_overlay_schema.sh
    echo "PASS"
    echo ""

    echo "--- artifact precedence/freshness gate ---"
    scripts/check_artifact_precedence.sh
    echo "PASS"
    echo ""

    echo "--- standalone readiness proof matrix gate ---"
    scripts/check_standalone_readiness_matrix.sh
    echo "PASS"
    echo ""

    echo "--- user compatibility report gate ---"
    scripts/generate_user_compatibility_report.sh
    echo "PASS"
    echo ""

    echo "--- user workload vertical slice gate ---"
    scripts/check_user_workload_vertical_slice.sh
    echo "PASS"
    echo ""

    echo "--- user environment coverage matrix gate ---"
    scripts/check_user_environment_coverage_matrix.sh
    echo "PASS"
    echo ""

    echo "--- README/FEATURE_PARITY semantic claim gate ---"
    scripts/check_docs_semantic_claims.sh
    echo "PASS"
    echo ""

    echo "--- support matrix maintenance/classification gate ---"
    scripts/check_support_matrix_maintenance.sh
    echo "PASS"
    echo ""

    echo "--- hard-parts docs/parity/support/reality truth drift check ---"
    scripts/check_hard_parts_truth.sh
    echo "PASS"
    echo ""

    echo "--- hard-parts cross-boundary E2E classification gate ---"
    scripts/check_hard_parts_e2e.sh
    echo "PASS"
    echo ""

    echo "--- resolver/NSS hard-parts fixture gate ---"
    scripts/check_resolver_nss_hard_parts.sh
    echo "PASS"
    echo ""

    echo "--- feature parity gap ledger extractor gate ---"
    scripts/check_feature_parity_gap_ledger.sh
    echo "PASS"
    echo ""

    echo "--- feature parity fail-fast drift gate ---"
    scripts/check_feature_parity_drift.sh
    echo "PASS"
    echo ""

    echo "--- feature parity claim-evidence CI gate ---"
    scripts/check_feature_parity_claim_evidence.sh
    echo "PASS"
    echo ""

    echo "--- release README example workload-evidence gate ---"
    scripts/check_release_readme_example_workload_gate.sh
    echo "PASS"
    echo ""

    echo "--- release replacement claim evidence gate ---"
    scripts/release/check_replacement_claim_evidence.sh
    echo "PASS"
    echo ""

    echo "--- claim gate positive/negative matrix ---"
    scripts/check_claim_gate_positive_negative_matrix.sh
    echo "PASS"
    echo ""

    echo "--- feature parity gap→bead coverage dashboard gate ---"
    scripts/check_feature_parity_gap_bead_coverage.sh
    echo "PASS"
    echo ""

    echo "--- test-obligation coverage dashboard + blocker extraction gate ---"
    scripts/check_test_obligation_dashboard.sh
    echo "PASS"
    echo ""

    echo "--- symbol fixture coverage matrix drift check ---"
    scripts/check_symbol_fixture_coverage.sh
    echo "PASS"
    echo ""

    echo "--- math governance gate ---"
    scripts/check_math_governance.sh
    echo "PASS"
    echo ""

    echo "--- runtime_math classification matrix gate ---"
    scripts/check_runtime_math_classification_matrix.sh
    echo "PASS"
    echo ""

    echo "--- math retirement gate ---"
    scripts/check_math_retirement.sh
    echo "PASS"
    echo ""

    echo "--- symbol drift guard ---"
    scripts/check_symbol_drift.sh
    echo "PASS"
    echo ""

    echo "--- mode semantics gate ---"
    scripts/check_mode_semantics.sh
    echo "PASS"
    echo ""

    echo "--- closure evidence gate ---"
    scripts/check_closure_gate.sh
    echo "PASS"
    echo ""

    echo "--- evidence compliance gate ---"
    scripts/check_evidence_compliance.sh
    echo "PASS"
    echo ""

    echo "--- killer demo gate ---"
    scripts/check_killer_demo.sh
    echo "PASS"
    echo ""

    echo "--- closure contract gate ---"
    scripts/check_closure_contract.sh
    echo "PASS"
    echo ""

    echo "--- release gate dry-run orchestration ---"
    scripts/release_dry_run.sh --mode dry-run
    echo "PASS"
    echo ""

    echo "--- replacement levels gate ---"
    scripts/check_replacement_levels.sh
    echo "PASS"
    echo ""

    echo "--- standalone library and loader receipt checks ---"
    python3 -B scripts/test_ws8_build.py
    echo "PASS"
    echo ""

    echo "--- replacement guard (interpose policy) ---"
    bash scripts/check_replacement_guard.sh interpose
    echo "PASS"
    echo ""

    echo "--- perf budget gate ---"
    scripts/check_perf_budget.sh
    echo "PASS"
    echo ""

    echo "--- packaging gate ---"
    scripts/check_packaging.sh
    echo "PASS"
    echo ""

    echo "--- isomorphism proof gate ---"
    scripts/check_isomorphism_proof.sh
    echo "PASS"
    echo ""

    echo "--- opportunity matrix gate ---"
    scripts/check_opportunity_matrix.sh
    echo "PASS"
    echo ""

    echo "--- one-lever discipline gate ---"
    scripts/check_one_lever_discipline.sh
    echo "PASS"
    echo ""

    echo "--- workload matrix gate ---"
    scripts/check_workload_matrix.sh
    echo "PASS"
    echo ""

    sha256sum --check --strict "$abi_result/library.sha256"
    (
        export FRANKENLIBC_TEST_LIBRARY="$abi_library" E2E_EXPECTED_LIBRARY_SHA256="$abi_sha"
        export FLC_FIXTURE_REUSE_DIR="$abi_result/fixtures"
        export FLC_FIXTURE_RESULTS_ROOT="$abi_result/fixture-results"
        echo "--- allocator host, strict and hardened differential gate ---"
        scripts/check_allocator_e2e.sh
        echo "--- bd-1qy mutex fixture strict+hardened artifact gate ---"
        scripts/check_bd1qy_mutex_fixture.sh
        echo "--- bd-1f35 pthread stress strict+hardened artifact gate ---"
        scripts/check_bd1f35_thread_stress.sh
        echo "--- bd-15n.2 fixture gap-fill strict+hardened artifact gate ---"
        scripts/check_bd15n2_fixture_gap_fill.sh
    )
    sha256sum --check --strict "$abi_result/library.sha256"
    echo "PASS"
    echo ""

    echo "--- fixture direct+isolated subprocess runner gate ---"
    scripts/check_fixture_dual_runner_gate.sh
    echo "PASS"
    echo ""

    echo "--- bd-13ya iconv deterministic table generation gate ---"
    scripts/check_iconv_table_generation.sh
    echo "PASS"
    echo ""

    echo "--- bd-7cba iconv scope ledger drift gate ---"
    scripts/check_iconv_codec_scope_ledger.sh
    echo "PASS"
    echo ""

    echo "--- iconv stateful codec fixture pack gate ---"
    scripts/check_iconv_stateful_codec_fixture_pack.sh
    echo "PASS"
    echo ""

    echo "--- stdio/libio buffering fixture pack gate ---"
    scripts/check_stdio_libio_buffering_fixture_pack.sh
    echo "PASS"
    echo ""

    echo "--- math/fenv/soft-fp exceptional-path fixture pack gate ---"
    scripts/check_math_fenv_softfp_fixture_pack.sh
    echo "PASS"
    echo ""

    echo "--- signal/setjmp async-cancellation fixture pack gate ---"
    scripts/check_signal_setjmp_async_cancellation_fixture_pack.sh
    echo "PASS"
    echo ""

    echo "--- unified stub/TODO debt census gate ---"
    scripts/check_stub_todo_debt_census.sh
    echo "PASS"
    echo ""

    echo "--- stub regression guard + waiver policy gate ---"
    scripts/check_stub_regression_guard.sh
    echo "PASS"
    echo ""

    echo "--- workload API wave plan + downgrade policy gate ---"
    scripts/check_workload_api_wave_plan.sh
    echo "PASS"
    echo ""

    echo "--- stub priority ranking gate ---"
    scripts/check_stub_priority.sh
    echo "PASS"
    echo ""

    echo "--- math value proof gate ---"
    scripts/check_math_value_proof.sh
    echo "PASS"
    echo ""

    echo "--- runtime_math epic closure gate ---"
    scripts/check_runtime_math_epic_closure.sh
    echo "PASS"
    echo ""

    echo "--- math production-set change policy gate ---"
    scripts/check_math_production_set_policy.sh
    echo "PASS"
    echo ""

    echo "--- math value ablation gate ---"
    scripts/check_math_value_ablations.sh
    echo "PASS"
    echo ""

    echo "--- changepoint drift policy gate ---"
    scripts/check_changepoint_drift.sh
    echo "PASS"
    echo ""

    echo "--- anytime-valid monitor gate ---"
    scripts/check_anytime_valid_monitor.sh
    echo "PASS"
    echo ""

    echo "--- perf baseline suite gate ---"
    scripts/check_perf_baseline.sh
    echo "PASS"
    echo ""

    echo "--- perf regression attribution gate ---"
    scripts/check_perf_regression_gate.sh
    echo "PASS"
    echo ""

    echo "--- bd-3aof.3 metadata read benchmark gate ---"
    scripts/check_metadata_read_benchmark.sh
    echo "PASS"
    echo ""

    echo "--- optimization proof ledger gate ---"
    scripts/check_optimization_proof_ledger.sh
    echo "PASS"
    echo ""

    echo "--- HTM fast-path evidence gate ---"
    scripts/check_htm_fast_path.sh
    echo "PASS"
    echo ""

    echo "--- crash bundle gate ---"
    scripts/check_crash_bundle.sh
    echo "PASS"
    echo ""

    echo "--- CVE Arena regression gate ---"
    if [ -f scripts/cve_arena_gate.sh ]; then
        scripts/cve_arena_gate.sh
        echo "PASS"
    else
        echo "SKIP (cve_arena_gate.sh not found)"
    fi
    echo ""

    echo "--- Tier 1 fast validation gate (bd-2icq.18) ---"
    scripts/check_fast_validate.sh
    echo "PASS"
    echo ""

    echo "--- Gentoo perf benchmark gate (bd-2icq.9) ---"
    scripts/check_perf_benchmark_gentoo.sh
    echo "PASS"
    echo ""

    echo "--- flaky test quarantine gate (bd-2icq.24) ---"
    scripts/check_flaky_quarantine.sh
    echo "PASS"
    echo ""

    echo "--- deterministic E2E CI gate (bd-b5a.3 / bd-2ez) ---"
    sha256sum --check --strict "$abi_result/library.sha256"
    E2E_EXPECTED_LIBRARY_SHA256="$abi_sha" FRANKENLIBC_TEST_LIBRARY="$abi_library" \
        scripts/check_e2e_suite.sh
    sha256sum --check --strict "$abi_result/library.sha256"
    echo "PASS"
    echo ""

    echo "--- regression detection gate (bd-2icq.12) ---"
    scripts/check_regression_detector.sh
    echo "PASS"
    echo ""

    echo "--- resource constraint testing gate (bd-2icq.20) ---"
    scripts/check_resource_constraints.sh
    echo "PASS"
    echo ""

    echo "--- preemption storm gate (bd-18qq.3) ---"
    scripts/check_preemption_storms.sh
    echo "PASS"
    echo ""

    echo "--- progress reporter gate (bd-2icq.21) ---"
    scripts/check_progress_reporter.sh
    echo "PASS"
    echo ""

    echo "--- validation dashboard gate (bd-2icq.11) ---"
    scripts/check_validation_dashboard.sh
    echo "PASS"
    echo ""

    echo "--- release qualification gate (bd-2icq.17) ---"
    scripts/check_release_gate.sh
    echo "PASS"
    echo ""

    echo "--- branch-diversity gate (bd-5fw.5) ---"
    scripts/check_branch_diversity.sh
    echo "PASS"
    echo ""

    echo "--- proof obligations binder gate (bd-5fw.4) ---"
    scripts/check_proof_binder.sh
    echo "PASS"
    echo ""

    echo "--- proof-chain e2e gate (bd-34s.6) ---"
    scripts/check_proof_chain_e2e.sh
    echo "PASS"
    echo ""

    echo "--- fuzz nightly build gate (bd-1oz.7) ---"
    FUZZ_DURATION="${FUZZ_DURATION:-10}" scripts/fuzz_nightly.sh --no-fail-on-crash
    echo "PASS"
    echo ""
else
    echo "SKIP extended gates (set FRANKENLIBC_EXTENDED_GATES=1 to run full policy/perf/snapshot checks)"
    echo ""
fi

echo "=== All gates passed ==="
