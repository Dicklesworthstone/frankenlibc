#!/usr/bin/env bash
# Performance regression gate for runtime_math + membrane + errno hot paths.
#
# Behavior:
# - runs strict+hardened benchmark checks (or injected observations for tests),
# - applies baseline regression thresholds with attribution policy overrides,
# - emits structured attribution logs (jsonl),
# - auto-throttles deterministically on overloaded hosts and emits a report,
# - fails deterministically on baseline regressions (and optionally target breaches).
set -euo pipefail

BASELINE_FILE="${BASELINE_FILE:-scripts/perf_baseline.json}"
# Default warning/block thresholds for baseline regression checks.
WARN_REGRESSION_PCT_DEFAULT="5"
MAX_REGRESSION_PCT="${FRANKENLIBC_PERF_MAX_REGRESSION_PCT:-20}"
ALLOW_TARGET_VIOLATION="${FRANKENLIBC_PERF_ALLOW_TARGET_VIOLATION:-1}"
SKIP_OVERLOADED="${FRANKENLIBC_PERF_SKIP_OVERLOADED:-1}"
MAX_LOAD_FACTOR="${FRANKENLIBC_PERF_MAX_LOAD_FACTOR:-0.85}"
ENABLE_KERNEL_SUITE="${FRANKENLIBC_PERF_ENABLE_KERNEL_SUITE:-0}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
# shellcheck source=scripts/check_benchmark_gate.sh
source "$ROOT/scripts/check_benchmark_gate.sh"
FORCE_LOAD1="${FRANKENLIBC_PERF_FORCE_LOAD1:-}"
FORCE_CPUS="${FRANKENLIBC_PERF_FORCE_CPUS:-}"
FORCE_TOP_PROCESSES="${FRANKENLIBC_PERF_FORCE_TOP_PROCESSES:-}"
COMMIT_WINDOW="${FRANKENLIBC_PERF_COMMIT_WINDOW:-HEAD~1..HEAD}"

# Optional deterministic inputs/logs for E2E and attribution replay.
INJECT_RESULTS_FILE="${FRANKENLIBC_PERF_INJECT_RESULTS:-}"
ATTRIBUTION_POLICY_FILE="${FRANKENLIBC_PERF_ATTRIBUTION_POLICY_FILE:-tests/conformance/perf_regression_attribution.v1.json}"
EVENT_LOG_PATH="${FRANKENLIBC_PERF_EVENT_LOG:-target/conformance/perf_gate.log.jsonl}"
REPORT_PATH="${FRANKENLIBC_PERF_REPORT:-target/conformance/perf_gate.report.json}"
TRACE_ID="${FRANKENLIBC_PERF_TRACE_ID:-perf_gate::$(date -u +%Y%m%dT%H%M%SZ)}"
BEAD_ID="bd-w2c3.8.3"

HOST_STATE="nominal"
THROTTLE_ACTION="none"
HOST_LOAD1=""
HOST_CPUS=""
HOST_THRESHOLD=""
LOAD_SOURCE="system"
TOP_PROCESSES=""
BENCH_DIR=""
BENCH_WORKER=""
BENCH_COMMIT=""
BENCH_EXECUTION="none"

# Collect a whole mode at once. A failed process may have printed a full
# set of metrics before exiting. Keep its log, never score its prefix.
capture_bench_lines() {
    local log="$1" rc
    shift
    if "$@" >"$log" 2>&1; then
        return 0
    else
        rc=$?
        echo "perf_gate: benchmark command failed (exit $rc), see $log" >&2
        tail -n 12 "$log" >&2
        return "$rc"
    fi
}

collect_mode() {
    local mode="$1" admission worker revision dirty
    admission="$BENCH_DIR/$mode.preflight.json"
    # Pin the second dispatch to the same worker, but recheck its capacity.
    if ! RCH_WORKER="${BENCH_WORKER:-${RCH_WORKER:-}}" "$ROOT/scripts/rch_build_preflight.sh" x86_64 >"$admission"; then
        echo "perf_gate: $mode capacity preflight failed, see $admission" >&2
        jq -c '{status,reason,trace_id}' "$admission" >&2
        return 2
    fi
    worker="$(jq -er 'select(.status=="pass") | .worker_id | strings | select(length>0)' "$admission")" || return 2
    revision="$(jq -er '.source_commit | strings | select(test("^[0-9a-f]{40}$"))' "$admission")" || return 2
    # --no-overlay benchmarks committed inputs only. Never attribute a clean
    # build to a modified local checkout.
    dirty="$(git -C "$ROOT" --no-optional-locks status --porcelain --untracked-files=normal -- \
        Cargo.toml Cargo.lock rust-toolchain.toml .cargo build.rs crates)" || return 2
    if [[ -n "$dirty" || "$revision" != "$(git -C "$ROOT" rev-parse HEAD)" ]]; then
        echo "perf_gate: benchmark inputs differ from the admitted commit" >&2
        return 2
    fi
    if [[ -n "$BENCH_WORKER" && ( "$worker" != "$BENCH_WORKER" || "$revision" != "$BENCH_COMMIT" ) ]]; then
        echo "perf_gate: worker or source revision changed between modes" >&2
        return 2
    fi
    BENCH_WORKER="$worker"
    BENCH_COMMIT="$revision"
    echo "perf_gate: collecting $mode on $worker ($BENCH_DIR)"
    dispatch_mode "$mode" "$worker" "$revision"
}

dispatch_mode() {
    local mode="$1" worker="$2" revision="$3"
    local -a benches=(--bench runtime_math_bench --bench membrane_bench --bench errno_bench)
    if [[ "$ENABLE_KERNEL_SUITE" == 1 ]]; then
        benches+=(--bench runtime_math_kernels_bench)
    fi
    capture_bench_lines "$BENCH_DIR/$mode.log" run_remote_bench "$worker" "$revision" "$BENCH_DIR/cargo-target" \
        cargo bench --locked -j 1 -p frankenlibc-bench "${benches[@]}" \
        --config 'env.FRANKENLIBC_BENCH_PIN.value="1"' --config env.FRANKENLIBC_BENCH_PIN.force=true \
        --config "env.FRANKENLIBC_MODE.value=\"$mode\"" --config env.FRANKENLIBC_MODE.force=true \
        --config "env.FRANKENLIBC_ERRNO_BENCH_MODE.value=\"$mode\"" --config env.FRANKENLIBC_ERRNO_BENCH_MODE.force=true
}

read_bench_metrics() {
    python3 -B - "$1" "$2" "$BASELINE_FILE" <<'PY'
import json
import math
import re
import sys
from pathlib import Path

directory, kernels, baseline = sys.argv[1:]
prefixes = {"RUNTIME_MATH_BENCH": "runtime_math", "MEMBRANE_BENCH": "membrane",
            "ERRNO_BENCH": "errno", "RUNTIME_MATH_KERNEL_BENCH": "kernels"}
required = json.loads(Path(baseline).read_bytes())["baseline_p50_ns_op"]
# This optional suite records observations without baseline thresholds.
# Reject truncated runs even when the first kernel printed a valid row.
kernel_names = {
    "runtime_math_decide_resample_free", "runtime_math_decide_cadence_inclusive",
    "risk_upper_bound_ppm", "bandit_select_profile", "barrier_admissible",
    "pareto_recommend_profile", "design_choose_plan", "approachability_observe",
    "approachability_summary", "sos_barrier_provenance_eval",
    "sos_barrier_quarantine_eval", "sos_barrier_size_class_eval_with_lookup",
    "sos_barrier_fragmentation_eval",
}
metrics = {suite: {} for suite in prefixes.values()}
for mode in ("strict", "hardened"):
    for line in (Path(directory) / f"{mode}.log").read_text(errors="replace").splitlines():
        prefix, _, rest = line.partition(" ")
        if prefix not in prefixes:
            continue
        fields = {}
        for token in rest.split():
            key, eq, value = token.partition("=")
            if not eq or key in fields:
                sys.exit(f"perf_gate: ambiguous {mode} metric: {line}")
            fields[key] = value
        name, median = fields.get("bench"), fields.get("p50_ns_op", "")
        suite = metrics[prefixes[prefix]].setdefault(mode, {})
        if (not name or name in suite or fields.get("mode") != mode
                or not re.fullmatch(r"[1-9][0-9]*", fields.get("samples", ""))
                or not re.fullmatch(r"[0-9]+(?:\.[0-9]+)?", median)
                or not math.isfinite(float(median)) or float(median) <= 0):
            sys.exit(f"perf_gate: invalid or duplicate {mode} metric: {line}")
        suite[name] = float(median)
    for label in ("runtime_math", "membrane", "errno"):
        missing = required[label][mode].keys() - metrics[label].get(mode, {}).keys()
        if missing:
            sys.exit(f"perf_gate: missing {mode} {label} metrics: {sorted(missing)}")
    if kernels == "1":
        missing = kernel_names - metrics["kernels"].get(mode, {}).keys()
        if missing:
            sys.exit(f"perf_gate: missing {mode} kernel metrics: {sorted(missing)}")
print(json.dumps(metrics))
PY
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi

if (( $# > 1 )) || [[ $# == 1 && "$1" != --require-live ]]; then
    echo "usage: perf_gate.sh [--require-live]" >&2
    exit 2
fi
require_live="${1:-}"

if [[ ! -f "${BASELINE_FILE}" ]]; then
    echo "perf_gate: missing baseline file: ${BASELINE_FILE}" >&2
    exit 2
fi

if [[ -n "${INJECT_RESULTS_FILE}" && ! -f "${INJECT_RESULTS_FILE}" ]]; then
    echo "perf_gate: missing injected results file: ${INJECT_RESULTS_FILE}" >&2
    exit 2
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "perf_gate: jq is required" >&2
    exit 2
fi

mkdir -p "$(dirname "${EVENT_LOG_PATH}")" "$(dirname "${REPORT_PATH}")"
: >"${EVENT_LOG_PATH}"

capture_top_processes() {
    if [[ -n "${FORCE_TOP_PROCESSES}" ]]; then
        printf "%s" "${FORCE_TOP_PROCESSES}"
        return 0
    fi
    printf "process_sample_disabled"
}

should_skip_overloaded() {
    # Synthetic regression replays should never be skipped for host load.
    if [[ -n "${INJECT_RESULTS_FILE}" ]]; then
        return 1
    fi
    if [[ "${SKIP_OVERLOADED}" != "1" || ! -r /proc/loadavg ]]; then
        return 1
    fi
    if ! command -v nproc >/dev/null 2>&1; then
        return 1
    fi

    local load1 cpus threshold overloaded
    if [[ -n "${FORCE_LOAD1}" ]]; then
        load1="${FORCE_LOAD1}"
        LOAD_SOURCE="forced"
    else
        load1="$(awk '{print $1}' /proc/loadavg)"
        LOAD_SOURCE="system"
    fi
    if [[ -n "${FORCE_CPUS}" ]]; then
        cpus="${FORCE_CPUS}"
        LOAD_SOURCE="forced"
    else
        cpus="$(nproc)"
    fi
    threshold="$(awk -v c="${cpus}" -v f="${MAX_LOAD_FACTOR}" 'BEGIN { printf "%.2f", c*f }')"
    overloaded="$(awk -v l="${load1}" -v t="${threshold}" 'BEGIN { print (l > t) ? 1 : 0 }')"

    if [[ "${overloaded}" == "1" ]]; then
        HOST_STATE="overloaded"
        THROTTLE_ACTION="skip_benchmarks"
        HOST_LOAD1="${load1}"
        HOST_CPUS="${cpus}"
        HOST_THRESHOLD="${threshold}"
        TOP_PROCESSES="$(capture_top_processes)"
        echo "perf_gate: SKIP (system overloaded) load1=${load1} cpus=${cpus} threshold=${threshold}"
        echo "perf_gate: top CPU processes: ${TOP_PROCESSES:-process_sample_unavailable}"
        return 0
    fi

    return 1
}

read_metric() {
    local mode="$1" suite="$2" bench="$3"
    jq -er --arg mode "${mode}" --arg suite "${suite}" --arg bench "${bench}" \
        '.[$suite][$mode][$bench] | numbers | select(isfinite and . > 0)' "${METRICS_FILE}"
}

resolve_threshold_pct() {
    local mode="$1" benchmark_id="$2"
    local pct=""
    if [[ -f "${ATTRIBUTION_POLICY_FILE}" ]]; then
        pct="$(jq -r --arg mode "${mode}" --arg benchmark_id "${benchmark_id}" '
          .threshold_policy.per_benchmark_overrides[$benchmark_id][$mode]
          // .threshold_policy.per_mode_max_regression_pct[$mode]
          // .threshold_policy.default_max_regression_pct
          // empty
        ' "${ATTRIBUTION_POLICY_FILE}" 2>/dev/null || true)"
    fi
    if [[ -z "${pct}" || "${pct}" == "null" ]]; then
        pct="${MAX_REGRESSION_PCT}"
    fi
    printf "%s" "${pct}"
}

resolve_warning_pct() {
    local mode="$1" benchmark_id="$2"
    local pct=""
    if [[ -f "${ATTRIBUTION_POLICY_FILE}" ]]; then
        pct="$(jq -r --arg mode "${mode}" --arg benchmark_id "${benchmark_id}" '
          .warning_policy.per_benchmark_overrides[$benchmark_id][$mode]
          // .warning_policy.per_mode_warning_pct[$mode]
          // .warning_policy.default_warning_pct
          // empty
        ' "${ATTRIBUTION_POLICY_FILE}" 2>/dev/null || true)"
    fi
    if [[ -z "${pct}" || "${pct}" == "null" ]]; then
        pct="${WARN_REGRESSION_PCT_DEFAULT}"
    fi
    printf "%s" "${pct}"
}

resolve_absolute_noise_floor() {
    local mode="$1" benchmark_id="$2"
    local floor=""
    if [[ -f "${ATTRIBUTION_POLICY_FILE}" ]]; then
        floor="$(jq -r --arg mode "${mode}" --arg benchmark_id "${benchmark_id}" '
          .threshold_policy.per_benchmark_absolute_noise_floor_ns[$benchmark_id][$mode]
          // .threshold_policy.per_mode_absolute_noise_floor_ns[$mode]
          // .threshold_policy.default_absolute_noise_floor_ns
          // empty
        ' "${ATTRIBUTION_POLICY_FILE}" 2>/dev/null || true)"
    fi
    if [[ -z "${floor}" || "${floor}" == "null" ]]; then
        floor="0"
    fi
    printf "%s" "${floor}"
}

resolve_suspect_component() {
    local benchmark_id="$1"
    local component=""
    if [[ -f "${ATTRIBUTION_POLICY_FILE}" ]]; then
        component="$(jq -r --arg benchmark_id "${benchmark_id}" \
            '.attribution.suspect_component_map[$benchmark_id] // .attribution.unknown_component_label // empty' \
            "${ATTRIBUTION_POLICY_FILE}" 2>/dev/null || true)"
    fi
    if [[ -z "${component}" || "${component}" == "null" ]]; then
        component="unknown_component"
    fi
    printf "%s" "${component}"
}

emit_regression_event() {
    local mode="$1" benchmark_id="$2" threshold="$3" observed="$4" regression_class="$5"
    local suspect_component="$6" baseline="$7" target="$8" threshold_pct="$9" delta_pct="${10}"
    local verdict="${11}" warning_threshold="${12}" warning_pct="${13}" confidence="${14}"
    local absolute_noise_floor="${15}"
    local ts json
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    json="$(jq -cn \
        --arg timestamp "${ts}" \
        --arg trace_id "${TRACE_ID}" \
        --arg event "benchmark_result" \
        --arg mode "${mode}" \
        --arg benchmark_id "${benchmark_id}" \
        --arg threshold "${threshold}" \
        --arg observed "${observed}" \
        --arg regression_class "${regression_class}" \
        --arg suspect_component "${suspect_component}" \
        --arg confidence "${confidence}" \
        --arg commit_window "${COMMIT_WINDOW}" \
        --arg host_state "${HOST_STATE}" \
        --arg throttle_action "${THROTTLE_ACTION}" \
        --arg baseline "${baseline}" \
        --arg target "${target}" \
        --arg threshold_pct "${threshold_pct}" \
        --arg delta_pct "${delta_pct}" \
        --arg verdict "${verdict}" \
        --arg warning_threshold "${warning_threshold}" \
        --arg warning_pct "${warning_pct}" \
        --arg absolute_noise_floor "${absolute_noise_floor}" \
        '{
          timestamp: $timestamp,
          trace_id: $trace_id,
          event: $event,
          mode: $mode,
          benchmark_id: $benchmark_id,
          threshold: $threshold,
          observed: $observed,
          regression_class: $regression_class,
          suspect_component: $suspect_component,
          confidence: $confidence,
          commit_window: $commit_window,
          host_state: $host_state,
          throttle_action: $throttle_action,
          baseline: $baseline,
          target: $target,
          threshold_pct: $threshold_pct,
          delta_pct: $delta_pct,
          verdict: $verdict,
          warning_threshold: $warning_threshold,
          warning_pct: $warning_pct,
          absolute_noise_floor_ns: $absolute_noise_floor
        }')"
    if [[ -n "${EVENT_LOG_PATH}" ]]; then
        echo "${json}" >>"${EVENT_LOG_PATH}"
    fi
}

emit_throttle_event() {
    local ts json
    ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    json="$(jq -cn \
        --arg timestamp "${ts}" \
        --arg trace_id "${TRACE_ID}" \
        --arg event "auto_throttle" \
        --arg host_state "${HOST_STATE}" \
        --arg throttle_action "${THROTTLE_ACTION}" \
        --arg load1 "${HOST_LOAD1}" \
        --arg cpus "${HOST_CPUS}" \
        --arg threshold "${HOST_THRESHOLD}" \
        --arg max_load_factor "${MAX_LOAD_FACTOR}" \
        --arg load_source "${LOAD_SOURCE}" \
        --arg commit_window "${COMMIT_WINDOW}" \
        --arg top_processes "${TOP_PROCESSES}" \
        '{
          timestamp: $timestamp,
          trace_id: $trace_id,
          event: $event,
          host_state: $host_state,
          throttle_action: $throttle_action,
          load1: $load1,
          cpus: $cpus,
          threshold: $threshold,
          max_load_factor: $max_load_factor,
          load_source: $load_source,
          commit_window: $commit_window,
          top_processes: $top_processes
        }')"
    echo "${json}" >>"${EVENT_LOG_PATH}"
}

write_report() {
    local status="$1"
    python3 - "${EVENT_LOG_PATH}" "${REPORT_PATH}" "${TRACE_ID}" "${status}" \
        "${HOST_STATE}" "${THROTTLE_ACTION}" "${HOST_LOAD1}" "${HOST_CPUS}" \
        "${HOST_THRESHOLD}" "${MAX_LOAD_FACTOR}" "${LOAD_SOURCE}" "${COMMIT_WINDOW}" \
        "${BEAD_ID}" "$BENCH_EXECUTION" "$BENCH_WORKER" "$BENCH_COMMIT" "$BENCH_DIR" <<'PY'
import json
import sys
from pathlib import Path

(
    event_log_path,
    report_path,
    trace_id,
    status,
    host_state,
    throttle_action,
    host_load1,
    host_cpus,
    host_threshold,
    max_load_factor,
    load_source,
    commit_window,
    bead_id,
    execution,
    worker,
    revision,
    directory,
) = sys.argv[1:]

event_log = Path(event_log_path)
rows = []
if event_log.exists():
    for line in event_log.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))

benchmark_rows = [row for row in rows if row.get("event") == "benchmark_result"]
throttle_rows = [row for row in rows if row.get("event") == "auto_throttle"]
regression_rows = [
    row
    for row in benchmark_rows
    if row.get("regression_class")
    in {
        "baseline_regression",
        "baseline_and_budget_violation",
        "target_budget_violation",
    }
]

def delta_key(row):
    try:
        return float(row.get("delta_pct", "-inf"))
    except ValueError:
        return float("-inf")

top_regressions = sorted(regression_rows, key=delta_key, reverse=True)[:5]
summary = {}
for row in benchmark_rows:
    key = row.get("regression_class", "unknown")
    summary[key] = summary.get(key, 0) + 1

report = {
    "schema_version": 2,
    "bead": bead_id,
    "trace_id": trace_id,
    "status": status,
    "execution": execution,
    "worker_id": worker or None,
    "source_commit": revision or None,
    "run_directory": directory or None,
    "commit_window": commit_window,
    "host_state": host_state,
    "throttle_action": throttle_action,
    "host_context": {
        "load1": host_load1 or None,
        "cpus": host_cpus or None,
        "threshold": host_threshold or None,
        "max_load_factor": max_load_factor,
        "load_source": load_source,
    },
    "summary": {
        "total_events": len(rows),
        "benchmark_events": len(benchmark_rows),
        "throttle_events": len(throttle_rows),
        "regression_counts": summary,
    },
    "top_regressions": top_regressions,
    "event_log_path": str(event_log),
}

report_path_obj = Path(report_path)
report_path_obj.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
PY
}

check_metric() {
    local label="$1" mode="$2" bench="$3" baseline="$4" target="$5" current="$6"
    local benchmark_id threshold_pct warning_pct absolute_noise_floor threshold warning_threshold delta_pct ok_reg ok_target warn_hit
    local regression_class suspect verdict confidence

    benchmark_id="${label}/${bench}"
    threshold_pct="$(resolve_threshold_pct "${mode}" "${benchmark_id}")"
    warning_pct="$(resolve_warning_pct "${mode}" "${benchmark_id}")"
    absolute_noise_floor="$(resolve_absolute_noise_floor "${mode}" "${benchmark_id}")"
    warning_pct="$(awk -v w="${warning_pct}" -v t="${threshold_pct}" 'BEGIN { print (w > t) ? t : w }')"
    warning_threshold="$(awk -v b="${baseline}" -v pct="${warning_pct}" -v floor="${absolute_noise_floor}" 'BEGIN {
      pct_threshold = b*(1.0 + pct/100.0);
      floor_threshold = b + floor;
      printf "%.3f", (pct_threshold > floor_threshold) ? pct_threshold : floor_threshold
    }')"
    threshold="$(awk -v b="${baseline}" -v pct="${threshold_pct}" -v floor="${absolute_noise_floor}" 'BEGIN {
      pct_threshold = b*(1.0 + pct/100.0);
      floor_threshold = b + floor;
      printf "%.3f", (pct_threshold > floor_threshold) ? pct_threshold : floor_threshold
    }')"
    delta_pct="$(awk -v c="${current}" -v b="${baseline}" 'BEGIN { if (b==0) { print "inf"; exit } printf "%.2f", ((c-b)/b)*100.0 }')"

    ok_reg="$(awk -v c="${current}" -v th="${threshold}" 'BEGIN { print (c <= th) ? "1" : "0" }')"
    ok_target="$(awk -v c="${current}" -v t="${target}" 'BEGIN { print (c <= t) ? "1" : "0" }')"
    warn_hit="$(awk -v c="${current}" -v th="${warning_threshold}" 'BEGIN { print (c > th) ? "1" : "0" }')"

    regression_class="ok"
    verdict="OK"
    if [[ "${warn_hit}" == "1" ]]; then
        regression_class="baseline_warning"
        verdict="WARN"
    fi

    if [[ "${ok_reg}" != "1" && "${ok_target}" != "1" ]]; then
        regression_class="baseline_and_budget_violation"
        verdict="BASELINE+TARGET_VIOLATION"
    elif [[ "${ok_reg}" != "1" ]]; then
        regression_class="baseline_regression"
        verdict="BASELINE_REGRESSION"
    elif [[ "${ok_target}" != "1" ]]; then
        regression_class="target_budget_violation"
        verdict="TARGET_VIOLATION"
    fi

    suspect="$(resolve_suspect_component "${benchmark_id}")"
    if [[ "${suspect}" == "unknown_component" ]]; then
        confidence="low"
    else
        confidence="mapped"
    fi
    emit_regression_event "${mode}" "${benchmark_id}" "${threshold}" "${current}" "${regression_class}" \
        "${suspect}" "${baseline}" "${target}" "${threshold_pct}" "${delta_pct}" "${verdict}" \
        "${warning_threshold}" "${warning_pct}" "${confidence}" "${absolute_noise_floor}"

    printf "%-18s %-8s %-16s baseline=%9.3f current=%9.3f delta=%7s%% target=%7.0f warn_pct=%5s threshold_pct=%5s floor_ns=%5s suspect=%s " \
        "${label}" "${mode}" "${bench}" "${baseline}" "${current}" "${delta_pct}" "${target}" "${warning_pct}" "${threshold_pct}" "${absolute_noise_floor}" "${suspect}"

    if [[ "${regression_class}" == "ok" ]]; then
        echo "OK"
        return 0
    fi

    if [[ "${regression_class}" == "baseline_warning" ]]; then
        echo "WARN"
        return 0
    fi

    if [[ "${regression_class}" == "target_budget_violation" && "${ALLOW_TARGET_VIOLATION}" == "1" ]]; then
        echo "TARGET_VIOLATION (allowed)"
        return 0
    fi

    if [[ "${regression_class}" == "target_budget_violation" ]]; then
        echo "TARGET_VIOLATION"
        return 2
    fi

    echo "${verdict}"
    return 1
}

run_mode() {
    local mode="$1"
    local rt_decide rt_observe rt_decide_observe
    local errno_location_fastpath errno_set_then_read_roundtrip
    local mem_stage_null_check mem_stage_tls_cache_hit mem_stage_bloom_hit
    local mem_stage_arena_lookup mem_stage_fingerprint_verify mem_stage_canary_verify
    local mem_stage_bounds_check mem_validate_null mem_validate_foreign mem_validate_known
    local b_decide b_observe b_decide_observe
    local b_errno_location_fastpath b_errno_set_then_read_roundtrip
    local b_stage_null_check b_stage_tls_cache_hit b_stage_bloom_hit
    local b_stage_arena_lookup b_stage_fingerprint_verify b_stage_canary_verify
    local b_stage_bounds_check b_validate_null b_validate_foreign b_validate_known
    local t_decide t_observe t_decide_observe
    local t_errno_location_fastpath t_errno_set_then_read_roundtrip
    local t_stage_null_check t_stage_tls_cache_hit t_stage_bloom_hit
    local t_stage_arena_lookup t_stage_fingerprint_verify t_stage_canary_verify
    local t_stage_bounds_check t_validate_null t_validate_foreign t_validate_known
    local failures=0 target_failures=0

    echo ""
    echo "=== perf_gate: mode=${mode} ==="

    rt_decide="$(read_metric "${mode}" "runtime_math" "decide")"
    rt_observe="$(read_metric "${mode}" "runtime_math" "observe_fast")"
    rt_decide_observe="$(read_metric "${mode}" "runtime_math" "decide_observe")"
    mem_stage_null_check="$(read_metric "${mode}" "membrane" "stage_null_check")"
    mem_stage_tls_cache_hit="$(read_metric "${mode}" "membrane" "stage_tls_cache_hit")"
    mem_stage_bloom_hit="$(read_metric "${mode}" "membrane" "stage_bloom_hit")"
    mem_stage_arena_lookup="$(read_metric "${mode}" "membrane" "stage_arena_lookup")"
    mem_stage_fingerprint_verify="$(read_metric "${mode}" "membrane" "stage_fingerprint_verify")"
    mem_stage_canary_verify="$(read_metric "${mode}" "membrane" "stage_canary_verify")"
    mem_stage_bounds_check="$(read_metric "${mode}" "membrane" "stage_bounds_check")"
    mem_validate_null="$(read_metric "${mode}" "membrane" "validate_null")"
    mem_validate_foreign="$(read_metric "${mode}" "membrane" "validate_foreign")"
    mem_validate_known="$(read_metric "${mode}" "membrane" "validate_known")"
    errno_location_fastpath="$(read_metric "${mode}" "errno" "errno_location_fastpath")"
    errno_set_then_read_roundtrip="$(read_metric "${mode}" "errno" "errno_set_then_read_roundtrip")"

    if [[ -z "${rt_decide}" || -z "${rt_observe}" || -z "${rt_decide_observe}" \
        || -z "${mem_stage_null_check}" || -z "${mem_stage_tls_cache_hit}" \
        || -z "${mem_stage_bloom_hit}" || -z "${mem_stage_arena_lookup}" \
        || -z "${mem_stage_fingerprint_verify}" || -z "${mem_stage_canary_verify}" \
        || -z "${mem_stage_bounds_check}" || -z "${mem_validate_null}" \
        || -z "${mem_validate_foreign}" || -z "${mem_validate_known}" \
        || -z "${errno_location_fastpath}" || -z "${errno_set_then_read_roundtrip}" ]]; then
        echo "perf_gate: missing metric values for mode=${mode}" >&2
        write_report "invalid_metrics"
        exit 2
    fi

    b_decide="$(jq -r ".baseline_p50_ns_op.runtime_math.${mode}.decide" "${BASELINE_FILE}")"
    b_observe="$(jq -r ".baseline_p50_ns_op.runtime_math.${mode}.observe_fast" "${BASELINE_FILE}")"
    b_decide_observe="$(jq -r ".baseline_p50_ns_op.runtime_math.${mode}.decide_observe" "${BASELINE_FILE}")"
    b_stage_null_check="$(jq -r ".baseline_p50_ns_op.membrane.${mode}.stage_null_check" "${BASELINE_FILE}")"
    b_stage_tls_cache_hit="$(jq -r ".baseline_p50_ns_op.membrane.${mode}.stage_tls_cache_hit" "${BASELINE_FILE}")"
    b_stage_bloom_hit="$(jq -r ".baseline_p50_ns_op.membrane.${mode}.stage_bloom_hit" "${BASELINE_FILE}")"
    b_stage_arena_lookup="$(jq -r ".baseline_p50_ns_op.membrane.${mode}.stage_arena_lookup" "${BASELINE_FILE}")"
    b_stage_fingerprint_verify="$(jq -r ".baseline_p50_ns_op.membrane.${mode}.stage_fingerprint_verify" "${BASELINE_FILE}")"
    b_stage_canary_verify="$(jq -r ".baseline_p50_ns_op.membrane.${mode}.stage_canary_verify" "${BASELINE_FILE}")"
    b_stage_bounds_check="$(jq -r ".baseline_p50_ns_op.membrane.${mode}.stage_bounds_check" "${BASELINE_FILE}")"
    b_validate_null="$(jq -r ".baseline_p50_ns_op.membrane.${mode}.validate_null" "${BASELINE_FILE}")"
    b_validate_foreign="$(jq -r ".baseline_p50_ns_op.membrane.${mode}.validate_foreign" "${BASELINE_FILE}")"
    b_validate_known="$(jq -r ".baseline_p50_ns_op.membrane.${mode}.validate_known" "${BASELINE_FILE}")"
    b_errno_location_fastpath="$(jq -r ".baseline_p50_ns_op.errno.${mode}.errno_location_fastpath" "${BASELINE_FILE}")"
    b_errno_set_then_read_roundtrip="$(jq -r ".baseline_p50_ns_op.errno.${mode}.errno_set_then_read_roundtrip" "${BASELINE_FILE}")"

    t_decide="$(jq -r ".targets_ns_op.${mode}.decide" "${BASELINE_FILE}")"
    t_observe="$(jq -r ".targets_ns_op.${mode}.observe_fast" "${BASELINE_FILE}")"
    t_decide_observe="$(jq -r ".targets_ns_op.${mode}.decide_observe" "${BASELINE_FILE}")"
    t_stage_null_check="$(jq -r ".targets_ns_op.${mode}.stage_null_check" "${BASELINE_FILE}")"
    t_stage_tls_cache_hit="$(jq -r ".targets_ns_op.${mode}.stage_tls_cache_hit" "${BASELINE_FILE}")"
    t_stage_bloom_hit="$(jq -r ".targets_ns_op.${mode}.stage_bloom_hit" "${BASELINE_FILE}")"
    t_stage_arena_lookup="$(jq -r ".targets_ns_op.${mode}.stage_arena_lookup" "${BASELINE_FILE}")"
    t_stage_fingerprint_verify="$(jq -r ".targets_ns_op.${mode}.stage_fingerprint_verify" "${BASELINE_FILE}")"
    t_stage_canary_verify="$(jq -r ".targets_ns_op.${mode}.stage_canary_verify" "${BASELINE_FILE}")"
    t_stage_bounds_check="$(jq -r ".targets_ns_op.${mode}.stage_bounds_check" "${BASELINE_FILE}")"
    t_validate_null="$(jq -r ".targets_ns_op.${mode}.validate_null" "${BASELINE_FILE}")"
    t_validate_foreign="$(jq -r ".targets_ns_op.${mode}.validate_foreign" "${BASELINE_FILE}")"
    t_validate_known="$(jq -r ".targets_ns_op.${mode}.validate_known" "${BASELINE_FILE}")"
    t_errno_location_fastpath="$(jq -r ".targets_ns_op.${mode}.errno_location_fastpath" "${BASELINE_FILE}")"
    t_errno_set_then_read_roundtrip="$(jq -r ".targets_ns_op.${mode}.errno_set_then_read_roundtrip" "${BASELINE_FILE}")"

    check_metric "runtime_math" "${mode}" "decide" "${b_decide}" "${t_decide}" "${rt_decide}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "runtime_math" "${mode}" "observe_fast" "${b_observe}" "${t_observe}" "${rt_observe}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "runtime_math" "${mode}" "decide_observe" "${b_decide_observe}" "${t_decide_observe}" "${rt_decide_observe}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "membrane" "${mode}" "stage_null_check" "${b_stage_null_check}" "${t_stage_null_check}" "${mem_stage_null_check}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "membrane" "${mode}" "stage_tls_cache_hit" "${b_stage_tls_cache_hit}" "${t_stage_tls_cache_hit}" "${mem_stage_tls_cache_hit}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "membrane" "${mode}" "stage_bloom_hit" "${b_stage_bloom_hit}" "${t_stage_bloom_hit}" "${mem_stage_bloom_hit}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "membrane" "${mode}" "stage_arena_lookup" "${b_stage_arena_lookup}" "${t_stage_arena_lookup}" "${mem_stage_arena_lookup}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "membrane" "${mode}" "stage_fingerprint_verify" "${b_stage_fingerprint_verify}" "${t_stage_fingerprint_verify}" "${mem_stage_fingerprint_verify}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "membrane" "${mode}" "stage_canary_verify" "${b_stage_canary_verify}" "${t_stage_canary_verify}" "${mem_stage_canary_verify}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "membrane" "${mode}" "stage_bounds_check" "${b_stage_bounds_check}" "${t_stage_bounds_check}" "${mem_stage_bounds_check}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "membrane" "${mode}" "validate_null" "${b_validate_null}" "${t_validate_null}" "${mem_validate_null}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "membrane" "${mode}" "validate_foreign" "${b_validate_foreign}" "${t_validate_foreign}" "${mem_validate_foreign}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "membrane" "${mode}" "validate_known" "${b_validate_known}" "${t_validate_known}" "${mem_validate_known}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "errno" "${mode}" "errno_location_fastpath" "${b_errno_location_fastpath}" "${t_errno_location_fastpath}" "${errno_location_fastpath}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }
    check_metric "errno" "${mode}" "errno_set_then_read_roundtrip" "${b_errno_set_then_read_roundtrip}" "${t_errno_set_then_read_roundtrip}" "${errno_set_then_read_roundtrip}" || {
        rc=$?
        if [[ "${rc}" == "1" ]]; then failures=$((failures + 1)); else target_failures=$((target_failures + 1)); fi
    }

    if [[ "${failures}" -gt 0 ]]; then
        echo "perf_gate: ${failures} baseline regression failure(s) in mode=${mode}" >&2
        return 1
    fi
    if [[ "${target_failures}" -gt 0 && "${ALLOW_TARGET_VIOLATION}" != "1" ]]; then
        echo "perf_gate: ${target_failures} target-budget failure(s) in mode=${mode}" >&2
        return 2
    fi

    return 0
}

echo "=== perf_gate ==="
echo "trace_id=${TRACE_ID}"
echo "baseline=${BASELINE_FILE}"
echo "warn_regression_pct_default=${WARN_REGRESSION_PCT_DEFAULT}"
echo "max_regression_pct=${MAX_REGRESSION_PCT}"
echo "allow_target_violation=${ALLOW_TARGET_VIOLATION}"
echo "skip_overloaded=${SKIP_OVERLOADED} max_load_factor=${MAX_LOAD_FACTOR}"
echo "enable_kernel_suite=${ENABLE_KERNEL_SUITE}"
echo "inject_results=${INJECT_RESULTS_FILE:-<none>}"
echo "attribution_policy=${ATTRIBUTION_POLICY_FILE}"
echo "event_log=${EVENT_LOG_PATH}"
echo "report=${REPORT_PATH}"
echo "commit_window=${COMMIT_WINDOW}"

if [[ -n "$require_live" && -n "$INJECT_RESULTS_FILE" ]]; then
    echo "perf_gate: live benchmarks cannot use injected metrics" >&2
    write_report "invalid_inputs"
    exit 2
fi

if should_skip_overloaded; then
    emit_throttle_event
    write_report "auto_throttled"
    if [[ -n "$require_live" ]]; then exit 2; fi
    exit 0
fi

if [[ -n "$INJECT_RESULTS_FILE" ]]; then
    BENCH_EXECUTION="injected"
    METRICS_FILE="$INJECT_RESULTS_FILE"
else
    mkdir -p "$ROOT/target/conformance"
    BENCH_DIR="$(mktemp -d "$ROOT/target/conformance/criterion-XXXXXXXX")"
    METRICS_FILE="$BENCH_DIR/metrics.json"
    write_report "pending"
    for mode in strict hardened; do
        if collect_mode "$mode"; then
            continue
        else
            rc=$?
            write_report "collection_failed"
            exit "$rc"
        fi
    done
    if ! read_bench_metrics "$BENCH_DIR" "$ENABLE_KERNEL_SUITE" >"$METRICS_FILE"; then
        write_report "invalid_metrics"
        exit 2
    fi
    BENCH_EXECUTION="rch"
fi

overall_rc=0

if run_mode strict; then
    :
else
    rc=$?
    if [[ "${rc}" == "1" ]]; then
        overall_rc=1
    elif [[ "${overall_rc}" == "0" ]]; then
        overall_rc=2
    fi
fi

if run_mode hardened; then
    :
else
    rc=$?
    if [[ "${rc}" == "1" ]]; then
        overall_rc=1
    elif [[ "${overall_rc}" == "0" ]]; then
        overall_rc=2
    fi
fi

case "${overall_rc}" in
    0)
        write_report "pass"
        if [[ -n "$require_live" ]] && ! jq -e '
            .execution == "rch" and .summary.benchmark_events == 30 and .status == "pass"
        ' "$REPORT_PATH" >/dev/null; then
            write_report "incomplete"
            exit 2
        fi
        echo ""
        echo "perf_gate: PASS"
        ;;
    1)
        write_report "baseline_regression_detected"
        echo ""
        echo "perf_gate: FAIL (baseline regression detected)" >&2
        ;;
    *)
        write_report "target_budget_violation"
        echo ""
        echo "perf_gate: FAIL (target budget violation)" >&2
        ;;
esac

exit "${overall_rc}"
