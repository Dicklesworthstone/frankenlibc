#!/usr/bin/env bash
# check_preload_e2e_battery.sh — E2E preload workload battery (bd-35hjg.7)
#
# Comprehensive end-to-end test battery running real binaries under LD_PRELOAD
# in strict and hardened modes. Records p99 per case, or the failed command's
# status when the sample set is incomplete.
#
# Workloads: coreutils (ls, cat, echo), busybox, python3, perl
# Modes: strict, hardened
# Edge cases: large argument, pipe
# Error cases: missing binary
#
# Usage: ./scripts/check_preload_e2e_battery.sh [--verbose]
set -euo pipefail

SAMPLE_COUNT="${SAMPLE_COUNT:-5}"
WARMUP_RUNS="${WARMUP_RUNS:-1}"
TIMEOUT_SEC="${TIMEOUT_SEC:-10}"
if [[ ! "$SAMPLE_COUNT" =~ ^[1-9][0-9]*$ || ! "$WARMUP_RUNS" =~ ^(0|[1-9][0-9]*)$ ]]; then
  echo "SAMPLE_COUNT must be a positive integer and WARMUP_RUNS a nonnegative integer" >&2
  exit 2
fi
if [[ ! "$TIMEOUT_SEC" =~ ^(0|[1-9][0-9]*)([.][0-9]+)?$ || ! "$TIMEOUT_SEC" =~ [1-9] ]]; then
  echo "TIMEOUT_SEC must be a positive number of seconds" >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
LIB_PATH="$("${SCRIPT_DIR}/rch_build_preflight.sh" --smoke-library)" || exit 2

OUT_DIR="${REPO_ROOT}/target/preload_e2e_battery"
mkdir -p "${OUT_DIR}"
RESULTS_JSONL="${OUT_DIR}/results.jsonl"
: > "${RESULTS_JSONL}"

VERBOSE=false
[[ "${1:-}" == "--verbose" ]] && VERBOSE=true

# Budgets per binary (ppm)
declare -A BUDGETS=(
  ["ls"]=2000000
  ["cat"]=2000000
  ["echo"]=2000000
  ["busybox"]=3000000
  ["python3"]=3000000
  ["perl"]=3000000
)

log_jsonl() {
  local timestamp mode binary case_type status latency_ns ratio_ppm message
  timestamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  mode="$1"
  binary="$2"
  case_type="$3"
  status="$4"
  latency_ns="$5"
  ratio_ppm="$6"
  message="${7:-}"
  printf '{"timestamp":"%s","mode":"%s","binary":"%s","case_type":"%s","status":"%s","latency_ns":%s,"ratio_ppm":%s,"message":"%s","exit_code":%s}\n' \
    "${timestamp}" "${mode}" "${binary}" "${case_type}" "${status}" "${latency_ns}" "${ratio_ppm}" "${message}" "${8:-0}" >> "${RESULTS_JSONL}"
}

measure_cmd() {
  local cmd="$1"
  local mode="$2"
  local -n latencies="$3"
  local i start_ns end_ns
  local -a prefix=()
  if [[ "$mode" != baseline ]]; then
    prefix=(timeout "$TIMEOUT_SEC" env FRANKENLIBC_MODE="$mode" LD_PRELOAD="$LIB_PATH")
  fi
  # Never take percentiles over a partial run, even if a later sample succeeds.
  for ((i=-WARMUP_RUNS; i<SAMPLE_COUNT; i++)); do
    if (( i >= 0 )); then start_ns=$(date +%s%N) || return 1; fi
    "${prefix[@]}" bash -o pipefail -c "$cmd" >/dev/null 2>&1 || return $?
    if (( i < 0 )); then continue; fi
    end_ns=$(date +%s%N) || return 1
    (( end_ns > start_ns )) || return 1
    latencies+=($((end_ns - start_ns)))
  done
  (( ${#latencies[@]} == SAMPLE_COUNT ))
}

percentile() {
  local pct=$1 n idx
  shift
  local -a sorted
  mapfile -t sorted < <(printf '%s\n' "$@" | sort -n)
  n=${#sorted[@]}
  (( n == SAMPLE_COUNT )) || return 1
  idx=$(( (n * pct + 99) / 100 - 1 ))
  [[ $idx -lt 0 ]] && idx=0
  [[ $idx -ge $n ]] && idx=$((n-1))
  echo "${sorted[$idx]}"
}

echo "=== Preload E2E Battery (bd-35hjg.7) ==="
echo "Library: ${LIB_PATH}"
echo "Output: ${RESULTS_JSONL}"
echo ""

failures=0

run_test() {
  local binary="$1"
  local cmd="$2"
  local case_type="$3"
  local mode="$4"

  local -a baseline_lats=() preload_lats=()
  local phase=baseline rc=0 baseline_p99 preload_p99 ratio_ppm
  measure_cmd "$cmd" baseline baseline_lats || rc=$?
  if (( rc == 0 )); then
    phase=preload
    measure_cmd "$cmd" "$mode" preload_lats || rc=$?
  fi
  if (( rc != 0 )); then
    ((++failures))
    echo "  [$mode] $binary/$case_type: $phase failed (exit $rc)" >&2
    log_jsonl "$mode" "$binary" "$case_type" FAIL null null "${phase}_failed" "$rc"
    return
  fi

  baseline_p99=$(percentile 99 "${baseline_lats[@]}")
  preload_p99=$(percentile 99 "${preload_lats[@]}")
  ratio_ppm=$((preload_p99 * 1000000 / baseline_p99))

  local budget="${BUDGETS[${binary}]:-3000000}"
  local status="PASS"
  if [[ "${ratio_ppm}" -gt "${budget}" ]]; then
    status="FAIL"
    ((++failures))
  fi

  local baseline_ms preload_ms ratio_x
  baseline_ms=$(echo "scale=1; ${baseline_p99}/1000000" | bc)
  preload_ms=$(echo "scale=1; ${preload_p99}/1000000" | bc)
  ratio_x=$(echo "scale=2; ${ratio_ppm}/1000000" | bc)

  echo "  [${mode}] ${binary}/${case_type}: baseline=${baseline_ms}ms preload=${preload_ms}ms ratio=${ratio_x}x ${status}"
  log_jsonl "${mode}" "${binary}" "${case_type}" "${status}" "${preload_p99}" "${ratio_ppm}" ""

  if [[ "$VERBOSE" == true ]]; then
    echo "    baseline_ns=${baseline_lats[*]} preload_ns=${preload_lats[*]}"
  fi
}

# --- Coreutils ---
echo "--- Coreutils ---"
for mode in strict hardened; do
  run_test "ls" "/bin/ls -la /" "list_root" "${mode}"
  run_test "cat" "/bin/cat /etc/hosts" "cat_hosts" "${mode}"
  run_test "echo" "/bin/echo hello" "echo_hello" "${mode}"
done

# --- Heavyweight runtimes ---
echo "--- Heavyweight Runtimes ---"
for mode in strict hardened; do
  if command -v python3 >/dev/null 2>&1; then
    run_test "python3" "python3 -c 'print(1)'" "print_one" "${mode}"
  fi
  if command -v perl >/dev/null 2>&1; then
    run_test "perl" "perl -e 'print 1'" "print_one" "${mode}"
  fi
done

# --- Busybox (if available) ---
if command -v busybox >/dev/null 2>&1; then
  echo "--- Busybox ---"
  for mode in strict hardened; do
    run_test "busybox" "busybox uname -a" "uname" "${mode}"
  done
fi

# --- Edge cases ---
echo "--- Edge Cases ---"
LARGE_ARG=$(printf 'x%.0s' {1..10000})
run_test "echo" "/bin/echo ${LARGE_ARG}" "large_arg" strict
run_test "cat" "/bin/cat /etc/hosts | head -1" "pipe" strict

# --- Error cases ---
echo "--- Error Cases ---"
start_ns=$(date +%s%N)
rc=0
timeout 5 env FRANKENLIBC_MODE=strict LD_PRELOAD="${LIB_PATH}" /nonexistent_binary 2>/dev/null || rc=$?
lat=$(($(date +%s%N) - start_ns))
if (( rc == 127 )); then
  log_jsonl strict nonexistent missing_binary EXPECTED_FAIL "$lat" 0 correctly_failed "$rc"
  echo "  [strict] nonexistent/missing_binary: exit $rc EXPECTED_FAIL"
else
  ((++failures))
  log_jsonl strict nonexistent missing_binary FAIL null null expected_exit_127 "$rc"
  echo "  [strict] nonexistent/missing_binary: expected exit 127, got $rc" >&2
fi

# --- Summary ---
echo ""
echo "Results logged to: ${RESULTS_JSONL}"
echo "Total failures: ${failures}"

# Write summary JSON
SUMMARY_FILE="${REPO_ROOT}/tests/conformance/preload_e2e_battery.v1.json"
cat > "${SUMMARY_FILE}" <<EOF
{
  "schema_version": "preload_e2e_battery.v1",
  "bead_id": "bd-35hjg.7",
  "generated_at_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "lib_path": "${LIB_PATH}",
  "sample_count": ${SAMPLE_COUNT},
  "timeout_sec": ${TIMEOUT_SEC},
  "failures": ${failures},
  "results_jsonl": "${RESULTS_JSONL}",
  "overall_status": "$([ ${failures} -eq 0 ] && echo 'pass' || echo 'fail')"
}
EOF

echo "Summary: ${SUMMARY_FILE}"

if [[ ${failures} -gt 0 ]]; then
  echo "FAIL: ${failures} workload or budget failure(s)"
  exit 1
fi

echo "PASS: All tests within budget"
exit 0
