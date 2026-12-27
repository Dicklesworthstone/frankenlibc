#!/usr/bin/env bash
# python3_preload_profile.sh - [bd-35hjg.1] Python3 preload profiling harness
#
# Captures perf/strace profiles of python3 under LD_PRELOAD in:
#   - baseline (no LD_PRELOAD)
#   - strict mode (FRANKENLIBC_MODE=strict)
#   - hardened mode (FRANKENLIBC_MODE=hardened)
#
# Handles timeout/abort scenarios common when preload causes hangs.
# Outputs deterministic top-N hot-symbol lists for regression detection.
# Artifact: target/perf/python3_preload_profile/<trace-id>/
set -euo pipefail
unset LD_PRELOAD LD_AUDIT LD_DEBUG LD_DEBUG_OUTPUT FRANKENLIBC_MODE

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_ROOT="${ROOT}/target/perf/python3_preload_profile"
TRACE_ID_RAW="${FRANKENLIBC_PYTHON3_PRELOAD_PROFILE_TRACE_ID:-bd-35hjg.1-$(date -u +%Y%m%dT%H%M%SZ)-$$}"
TRACE_ID="${TRACE_ID_RAW//[^A-Za-z0-9_.-]/_}"
OUT_DIR="${OUT_ROOT}/${TRACE_ID}"
TOP_N="${TOP_N:-20}"
PERF_FREQ="${PERF_FREQ:-997}"
TIMEOUT_SEC="${TIMEOUT_SEC:-5}"
WORKLOAD_SCRIPT='print("done")'

# Human-readable workload description. Summary generation below JSON-encodes
# every string field before embedding it in the heredoc.
WORKLOAD_DESC="python3 -c '${WORKLOAD_SCRIPT}'"

die() { echo "ERROR: $*" >&2; exit 1; }

require_positive_integer() {
  local name="$1" value="$2"
  if [[ ! "${value}" =~ ^[0-9]+$ || "${value}" =~ ^0+$ ]]; then
    die "${name} must be a positive integer, got '${value}'"
  fi
}

json_string() {
  python3 - "$1" <<'PY'
import json
import sys

print(json.dumps(sys.argv[1]))
PY
}

require_positive_integer "TOP_N" "${TOP_N}"
require_positive_integer "PERF_FREQ" "${PERF_FREQ}"
require_positive_integer "TIMEOUT_SEC" "${TIMEOUT_SEC}"

command -v python3 >/dev/null 2>&1 || die "python3 not found"
LIB_PATH="$("$ROOT/scripts/rch_build_preflight.sh" --smoke-library --fixtures)"
command -v perf >/dev/null 2>&1 || die "perf not found"

mkdir -p "${OUT_ROOT}"
mkdir "${OUT_DIR}"
RUN_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
GIT_COMMIT="$(git -C "${ROOT}" rev-parse HEAD 2>/dev/null || echo "unknown")"

log() { echo "[$(date -u +%H:%M:%S)] $*"; }

declare -A PROFILE_RESULTS
profile_ok=true

capture_profile() {
  local label="$1" exit_code="$2" median_ns="$3" signal_name
  local elapsed_ms=null
  if (( median_ns > 0 )); then
    elapsed_ms="$(awk -v ns="$median_ns" 'BEGIN {printf "%.6f", ns / 1000000}')"
  fi
  local perf_data="${OUT_DIR}/${label}.perf.data"
  local symbols_txt="${OUT_DIR}/${label}.symbols.txt"
  local strace_txt="${OUT_DIR}/${label}.strace.txt"
  local timing_txt="${OUT_DIR}/${label}.timing.txt"

  log "Profiling: ${label}"

  if (( exit_code != 0 || median_ns == 0 )); then profile_ok=false; fi
  case $exit_code in
    0)   signal_name="success" ;;
    124) signal_name="timeout" ;;
    134) signal_name="SIGABRT" ;;
    139) signal_name="SIGSEGV" ;;
    *)   signal_name="exit_${exit_code}" ;;
  esac

  echo "elapsed_ms=${elapsed_ms}" > "${timing_txt}"
  echo "exit_code=${exit_code}" >> "${timing_txt}"
  echo "signal=${signal_name}" >> "${timing_txt}"

  log "  Capture exit: ${signal_name} (${exit_code})"

  if [[ -f "${perf_data}" ]] && [[ -s "${perf_data}" ]]; then
    if ! perf report -i "${perf_data}" --stdio --no-children -n --percent-limit 0.01 \
      2>"${symbols_txt}.stderr" | awk -v limit="$TOP_N" \
        '/^[[:space:]]*[0-9]+\.[0-9]+%/ && ++n <= limit {print $0}' > "${symbols_txt}"; then
      profile_ok=false
    fi
    if [[ ! -s "$symbols_txt" ]]; then profile_ok=false; fi
    local sym_count
    sym_count="$(wc -l < "${symbols_txt}")"
    log "  Captured ${sym_count} symbols via perf"
  else
    profile_ok=false
    echo "# No perf data (${signal_name})" > "${symbols_txt}"
  fi

  if [[ "$label" != baseline && "$exit_code" -ne 0 ]] && command -v strace >/dev/null; then
    log "  Running strace for syscall breakdown..."
    timeout "${TIMEOUT_SEC}" strace -c -o "${strace_txt}" \
      env LD_PRELOAD="$LIB_PATH" FRANKENLIBC_MODE="$label" python3 -c "${WORKLOAD_SCRIPT}" 2>/dev/null || true
    if [[ -s "${strace_txt}" ]]; then
      local top_syscall
      top_syscall="$(awk 'NR == 3 {print $NF, $1"%"}' "${strace_txt}")"
      log "  Top syscall: ${top_syscall}"
    fi
  fi

  PROFILE_RESULTS["${label}_elapsed_ms"]="${elapsed_ms}"
  PROFILE_RESULTS["${label}_exit_code"]="${exit_code}"
  PROFILE_RESULTS["${label}_signal"]="${signal_name}"
}

log "Python3 preload profiling harness"
log "Library: ${LIB_PATH}"
log "Output: ${OUT_DIR}"
log "Timeout: ${TIMEOUT_SEC}s"

python3 -B "$ROOT/scripts/startup_workload.py" python-profile "$OUT_DIR" "$LIB_PATH" \
    "$TIMEOUT_SEC" "$PERF_FREQ" python3 -c "$WORKLOAD_SCRIPT" > "$OUT_DIR/workload.tsv"
while read -r mode status median_ns; do
  capture_profile "$mode" "$status" "$median_ns"
done < "$OUT_DIR/workload.tsv"

baseline_ms="${PROFILE_RESULTS[baseline_elapsed_ms]}"
strict_ms="${PROFILE_RESULTS[strict_elapsed_ms]}"
hardened_ms="${PROFILE_RESULTS[hardened_elapsed_ms]}"

strict_ratio="N/A"
hardened_ratio="N/A"
if [[ "$profile_ok" == true ]]; then
  ratios="$(python3 - "$OUT_DIR/workload.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as stream:
    rows = json.load(stream)["modes"]
print(*(round(rows[m]["median_ns"] / rows["baseline"]["median_ns"], 2) for m in ("strict", "hardened")))
PY
)"
  read -r strict_ratio hardened_ratio <<< "$ratios"
fi

extract_ranking() {
  local txt="$1"
  if [[ -f "$txt" ]] && [[ -s "$txt" ]]; then
    awk -v limit="$TOP_N" 'NR <= limit {print NR": "$0}' "$txt"
  else
    echo "# No data"
  fi
}

extract_strace_top() {
  local txt="$1"
  if [[ -f "$txt" ]] && [[ -s "$txt" ]]; then
    awk 'NR >= 3 && NR <= 12' "$txt"
  else
    echo "# No strace data"
  fi
}

SUMMARY_JSON="${OUT_DIR}/profile_summary.json"
TRACE_ID_JSON="$(json_string "${TRACE_ID}")"
RUN_TS_JSON="$(json_string "${RUN_TS}")"
GIT_COMMIT_JSON="$(json_string "${GIT_COMMIT}")"
LIB_PATH_JSON="$(json_string "${LIB_PATH}")"
WORKLOAD_JSON="$(json_string "${WORKLOAD_DESC}")"
BASELINE_SIGNAL_JSON="$(json_string "${PROFILE_RESULTS[baseline_signal]}")"
STRICT_SIGNAL_JSON="$(json_string "${PROFILE_RESULTS[strict_signal]}")"
HARDENED_SIGNAL_JSON="$(json_string "${PROFILE_RESULTS[hardened_signal]}")"
STRICT_RATIO_JSON="$(json_string "${strict_ratio}")"
HARDENED_RATIO_JSON="$(json_string "${hardened_ratio}")"
cat > "${SUMMARY_JSON}" <<EOF
{
  "ok": ${profile_ok},
  "workload_evidence": "workload.json",
  "meta": {
    "trace_id": ${TRACE_ID_JSON},
    "generated_at": ${RUN_TS_JSON},
    "git_commit": ${GIT_COMMIT_JSON},
    "library_path": ${LIB_PATH_JSON},
    "workload": ${WORKLOAD_JSON},
    "timeout_sec": ${TIMEOUT_SEC},
    "perf_freq": ${PERF_FREQ},
    "top_n": ${TOP_N}
  },
  "profiles": {
    "baseline": {
      "elapsed_ms": ${PROFILE_RESULTS[baseline_elapsed_ms]},
      "exit_code": ${PROFILE_RESULTS[baseline_exit_code]},
      "signal": ${BASELINE_SIGNAL_JSON},
      "symbols_file": "baseline.symbols.txt"
    },
    "strict": {
      "elapsed_ms": ${PROFILE_RESULTS[strict_elapsed_ms]},
      "exit_code": ${PROFILE_RESULTS[strict_exit_code]},
      "signal": ${STRICT_SIGNAL_JSON},
      "slowdown_ratio": ${STRICT_RATIO_JSON},
      "symbols_file": "strict.symbols.txt",
      "strace_file": "strict.strace.txt"
    },
    "hardened": {
      "elapsed_ms": ${PROFILE_RESULTS[hardened_elapsed_ms]},
      "exit_code": ${PROFILE_RESULTS[hardened_exit_code]},
      "signal": ${HARDENED_SIGNAL_JSON},
      "slowdown_ratio": ${HARDENED_RATIO_JSON},
      "symbols_file": "hardened.symbols.txt",
      "strace_file": "hardened.strace.txt"
    }
  },
  "regression_detection": {
    "baseline_ms": ${baseline_ms},
    "strict_ms": ${strict_ms},
    "hardened_ms": ${hardened_ms},
    "strict_slowdown": ${STRICT_RATIO_JSON},
    "hardened_slowdown": ${HARDENED_RATIO_JSON}
  }
}
EOF

log "Summary written to: ${SUMMARY_JSON}"
[[ "$profile_ok" == true ]] || die "Incomplete Python profile. See workload.json and capture logs."

echo ""
echo "=== Performance Summary ==="
echo "Baseline:  ${baseline_ms}ms (${PROFILE_RESULTS[baseline_signal]})"
echo "Strict:    ${strict_ms}ms (${PROFILE_RESULTS[strict_signal]}) - ${strict_ratio}x baseline"
echo "Hardened:  ${hardened_ms}ms (${PROFILE_RESULTS[hardened_signal]}) - ${hardened_ratio}x baseline"
echo ""
echo "=== Top ${TOP_N} Hot Symbols ==="
echo ""
echo "--- Baseline (no preload) ---"
extract_ranking "${OUT_DIR}/baseline.symbols.txt"
echo ""
echo "--- Strict Mode ---"
extract_ranking "${OUT_DIR}/strict.symbols.txt"
if [[ -f "${OUT_DIR}/strict.strace.txt" ]]; then
  echo ""
  echo "--- Strict Mode Syscall Breakdown ---"
  extract_strace_top "${OUT_DIR}/strict.strace.txt"
fi
echo ""
echo "--- Hardened Mode ---"
extract_ranking "${OUT_DIR}/hardened.symbols.txt"
if [[ -f "${OUT_DIR}/hardened.strace.txt" ]]; then
  echo ""
  echo "--- Hardened Mode Syscall Breakdown ---"
  extract_strace_top "${OUT_DIR}/hardened.strace.txt"
fi
echo ""

log "Done. Artifacts in: ${OUT_DIR}"
log "Startup relative to baseline: ${strict_ratio}x strict, ${hardened_ratio}x hardened"
