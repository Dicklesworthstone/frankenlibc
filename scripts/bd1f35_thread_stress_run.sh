#!/usr/bin/env bash
set -euo pipefail

# bd1f35_thread_stress_run.sh
# Deterministic strict+hardened pthread create/join/detach stress harness for bd-1f35.
# Emits:
# - tests/cve_arena/results/bd-1f35/trace.jsonl
# - tests/cve_arena/results/bd-1f35/artifact_index.json
# - tests/cve_arena/results/bd-1f35/report.json

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCENARIO_SPEC="${ROOT}/tests/conformance/pthread_thread_stress_scenarios.v1.json"
OUT_DIR="${FLC_FIXTURE_RESULTS_ROOT:-${ROOT}/tests/cve_arena/results}/bd-1f35"
LOG_FILE="${OUT_DIR}/trace.jsonl"
INDEX_FILE="${OUT_DIR}/artifact_index.json"
REPORT_FILE="${OUT_DIR}/report.json"
BIN_DIR="${OUT_DIR}/bin"
RUN_ID="${FLC_BD1F35_RUN_ID:-bd1f35-thread-stress-v1}"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-300}"
STRESS_SEED="${FRANKENLIBC_THREAD_STRESS_SEED:-4242}"
FANOUT_ITERS="${FLC_BD1F35_FANOUT_ITERS:-3}"
DETACH_JOIN_ITERS="${FLC_BD1F35_DETACH_JOIN_ITERS:-3}"
# Default the cargo target directory to a path under the user's home cache so
# the gate works on rch remote workers where /data/tmp is not writable. Caller
# can still override via FLC_BD1F35_CARGO_TARGET_DIR or by setting a per-host
# CARGO_TARGET_DIR upstream of the script.
THREAD_STRESS_TARGET_DIR="${FLC_BD1F35_CARGO_TARGET_DIR:-${CARGO_TARGET_DIR:-${HOME}/.cache/frankenlibc/cargo-target-bd1f35}}"

if ! command -v jq >/dev/null 2>&1; then
  echo "FAIL: jq is required" >&2
  exit 2
fi
if [[ ! -f "${SCENARIO_SPEC}" ]]; then
  echo "FAIL: missing scenario spec ${SCENARIO_SPEC}" >&2
  exit 2
fi
for numeric_var in TIMEOUT_SECONDS FANOUT_ITERS DETACH_JOIN_ITERS; do
  if ! [[ "${!numeric_var}" =~ ^[1-9][0-9]*$ && "${!numeric_var}" == "$((10#${!numeric_var}))" ]]; then
    echo "FAIL: ${numeric_var} must be a positive integer (got '${!numeric_var}')" >&2
    exit 2
  fi
done

DRIVER="${ROOT}/scripts/rch_build_preflight.sh"
LIB_PATH="$("${DRIVER}" --smoke-library --fixtures)" || exit 2
LIB_SHA256="$(sha256sum -- "${LIB_PATH}" | cut -d' ' -f1)"

mkdir -p "${OUT_DIR}" "${BIN_DIR}"
: > "${LOG_FILE}"

SEQ=0
TOTAL_CASES=0
PASS_COUNT=0
FAIL_COUNT=0
STRICT_PASS=0
STRICT_FAIL=0
HARDENED_PASS=0
HARDENED_FAIL=0
SCENARIO_ROWS='[]'

now_iso_utc() {
  date -u +"%Y-%m-%dT%H:%M:%S.%3NZ"
}

emit_log() {
  local level="$1"
  local event="$2"
  local mode="$3"
  local scenario_id="$4"
  local outcome="$5"
  local errno_val="$6"
  local latency_ns="$7"
  local op_counts_json="$8"
  local failure_marker="$9"
  local details_json="${10}"
  local refs_json="${11}"

  SEQ=$((SEQ + 1))
  local trace_id
  trace_id="bd-1f35::${RUN_ID}::$(printf '%03d' "${SEQ}")"

  jq -nc \
    --arg timestamp "$(now_iso_utc)" \
    --arg trace_id "${trace_id}" \
    --arg level "${level}" \
    --arg event "${event}" \
    --arg bead_id "bd-1f35" \
    --arg stream "e2e" \
    --arg gate "bd1f35_thread_stress" \
    --arg mode "${mode}" \
    --arg api_family "pthread" \
    --arg scenario_id "${scenario_id}" \
    --arg outcome "${outcome}" \
    --arg failure_marker "${failure_marker}" \
    --argjson errno "${errno_val}" \
    --argjson latency_ns "${latency_ns}" \
    --argjson op_counts "${op_counts_json}" \
    --argjson details "${details_json}" \
    --argjson artifact_refs "${refs_json}" \
    '{
      timestamp: $timestamp,
      trace_id: $trace_id,
      level: $level,
      event: $event,
      bead_id: $bead_id,
      stream: $stream,
      gate: $gate,
      mode: $mode,
      api_family: $api_family,
      scenario_id: $scenario_id,
      outcome: $outcome,
      errno: $errno,
      latency_ns: $latency_ns,
      op_counts: $op_counts,
      failure_marker: $failure_marker,
      details: $details,
      artifact_refs: $artifact_refs
    }' >> "${LOG_FILE}"
}

run_case() {
  local mode="$1"
  local scenario_id="$2"
  local expected_exit=0
  local op_counts_json="$4"
  local -a command
  if [[ "$3" == "${FIXTURE_BIN}" ]]; then
    command=(env FRANKENLIBC_MODE="${mode}" FRANKENLIBC_TEST_LIBRARY="${LIB_PATH}" LD_PRELOAD="${LIB_PATH}" "$3")
  else
    local iterations
    iterations="$(jq -er '.create' <<<"${op_counts_json}")"
    command=("${DRIVER}" --fixture-test "${mode}" pthread_thread_lifecycle_test "$3" "${iterations}" "${RUST_BIN}")
  fi
  local cmd
  printf -v cmd '%q ' "${command[@]}"

  local case_dir="${OUT_DIR}/${mode}/${scenario_id}"
  local stdout_file="${case_dir}/stdout.txt"
  local stderr_file="${case_dir}/stderr.txt"
  mkdir -p "${case_dir}"

  TOTAL_CASES=$((TOTAL_CASES + 1))

  local start_details
  start_details="$(jq -nc \
    --arg command "${cmd}" \
    --arg cwd "${ROOT}" \
    --arg seed "${STRESS_SEED}" \
    --arg cargo_target_dir "${THREAD_STRESS_TARGET_DIR}" \
    --argjson expected_exit "${expected_exit}" \
    --argjson timeout_seconds "${TIMEOUT_SECONDS}" \
    '{command:$command,cwd:$cwd,seed:$seed,cargo_target_dir:$cargo_target_dir,expected_exit:$expected_exit,timeout_seconds:$timeout_seconds}')"
  emit_log "info" "test_start" "${mode}" "${scenario_id}" "running" 0 0 "${op_counts_json}" "none" "${start_details}" '[]'

  local start_ns
  start_ns="$(date +%s%N)"

  local rc=0
  CARGO_TARGET_DIR="${THREAD_STRESS_TARGET_DIR}" FRANKENLIBC_THREAD_STRESS_SEED="${STRESS_SEED}" \
    timeout "${TIMEOUT_SECONDS}" "${command[@]}" >"${stdout_file}" 2>"${stderr_file}" || rc=$?
  if [[ "$3" == "${FIXTURE_BIN}" && "${rc}" == 0 ]] &&
      ! grep -Fxq 'fixture_pthread: PASS (7 tests)' "${stdout_file}"; then
    echo "Missing pthread fixture success marker" >>"${stderr_file}"
    rc=1
  fi

  local end_ns
  end_ns="$(date +%s%N)"
  local elapsed_ns=$((end_ns - start_ns))

  local outcome="pass"
  local level="info"
  local failure_marker="none"
  if [[ ${rc} -ne ${expected_exit} ]]; then
    outcome="fail"
    level="error"
    failure_marker="exit_code_mismatch"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    if [[ "${mode}" == "strict" ]]; then
      STRICT_FAIL=$((STRICT_FAIL + 1))
    else
      HARDENED_FAIL=$((HARDENED_FAIL + 1))
    fi
  else
    PASS_COUNT=$((PASS_COUNT + 1))
    if [[ "${mode}" == "strict" ]]; then
      STRICT_PASS=$((STRICT_PASS + 1))
    else
      HARDENED_PASS=$((HARDENED_PASS + 1))
    fi
  fi

  local refs_json
  refs_json="$(jq -nc --arg a "${stdout_file#${ROOT}/}" --arg b "${stderr_file#${ROOT}/}" '[$a,$b]')"
  local result_details
  result_details="$(jq -nc \
    --arg command "${cmd}" \
    --arg seed "${STRESS_SEED}" \
    --arg cargo_target_dir "${THREAD_STRESS_TARGET_DIR}" \
    --argjson expected_exit "${expected_exit}" \
    --argjson actual_exit "${rc}" \
    --argjson fanout_iters "${FANOUT_ITERS}" \
    --argjson detach_join_iters "${DETACH_JOIN_ITERS}" \
    '{command:$command,seed:$seed,cargo_target_dir:$cargo_target_dir,expected_exit:$expected_exit,actual_exit:$actual_exit,fanout_iters:$fanout_iters,detach_join_iters:$detach_join_iters}')"
  emit_log "${level}" "test_result" "${mode}" "${scenario_id}" "${outcome}" "${rc}" "${elapsed_ns}" "${op_counts_json}" "${failure_marker}" "${result_details}" "${refs_json}"

  local row
  row="$(jq -nc \
    --arg mode "${mode}" \
    --arg scenario_id "${scenario_id}" \
    --arg result "${outcome}" \
    --arg failure_marker "${failure_marker}" \
    --argjson expected_exit "${expected_exit}" \
    --argjson actual_exit "${rc}" \
    --argjson errno "${rc}" \
    --argjson timing_ns "${elapsed_ns}" \
    --argjson op_counts "${op_counts_json}" \
    --arg stdout_path "${stdout_file#${ROOT}/}" \
    --arg stderr_path "${stderr_file#${ROOT}/}" \
    '{mode:$mode,scenario_id:$scenario_id,result:$result,failure_marker:$failure_marker,expected_exit:$expected_exit,actual_exit:$actual_exit,errno:$errno,timing_ns:$timing_ns,op_counts:$op_counts,artifact_refs:[$stdout_path,$stderr_path]}')"
  SCENARIO_ROWS="$(jq -nc --argjson arr "${SCENARIO_ROWS}" --argjson item "${row}" '$arr + [$item]')"
}

FIXTURE_BIN="$("${DRIVER}" --fixture-binary fixture_pthread "${BIN_DIR}")" || exit 2
RUST_SHA256=""
if RUST_BIN="$(CARGO_TARGET_DIR="${THREAD_STRESS_TARGET_DIR}" "${DRIVER}" --fixture-test-binary pthread_thread_lifecycle_test)"; then
  RUST_SHA256="$(sha256sum -- "${RUST_BIN}" | cut -d' ' -f1)"
else
  RUST_BIN="" # Record failed Rust cases while still exercising the independent C fixture.
fi

for mode in strict hardened; do
  run_case "${mode}" "fanout_fanin_single" pthread_equal_reflexive_and_distinct_threads_not_equal '{"create":1,"join":1,"detach":0}'
  run_case "${mode}" "parallel_batch" pthread_create_join_parallel_batch_stress '{"create":8,"join":8,"detach":0}'
  run_case "${mode}" "create_join_churn" pthread_create_join_roundtrip_stress "$(jq -nc --argjson n "${FANOUT_ITERS}" '{create:$n,join:$n,detach:0}')"
  run_case "${mode}" "mixed_detach_join" pthread_detach_join_esrch_stress "$(jq -nc --argjson n "${DETACH_JOIN_ITERS}" '{create:$n,join:$n,detach:$n}')"
  run_case "${mode}" "c_fixture_pthread_common_adversarial" "${FIXTURE_BIN}" '{"create":4,"join":4,"detach":0}'
done

printf '%s  %s\n' "${LIB_SHA256}" "${LIB_PATH}" | sha256sum --check --strict
if [[ -n "${RUST_BIN}" ]]; then
  printf '%s  %s\n' "${RUST_SHA256}" "${RUST_BIN}" | sha256sum --check --strict
fi
report_payload="$(jq -nc \
  --arg lib_path "${LIB_PATH}" --arg lib_sha256 "${LIB_SHA256}" \
  --arg rust_test_binary "${RUST_BIN}" --arg rust_test_sha256 "${RUST_SHA256}" \
  --arg schema_version "v1" \
  --arg bead "bd-1f35" \
  --arg run_id "${RUN_ID}" \
  --arg generated_at "$(now_iso_utc)" \
  --arg seed "${STRESS_SEED}" \
  --arg cargo_target_dir "${THREAD_STRESS_TARGET_DIR}" \
  --arg trace_log "${LOG_FILE#${ROOT}/}" \
  --arg artifact_index "${INDEX_FILE#${ROOT}/}" \
  --arg scenario_spec "${SCENARIO_SPEC#${ROOT}/}" \
  --argjson fanout_iters "${FANOUT_ITERS}" \
  --argjson detach_join_iters "${DETACH_JOIN_ITERS}" \
  --argjson total_cases "${TOTAL_CASES}" \
  --argjson pass_count "${PASS_COUNT}" \
  --argjson fail_count "${FAIL_COUNT}" \
  --argjson strict_pass "${STRICT_PASS}" \
  --argjson strict_fail "${STRICT_FAIL}" \
  --argjson hardened_pass "${HARDENED_PASS}" \
  --argjson hardened_fail "${HARDENED_FAIL}" \
  --argjson scenarios "${SCENARIO_ROWS}" \
  '{
    schema_version: $schema_version,
    lib_path: $lib_path,
    lib_sha256: $lib_sha256,
    rust_test_binary: $rust_test_binary,
    rust_test_sha256: $rust_test_sha256,
    bead: $bead,
    run_id: $run_id,
    generated_at: $generated_at,
    seed: $seed,
    cargo_target_dir: $cargo_target_dir,
    replay_controls: {
      fanout_iters: $fanout_iters,
      detach_join_iters: $detach_join_iters
    },
    summary: {
      total_cases: $total_cases,
      pass_count: $pass_count,
      fail_count: $fail_count
    },
    mode_profiles: {
      strict: { expected_pass: 5, observed_pass: $strict_pass, observed_fail: $strict_fail },
      hardened: { expected_pass: 5, observed_pass: $hardened_pass, observed_fail: $hardened_fail }
    },
    scenarios: $scenarios,
    artifacts: {
      trace_jsonl: $trace_log,
      artifact_index_json: $artifact_index,
      scenario_spec: $scenario_spec
    }
  }')"
printf '%s\n' "${report_payload}" > "${REPORT_FILE}"

summary_details="$(jq -nc --argjson pass "${PASS_COUNT}" --argjson fail "${FAIL_COUNT}" '{pass:$pass,fail:$fail}')"
emit_log "info" "run_summary" "strict+hardened" "bd1f35_thread_stress_run" "$( [[ ${FAIL_COUNT} -eq 0 ]] && echo pass || echo fail )" "${FAIL_COUNT}" 0 '{"create":0,"join":0,"detach":0}' "$( [[ ${FAIL_COUNT} -eq 0 ]] && echo "none" || echo "case_failure" )" "${summary_details}" "$(jq -nc --arg a "${INDEX_FILE#${ROOT}/}" --arg b "${LOG_FILE#${ROOT}/}" --arg c "${REPORT_FILE#${ROOT}/}" '[$a,$b,$c]')"

artifacts='[]'
artifact_paths_json="$(
  jq -nc \
    --arg log "${LOG_FILE#${ROOT}/}" \
    --arg report "${REPORT_FILE#${ROOT}/}" \
    --arg spec "${SCENARIO_SPEC#${ROOT}/}" \
    --arg bin "${FIXTURE_BIN#${ROOT}/}" \
    --argjson scenarios "${SCENARIO_ROWS}" \
    '([$log, $report, $spec, $bin] + ($scenarios | map(.artifact_refs[]) )) | unique'
)"
while IFS= read -r rel; do
  [[ -z "${rel}" ]] && continue
  file="${rel}"
  if [[ "${file}" != /* ]]; then file="${ROOT}/${rel}"; fi

  kind="report"
  if [[ "${rel}" == *"trace.jsonl" ]]; then
    kind="log"
  fi

  sha="$(sha256sum "${file}" | awk '{print $1}')"
  size="$(wc -c < "${file}")"
  item="$(jq -nc \
    --arg path "${rel}" \
    --arg kind "${kind}" \
    --arg sha256 "${sha}" \
    --arg description "bd-1f35 pthread stress artifact" \
    --argjson size_bytes "${size}" \
    '{path:$path,kind:$kind,sha256:$sha256,size_bytes:$size_bytes,description:$description}')"
  artifacts="$(jq -nc --argjson arr "${artifacts}" --argjson item "${item}" '$arr + [$item]')"
done < <(jq -r '.[]' <<<"${artifact_paths_json}")

jq -n \
  --argjson index_version 1 \
  --arg run_id "${RUN_ID}" \
  --arg bead_id "bd-1f35" \
  --arg generated_utc "$(now_iso_utc)" \
  --argjson artifacts "${artifacts}" \
  '{
    index_version: $index_version,
    run_id: $run_id,
    bead_id: $bead_id,
    generated_utc: $generated_utc,
    artifacts: $artifacts
  }' > "${INDEX_FILE}"

cat <<MSG
bd-1f35 pthread stress run complete
run_id: ${RUN_ID}
seed: ${STRESS_SEED}
log: ${LOG_FILE}
index: ${INDEX_FILE}
report: ${REPORT_FILE}
passes: ${PASS_COUNT}
fails: ${FAIL_COUNT}
MSG

if [[ ${FAIL_COUNT} -ne 0 ]]; then
  exit 1
fi
