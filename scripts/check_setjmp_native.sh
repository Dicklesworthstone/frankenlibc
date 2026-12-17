#!/usr/bin/env bash
# check_setjmp_native.sh — native setjmp/sigsetjmp smoke for bd-zh1y.2.1
set -euo pipefail

if [[ $# -gt 1 || ( $# == 1 && "$1" != --jsonl ) ]]; then
  echo "usage: $0 [--jsonl]" >&2
  exit 2
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
DRIVER="${ROOT}/scripts/rch_build_preflight.sh"
selection=--fixtures
if [[ -n "${FLC_FIXTURE_REUSE_DIR:-}" ]]; then selection=--reuse-fixtures; fi
LIB="$("$DRIVER" --smoke-library "$selection")"
checksum="$(sha256sum -- "$LIB")"
OUT_DIR="${ROOT}/target/conformance"
mkdir -p "${OUT_DIR}"
BIN_DIR="$(mktemp -d "${OUT_DIR}/setjmp-native-XXXXXXXX")"
# Test processes consume fresh stdout and never race the public reports.
if [[ "${1:-}" == --jsonl ]]; then OUT_DIR="$BIN_DIR"; fi
REPORT="${OUT_DIR}/setjmp_native.report.json"
LOG="${OUT_DIR}/setjmp_native.log.jsonl"
TEST_LOG="${OUT_DIR}/setjmp_native.test_output.log"
RUN_ID="setjmp-native-$(date -u +%Y%m%dT%H%M%SZ)-$$"

printf '[setjmp-native] %s\n' "$checksum" >"${TEST_LOG}"
edges="$("$DRIVER" --fixture-binary fixture_setjmp_edges "$BIN_DIR")"
nested="$("$DRIVER" --fixture-binary fixture_setjmp_nested "$BIN_DIR")"
sha256sum -- "$edges" "$nested" > "$BIN_DIR/binaries.sha256"

# Both programs can pass on host libc. Prove each detects a dropped preload
# before crediting either mode, even when reusing an existing executable.
for bin in "$edges" "$nested"; do
  rc=0
  output="$(timeout 10 env -u LD_AUDIT -u LD_PRELOAD -u FRANKENLIBC_MODE \
    FRANKENLIBC_TEST_LIBRARY="$LIB" "$bin" 2>&1)" || rc=$?
  if [[ "$rc" != 2 || "$output" != "FAIL: _setjmp resolved to "*"expected $LIB" ]]; then
    echo "FAIL: ${bin} did not reject host setjmp (exit $rc): $output" >&2
    exit 1
  fi
done

now_iso_ms() {
  date -u +"%Y-%m-%dT%H:%M:%S.%3NZ"
}

emit_log_row() {
  local scenario_id="$1"
  local mode="$2"
  local outcome="$3"
  local latency_ns="$4"
  local artifact_refs="$5"
  local output="$6"
  cat >>"${LOG}" <<JSON
{"timestamp":"$(now_iso_ms)","trace_id":"bd-zh1y.2.1::${RUN_ID}::${scenario_id}::${mode}","level":"info","event":"native_setjmp_fixture","bead_id":"bd-zh1y.2.1","stream":"e2e","gate":"check_setjmp_native","scenario_id":"${scenario_id}","source":"tests/integration/${scenario_id}.c","mode":"${mode}","api_family":"setjmp","symbol":"setjmp_family","decision_path":"ld_preload>native_$(uname -m)_asm","healing_action":"none","errno":"0","latency_ns":${latency_ns},"outcome":"${outcome}","exit_code":0,"stdout":"${output}","library_sha256":"${checksum%% *}","artifact_refs":${artifact_refs}}
JSON
}

run_case() {
  local name="$1"
  local bin="$2"
  local expected="$3"
  local mode="$4"
  local artifact_refs="$5"
  local start_ns end_ns latency_ns output
  # Retain the host comparison performed by the conformance suites.
  local host
  host="$(timeout 10 env -u LD_AUDIT -u LD_PRELOAD -u FRANKENLIBC_TEST_LIBRARY \
      -u FRANKENLIBC_EXPECT_LIBRARY FRANKENLIBC_MODE="$mode" "$bin")"
  if [[ "$host" != "$expected" ]]; then
    echo "FAIL: host $name ($mode): $host" >&2
    exit 1
  fi
  start_ns="$(date +%s%N)"
  # A CI pin is named by its digest. Explicit identity enables the extra
  # mask and ARM layout cases even when the path lacks "frankenlibc_abi".
  if ! output="$(timeout 10 env -u LD_AUDIT LD_PRELOAD="$LIB" FRANKENLIBC_MODE="$mode" \
      FRANKENLIBC_TEST_LIBRARY="$LIB" FRANKENLIBC_EXPECT_LIBRARY="$LIB" "$bin")"; then
    echo "FAIL: $name ($mode): $output" >&2
    exit 1
  fi
  end_ns="$(date +%s%N)"
  latency_ns="$((end_ns - start_ns))"
  printf '%s\n' "${output}" >>"${TEST_LOG}"
  if [[ "${output}" != "${expected}" ]]; then
    echo "FAIL: ${name} (${mode}) missing expected output token '${expected}'" >&2
    echo "${output}" >&2
    exit 1
  fi
  # Only the exact, fixed ASCII success lines above can enter the JSON log.
  emit_log_row "${name}" "${mode}" "pass" "${latency_ns}" "${artifact_refs}" "$output"
}

: >"${LOG}"

EDGE_REFS='["scripts/check_setjmp_native.sh","tests/integration/fixture_setjmp_edges.c","target/conformance/setjmp_native.report.json","target/conformance/setjmp_native.log.jsonl","target/conformance/setjmp_native.test_output.log"]'
NESTED_REFS='["scripts/check_setjmp_native.sh","tests/integration/fixture_setjmp_nested.c","target/conformance/setjmp_native.report.json","target/conformance/setjmp_native.log.jsonl","target/conformance/setjmp_native.test_output.log"]'
if [[ "${1:-}" == --jsonl ]]; then
  EDGE_REFS='["scripts/check_setjmp_native.sh","tests/integration/fixture_setjmp_edges.c"]'
  NESTED_REFS='["scripts/check_setjmp_native.sh","tests/integration/fixture_setjmp_nested.c"]'
fi

for mode in strict hardened; do
  run_case fixture_setjmp_edges "$edges" "fixture_setjmp_edges: PASS (longjmp0->1 sigsetjmp->siglongjmp)" "$mode" "$EDGE_REFS"
  run_case fixture_setjmp_nested "$nested" "fixture_setjmp_nested: PASS (inner=7 outer=42)" "$mode" "$NESTED_REFS"
done
sha256sum --check --strict --quiet <<< "$checksum"
sha256sum --check --strict --quiet "$BIN_DIR/binaries.sha256"
if [[ "${1:-}" == --jsonl ]]; then
  cat "$LOG"
  exit 0
fi

cat >"${REPORT}" <<JSON
{
  "schema_version": "v1",
  "bead": "bd-zh1y.2.1",
  "run_id": "${RUN_ID}",
  "library": "${LIB}",
  "library_sha256": "${checksum%% *}",
  "checks": {
    "omitted_preload_rejected": "pass",
    "fixture_setjmp_edges_strict": "pass",
    "fixture_setjmp_edges_hardened": "pass",
    "fixture_setjmp_nested_strict": "pass",
    "fixture_setjmp_nested_hardened": "pass"
  },
  "artifacts": [
    "scripts/check_setjmp_native.sh",
    "tests/integration/fixture_setjmp_edges.c",
    "tests/integration/fixture_setjmp_nested.c",
    "target/conformance/setjmp_native.report.json",
    "target/conformance/setjmp_native.log.jsonl",
    "target/conformance/setjmp_native.test_output.log"
  ]
}
JSON

echo "check_setjmp_native: PASS"
