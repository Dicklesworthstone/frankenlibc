#!/usr/bin/env bash
# check_strict_observation_e2e.sh — E2E test for strict-mode observation policy (bd-06bxm.3)
#
# Verifies that strict mode:
# 1. Emits evidence records (decision count increases)
# 2. Performs no behavior rewrite (returns passthrough/Allow)
#
# Exit 0 = PASS, nonzero = FAIL
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
LIB_PATH="$("${SCRIPT_DIR}/rch_build_preflight.sh" --smoke-library --fixtures)" || exit 2

OUT_DIR="${REPO_ROOT}/target/strict_observation_e2e"
mkdir -p "${OUT_DIR}" || exit 2
OUT_DIR="$(mktemp -d "$OUT_DIR/run.XXXXXXXX")" || exit 2

echo "=== Strict-Mode Observation Policy E2E Test (bd-06bxm.3) ==="
echo "Library: ${LIB_PATH}"
echo ""

# Test 1: Verify strict mode emits evidence (decision count > 0)
echo "--- Test 1: Strict mode emits evidence records ---"
# Stage from today's source even when running independently. In the full
# suite the same receipt is rechecked against this source before execution.
output=$(FRANKENLIBC_TEST_LIBRARY="$LIB_PATH" "$SCRIPT_DIR/check_observe_feedback_e2e.sh" --strict-probe 2>&1)
rc=$?
echo "${output}"
if [[ ${rc} -ne 0 ]]; then
  echo "FAIL: fixture exited ${rc}"
  exit 1
fi
# A nonzero startup count with no observations during the workload is a failure.
delta=$(grep -oP ' delta=\K[0-9]+$' <<<"$output")
if [[ ! "$delta" =~ ^[1-9][0-9]*$ ]]; then
  echo "FAIL: strict mode did not emit evidence (delta=${delta:-0})"
  exit 1
fi
echo "PASS: strict mode emitted $delta new decisions"
echo ""

# Test 2: Verify strict mode is ABI-faithful (read/write/exec work normally)
echo "--- Test 2: Strict mode is ABI-faithful (no rewrites) ---"
# Create a simple test file
test_file="${OUT_DIR}/test_abi_faithful.txt"
echo "test content" > "${test_file}" || exit 1

# Test read
read_output=$(timeout 10 env FRANKENLIBC_MODE=strict LD_PRELOAD="$LIB_PATH" cat "$test_file" 2>&1) || exit 1
if [[ "${read_output}" != "test content" ]]; then
  echo "FAIL: read content mismatch: got '${read_output}'"
  exit 1
fi
echo "PASS: read is ABI-faithful"

# Test write
# The child shell opens the file under the interposer and expands its own $1.
# shellcheck disable=SC2016
timeout 10 env FRANKENLIBC_MODE=strict LD_PRELOAD="$LIB_PATH" sh -c 'echo "written content" > "$1"' sh "$test_file" || exit 1
written_content=$(cat "$test_file") || exit 1
if [[ "${written_content}" != "written content" ]]; then
  echo "FAIL: write content mismatch: got '${written_content}'"
  exit 1
fi
echo "PASS: write is ABI-faithful"

# Test exec with complex command
ls_output=$(timeout 10 env FRANKENLIBC_MODE=strict LD_PRELOAD="$LIB_PATH" ls -la /etc/hosts 2>&1) || exit 1
if ! echo "${ls_output}" | grep -q "hosts"; then
  echo "FAIL: exec output unexpected: ${ls_output}"
  exit 1
fi
echo "PASS: exec is ABI-faithful"
echo ""

# Test 3: Verify python3 works correctly in strict mode
echo "--- Test 3: Python3 runs correctly in strict mode ---"
python_output=$(timeout 10 env FRANKENLIBC_MODE=strict LD_PRELOAD="$LIB_PATH" python3 -c "print(2+2)" 2>&1) || exit 1
if [[ "${python_output}" != "4" ]]; then
  echo "FAIL: python3 output unexpected: '${python_output}'"
  exit 1
fi
echo "PASS: python3 works in strict mode"
echo ""

# Write summary JSON
SUMMARY_FILE="${REPO_ROOT}/tests/conformance/strict_observation_e2e.v1.json"
cat > "${SUMMARY_FILE}" <<EOF || exit 1
{
  "schema_version": "strict_observation_e2e.v1",
  "bead_id": "bd-06bxm.3",
  "generated_at_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "lib_path": "${LIB_PATH}",
  "tests": {
    "evidence_emitted": "pass",
    "read_abi_faithful": "pass",
    "write_abi_faithful": "pass",
    "exec_abi_faithful": "pass",
    "python3_works": "pass"
  },
  "overall_status": "pass"
}
EOF

echo "Summary: ${SUMMARY_FILE}"
echo ""
echo "PASS: Strict mode observation policy verified"
exit 0
