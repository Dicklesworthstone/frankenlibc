#!/usr/bin/env bash
# check_runtime_math_liveness_e2e.sh — E2E test for runtime-math liveness gates (bd-06bxm.6)
#
# Verifies that:
# 1. OBSERVE_FEEDBACK is enabled in shipped artifact
# 2. Consultations increase during the workload
# 3. The ABI and pointer pipeline counts explain the measured increase
#
# Exit 0 = PASS, nonzero = FAIL
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DRIVER="$SCRIPT_DIR/rch_build_preflight.sh"
LIB_PATH="$("$DRIVER" --smoke-library --fixtures)" || exit 2

OUT_DIR="${REPO_ROOT}/target/runtime_math_liveness_e2e"
mkdir -p "${OUT_DIR}" || exit 2
OUT_DIR="$(mktemp -d "$OUT_DIR/run.XXXXXXXX")" || exit 2

echo "=== Runtime-Math Liveness Gates E2E Test (bd-06bxm.6) ==="
echo "Library: ${LIB_PATH}"
echo ""

# Create C fixture that exercises runtime-math and captures kernel state
FIXTURE_SRC="${OUT_DIR}/fixture_liveness.c"

cat > "${FIXTURE_SRC}" <<'ENDC' || exit 2
#define _GNU_SOURCE
/* fixture_liveness.c — verify runtime-math kernels are live */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <dirent.h>

extern int __frankenlibc_is_runtime_ready(void) __attribute__((weak));
extern int __frankenlibc_is_feedback_enabled(void) __attribute__((weak));
extern uint64_t __frankenlibc_decision_count(void) __attribute__((weak));
/* RuntimeRouteCountsSnapshot in runtime_policy.rs. These queries neither
 * initialize the pointer pipeline nor force recording in strict mode. */
struct route_counts {
    uint64_t abi, pipeline, bounds, tls_hits, canary_failures, fingerprint_failures;
    uint64_t pcc, cached, bypasses;
    uint32_t cadence_mask, escalated_mask;
};
extern int __frankenlibc_runtime_route_counts(struct route_counts *) __attribute__((weak));

int main(int argc, char** argv) {
    if (!__frankenlibc_is_runtime_ready || !__frankenlibc_is_feedback_enabled ||
        !__frankenlibc_decision_count || !__frankenlibc_runtime_route_counts) {
        fprintf(stderr, "FAIL: FFI symbols not resolved\n");
        return 2;
    }

    int ready = __frankenlibc_is_runtime_ready();
    if (!ready) {
        fprintf(stderr, "FAIL: runtime not ready\n");
        return 1;
    }

    int feedback = __frankenlibc_is_feedback_enabled();
    if (!feedback) {
        fprintf(stderr, "FAIL: OBSERVE_FEEDBACK is disabled in shipped artifact\n");
        return 1;
    }

    struct route_counts before = {0}, after = {0};
    uint64_t decisions_before = __frankenlibc_decision_count();
    if (__frankenlibc_runtime_route_counts(&before) != 1) return 2;

    /* Exercise diverse syscall families to trigger kernel observations */

    /* File I/O */
    int fd = open("/etc/hosts", O_RDONLY);
    if (fd >= 0) {
        char buf[256];
        read(fd, buf, sizeof(buf));
        close(fd);
    }

    /* Directory operations */
    DIR* d = opendir("/tmp");
    if (d) {
        struct dirent* ent;
        while ((ent = readdir(d)) != NULL) {
            /* enumerate */
        }
        closedir(d);
    }

    /* Stat operations */
    struct stat st;
    stat("/etc/passwd", &st);
    stat("/etc/hosts", &st);
    stat("/etc/resolv.conf", &st);

    /* Memory operations */
    void* p1 = malloc(64);
    void* p2 = calloc(16, 8);
    void* p3 = malloc(128);
    p3 = realloc(p3, 256);
    free(p1);
    free(p2);
    free(p3);

    /* String operations */
    char str[128] = "hello world";
    size_t len = strlen(str);
    char str2[128];
    memcpy(str2, str, len + 1);
    int cmp = memcmp(str, str2, len);
    (void)cmp;

    /* Write operations */
    fd = open("/tmp", O_TMPFILE | O_RDWR, 0600);
    if (fd >= 0) {
        write(fd, "test\n", 5);
        close(fd);
    }

    if (__frankenlibc_runtime_route_counts(&after) != 1) return 2;
    uint64_t decisions_after = __frankenlibc_decision_count();
    uint64_t decisions_delta = decisions_after - decisions_before;

    printf("ready=%d feedback_enabled=%d decisions_before=%lu decisions_after=%lu delta=%lu\n",
           ready, feedback, decisions_before, decisions_after, decisions_delta);

    /* Gate 1: Feedback must be enabled */
    if (!feedback) {
        fprintf(stderr, "GATE_FAIL: OBSERVE_FEEDBACK disabled\n");
        return 1;
    }

    /* Gate 2: Decisions must have incremented (kernel outputs reached) */
    if (decisions_after <= decisions_before) {
        fprintf(stderr, "GATE_FAIL: no decisions recorded after workload\n");
        return 1;
    }

    /* Gate 3: do not count independent bounds checks or fast PCC exits. */
    printf("abi=%lu pipeline=%lu\n", after.abi - before.abi, after.pipeline - before.pipeline);
    if (after.abi < before.abi || after.pipeline < before.pipeline ||
        after.abi - before.abi > decisions_delta ||
        after.pipeline - before.pipeline != decisions_delta - (after.abi - before.abi)) {
        fprintf(stderr, "GATE_FAIL: consultation delta disagrees with route counters\n");
        return 1;
    }

    printf("PASS: runtime-math kernels are live (feedback=%d, decisions=%lu)\n",
           feedback, decisions_delta);
    return 0;
}
ENDC

FIXTURE_BIN="$("$DRIVER" --fixture-binary fixture_liveness "$OUT_DIR")" || exit 2
echo "Compiled: ${FIXTURE_BIN}"
echo ""

# Test 1: Hardened mode liveness
echo "--- Test 1: Hardened mode liveness gates ---"
output=$(timeout 15 env FRANKENLIBC_MODE=hardened LD_PRELOAD="$LIB_PATH" "$FIXTURE_BIN" 2>&1)
rc=$?
echo "${output}"
if [[ ${rc} -ne 0 ]]; then
  echo "FAIL: liveness gates failed in hardened mode (exit ${rc})"
  exit 1
fi
# Extract decision count
decisions=$(echo "${output}" | grep -oP 'delta=\K[0-9]+' || echo "0")
if [[ "${decisions}" -eq 0 ]]; then
  echo "FAIL: no decisions in hardened mode"
  exit 1
fi
echo "PASS: hardened mode liveness verified (${decisions} decisions)"
echo ""

# Test 2: Strict mode liveness
echo "--- Test 2: Strict mode liveness gates ---"
output=$(timeout 15 env FRANKENLIBC_MODE=strict LD_PRELOAD="$LIB_PATH" "$FIXTURE_BIN" 2>&1)
rc=$?
echo "${output}"
if [[ ${rc} -ne 0 ]]; then
  echo "FAIL: liveness gates failed in strict mode (exit ${rc})"
  exit 1
fi
# Extract decision count
decisions=$(echo "${output}" | grep -oP 'delta=\K[0-9]+' || echo "0")
if [[ "${decisions}" -eq 0 ]]; then
  echo "FAIL: no decisions in strict mode"
  exit 1
fi
echo "PASS: strict mode liveness verified (${decisions} decisions)"
echo ""

# Test 3: Verify OBSERVE_FEEDBACK with no mode or math override
echo "--- Test 3: OBSERVE_FEEDBACK enabled by default gate ---"
# Run with default mode and verify feedback is enabled
if output=$(timeout 10 env -u FRANKENLIBC_MODE -u FRANKENLIBC_RUNTIME_MATH LD_PRELOAD="$LIB_PATH" "$FIXTURE_BIN" 2>&1) &&
    grep -q "feedback_enabled=1" <<<"$output"; then
  echo "PASS: OBSERVE_FEEDBACK enabled by default"
else
  echo "FAIL: default feedback check failed: $output"
  exit 1
fi
echo ""

# Write summary JSON
SUMMARY_FILE="${REPO_ROOT}/tests/conformance/runtime_math_liveness_e2e.v1.json"
cat > "${SUMMARY_FILE}" <<EOF || exit 1
{
  "schema_version": "runtime_math_liveness_e2e.v1",
  "bead_id": "bd-06bxm.6",
  "generated_at_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "lib_path": "${LIB_PATH}",
  "fixture_bin": "${FIXTURE_BIN}",
  "gates": {
    "observe_feedback_enabled": "pass",
    "decisions_increment_on_workload": "pass",
    "hardened_mode_live": "pass",
    "strict_mode_live": "pass"
  },
  "liveness_contract": {
    "claim": "Runtime-math kernels are live: OBSERVE_FEEDBACK enabled, decisions increment on workload",
    "evidence_artifacts": [
      "tests/conformance/observe_feedback_e2e.v1.json",
      "tests/conformance/strict_observation_e2e.v1.json"
    ]
  },
  "overall_status": "pass"
}
EOF

echo "Summary: ${SUMMARY_FILE}"
echo ""
echo "PASS: Runtime-math liveness gates verified"
exit 0
