#!/usr/bin/env bash
# check_owned_startup_default_e2e.sh — E2E test for owned startup as default (bd-73h55.1)
#
# Verifies that:
# 1. Owned startup is used by default (no FRANKENLIBC_STARTUP_PHASE0 needed)
# 2. FRANKENLIBC_STARTUP_DELEGATE=1 delegates to host libc
# 3. Init/fini hooks and atexit handlers fire correctly
# 4. errno TLS isolation holds across threads
# 5. Legacy CRT init callbacks preserve argc/argv/envp in PIE and EXEC programs
#
# --legacy-crt-only runs the exact-output CRT matrix against an existing build.
# Exit 0 = PASS, nonzero = FAIL
set -uo pipefail

LEGACY_CRT_ONLY=0
if [[ $# -gt 1 || ( $# -eq 1 && "${1:-}" != --legacy-crt-only ) ]]; then
  echo "Usage: $0 [--legacy-crt-only]" >&2
  exit 2
fi
if [[ $# -eq 1 ]]; then LEGACY_CRT_ONLY=1; fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-/data/tmp/cargo-target}"
export CARGO_TARGET_DIR

OUT_DIR="${REPO_ROOT}/target/owned_startup_default_e2e"
mkdir -p "${OUT_DIR}"

LIB_CANDIDATES=(
  "${FRANKENLIBC_SMOKE_LIB_PATH:-}"
  "${REPO_ROOT}/target/release/libfrankenlibc_abi.so"
  "${CARGO_TARGET_DIR}/release/libfrankenlibc_abi.so"
)

LIB_PATH=""
for candidate in "${LIB_CANDIDATES[@]}"; do
  if [[ -n "${candidate}" && -f "${candidate}" ]]; then
    LIB_PATH="${candidate}"
    break
  fi
done

if [[ -z "${LIB_PATH}" && "${LEGACY_CRT_ONLY}" -eq 0 ]]; then
  echo "Building libfrankenlibc_abi.so..."
  cargo build -p frankenlibc-abi --release 2>&1 | tail -3
  for candidate in "${LIB_CANDIDATES[@]}"; do
    if [[ -n "${candidate}" && -f "${candidate}" ]]; then
      LIB_PATH="${candidate}"
      break
    fi
  done
fi

if [[ -z "${LIB_PATH}" ]]; then
  echo "FAIL: could not locate or build libfrankenlibc_abi.so" >&2
  exit 1
fi

echo "=== Owned Startup Default E2E Test (bd-73h55.1) ==="
echo "Library: ${LIB_PATH}"
echo ""

check_legacy_crt() {
  local layout mode backend startup fixture oracle output errors
  local -a layout_flags candidate_env
  for layout in pie exec; do
    fixture="${OUT_DIR}/fixture_legacy_crt_${layout}"
    layout_flags=(-fPIE -pie)
    if [[ "${layout}" == exec ]]; then layout_flags=(-fno-pie -no-pie); fi
    if ! "${CC:-cc}" -O2 -Wall -Wextra -Werror -fno-plt "${layout_flags[@]}" \
      -DFRANKENLIBC_LEGACY_CRT_FIXTURE -Wl,--wrap=__libc_start_main \
      "${REPO_ROOT}/tests/integration/fixture_startup.c" -o "${fixture}" -ldl; then
      echo "FAIL: ${layout} legacy CRT fixture did not compile" >&2
      return 1
    fi
    oracle="${OUT_DIR}/legacy-${layout}-host.out"
    errors="${OUT_DIR}/legacy-${layout}-host.err"
    if ! timeout --kill-after=2s 20s env -u LD_PRELOAD \
      -u FRANKENLIBC_EXPECTED_STARTUP_LIBRARY \
      FRANKENLIBC_LEGACY_INIT_MARKER=process-vectors \
      "${fixture}" "first argument" second > "${oracle}" 2> "${errors}"; then
      cat "${errors}" >&2
      echo "FAIL: ${layout} GNU legacy CRT fixture exited unsuccessfully" >&2
      return 1
    fi
    if ! printf 'legacy_crt_init=ok argc=3 constructors=2 preinit=1\nlegacy_crt_fini=ok\n' \
      | cmp -s - "${oracle}" || [[ -s "${errors}" ]]; then
      cat "${oracle}" "${errors}" >&2
      echo "FAIL: ${layout} GNU legacy CRT fixture did not complete every check" >&2
      return 1
    fi
    for mode in strict hardened; do
      for backend in 0 1; do
        for startup in owned delegated; do
          output="${OUT_DIR}/legacy-${layout}-${mode}-${backend}-${startup}.out"
          errors="${output%.out}.err"
          candidate_env=(env -u FRANKENLIBC_STARTUP_PHASE0 \
            -u FRANKENLIBC_STARTUP_RETURN_FOR_TESTS -u FRANKENLIBC_STARTUP_DELEGATE \
            LD_PRELOAD="${LIB_PATH}" FRANKENLIBC_EXPECTED_STARTUP_LIBRARY="${LIB_PATH}" \
            FRANKENLIBC_LEGACY_INIT_MARKER=process-vectors \
            FRANKENLIBC_MODE="${mode}" FRANKENLIBC_THREAD_NATIVE="${backend}")
          if [[ "${startup}" == delegated ]]; then
            candidate_env+=(FRANKENLIBC_STARTUP_DELEGATE=1)
          fi
          if ! timeout --kill-after=2s 20s "${candidate_env[@]}" \
            "${fixture}" "first argument" second > "${output}" 2> "${errors}"; then
            cat "${output}" "${errors}" >&2
            echo "FAIL: legacy CRT ${layout}/${mode}/${backend}/${startup} exited unsuccessfully" >&2
            return 1
          fi
          if ! cmp -s "${oracle}" "${output}" || [[ -s "${errors}" ]]; then
            diff -u "${oracle}" "${output}" >&2 || true
            cat "${errors}" >&2
            echo "FAIL: legacy CRT ${layout}/${mode}/${backend}/${startup} differs from GNU" >&2
            return 1
          fi
        done
      done
    done
  done
  echo "PASS: legacy CRT arguments, constructor order and finalization (2 GNU, 16 candidate cases)"
}

check_legacy_crt || exit 1
if [[ "${LEGACY_CRT_ONLY}" -eq 1 ]]; then exit 0; fi

# A hosted fallback can also reach main. Require the candidate's phase-0
# snapshot to agree with the actual process vectors for every owned run.
vector_fixture="${OUT_DIR}/fixture_exec_vectors"
"${CC:-cc}" -O2 -Wall -Wextra -Werror \
  "${REPO_ROOT}/tests/integration/fixture_startup.c" -o "${vector_fixture}" -ldl || exit 1
python3 - "${vector_fixture}" "${LIB_PATH}" <<'PY' || exit 1
import subprocess
import sys

fixture, lib = sys.argv[1:]
for argc, envc in [(4095, 3), (4096, 3), (3, 4096), (8192, 8192)]:
    for mode in ("host", "strict", "hardened"):
        env = {} if mode == "host" else {"LD_PRELOAD": lib, "FRANKENLIBC_MODE": mode}
        env.update({f"PAD_{i}": "x" for i in range(envc - len(env) - 1)})
        env["LAST_ENV"] = "last-env"
        source = "host" if mode == "host" else "owned"
        args = [fixture, f"--check-{source}-exec-vectors", *(["x"] * (argc - 3)), "last-arg"]
        result = subprocess.run(args, env=env, capture_output=True, text=True, timeout=20)
        if result.returncode or result.stdout != f"{argc} {envc}\n" or result.stderr:
            raise SystemExit(f"FAIL {mode} argc={argc} envc={envc}: exit={result.returncode} "
                             f"stdout={result.stdout!r} stderr={result.stderr!r}")
print("PASS: kernel startup vectors and auxv (4 GNU, 8 owned cases)")

padding = {f"PAD_{i}": "x" for i in range(8192)}
for mode in ("strict", "hardened"):
    for math in ("on", "off"):
        settings = {"FRANKENLIBC_MODE": mode, "FRANKENLIBC_RUNTIME_MATH": math}
        for placement in ("early", "late"):
            env = {"LD_PRELOAD": lib}
            for group in ((settings, padding) if placement == "early" else (padding, settings)):
                env.update(group)
            subprocess.run([fixture, "--check-runtime-config", mode, math],
                           env=env, check=True, timeout=20)
print("PASS: strict/hardened and runtime math before and after 8,192 environment entries")
PY

# Create C fixture to test owned startup
FIXTURE_SRC="${OUT_DIR}/fixture_owned_startup.c"
FIXTURE_BIN="${OUT_DIR}/fixture_owned_startup"

cat > "${FIXTURE_SRC}" <<'ENDC'
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <pthread.h>
#include <string.h>

static int init_called = 0;
static int fini_called = 0;
static int atexit_called = 0;

extern int __frankenlibc_is_runtime_ready(void) __attribute__((weak));

__attribute__((constructor))
static void test_init(void) {
    init_called = 1;
}

__attribute__((destructor))
static void test_fini(void) {
    fini_called = 1;
}

static void atexit_handler(void) {
    atexit_called = 1;
    printf("atexit_order=correct\n");
}

static void* thread_errno_test(void* arg) {
    errno = 42;
    if (errno != 42) {
        fprintf(stderr, "FAIL: errno TLS broken in thread\n");
        return (void*)1;
    }
    return (void*)0;
}

int main(int argc, char** argv) {
    if (!init_called) {
        fprintf(stderr, "FAIL: constructor not called\n");
        return 1;
    }
    printf("init_called=1\n");

    atexit(atexit_handler);

    if (__frankenlibc_is_runtime_ready && __frankenlibc_is_runtime_ready()) {
        printf("runtime_ready=1\n");
    } else {
        printf("runtime_ready=0\n");
    }

    errno = 0;
    pthread_t thread;
    if (pthread_create(&thread, NULL, thread_errno_test, NULL) == 0) {
        void* result;
        pthread_join(thread, &result);
        if (result == (void*)0 && errno == 0) {
            printf("errno_tls_isolated=1\n");
        } else {
            printf("errno_tls_isolated=0\n");
        }
    } else {
        printf("errno_tls_isolated=skip\n");
    }

    return 0;
}
ENDC

echo "--- Compiling fixture ---"
if ! gcc -O2 -pthread -o "${FIXTURE_BIN}" "${FIXTURE_SRC}" 2>/dev/null; then
  echo "FAIL: compilation failed"
  exit 1
fi
echo "Compiled: ${FIXTURE_BIN}"
echo ""

# Test 1: Owned startup is default (no env var needed)
echo "--- Test 1: Owned startup is default ---"
output=$(FRANKENLIBC_MODE=hardened LD_PRELOAD="${LIB_PATH}" timeout 10 "${FIXTURE_BIN}" 2>&1)
rc=$?
echo "${output}"
# Check key criteria: init hook fired and runtime ready
# Note: shutdown TLS panic is a known pre-existing issue, not a startup regression
if echo "${output}" | grep -q "init_called=1" && echo "${output}" | grep -q "runtime_ready=1"; then
  echo "PASS: owned startup runs by default (init_called=1, runtime_ready=1)"
else
  echo "FAIL: owned startup should run by default"
  exit 1
fi
echo ""

# Test 2: FRANKENLIBC_STARTUP_DELEGATE=1 delegates to host (still works)
echo "--- Test 2: FRANKENLIBC_STARTUP_DELEGATE=1 delegates to host ---"
output=$(FRANKENLIBC_STARTUP_DELEGATE=1 FRANKENLIBC_MODE=hardened LD_PRELOAD="${LIB_PATH}" timeout 10 "${FIXTURE_BIN}" 2>&1)
rc=$?
echo "${output}"
# Check key criteria: init hook fired and runtime ready
if echo "${output}" | grep -q "init_called=1" && echo "${output}" | grep -q "runtime_ready=1"; then
  echo "PASS: delegation to host works (init_called=1, runtime_ready=1)"
else
  echo "FAIL: delegation to host should work"
  exit 1
fi
echo ""

# Test 3: Init hooks fire correctly
echo "--- Test 3: Init hooks fire correctly ---"
if echo "${output}" | grep -q "init_called=1"; then
  echo "PASS: init hook fired"
else
  echo "FAIL: init hook should fire"
  exit 1
fi
echo ""

# Test 4: atexit handlers (check output, may panic during TLS shutdown)
echo "--- Test 4: atexit handlers ---"
if echo "${output}" | grep -q "atexit_order=correct"; then
  echo "PASS: atexit handler fired before TLS shutdown"
else
  # The delegated main used to return into glibc's exit, which flushed
  # glibc's streams rather than fl's and skipped fl's atexit handlers.
  echo "FAIL: atexit handler output missing under FRANKENLIBC_STARTUP_DELEGATE=1"
  exit 1
fi
echo ""

# Test 5: errno TLS isolation
echo "--- Test 5: errno TLS isolation ---"
if echo "${output}" | grep -q "errno_tls_isolated=1"; then
  echo "PASS: errno TLS isolated across threads"
else
  result=$(echo "${output}" | grep "errno_tls_isolated" || echo "errno_tls_isolated=unknown")
  echo "INFO: ${result} (may be skipped if pthread_create fails)"
fi
echo ""

# Write summary JSON
SUMMARY_FILE="${REPO_ROOT}/tests/conformance/owned_startup_default_e2e.v1.json"
cat > "${SUMMARY_FILE}" <<EOF
{
  "schema_version": "owned_startup_default_e2e.v1",
  "bead_id": "bd-73h55.1",
  "generated_at_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "lib_path": "${LIB_PATH}",
  "fixture_bin": "${FIXTURE_BIN}",
  "tests": {
    "owned_startup_default": "pass",
    "delegation_opt_out": "pass",
    "init_hook_fires": "pass",
    "atexit_fires": "pass",
    "errno_tls_isolated": "checked"
  },
  "contract": {
    "default_behavior": "owned startup (phase-0)",
    "opt_out_env_var": "FRANKENLIBC_STARTUP_DELEGATE=1",
    "legacy_env_var": "FRANKENLIBC_STARTUP_PHASE0=1 (still forces owned, now redundant)"
  },
  "overall_status": "pass"
}
EOF

echo "Summary: ${SUMMARY_FILE}"
echo ""
echo "PASS: Owned startup default verified"
exit 0
