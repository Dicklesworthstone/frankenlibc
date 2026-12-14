#!/usr/bin/env bash
# check_aarch64_crosscompile.sh — cross-compile & link gate for the aarch64
# branches of frankenlibc-core and frankenlibc-abi (interpose + standalone
# replacement `.so`, with native ARMv8.0-A AdvSIMD/NEON enabled — no
# CARGO_FEATURE_NO_NEON blindfold).
# (bd-j19j6, bd-reality-202609-lx578q.6.18)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}" || exit 1
TARGET="aarch64-unknown-linux-gnu"
OUT_DIR="${ROOT}/target/conformance"
REPORT="${OUT_DIR}/aarch64_crosscompile.report.json"
LOG="${OUT_DIR}/aarch64_crosscompile.log"
RUN_ID="aarch64-crosscompile-$(date -u +%Y%m%dT%H%M%SZ)-$$"
RUN_MODE="rch"
LINK_MODE="link"
TARGET_DIR="${AARCH64_CROSSCOMPILE_TARGET_DIR:-${ROOT}/target/aarch64_crosscompile}"

usage() {
  cat <<'EOF'
Usage: check_aarch64_crosscompile.sh [--rch|--local] [--link|--check-only]

Runs the aarch64 cross-compile gate (native NEON enabled) and, by default,
links interpose `libfrankenlibc_abi.so` + standalone `libfrankenlibc_replace.so`.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rch) RUN_MODE="rch" ;;
    --local) RUN_MODE="local" ;;
    --link) LINK_MODE="link" ;;
    --check-only) LINK_MODE="check-only" ;;
    -h | --help) usage; exit 0 ;;
    *) echo "FAIL: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

mkdir -p "${OUT_DIR}" "${TARGET_DIR}"
: >"${LOG}"
now_iso_ms() { date -u +"%Y-%m-%dT%H:%M:%S.%3NZ"; }

log_event() {
  local stage="$1" outcome="$2" msg="$3"
  printf '{"timestamp":"%s","trace_id":"bd-j19j6::%s","stage":"%s","outcome":"%s","message":"%s"}\n' \
    "$(now_iso_ms)" "${RUN_ID}" "${stage}" "${outcome}" "${msg}" >>"${LOG}"
}

run_cargo() {
  local linker="$1"
  shift
  if [[ "${RUN_MODE}" == "rch" ]]; then
    RCH_REQUIRE_REMOTE=1 \
      RCH_VISIBILITY="${RCH_VISIBILITY:-summary}" \
      RCH_QUEUE_WHEN_BUSY="${RCH_QUEUE_WHEN_BUSY:-1}" \
      RCH_ENV_ALLOWLIST="CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER,CC_aarch64_unknown_linux_gnu,AR_aarch64_unknown_linux_gnu,CARGO_PROFILE_RELEASE_PANIC,CARGO_TARGET_DIR" \
      rch exec -- env \
        CARGO_TARGET_DIR="${TARGET_DIR}" \
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${linker}" \
        CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
        AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
        "$@"
  else
    env \
      CARGO_TARGET_DIR="${TARGET_DIR}" \
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${linker}" \
      CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
      AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
      "$@"
  fi
}

cargo_check_command_for_log() {
  local package="$1"
  printf '%s cargo check --target %s -p %s -Z build-std=std,panic_abort' "${RUN_MODE}" "${TARGET}" "${package}"
}

run_core_cargo_check() {
  run_cargo aarch64-linux-gnu-gcc cargo check --target "${TARGET}" -p frankenlibc-core -Z build-std=std,panic_abort
}

run_interpose_link() {
  # Build release interpose cdylib (links via aarch64-linux-gnu-gcc).
  run_cargo aarch64-linux-gnu-gcc cargo build --release --target "${TARGET}" -p frankenlibc-abi --lib
}

run_abi_cargo_check() {
  run_cargo aarch64-linux-gnu-gcc cargo check --target "${TARGET}" -p frankenlibc-abi -Z build-std=std,panic_abort
}

run_standalone_link() {
  run_cargo scripts/link_replacement.py env CARGO_PROFILE_RELEASE_PANIC=immediate-abort \
    cargo build -Z build-std=std,panic_abort --release --target "${TARGET}" -p frankenlibc-abi --lib \
    --features standalone,owned-unwind-stub,owned-tls-cache \
    --config 'target.aarch64-unknown-linux-gnu.rustflags=["-Z","threads=4","-Cllvm-args=-enable-tlsdesc","-Z","unstable-options","-C","linker-features=+lld","-Clink-arg=--frankenlibc-aarch64"]'
}

if [[ "${RUN_MODE}" == "rch" ]] && ! command -v rch >/dev/null 2>&1; then
  log_event "rch_available" "fail" "rch not found in PATH"
  echo "FAIL: rch is required by default; rerun with --local only for manual fallback" >&2
  exit 2
fi

if [[ "${RUN_MODE}" == "local" ]]; then
  if ! rustup target list --installed 2>/dev/null | grep -q "^${TARGET}$"; then
    log_event "install_target" "in_progress" "adding ${TARGET}"
    rustup target add "${TARGET}" >>"${LOG}" 2>&1 || {
      log_event "install_target" "fail" "rustup target add failed"
      echo "FAIL: rustup target add ${TARGET} — ensure rustup + network access" >&2
      exit 1
    }
  fi
fi

CORE_COMMAND="$(cargo_check_command_for_log frankenlibc-core)"
log_event "check_core" "in_progress" "${CORE_COMMAND}"
if run_core_cargo_check >>"${LOG}" 2>&1; then
  log_event "check_core" "pass" "frankenlibc-core cross-checks clean"
  CORE_STATUS="pass"
else
  log_event "check_core" "fail" "frankenlibc-core cross-check failed"
  CORE_STATUS="fail"
fi

ABI_COMMAND="$(cargo_check_command_for_log frankenlibc-abi)"
log_event "check_abi" "in_progress" "${ABI_COMMAND}"
if run_abi_cargo_check >>"${LOG}" 2>&1; then
  log_event "check_abi" "pass" "frankenlibc-abi cross-checks clean"
  ABI_STATUS="pass"
else
  log_event "check_abi" "fail" "frankenlibc-abi cross-check failed"
  ABI_STATUS="fail"
fi

INTERPOSE_STATUS="skipped"
STANDALONE_STATUS="skipped"
INTERPOSE_SO="${TARGET_DIR}/interpose_libfrankenlibc_abi.so"
STANDALONE_SO="${TARGET_DIR}/libfrankenlibc_replace.so"
READELF="$(command -v aarch64-linux-gnu-readelf || command -v readelf || true)"

if [[ "${LINK_MODE}" == "link" && "${CORE_STATUS}" == "pass" && "${ABI_STATUS}" == "pass" ]]; then
  log_event "link_interpose" "in_progress" "building release interpose libfrankenlibc_abi.so"
  if run_interpose_link >>"${LOG}" 2>&1 && [[ -f "${TARGET_DIR}/${TARGET}/release/libfrankenlibc_abi.so" ]]; then
    cp "${TARGET_DIR}/${TARGET}/release/libfrankenlibc_abi.so" "${INTERPOSE_SO}"
    if [[ -n "${READELF}" ]] && "${READELF}" -h "${INTERPOSE_SO}" | grep "Machine:.*AArch64" >>"${LOG}" \
      && python3 -B scripts/audit_abi_exports.py --profile interpose --library "${INTERPOSE_SO}" >>"${LOG}" 2>&1; then
      log_event "link_interpose" "pass" "linked AArch64 interpose libfrankenlibc_abi.so"
      INTERPOSE_STATUS="pass"
    else
      log_event "link_interpose" "fail" "interpose artifact failed the AArch64 ELF or ABI check"
      INTERPOSE_STATUS="fail"
    fi
  else
    log_event "link_interpose" "fail" "interpose link failed"
    INTERPOSE_STATUS="fail"
  fi

  log_event "link_standalone" "in_progress" "building release standalone libfrankenlibc_replace.so"
  if run_standalone_link >>"${LOG}" 2>&1 && [[ -f "${TARGET_DIR}/${TARGET}/release/libfrankenlibc_abi.so" ]]; then
    cp "${TARGET_DIR}/${TARGET}/release/libfrankenlibc_abi.so" "${STANDALONE_SO}"
    if [[ -n "${READELF}" ]] && "${READELF}" -h "${STANDALONE_SO}" | grep "Machine:.*AArch64" >>"${LOG}" \
      && dynamic="$("${READELF}" -dW "${STANDALONE_SO}")" && [[ "${dynamic}" != *"(NEEDED)"* ]] \
      && python3 -B scripts/audit_abi_exports.py --profile standalone-replace --library "${STANDALONE_SO}" >>"${LOG}" 2>&1; then
      log_event "link_standalone" "pass" "linked zero-DT_NEEDED AArch64 libfrankenlibc_replace.so"
      STANDALONE_STATUS="pass"
    else
      log_event "link_standalone" "fail" "standalone artifact failed the AArch64 ELF, zero-DT_NEEDED or ABI check"
      STANDALONE_STATUS="fail"
    fi
  else
    log_event "link_standalone" "fail" "standalone link failed"
    STANDALONE_STATUS="fail"
  fi
fi

cat >"${REPORT}" <<JSON
{
  "schema_version": "v1",
  "bead": "bd-j19j6",
  "maintenance_bead": "bd-reality-202609-lx578q.6.18",
  "run_id": "${RUN_ID}",
  "target": "${TARGET}",
  "run_mode": "${RUN_MODE}",
  "link_mode": "${LINK_MODE}",
  "neon_disabled_blindfold": false,
  "commands": {
    "frankenlibc_core": "${CORE_COMMAND}",
    "frankenlibc_abi": "${ABI_COMMAND}"
  },
  "checks": {
    "frankenlibc_core": "${CORE_STATUS}",
    "frankenlibc_abi": "${ABI_STATUS}",
    "link_interpose": "${INTERPOSE_STATUS}",
    "link_standalone": "${STANDALONE_STATUS}"
  },
  "artifacts": [
    "scripts/check_aarch64_crosscompile.sh",
    "target/conformance/aarch64_crosscompile.report.json",
    "target/conformance/aarch64_crosscompile.log"
  ]
}
JSON

if [[ "${CORE_STATUS}" == "pass" && "${ABI_STATUS}" == "pass" \
   && ( "${LINK_MODE}" == "check-only" || ( "${INTERPOSE_STATUS}" == "pass" && "${STANDALONE_STATUS}" == "pass" ) ) ]]; then
  echo "check_aarch64_crosscompile: PASS"
  exit 0
fi

echo "FAIL: aarch64 cross-check/link reported one or more failures; see ${LOG}" >&2
exit 1
