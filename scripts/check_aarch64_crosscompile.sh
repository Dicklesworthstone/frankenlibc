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
RUN_ID="aarch64-crosscompile-$(date -u +%Y%m%dT%H%M%SZ)-$$"
RUN_MODE="rch"
LINK_MODE="link"
TARGET_DIR="${AARCH64_CROSSCOMPILE_TARGET_DIR:-${ROOT}/target/aarch64_crosscompile}"

usage() {
  cat <<'EOF'
Usage: check_aarch64_crosscompile.sh [--rch|--local] [--link|--interpose-only|--check-only]

Runs the aarch64 cross-compile gate (native NEON enabled) and, by default,
links the interposer, standalone replacement and ld-frankenlibc-aarch64.so.
--interpose-only skips the replacement and loader. --check-only skips linking.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --rch) RUN_MODE="rch" ;;
    --local) RUN_MODE="local" ;;
    --worker)
      RUN_MODE="worker"
      RUN_ID="${2:?missing run ID}"
      [[ "$RUN_ID" =~ ^aarch64-crosscompile-[0-9]+T[0-9]+Z-[0-9]+$ ]] || exit 2
      OUT_DIR="${ROOT}/target/conformance/${RUN_ID}"
      TARGET_DIR="$OUT_DIR"
      shift ;;
    --link) LINK_MODE="link" ;;
    --interpose-only) LINK_MODE="interpose-only" ;;
    --check-only) LINK_MODE="check-only" ;;
    -h | --help) usage; exit 0 ;;
    *) echo "FAIL: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if [[ "$RUN_MODE" == worker ]]; then
  # RCH workers can share a checkout with results owned by another user.
  # Claim a new directory atomically and fail on any replay of this run.
  mkdir -p "$ROOT/target/conformance"
  mkdir "$OUT_DIR"
else
  mkdir -p "$OUT_DIR"
fi
REPORT="${OUT_DIR}/aarch64_crosscompile.report.json"
LOG="${OUT_DIR}/aarch64_crosscompile.log"
PRODUCTS=(interpose_libfrankenlibc_abi.so libfrankenlibc_replace.so ld-frankenlibc-aarch64.so)
for output in "$REPORT" "$LOG"; do
  if [[ -L "$output" || ( -e "$output" && ( ! -f "$output" || "$(stat -c %h "$output")" != 1 ) ) ]]; then
    echo "FAIL: unsafe crosscompile output: $output" >&2
    exit 1
  fi
done

# Only publish the requested, verified outputs. Never follow a consumer's
# existing symlink back into another build or a retained reference library.
publish() {
  local source="$1" name
  [[ "$LINK_MODE" != "check-only" ]] || return 0
  mkdir -p "$TARGET_DIR"
  local files=("${PRODUCTS[0]}")
  if [[ "$LINK_MODE" == "link" ]]; then files=("${PRODUCTS[@]}"); fi
  if [[ "$LINK_MODE" == interpose-only && ( -e "$TARGET_DIR/${PRODUCTS[1]}" || -e "$TARGET_DIR/${PRODUCTS[2]}" ) ]]; then
    echo "FAIL: use --link to refresh a complete build or choose an empty interposer directory" >&2
    return 1
  fi
  for name in "${files[@]}"; do
    [[ -f "$source/$name" && -s "$source/$name" && ! -L "$source/$name" && ! -L "$TARGET_DIR/$name" ]] || {
      echo "FAIL: missing or symlinked AArch64 product: $name" >&2
      return 1
    }
  done
  # Hash only the fixed filenames for this mode, never paths from the transfer.
  if [[ "$RUN_MODE" == worker ]]; then
    (cd "$source" && sha256sum -- "${files[@]}") >"$TARGET_DIR/products.sha256"
  elif [[ "$RUN_MODE" == rch ]]; then
    if [[ ! -f "$source/products.sha256" || -L "$source/products.sha256" ]] ||
       ! (cd "$source" && sha256sum -- "${files[@]}" | cmp -s - products.sha256); then
      echo "FAIL: transferred AArch64 products differ from the audited build" >&2
      return 1
    fi
  fi
  for name in "${files[@]}"; do
    install -m 755 -T "$source/$name" "$TARGET_DIR/$name"
    cmp -s "$source/$name" "$TARGET_DIR/$name"
  done
}

# Keep cargo's entire target cache on one worker. Per-command offload can
# leave the caller inspecting a previous build under the same filename.
if [[ "$RUN_MODE" == "rch" ]]; then
  result="target/conformance/$RUN_ID"
  if [[ -e "$result" || -L "$result" ]]; then
    echo "FAIL: AArch64 run directory already exists: $result" >&2
    exit 1
  fi
  # A failed or interrupted transfer must not leave the previous run green.
  printf '{"run_id":"%s","link_mode":"%s","status":"blocked"}\n' "$RUN_ID" "$LINK_MODE" >"$REPORT"
  printf 'Awaiting AArch64 run %s\n' "$RUN_ID" >"$LOG"
  status=0
  RCH_QUEUE_WHEN_BUSY="${RCH_QUEUE_WHEN_BUSY:-1}" \
    rch exec --require-remote --job --result-dir "$result" -- \
      bash scripts/check_aarch64_crosscompile.sh --worker "$RUN_ID" "--$LINK_MODE" || status=$?
  if (( status != 0 )); then
    echo "FAIL: AArch64 run $RUN_ID did not complete successfully (results: $result)" >&2
    exit "$status"
  fi
  for output in "$result/${REPORT##*/}" "$result/${LOG##*/}"; do
    [[ ! -L "$result" && -f "$output" && -s "$output" && ! -L "$output" ]] || {
      echo "FAIL: missing or indirect crosscompile result: $output" >&2
      exit 1
    }
  done
  python3 -B - "$result/${REPORT##*/}" "$RUN_ID" "$LINK_MODE" <<'PY'
import json, sys
with open(sys.argv[1]) as handle:
    report = json.load(handle)
mode = sys.argv[3]
expected = {"frankenlibc_core": "pass", "frankenlibc_abi": "pass",
            "link_interpose": "skipped" if mode == "check-only" else "pass",
            "link_loader": "pass" if mode == "link" else "skipped",
            "link_standalone": "pass" if mode == "link" else "skipped"}
if (report.get("schema_version") != "v1" or report.get("target") != "aarch64-unknown-linux-gnu"
        or report.get("run_id") != sys.argv[2] or report.get("run_mode") != "worker"
        or report.get("link_mode") != mode or report.get("checks") != expected):
    sys.exit("FAIL: wrong or incomplete AArch64 build result")
PY
  publish "$result"
  install -m 644 -T "$result/${LOG##*/}" "$LOG"
  install -m 644 -T "$result/${REPORT##*/}" "$REPORT"
  exit 0
fi

BUILD_DIR="${TARGET_DIR}/cargo"
if [[ "$RUN_MODE" == "worker" ]]; then
  BUILD_DIR="${RCH_TARGET_BASE:-/data/tmp}/rch_target_frankenlibc_aarch64_crosscompile"
  # Cargo releases its lock between commands. Another worker must not
  # replace the shared release/libfrankenlibc_abi.so before we stage it.
  mkdir -p "$BUILD_DIR"
  exec 9<"$BUILD_DIR"
  flock -n 9 || { echo "FAIL: shared AArch64 build already in progress" >&2; exit 1; }
fi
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
  sbh check --need 20G || return 1
  env \
      CARGO_TARGET_DIR="${BUILD_DIR}" \
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${linker}" \
      CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
      AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
      "$@"
}

cargo_check_command_for_log() {
  local package="$1"
  printf '%s cargo check --target %s -p %s --keep-going -Z build-std=std,panic_abort' "${RUN_MODE}" "${TARGET}" "${package}"
}

run_core_cargo_check() {
  run_cargo aarch64-linux-gnu-gcc cargo check --target "${TARGET}" -p frankenlibc-core --keep-going -Z build-std=std,panic_abort
}

run_interpose_link() {
  # Build release interpose cdylib (links via aarch64-linux-gnu-gcc).
  run_cargo aarch64-linux-gnu-gcc cargo build --release --target "${TARGET}" -p frankenlibc-abi --lib
}

run_abi_cargo_check() {
  run_cargo aarch64-linux-gnu-gcc cargo check --target "${TARGET}" -p frankenlibc-abi --keep-going -Z build-std=std,panic_abort
}

run_standalone_link() {
  # Use the same target, feature set and linker options as WS8 receipts.
  local -a args
  mapfile -t args < <(PYTHONPATH=scripts python3 -B -c 'from ws8_build import ARM_LIBRARY_COMMAND; print(*ARM_LIBRARY_COMMAND, sep="\n")')
  [[ "${args[0]:-}" == cargo ]] || return 1
  run_cargo "${ROOT}/scripts/link_replacement.py" env CARGO_PROFILE_RELEASE_PANIC=immediate-abort \
    "${args[@]}"
}

run_loader_link() {
  local -a args
  mapfile -t args < <(PYTHONPATH=scripts python3 -B -c 'from ws8_build import ARM_LOADER_COMMAND; print(*ARM_LOADER_COMMAND, sep="\n")')
  [[ "${args[0]:-}" == cargo ]] || return 1
  run_cargo aarch64-linux-gnu-gcc "${args[@]}"
}

if [[ "${RUN_MODE}" == "local" || "${RUN_MODE}" == "worker" ]]; then
  sbh check --need 20G >>"${LOG}" || { echo "FAIL: worker disk preflight failed" >&2; exit 1; }
  if ! rustup component list --installed | grep -Fx rust-src >/dev/null; then
    rustup component add rust-src >>"${LOG}" 2>&1 || { echo "FAIL: build-std requires rust-src" >&2; exit 1; }
  fi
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
LOADER_STATUS="skipped"
RELEASE="${BUILD_DIR}/${TARGET}/release"
STAGE="${BUILD_DIR}/${RUN_ID}"
mkdir -p "$STAGE"
INTERPOSE_SO="${STAGE}/${PRODUCTS[0]}"
STANDALONE_SO="${STAGE}/${PRODUCTS[1]}"
LOADER_SO="${STAGE}/${PRODUCTS[2]}"
READELF="$(command -v aarch64-linux-gnu-readelf || command -v readelf || true)"

if [[ "${LINK_MODE}" != "check-only" && "${CORE_STATUS}" == "pass" && "${ABI_STATUS}" == "pass" ]]; then
  log_event "link_interpose" "in_progress" "building release interpose libfrankenlibc_abi.so"
  if run_interpose_link >>"${LOG}" 2>&1 && [[ -f "${RELEASE}/libfrankenlibc_abi.so" ]]; then
    cp "${RELEASE}/libfrankenlibc_abi.so" "${INTERPOSE_SO}"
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
fi

if [[ "${LINK_MODE}" == "link" && "${CORE_STATUS}" == "pass" && "${ABI_STATUS}" == "pass" ]]; then
  log_event "link_loader" "in_progress" "building release ld-frankenlibc-aarch64.so"
  if run_loader_link >>"${LOG}" 2>&1 && cp "${RELEASE}/libld_frankenlibc.so" "${LOADER_SO}" \
    && PYTHONPATH=scripts python3 -B -c 'import sys; from link_standalone import check_arm_loader; check_arm_loader([sys.argv[1]], sys.argv[2])' \
      "${READELF}" "${LOADER_SO}" >>"${LOG}" 2>&1; then
    log_event "link_loader" "pass" "linked freestanding AArch64 ld-frankenlibc.so"
    LOADER_STATUS="pass"
  else
    log_event "link_loader" "fail" "loader build or ELF validation failed"
    LOADER_STATUS="fail"
  fi

  log_event "link_standalone" "in_progress" "building release standalone libfrankenlibc_replace.so"
  if run_standalone_link >>"${LOG}" 2>&1 && [[ -f "${RELEASE}/libfrankenlibc_abi.so" ]]; then
    cp "${RELEASE}/libfrankenlibc_abi.so" "${STANDALONE_SO}"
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
    "link_loader": "${LOADER_STATUS}",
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
   && ( "${LINK_MODE}" == "check-only" || "${INTERPOSE_STATUS}" == "pass" ) \
   && ( "${LINK_MODE}" != "link" || ( "${STANDALONE_STATUS}" == "pass" && "${LOADER_STATUS}" == "pass" ) ) ]]; then
  publish "$STAGE"
  echo "check_aarch64_crosscompile: PASS"
  exit 0
fi

echo "FAIL: aarch64 cross-check/link reported one or more failures; see ${LOG}" >&2
exit 1
