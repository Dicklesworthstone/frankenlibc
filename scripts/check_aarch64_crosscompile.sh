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
CODEGEN_UNITS=1
codegen_args=()
REPORT_REF="target/conformance/aarch64_crosscompile.report.json"
LOG_REF="target/conformance/aarch64_crosscompile.log"
TARGET_DIR="${AARCH64_CROSSCOMPILE_TARGET_DIR:-${ROOT}/target/aarch64_crosscompile}"

usage() {
  cat <<'EOF'
Usage: check_aarch64_crosscompile.sh [--rch|--local] [--link|--interpose-only|--check-only] [--codegen-units 1|4|8|16]

Runs the aarch64 cross-compile gate (native NEON enabled) and, by default,
links the interposer, standalone replacement and ld-frankenlibc-aarch64.so.
--interpose-only skips the replacement and loader. --check-only skips linking.
Release links use the ABI capacity preflight and retain compiler measurements
in target/conformance/<run_id>/library_build.jsonl.
--codegen-units selects an isolated link experiment. 1 uses the release
baseline. 4, 8 and 16 use ThinLTO for both libraries. The loader is unchanged.
Products and the report go to target/conformance/<run_id>-cgu<N> regardless
of AARCH64_CROSSCOMPILE_TARGET_DIR.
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
    --codegen-units)
      if (( ${#codegen_args[@]} )) || [[ ! "${2:-}" =~ ^(1|4|8|16)$ ]]; then
        usage >&2
        exit 2
      fi
      CODEGEN_UNITS="$2"
      codegen_args=(--codegen-units "$CODEGEN_UNITS")
      shift ;;
    -h | --help) usage; exit 0 ;;
    *) echo "FAIL: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

if (( ${#codegen_args[@]} )); then
  if [[ "$LINK_MODE" == check-only ]]; then
    echo "FAIL: --codegen-units requires a release link" >&2
    exit 2
  fi
  # Never replace the most recent release products or report with an
  # experiment. The worker continues to return its usual isolated run.
  experiment="$RUN_ID-cgu$CODEGEN_UNITS"
  REPORT_REF="target/conformance/$experiment/aarch64_crosscompile.report.json"
  LOG_REF="target/conformance/$experiment/aarch64_crosscompile.log"
  if [[ "$RUN_MODE" != worker ]]; then
    mkdir -p "$OUT_DIR"
    OUT_DIR="$OUT_DIR/$experiment"
    mkdir "$OUT_DIR"
    TARGET_DIR="$OUT_DIR"
  fi
fi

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

cross_python() {
  PYTHONPATH="$ROOT/scripts" python3 -B "$@"
}

cross_request() {
  cross_python -c 'import json, sys, ws8_build
print(json.dumps(ws8_build.arm_cross_request(sys.argv[1] == "rch", int(sys.argv[2]))))' "$RUN_MODE" "$CODEGEN_UNITS"
}

# Keep checks and both release links on one admitted worker. A check-only
# job does not link a library and needs no release trace.
REQUEST=""
if [[ "$RUN_MODE" == "rch" ]]; then
  result="target/conformance/$RUN_ID"
  if [[ -e "$result" || -L "$result" ]]; then
    echo "FAIL: AArch64 run directory already exists: $result" >&2
    exit 1
  fi
  # A failed or interrupted transfer must not leave the previous run green.
  printf '{"run_id":"%s","link_mode":"%s","codegen_units":%s,"status":"blocked"}\n' \
    "$RUN_ID" "$LINK_MODE" "$CODEGEN_UNITS" >"$REPORT"
  printf 'Awaiting AArch64 run %s\n' "$RUN_ID" >"$LOG"
  selection=()
  if [[ "$LINK_MODE" != "check-only" ]]; then
    REQUEST="$(cross_request)" || exit 2
    worker="$(cross_python -c 'import json, sys; print(json.loads(sys.argv[1])["worker_id"])' "$REQUEST")"
    selection=(--worker "$worker")
    sbh check --need 20G >>"$LOG" || { echo "FAIL: dispatcher disk preflight failed" >&2; exit 2; }
  fi
  status=0
  RCH_QUEUE_WHEN_BUSY="${RCH_QUEUE_WHEN_BUSY:-1}" \
    rch exec --require-remote "${selection[@]}" --job --result-dir "$result" -- \
      env "FLC_ARM_CROSS_REQUEST=$REQUEST" bash scripts/check_aarch64_crosscompile.sh \
      --worker "$RUN_ID" "--$LINK_MODE" "${codegen_args[@]}" || status=$?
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
  cross_python - "$result/${REPORT##*/}" "$RUN_ID" "$LINK_MODE" "$REQUEST" "$CODEGEN_UNITS" <<'PY'
import json, pathlib, sys
import ws8_build
with open(sys.argv[1]) as handle:
    report = json.load(handle)
mode = sys.argv[3]
expected = {"frankenlibc_core": "pass", "frankenlibc_abi": "pass",
            "link_interpose": "skipped" if mode == "check-only" else "pass",
            "link_loader": "pass" if mode == "link" else "skipped",
            "link_standalone": "pass" if mode == "link" else "skipped"}
if (report.get("schema_version") != "v1" or report.get("target") != "aarch64-unknown-linux-gnu"
        or report.get("run_id") != sys.argv[2] or report.get("run_mode") != "worker"
        or report.get("link_mode") != mode or report.get("checks") != expected
        or type(report.get("codegen_units")) is not int or report["codegen_units"] != int(sys.argv[5])):
    sys.exit("FAIL: wrong or incomplete AArch64 build result")
if mode != "check-only":
    request = json.loads(sys.argv[4])
    directory = pathlib.Path(sys.argv[1]).parent
    ws8_build.verify_arm_cross_links(request, mode, directory, directory)
    if ws8_build.source_identity() != request["identity"]:
        sys.exit("FAIL: source changed during AArch64 cross-compile")
PY
  publish "$result"
  install -m 644 -T "$result/${LOG##*/}" "$LOG"
  install -m 644 -T "$result/${REPORT##*/}" "$REPORT"
  if (( ${#codegen_args[@]} )); then echo "AArch64 experiment: $TARGET_DIR"; fi
  exit 0
fi

EVIDENCE="$OUT_DIR"
if [[ "$RUN_MODE" == "worker" ]]; then
  REQUEST="${FLC_ARM_CROSS_REQUEST:-}"
  BASE="${RCH_TARGET_BASE:-/data/tmp}"
else
  EVIDENCE="$ROOT/target/conformance/$RUN_ID"
  mkdir "$EVIDENCE"
  BASE="$TARGET_DIR/cargo"
  if [[ "$LINK_MODE" != "check-only" ]]; then
    REQUEST="$(cross_request)"
  fi
fi
mkdir -p "$BASE"
BUILD_DIR="$(mktemp -d "$BASE/rch_target_frankenlibc_aarch64_XXXXXXXX")"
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

run_release_link() {
  sbh check --need 20G || return 1
  cross_python - "$REQUEST" "$1" "$BUILD_DIR/$1" "$EVIDENCE" <<'PY'
import json, pathlib, sys
from ws8_build import run_arm_cross_link
run_arm_cross_link(json.loads(sys.argv[1]), sys.argv[2], pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4]))
PY
}

run_abi_cargo_check() {
  run_cargo aarch64-linux-gnu-gcc cargo check --target "${TARGET}" -p frankenlibc-abi --keep-going -Z build-std=std,panic_abort
}

run_loader_link() {
  local -a args
  mapfile -t args < <(PYTHONPATH=scripts python3 -B -c 'from ws8_build import ARM_LOADER_COMMAND; print(*ARM_LOADER_COMMAND, sep="\n")')
  [[ "${args[0]:-}" == cargo ]] || return 1
  run_cargo aarch64-linux-gnu-gcc "${args[@]}"
}

if [[ "${RUN_MODE}" == "local" || "${RUN_MODE}" == "worker" ]]; then
  sbh check --need 20G >>"${LOG}" || { echo "FAIL: worker disk preflight failed" >&2; exit 1; }
  if [[ "$LINK_MODE" != "check-only" ]]; then
    cross_python - "$REQUEST" "$BUILD_DIR" "$CODEGEN_UNITS" <<'PY'
import json, sys
import ws8_build
request = json.loads(sys.argv[1])
if type(request.get("codegen_units")) is not int or request["codegen_units"] != int(sys.argv[3]):
    sys.exit("FAIL: wrong AArch64 codegen request")
if not ws8_build.worker_capacity_ok(sys.argv[2], ws8_build.worker_available_kib()):
    sys.exit("FAIL: worker capacity changed before AArch64 checks")
ws8_build.source_identity(request["identity"])
PY
    command -v aarch64-linux-gnu-gcc >/dev/null || { echo "FAIL: missing AArch64 GCC" >&2; exit 1; }
  fi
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
  if run_release_link interpose >>"${LOG}" 2>&1; then
    cp "$BUILD_DIR/interpose/$TARGET/release/libfrankenlibc_abi.so" "${INTERPOSE_SO}"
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
  if run_release_link standalone-replace >>"${LOG}" 2>&1; then
    cp "$BUILD_DIR/standalone-replace/$TARGET/release/libfrankenlibc_abi.so" "${STANDALONE_SO}"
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
  "codegen_units": ${CODEGEN_UNITS},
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
    "${REPORT_REF}",
    "${LOG_REF}"
  ]
}
JSON

if [[ "${CORE_STATUS}" == "pass" && "${ABI_STATUS}" == "pass" \
   && ( "${LINK_MODE}" == "check-only" || "${INTERPOSE_STATUS}" == "pass" ) \
   && ( "${LINK_MODE}" != "link" || ( "${STANDALONE_STATUS}" == "pass" && "${LOADER_STATUS}" == "pass" ) ) ]]; then
  if [[ "$LINK_MODE" != "check-only" ]]; then
    cross_python - "$REQUEST" "$LINK_MODE" "$EVIDENCE" "$STAGE" <<'PY'
import json, pathlib, sys
import ws8_build
request = json.loads(sys.argv[1])
ws8_build.verify_arm_cross_links(request, sys.argv[2], pathlib.Path(sys.argv[3]), pathlib.Path(sys.argv[4]))
ws8_build.source_identity(request["identity"])
PY
  fi
  publish "$STAGE"
  echo "check_aarch64_crosscompile: PASS"
  exit 0
fi

echo "FAIL: aarch64 cross-check/link reported one or more failures; see ${LOG}" >&2
exit 1
