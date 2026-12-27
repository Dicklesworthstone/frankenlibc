#!/usr/bin/env bash
# c_fixture_suite.sh — Compile and run C fixture suite under LD_PRELOAD (bd-3jh)
#
# Build the spec fixtures on RCH, run both modes under LD_PRELOAD, and
# retain the verified executables for the baseline ISA gate.
#
# Exit codes:
#   0 — all fixtures pass in both modes
#   1 — one or more fixtures failed
#   2 — setup error (missing compiler, library, etc.)

# The coverage probe sources this same launch path with a child that reports
# its own environment. Sourcing must never run setup or request a build.
launch_fixture() {
  local mode="$1" bin="$2" case_dir="$3"
  local name="${bin##*/}" runtime_log="${case_dir}/runtime.jsonl"
  local preload="${LIB_PATH}"
  local fixture_env=() RUNNER_ARGV=()
  # Optional static emulator, e.g. "qemu-x86_64 -cpu Nehalem". LD_PRELOAD
  # applies to the whole command and must reach the guest (bd-rc0923-epic-eeuy4f.13).
  read -r -a RUNNER_ARGV <<< "${FIXTURE_RUNNER}"
  if [[ "${name}" == fixture_malloc || "${name}" == fixture_malloc_stress ]]; then
    fixture_env=("FRANKENLIBC_ALLOCATOR_PROVIDER=${LIB_PATH}"
                 "FRANKENLIBC_ALLOCATOR_RECORD=${case_dir}/provider.tsv")
  elif [[ "$name" == fixture_stdio || "$name" == fixture_stdio_printf ||
          "$name" == fixture_math || "$name" == fixture_ctype ||
          "$name" == fixture_socket || "$name" == fixture_io ||
          "$name" == fixture_string || "$name" == fixture_nss ||
          "$name" == fixture_startup || "$name" == fixture_pthread ||
          "$name" == fixture_pthread_mutex_adversarial ]]; then
    fixture_env=("FRANKENLIBC_TEST_LIBRARY=${LIB_PATH}")
  fi
  if [[ "${name}" == "fixture_hardened_first_heal" ]]; then
    preload="${LIB_PATH}:${BIN_DIR}/${name}_fork_signal_injector.so"
  fi
  timeout "${TIMEOUT_SECONDS}" \
    env FRANKENLIBC_MODE="${mode}" FRANKENLIBC_LOG="${runtime_log}" \
      LD_PRELOAD="${preload}" "${fixture_env[@]}" "${RUNNER_ARGV[@]}" "${bin}" \
    > "${case_dir}/stdout.txt" 2> "${case_dir}/stderr.txt"
}

init_fixture_suite() {
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FIXTURE_DIR="${ROOT}/tests/integration"
OUT_ROOT="${ROOT}/target/c_fixture_suite"
RUN_ID="$(date -u +%Y%m%dT%H%M%SZ)-$$"
RUN_DIR="${OUT_ROOT}/${RUN_ID}"
BIN_DIR="${RUN_DIR}/bin"
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-30}"
BEAD_ID="${BEAD_ID:-bd-3jh}"
TRACE_FILE="${RUN_DIR}/trace.jsonl"
ARTIFACT_INDEX="${RUN_DIR}/artifact_index.json"
TRACE_SEQ=0
FIXTURE_FILTER="${FIXTURE_FILTER:-fixture_*.c}"
SPEC="${ROOT}/tests/conformance/c_fixture_spec.json"
BUILD_DIR="${RUN_DIR}/builds"
REUSE_ONLY=0
if (( $# )); then
  if [[ $# != 2 || ( "$1" != --build-dir && "$1" != --reuse-dir ) || -z "$2" ]]; then
    echo "usage: $0 [--build-dir DIR or --reuse-dir DIR]" >&2
    exit 2
  fi
  BUILD_DIR="$2"
  if [[ "$1" == --reuse-dir ]]; then REUSE_ONLY=1; fi
fi
FIXTURE_RUNNER="${FIXTURE_RUNNER:-}"

selection=--fixtures
if (( REUSE_ONLY )); then selection=--reuse-fixtures; fi
LIB_PATH="$("${ROOT}/scripts/rch_build_preflight.sh" --smoke-library "${selection}")" || exit 2

mkdir -p "${OUT_ROOT}"
mkdir "${RUN_DIR}" "${BIN_DIR}"
: > "${TRACE_FILE}"
}

now_iso_utc() {
  date -u +"%Y-%m-%dT%H:%M:%S.%3NZ"
}

emit_trace() {
  local level="$1"
  local event="$2"
  local mode="$3"
  local symbol="$4"
  local decision_path="$5"
  local outcome="$6"
  local errno_val="$7"
  local latency_ns="$8"
  local artifact_refs_json="$9"

  TRACE_SEQ=$((TRACE_SEQ + 1))
  local trace_id
  trace_id="${BEAD_ID}::${RUN_ID}::$(printf '%03d' "${TRACE_SEQ}")"

  printf '{"timestamp":"%s","trace_id":"%s","level":"%s","event":"%s","bead_id":"%s","run_id":"%s","mode":"%s","api_family":"integration-fixture","symbol":"%s","decision_path":"%s","healing_action":"None","outcome":"%s","errno":%s,"latency_ns":%s,"artifact_refs":%s}\n' \
    "$(now_iso_utc)" \
    "${trace_id}" \
    "${level}" \
    "${event}" \
    "${BEAD_ID}" \
    "${RUN_ID}" \
    "${mode}" \
    "${symbol}" \
    "${decision_path}" \
    "${outcome}" \
    "${errno_val}" \
    "${latency_ns}" \
    "${artifact_refs_json}" >> "${TRACE_FILE}"
}

prepare_fixtures() {
echo "=== C Fixture Suite (bd-3jh) ==="
echo "run_dir=${RUN_DIR}"
echo "fixture_builds=${BUILD_DIR}"
echo "lib=${LIB_PATH}"
echo "timeout=${TIMEOUT_SECONDS}s"
echo "bead_id=${BEAD_ID}"
echo "fixture_filter=${FIXTURE_FILTER}"
echo "fixture_runner=${FIXTURE_RUNNER:-native}"
echo ""

# Compile all fixtures
echo "--- Preparing fixtures ---"
fixture_bins=()

source_list="$(python3 -B - "${ROOT}" "${SPEC}" "${FIXTURE_FILTER}" <<'PY'
from fnmatch import fnmatchcase
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
pattern = sys.argv[3]
if pattern == "fixture_*.c":
    spec = json.loads(Path(sys.argv[2]).read_bytes())
    for fixture in spec["fixtures"]:
        print(root / fixture["source"])
else:
    for path in sorted((root / "tests/integration").iterdir()):
        if path.suffix in (".c", ".cpp") and fnmatchcase(path.name, pattern):
            print(path)
PY
)"
if [[ -z "$source_list" ]]; then
  echo "c_fixture_suite: no fixtures matched filter '${FIXTURE_FILTER}'" >&2
  exit 2
fi
mapfile -t matched_sources <<< "$source_list"

# Fail if an input changes between compilation and the final observation.
sha256sum "${SPEC}" "${LIB_PATH}" "${BASH_SOURCE[0]}" "${matched_sources[@]}" \
  "${ROOT}/scripts/ws8_build.py" "${FIXTURE_DIR}/allocator_provider.h" >> "${RUN_DIR}/inputs.sha256"

for src in "${matched_sources[@]}"; do
  if [[ "$(basename "${src}")" != "fixture_hardened_first_heal.c" ]]; then
    continue
  fi
  if ! command -v objdump >/dev/null 2>&1; then
    echo "c_fixture_suite: objdump is required for the signal-trampoline ordering gate" >&2
    exit 2
  fi
  python3 - "${LIB_PATH}" "${RUN_DIR}/signal_trampoline_order.txt" <<'PY'
import pathlib
import re
import subprocess
import sys

library = pathlib.Path(sys.argv[1])
report_path = pathlib.Path(sys.argv[2])
result = subprocess.run(
    ["objdump", "-d", "-C", "--no-show-raw-insn", str(library)],
    check=False,
    capture_output=True,
    text=True,
)
if result.returncode != 0:
    raise SystemExit(f"objdump failed for {library}: {result.stderr.strip()}")

required = (
    "frankenlibc_abi::signal_abi::signal_handler_trampoline",
    "frankenlibc_abi::signal_abi::signal_siginfo_trampoline",
)
first_calls = {}
current = None
for line in result.stdout.splitlines():
    header = re.match(r"^[0-9a-fA-F]+ <(.+)>:$", line)
    if header:
        symbol = header.group(1)
        current = next((name for name in required if symbol.startswith(name)), None)
        continue
    if current is not None and re.search(r"\b(?:callq?|bl)\b", line):
        first_calls.setdefault(current, line.strip())
        current = None

errors = []
for symbol in required:
    call = first_calls.get(symbol)
    if call is None:
        errors.append(f"{symbol}: no call instruction found")
    elif "malloc_abi::enter_signal_handler_alloc_scope" not in call:
        errors.append(f"{symbol}: first call does not install signal marker: {call}")

report_lines = [
    f"library={library}",
    *(f"{symbol}: {first_calls.get(symbol, 'MISSING')}" for symbol in required),
]
report_path.write_text("\n".join(report_lines) + "\n", encoding="utf-8")
if errors:
    raise SystemExit("; ".join(errors))
print("[OK] signal trampolines install allocator marker before TLS-resolving calls")
PY
done

python3 -B - "${ROOT}" "${SPEC}" "${BUILD_DIR}" "${REUSE_ONLY}" "${RUN_DIR}" "${matched_sources[@]}" <<'PY'
import json
from pathlib import Path
import shutil
import sys

root, spec, directory, reuse, run = sys.argv[1:6]
sys.path.insert(0, str(Path(root) / "scripts"))
from ws8_build import digest, fixture_commands, matches_digest, prepare_fixture, worker_record

directory, run = Path(directory).resolve(), Path(run)
if reuse == "0":
    directory.mkdir(parents=True, exist_ok=True)
fixtures = {row["id"]: row for row in worker_record(Path(spec).read_bytes(), "fixture_spec")["fixtures"]}
builds = {}
for source in map(Path, sys.argv[6:]):
    for name, command in fixture_commands(source, fixtures.get(source.stem)):
        if name in builds:
            raise SystemExit(f"duplicate fixture output: {name}")
        try:
            probe, log, record = prepare_fixture(directory, source, name, command, reuse_only=reuse == "1")
        except (OSError, ValueError) as exc:
            raise SystemExit(f"c_fixture_suite: {exc}")
        binary = run / "bin" / name
        compile_log = run / (name.removesuffix(".so") + "_compile.log")
        shutil.copy2(probe, binary)
        shutil.copyfile(log, compile_log)
        if (not matches_digest(digest(binary), record["executable_sha256"])
                or not matches_digest(digest(compile_log), record["log_sha256"])):
            raise SystemExit(f"fixture changed while staging: {name}")
        with (run / "inputs.sha256").open("a") as checks:
            for path, sha in record["input_sha256"].items():
                print(f"{sha}  {source.parent / path}", file=checks)
        builds[name] = record
        print(f"[OK] {name} worker={record['worker_id']} build={record['build_id']}", flush=True)
with (run / "builds.json").open("x") as stream:
    json.dump(builds, stream, indent=2)
    stream.write("\n")
PY
for src in "${matched_sources[@]}"; do
  name="$(basename "${src}" .c)"
  fixture_bins+=("${BIN_DIR}/${name%.cpp}")
done

# Run each fixture under LD_PRELOAD for both modes
sha256sum "${BIN_DIR}"/* "${RUN_DIR}/builds.json" "${RUN_DIR}"/*_compile.log >> "${RUN_DIR}/inputs.sha256"
sha256sum --quiet -c "${RUN_DIR}/inputs.sha256"
passes=0
fails=0
total=0
}

validate_runtime_log() {
  local log_path="$1"
  local fixture_name="$2"
  local mode="$3"

  python3 - "${ROOT}" "${log_path}" "${fixture_name}" "${mode}" "${SPEC}" <<'PY'
import json
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1])
log_path = pathlib.Path(sys.argv[2])
fixture_name = sys.argv[3]
mode = sys.argv[4]
spec = json.loads(pathlib.Path(sys.argv[5]).read_text(encoding="utf-8"))
for fixture in spec["fixtures"]:
    if fixture["id"] != fixture_name:
        continue
    expected = fixture.get("mode_expectations", {}).get(mode, {})
    stdout = log_path.with_name("stdout.txt").read_bytes()
    if "expected_stdout" in expected and stdout != expected["expected_stdout"].encode():
        raise SystemExit(f"{fixture_name} {mode} stdout mismatch: "
                         f"expected {expected['expected_stdout']!r}, got {stdout!r}")
    marker = expected.get("expected_stdout_contains")
    if marker and marker.encode() not in stdout:
        raise SystemExit(f"{fixture_name} {mode} stdout missing {marker!r}")
    count = re.search(rb"^" + re.escape(fixture_name.encode()) + rb": PASS \((\d+) tests\)", stdout, re.M)
    if count and int(count[1]) != fixture["tests"]:
        raise SystemExit(f"{fixture_name} {mode} reported {int(count[1])} tests, "
                         f"spec declares {fixture['tests']}")
    break
sys.path.insert(0, str(root / "scripts/gentoo"))

from log_parser import LogParser, local_counters  # noqa: E402
from log_stats import RuntimeAccounting  # noqa: E402
from log_validator import LogValidator  # noqa: E402

entries = list(LogParser(strict=True).parse_file(log_path))
if not entries:
    raise SystemExit("runtime log is empty")
issues = LogValidator().validate(entries, expected_mode=mode)
if issues:
    rendered = "; ".join(f"line {issue.line}: {issue.message}" for issue in issues)
    raise SystemExit(f"runtime log validation failed: {rendered}")
if not any(entry.event == "exit_summary" for entry in entries):
    raise SystemExit("runtime log is missing exit_summary")
if fixture_name == "fixture_hardened_first_heal":
    before_path = pathlib.Path(f"{log_path}.pre_fork")
    if not before_path.is_file():
        raise SystemExit("runtime log fork probe is missing the pre-fork inode")
    before_entries = list(LogParser(strict=True).parse_file(before_path))
    before_issues = LogValidator().validate(before_entries, expected_mode=mode)
    if before_issues:
        rendered = "; ".join(
            f"line {issue.line}: {issue.message}" for issue in before_issues
        )
        raise SystemExit(f"pre-fork runtime log validation failed: {rendered}")
    child_pids = {entry.pid for entry in entries if entry.pid is not None}
    parent_pids = {entry.pid for entry in before_entries if entry.pid is not None}
    if len(child_pids) != 1 or len(parent_pids) != 1:
        raise SystemExit(
            f"fork probe expected one child pid and one parent pid; "
            f"child={sorted(child_pids)} parent={sorted(parent_pids)}"
        )
    if not child_pids.isdisjoint(parent_pids):
        raise SystemExit(
            "fork child kept the parent's inherited runtime-log descriptor "
            "instead of reopening the rotated path"
        )
    all_entries = entries + before_entries
    for label, stream_entries in (("child", entries), ("parent", before_entries)):
        sequences = [entry.raw.get("seq") for entry in stream_entries]
        if any(type(seq) is not int or seq <= 0 for seq in sequences):
            raise SystemExit(
                f"{mode} {label} runtime log has invalid sequence values: {sequences!r}"
            )
        if len(sequences) != len(set(sequences)):
            raise SystemExit(
                f"{mode} {label} runtime log has duplicate sequence values: "
                f"{sequences!r}"
            )
    invalid_repair_symbols = [
        entry
        for entry in all_entries
        if entry.event == "repair"
        and (
            not isinstance(entry.raw.get("symbol"), str)
            or not entry.raw["symbol"].strip()
            or entry.raw["symbol"].strip().casefold() == "unknown"
        )
    ]
    if invalid_repair_symbols:
        rendered = ", ".join(
            f"line {entry.source_line}: {entry.raw.get('symbol')!r}"
            for entry in invalid_repair_symbols
        )
        raise SystemExit(f"runtime logs contain invalid repair symbols: {rendered}")
    repair_rows = [entry.raw for entry in all_entries if entry.event == "repair"]
    invalid_repair_errnos = [
        row.get("errno")
        for row in repair_rows
        if type(row.get("errno")) is not int
        or not -(2**31) <= row["errno"] < 2**31
    ]
    if invalid_repair_errnos:
        raise SystemExit(
            f"runtime repair rows have invalid decision-owned errno values: "
            f"{invalid_repair_errnos!r}"
        )
    denial_rows = [entry.raw for entry in all_entries if entry.event == "deny"]
    if mode == "hardened":
        invalid_repair_addresses = [
            row.get("address")
            for row in repair_rows
            if not isinstance(row.get("address"), str)
            or re.fullmatch(r"0x[0-9a-fA-F]+", row["address"]) is None
        ]
        if invalid_repair_addresses:
            raise SystemExit(
                "hardened fixture repair rows have invalid primary addresses: "
                f"{invalid_repair_addresses!r}"
            )
        invalid_hints = [
            row.get("addr_hint")
            for row in denial_rows
            if not isinstance(row.get("addr_hint"), str)
            or re.fullmatch(r"0x[0-9a-fA-F]+", row["addr_hint"]) is None
        ]
        if invalid_hints:
            raise SystemExit(
                f"hardened denial rows have invalid addr_hint values: {invalid_hints!r}"
            )
    else:
        disclosed_addresses = [row["address"] for row in repair_rows if "address" in row]
        if disclosed_addresses:
            raise SystemExit(
                f"{mode} repair rows disclosed hardened-only address values: "
                f"{disclosed_addresses!r}"
            )
        disclosed_hints = [row["addr_hint"] for row in denial_rows if "addr_hint" in row]
        if disclosed_hints:
            raise SystemExit(
                f"{mode} denial rows disclosed hardened-only addr_hint values: "
                f"{disclosed_hints!r}"
            )
    def event_signature(entry):
        if entry.event == "repair":
            return (
                "repair",
                entry.raw.get("api_family"),
                entry.call,
                entry.action,
                entry.raw.get("signal_context"),
                entry.raw.get("signal_context_known"),
            )
        if entry.event == "deny":
            return (
                "deny",
                entry.raw.get("api_family"),
                entry.call,
                entry.raw.get("reason"),
                entry.raw.get("errno"),
                entry.raw.get("signal_context"),
                entry.raw.get("signal_context_known"),
            )
        return (entry.event,)

    normal_deny = ("deny", "Signal", "kill", "invalid_signal_number", 22, False, True)
    signal_deny = ("deny", "Signal", "pthread_kill", "invalid_signal_number", 22, True, True)
    child_expected = [signal_deny, normal_deny, ("exit_summary",)]
    parent_expected = [signal_deny, normal_deny, normal_deny]
    if mode == "hardened":
        signal_repair = ("repair", "string_memory", "strlen", "ReturnSafeDefault", True, True)
        normal_repair = ("repair", "string_memory", "memcpy", "ClampSize", False, True)
        parent_expected = [
            signal_repair,
            signal_deny,
            normal_repair,
            normal_deny,
            normal_deny,
        ]
        child_expected = [
            signal_repair,
            signal_deny,
            normal_repair,
            normal_deny,
            ("exit_summary",),
        ]

    rate_limit = 1024
    rate_limit_attempts = 1100
    rate_limited = rate_limit_attempts - rate_limit
    parent_expected.extend([normal_deny] * rate_limit)
    parent_expected.append(("exit_summary",))

    parent_actual = [event_signature(entry) for entry in before_entries]
    child_actual = [event_signature(entry) for entry in entries]
    if parent_actual != parent_expected:
        raise SystemExit(
            f"{mode} parent runtime event sequence mismatch: "
            f"expected={parent_expected!r} actual={parent_actual!r}"
        )
    if child_actual != child_expected:
        raise SystemExit(
            f"{mode} child runtime event sequence mismatch: "
            f"expected={child_expected!r} actual={child_actual!r}"
        )

    parent_summary = before_entries[-1].raw
    child_summary = entries[-1].raw
    expected_parent_counters = {
        "total_heals": 2 if mode == "hardened" else 0,
        "size_clamps": 1 if mode == "hardened" else 0,
        "safe_defaults": 1 if mode == "hardened" else 0,
        "denials": 3 + rate_limit_attempts,
        "runtime_log_dropped_records": rate_limited,
        "runtime_log_rate_limited_records": rate_limited,
        "runtime_log_admission_clock_failures": 0,
    }
    expected_child_counters = {
        "total_heals": 4 if mode == "hardened" else 0,
        "size_clamps": 2 if mode == "hardened" else 0,
        "safe_defaults": 2 if mode == "hardened" else 0,
        "denials": 4,
        "runtime_log_dropped_records": 0,
        "runtime_log_rate_limited_records": 0,
        "runtime_log_admission_clock_failures": 0,
    }
    for field, expected in expected_parent_counters.items():
        if parent_summary.get(field) != expected:
            raise SystemExit(
                f"{mode} parent summary {field} expected {expected}, "
                f"got {parent_summary.get(field)!r}"
            )
    for field, expected in expected_child_counters.items():
        if child_summary.get(field) != expected:
            raise SystemExit(
                f"{mode} child summary {field} expected {expected}, "
                f"got {child_summary.get(field)!r}"
            )
    parent, child = parent_summary["pid"], child_summary["pid"]
    local = local_counters(child_summary)
    if (parent_summary.get("counter_scope") != "image"
            or child_summary.get("counter_parent_pid") != parent or local is None
            or local["total_heals"] != (2 if mode == "hardened" else 0)
            or local["denials"] != 2 or local["runtime_log_written_records"] != len(entries) - 1):
        raise SystemExit(f"{mode} inconsistent fork attribution: {local!r}")
    accounting = RuntimeAccounting()
    for entry in all_entries:
        accounting.record(entry)
    report = accounting.report([parent, child])
    if (report["exact"] is not None or report["processes"][child]["issues"]
            or "runtime_log_dropped_records" not in report["processes"][parent]["issues"]):
        raise SystemExit(f"{mode} failed to isolate parent suppression: {report!r}")
PY
}

validate_quiet_fork() {
  local mode="$1" bin="$2" case_dir="$3" scenario dir
  local runner=()
  read -r -a runner <<< "${FIXTURE_RUNNER}"
  for scenario in quiet-fork quiet-fork-exit; do
    dir="${case_dir}/${scenario}"
    mkdir -p "${dir}" || return 1
    timeout "${TIMEOUT_SECONDS}" env FRANKENLIBC_MODE="${mode}" \
      FRANKENLIBC_LOG="${dir}/runtime.jsonl" LD_PRELOAD="${LIB_PATH}" \
      "${runner[@]}" "${bin}" "--${scenario}" > "${dir}/pids.txt" || return 1
  done
  python3 -B - "${ROOT}" "${case_dir}" "${mode}" <<'PY'
import json
from pathlib import Path
import subprocess
import sys

root, case_dir, mode = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
for scenario in ("quiet-fork", "quiet-fork-exit"):
    directory = case_dir / scenario
    parent, child = (directory / "pids.txt").read_text().split()
    result = subprocess.run([
        sys.executable, "-B", str(root / "scripts/gentoo/analyze-logs.py"), str(directory),
        "--expected-pid", parent, "--expected-pid", child, "--require-complete", "--json-only",
    ], stdout=subprocess.PIPE, text=True)
    report = json.loads(result.stdout)["runtime_accounting"]
    print(scenario, json.dumps(report, sort_keys=True))
    processes = report["processes"]
    if set(processes) != {parent, child} or processes[parent]["issues"]:
        raise SystemExit(f"{mode} {scenario} invalid parent evidence or PID inventory")
    if scenario == "quiet-fork":
        expected = int(mode == "hardened")
        if (result.returncode or not report["complete"]
                or processes[child]["parent_pid"] != int(parent)
                or processes[child]["local"]["total_heals"] or processes[child]["local"]["denials"]
                or report["exact"] != dict(healing_attempts=expected, repair_decisions=expected,
                                           policy_denials=0, observations=0, abi_denials=1)):
            raise SystemExit(f"{mode} quiet child duplicated inherited events")
    elif (result.returncode != 1 or report["complete"] or report["exact"] is not None
          or processes[child]["local"] is not None or processes[child]["issues"] != ["missing_summary"]):
        raise SystemExit(f"{mode} incomplete child lifetime was not detected")
PY
}

run_fixture() {
  local mode="$1"
  local bin="$2"
  local name
  name="$(basename "${bin}")"
  local case_dir="${RUN_DIR}/${mode}/${name}"
  local runtime_log="${case_dir}/runtime.jsonl"
  mkdir -p "${case_dir}"
  : > "${runtime_log}"
  : > "${case_dir}/runtime_log_validation.txt"

  total=$((total + 1))
  local start_ns
  start_ns="$(date +%s%N)"

  set +e
  launch_fixture "${mode}" "${bin}" "${case_dir}"
  local rc=$?
  set -e

  if [[ "${rc}" -eq 0 && ( "${name}" == fixture_malloc || "${name}" == fixture_malloc_stress ) ]] &&
      ! cmp -s "${case_dir}/provider.tsv" <(printf '%s\t%s\n' "${mode}" "${LIB_PATH}"); then
    echo "Missing or mismatched allocator binding for ${mode} ${LIB_PATH}" >> "${case_dir}/runtime_log_validation.txt"
    rc=86
  fi
  if [[ "${rc}" -eq 0 ]]; then
    set +e
    validate_runtime_log "${runtime_log}" "${name}" "${mode}" \
      > "${case_dir}/runtime_log_validation.txt" 2>&1
    local validation_rc=$?
    set -e
    if [[ "${validation_rc}" -ne 0 ]]; then
      rc=86
    elif [[ "${name}" == fixture_hardened_first_heal ]]; then
      validate_quiet_fork "${mode}" "${bin}" "${case_dir}" \
        >> "${case_dir}/runtime_log_validation.txt" 2>&1 || rc=86
    fi
  fi

  local end_ns
  end_ns="$(date +%s%N)"
  local elapsed_ns=$((end_ns - start_ns))

  echo "${rc}" > "${case_dir}/exit_code"

  local refs_json
  if [[ -f "${runtime_log}.pre_fork" ]]; then
    refs_json="$(printf '["%s/%s/stdout.txt","%s/%s/stderr.txt","%s/%s/exit_code","%s/%s/runtime.jsonl","%s/%s/runtime.jsonl.pre_fork","%s/%s/runtime_log_validation.txt"]' "${mode}" "${name}" "${mode}" "${name}" "${mode}" "${name}" "${mode}" "${name}" "${mode}" "${name}" "${mode}" "${name}")"
  else
    refs_json="$(printf '["%s/%s/stdout.txt","%s/%s/stderr.txt","%s/%s/exit_code","%s/%s/runtime.jsonl","%s/%s/runtime_log_validation.txt"]' "${mode}" "${name}" "${mode}" "${name}" "${mode}" "${name}" "${mode}" "${name}" "${mode}" "${name}")"
  fi

  if [[ "${rc}" -eq 0 ]]; then
    passes=$((passes + 1))
    echo "[PASS] mode=${mode} ${name}"
    emit_trace "info" "fixture_result" "${mode}" "${name}" "fixture_exit_code" "pass" 0 "${elapsed_ns}" "${refs_json}"
  elif [[ "${rc}" -eq 124 || "${rc}" -eq 125 ]]; then
    fails=$((fails + 1))
    echo "[FAIL] mode=${mode} ${name} (timeout ${TIMEOUT_SECONDS}s)"
    emit_trace "error" "fixture_result" "${mode}" "${name}" "timeout" "fail" "${rc}" "${elapsed_ns}" "${refs_json}"
  else
    fails=$((fails + 1))
    echo "[FAIL] mode=${mode} ${name} (exit ${rc})"
    emit_trace "error" "fixture_result" "${mode}" "${name}" "nonzero_exit" "fail" "${rc}" "${elapsed_ns}" "${refs_json}"
  fi
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi

set -euo pipefail
shopt -s nullglob
init_fixture_suite "$@"
prepare_fixtures

for mode in strict hardened; do
  echo "--- Mode: ${mode} ---"
  for bin in "${fixture_bins[@]}"; do
    run_fixture "${mode}" "${bin}"
  done
  echo ""
done

# Keep the digests with the result they describe. Hash full byte streams, even
# when the human-readable previews are truncated.
sha256sum --quiet -c "${RUN_DIR}/inputs.sha256"
python3 - "${ROOT}" "${RUN_DIR}" "${BEAD_ID}" "${LIB_PATH}" "${FIXTURE_RUNNER}" \
  "${total}" "${passes}" "${fails}" "${matched_sources[@]}" <<'PY'
import hashlib
import json
import os
import sys
from pathlib import Path

root, run, bead, lib, runner = sys.argv[1:6]
root, run = Path(root), Path(run)
sources = {Path(p).stem: Path(p) for p in sys.argv[9:]}

def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

traces = {}
for line in (run / 'trace.jsonl').read_text().splitlines():
    event = json.loads(line)
    if event['event'] == 'fixture_result':
        key = event['symbol'], event['mode']
        if key in traces:
            raise SystemExit(f"duplicate execution: {key}")
        traces[key] = event

results = {
    'run_id': run.name,
    'bead_id': bead,
    'lib_path': lib,
    'lib_sha256': digest(Path(lib)),
    'runner': runner,
    'runner_sha256': digest(root / 'scripts/c_fixture_suite.sh'),
    'fixture_builds_sha256': digest(run / 'builds.json'),
    'spec_sha256': digest(root / 'tests/conformance/c_fixture_spec.json'),
    'allocator_header_sha256': digest(root / 'tests/integration/allocator_provider.h'),
    'total': int(sys.argv[6]),
    'passes': int(sys.argv[7]),
    'fails': int(sys.argv[8]),
    'trace_log': str((run / 'trace.jsonl').relative_to(root)),
    'artifact_index': str((run / 'artifact_index.json').relative_to(root)),
    'fixtures': []
}
if claim_run := os.environ.get("FLC_CLAIM_RECON_RUN_ID"):
    results["claim_run"] = claim_run

for mode in ['strict', 'hardened']:
    for name, source in sorted(sources.items()):
        name_dir = run / mode / name
        rc = int((name_dir / 'exit_code').read_text())
        event = traces.pop((name, mode))
        results['fixtures'].append({
            'name': name,
            'mode': mode,
            'trace_id': event['trace_id'],
            'duration_ns': event['latency_ns'],
            'source_sha256': digest(source),
            'binary_sha256': digest(run / 'bin' / name),
            'stdout_sha256': digest(name_dir / 'stdout.txt'),
            'stderr_sha256': digest(name_dir / 'stderr.txt'),
            'runtime_sha256': digest(name_dir / 'runtime.jsonl'),
            'exit_code': rc,
            'pass': rc == 0,
            'stdout': (name_dir / 'stdout.txt').read_text(errors='replace').strip()[:500],
            'stderr': (name_dir / 'stderr.txt').read_text(errors='replace').strip()[:500]
        })

if traces or len(results['fixtures']) != results['total']:
    raise SystemExit('fixture execution count mismatch')
with (run / 'results.json').open('x') as f:
    json.dump(results, f, indent=2)
PY

summary_refs="$(printf '["%s","%s"]' "${TRACE_FILE#"$ROOT"/}" "${RUN_DIR#"$ROOT"/}/results.json")"
if [[ "${fails}" -eq 0 ]]; then
  emit_trace "info" "run_summary" "strict+hardened" "c_fixture_suite" "aggregate_exit" "pass" 0 0 "${summary_refs}"
else
  emit_trace "error" "run_summary" "strict+hardened" "c_fixture_suite" "aggregate_exit" "fail" "${fails}" 0 "${summary_refs}"
fi

python3 - "${ROOT}" "${RUN_DIR}" "${ARTIFACT_INDEX}" "${RUN_ID}" "${BEAD_ID}" <<'PY'
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import sys

root = Path(sys.argv[1])
run_dir = Path(sys.argv[2])
index_path = Path(sys.argv[3])
run_id = sys.argv[4]
bead_id = sys.argv[5]

def sha256_hex(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

paths = []
for rel in ("results.json", "trace.jsonl", "builds.json", "inputs.sha256"):
    p = run_dir / rel
    if p.exists():
        paths.append(p)

for pattern in (
    "signal_trampoline_order.txt",
    "strict/fixture_*/stdout.txt",
    "strict/fixture_*/stderr.txt",
    "strict/fixture_*/exit_code",
    "strict/fixture_*/runtime.jsonl",
    "strict/fixture_*/runtime.jsonl.pre_fork",
    "strict/fixture_*/runtime_log_validation.txt",
    "hardened/fixture_*/stdout.txt",
    "hardened/fixture_*/stderr.txt",
    "hardened/fixture_*/exit_code",
    "hardened/fixture_*/runtime.jsonl",
    "hardened/fixture_*/runtime.jsonl.pre_fork",
    "hardened/fixture_*/runtime_log_validation.txt",
    "*_compile.log",
):
    paths.extend(sorted(run_dir.glob(pattern)))

artifacts = []
for path in paths:
    rel = path.relative_to(root).as_posix()
    if rel.endswith(".jsonl") or rel.endswith(".jsonl.pre_fork"):
        kind = "log"
    elif rel.endswith("results.json"):
        kind = "report"
    elif rel.endswith("_compile.log"):
        kind = "compile_log"
    elif rel.endswith("stdout.txt"):
        kind = "stdout"
    elif rel.endswith("stderr.txt"):
        kind = "stderr"
    elif rel.endswith("runtime_log_validation.txt"):
        kind = "validation"
    elif rel.endswith("exit_code"):
        kind = "status"
    else:
        kind = "artifact"

    artifacts.append(
        {
            "path": rel,
            "kind": kind,
            "sha256": sha256_hex(path),
            "size_bytes": path.stat().st_size,
            "description": "c fixture suite artifact",
        }
    )

payload = {
    "index_version": 1,
    "run_id": run_id,
    "bead_id": bead_id,
    "generated_utc": datetime.now(timezone.utc).isoformat(),
    "artifacts": artifacts,
}
index_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
PY

echo "=== Summary ==="
echo "Total: ${total} | Passes: ${passes} | Fails: ${fails}"
echo "Results: ${RUN_DIR}/results.json"
echo "Trace: ${TRACE_FILE}"
echo "Artifact index: ${ARTIFACT_INDEX}"

if [[ "${fails}" -gt 0 ]]; then
  echo ""
  echo "c_fixture_suite: FAILED"
  exit 1
fi

echo ""
echo "c_fixture_suite: PASS"
