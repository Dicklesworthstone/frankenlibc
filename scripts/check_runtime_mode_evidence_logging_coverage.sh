#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
CONTRACT="${RUNTIME_MODE_EVIDENCE_LOGGING_COVERAGE_CONTRACT:-$ROOT/tests/conformance/runtime_mode_evidence_logging_coverage.v1.json}"
REPORT="${RUNTIME_MODE_EVIDENCE_LOGGING_COVERAGE_REPORT:-$ROOT/target/conformance/runtime_mode_evidence_logging_coverage.report.json}"
LOG="${RUNTIME_MODE_EVIDENCE_LOGGING_COVERAGE_LOG:-$ROOT/target/conformance/runtime_mode_evidence_logging_coverage.log.jsonl}"
MODE="validate-only"

if [[ $# -gt 0 ]]; then
  case "$1" in
    --validate-only)
      MODE="validate-only"
      shift
      ;;
    *)
      MODE="unknown:$1"
      shift
      ;;
  esac
fi

if [[ $# -gt 0 ]]; then
  MODE="unknown:$1"
fi

mkdir -p "$(dirname "$REPORT")" "$(dirname "$LOG")"

python3 - "$ROOT" "$CONTRACT" "$REPORT" "$LOG" "$MODE" <<'PY'
import hashlib
import json
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

root = pathlib.Path(sys.argv[1])
contract_path = pathlib.Path(sys.argv[2])
report_path = pathlib.Path(sys.argv[3])
log_path = pathlib.Path(sys.argv[4])
mode = sys.argv[5]
start_ns = time.time_ns()

EXPECTED_SCHEMA = "runtime_mode_evidence_logging_coverage.v1"
EXPECTED_BEAD = "bd-0agsk.11"
EXPECTED_COMMAND = "scripts/check_runtime_mode_evidence_logging_coverage.sh --validate-only"
EXPECTED_TODOS = {"TODO-0701", "TODO-0702", "TODO-0703"}
REQUIRED_CAMPAIGNS = {
    "harness_conformance_matrix_isolated",
    "harness_kernel_regression_report",
    "shadow_run_candidate_replay",
    "standalone_link_run_smoke",
    "c_fixture_suite",
    "ld_preload_smoke",
    "e2e_suite",
}
LAUNCHER = "scripts/c_fixture_suite.sh"
FIXTURES = ("fixture_plain", "fixture_startup", "fixture_malloc",
            "fixture_malloc_stress", "fixture_hardened_first_heal")
launches = []


def load_json(path: pathlib.Path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def git_head() -> str:
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True,
                                       stderr=subprocess.DEVNULL).strip()
    except subprocess.CalledProcessError:
        return "unknown"


def now_utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def finish(outcome: str, signature: str, message: str, **summary):
    summary.update(launches=launches, launch_count=len(launches),
                   failure_count=int(outcome != "pass"))
    report = {
        "schema_version": "runtime_mode_evidence_logging_coverage.report.v1",
        "bead": EXPECTED_BEAD,
        "trace_id": f"runtime-mode-evidence-logging-coverage-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{id(summary)}",
        "source_commit": git_head(),
        "mode": mode,
        "outcome": outcome,
        "failure_signature": signature,
        "message": message,
        "contract": str(contract_path),
        "duration_ms": (time.time_ns() - start_ns) // 1_000_000,
        "summary": summary,
    }
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    log_path.write_text(
        json.dumps(
            {
                "timestamp": now_utc(),
                "event": "runtime_mode_evidence_logging_coverage_validated"
                if outcome == "pass"
                else "runtime_mode_evidence_logging_coverage_failed",
                "bead": EXPECTED_BEAD,
                "trace_id": report["trace_id"],
                "outcome": outcome,
                "failure_signature": signature,
                "contract": str(contract_path),
                "summary": summary,
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    if outcome != "pass":
        raise SystemExit(f"FAIL[{signature}]: {message}")


def fail(signature: str, message: str, **summary):
    finish("fail", signature, message, **summary)


def require(condition: bool, signature: str, message: str, **summary):
    if not condition:
        fail(signature, message, **summary)


def as_non_empty_string(value, field: str) -> str:
    require(isinstance(value, str) and value.strip(), "field_missing", f"{field} must be a non-empty string", field=field)
    return value


def check_dispatch(text):
    # Bound the check to the production call chain. A matching comment,
    # unrelated helper or old command elsewhere cannot satisfy this check.
    def body(name):
        matches = re.findall(rf"^{name}\(\) \{{\n(.*?)^\}}$", text, re.M | re.S)
        require(len(matches) == 1, "fixture_dispatch", f"expected one {name} definition")
        return matches[0]

    caller = body("run_fixture")
    require(re.search(r'^  set \+e\n  launch_fixture "\$\{mode\}" "\$\{bin\}" "\$\{case_dir\}"\n  local rc=\$\?$', caller, re.M)
            and re.search(r'^for mode in strict hardened; do\n.*?\n  for bin in "\$\{fixture_bins\[@\]\}"; do\n    run_fixture "\$\{mode\}" "\$\{bin\}"$', text, re.M),
            "fixture_dispatch", "suite no longer calls the witnessed launch for both modes")
    lines = body("launch_fixture").replace("\\\n", " ").splitlines()
    commands = [line for line in lines if line.lstrip().startswith("timeout ")]
    require(len(commands) == 1, "fixture_dispatch", "expected one bounded timeout launch")
    try:
        words = shlex.split(commands[0], comments=True)
    except ValueError as exc:
        fail("fixture_dispatch", str(exc))
    require(any(word.startswith("FRANKENLIBC_MODE=") for word in words),
            "fixture_mode_missing", "missing mode on fixture launch")
    require("FRANKENLIBC_MODE=${mode}" in words, "fixture_mode_mismatch", "wrong mode assignment")
    require("LD_PRELOAD=${preload}" in words, "fixture_preload_mismatch", "wrong preload assignment")
    require("${RUNNER_ARGV[@]}" in words, "fixture_runner_missing", "fixture runner dropped")
    require(words == ["timeout", "${TIMEOUT_SECONDS}", "/bin/sh", "-c",
                      r'printf "%s\n" "$$" > "$1" || exit 125; shift; exec "$@"',
                      "fixture", "${case_dir}/pid.txt", "env", "FRANKENLIBC_MODE=${mode}",
                      "FRANKENLIBC_LOG=${runtime_log}", "LD_PRELOAD=${preload}",
                      "${fixture_env[@]}", "${RUNNER_ARGV[@]}", "${bin}",
                      ">", "${case_dir}/stdout.txt", "2>", "${case_dir}/stderr.txt"],
            "fixture_dispatch", "unexpected timeout, environment, argument or capture order")


# Read only the fields the launcher owns. The child reads this program from
# stdin so the command still ends in exactly one executable, with no flags.
CHILD = r"""
import json, os, sys
keys = ("FRANKENLIBC_MODE", "FRANKENLIBC_LOG", "LD_PRELOAD", "FRANKENLIBC_TEST_LIBRARY",
        "FRANKENLIBC_ALLOCATOR_PROVIDER", "FRANKENLIBC_ALLOCATOR_RECORD", "FLC_PROBE_ROUTE")
mapped = {line.split()[-1] for line in open("/proc/self/maps") if "/" in line}
# timeout is still waiting for us. Its argv retains the runner prefix even
# when the runner has already exec'd the child. Exclude env assignments.
with open(f"/proc/{os.getppid()}/cmdline", "rb") as stream:
    args = os.fsdecode(stream.read()).rstrip("\0").split("\0")
index = args.index("env") + 1
while index < len(args) and args[index].startswith(("FRANKENLIBC_", "LD_PRELOAD=")):
    index += 1
print(json.dumps(dict(pid=os.getpid(), argv=sys.orig_argv, launch_argv=args[index:],
                      env={key: os.getenv(key) for key in keys},
                      providers=[path for path in os.getenv("LD_PRELOAD", "").split(":")
                                 if os.path.realpath(path) in mapped])))
"""


def probe_launches():
    suite = root / LAUNCHER
    check_dispatch(suite.read_text())
    directory = pathlib.Path(tempfile.mkdtemp(prefix="fixture launch ", dir=report_path.parent)).resolve()
    # Use real, available host libraries. Mapping them proves loader delivery,
    # but says nothing about FrankenLibC's internal runtime mode.
    maps = pathlib.Path("/proc/self/maps").read_text().splitlines()
    def library(stem):
        paths = {line.split()[-1] for line in maps if f"/{stem}.so." in line}
        require(len(paths) == 1, "fixture_probe_setup", f"expected one mapped {stem}")
        return paths.pop()

    # shutil loads these in the checker. Neither is a normal dependency of
    # the small child above, unlike libm and libz.
    provider = library("libbz2")
    digest = hashlib.sha256(pathlib.Path(provider).read_bytes()).hexdigest()
    injector = directory / "fixture_hardened_first_heal_fork_signal_injector.so"
    injector.symlink_to(library("liblzma"))
    for name in FIXTURES:
        (directory / name).symlink_to(sys.executable)

    routes = {"direct": [], "prefix": ["env", "FLC_PROBE_ROUTE=prefix"]}
    qemu = shutil.which("qemu-x86_64", path="/usr/bin:/bin")
    if qemu and shutil.which("readelf"):
        headers = subprocess.check_output(["readelf", "-lW", qemu], text=True,
                                          env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, timeout=5)
        if "INTERP" not in headers:
            routes["qemu"] = [qemu, "-cpu", "Nehalem", "-E", "FLC_PROBE_ROUTE=qemu"]

    for route, runner in routes.items():
        for declared, inherited in (("strict", "hardened"), ("hardened", "strict")):
            for name in FIXTURES if route == "direct" else ("fixture_startup",):
                case = directory / route / declared / name
                case.mkdir(parents=True)
                binary = str(directory / name)
                preload = [provider]
                if name == "fixture_hardened_first_heal":
                    preload.append("./" + injector.name)
                allocator = name in ("fixture_malloc", "fixture_malloc_stress")
                row = dict(campaign="c_fixture_suite", fixture=name, route=route,
                           declared_mode=declared, inherited_mode=inherited, observed_mode=None,
                           runtime_mode=None, runtime_evidence="host_loader_only",
                           provider=provider, provider_sha256=digest,
                           diagnostics=str(case), failure_code="none")
                launches.append(row)
                # Do not let a caller's mode, runner, Python, shell startup or
                # loader variables supply evidence to the probe.
                env = dict(PATH="/usr/bin:/bin", TZ="Pacific/Auckland", FRANKENLIBC_MODE=inherited,
                           LIB_PATH=provider, BIN_DIR=".", TIMEOUT_SECONDS="5",
                           FIXTURE_RUNNER=" ".join(runner))
                def verify(ok, code):
                    if not ok:
                        row["failure_code"] = code
                        fail(code, f"{route}/{declared}/{name} diagnostics in {case}")

                with (case / "launcher.stderr").open("xb") as stderr:
                    try:
                        result = subprocess.run(
                            ["bash", "-euc", 'source "$1"; launch_fixture "$2" "$3" "$4"',
                             "probe", str(suite), declared, binary, str(case)],
                            cwd=directory, env=env, input=CHILD, text=True,
                            stdout=subprocess.DEVNULL, stderr=stderr, timeout=10)
                    except subprocess.TimeoutExpired:
                        verify(False, "fixture_launch_timeout")
                row["exit_code"] = result.returncode
                verify(result.returncode == 0, "fixture_launch_failed")
                output = case / "stdout.txt"
                verify(output.is_file(), "fixture_child_missing")
                raw = output.read_bytes()
                row["child_sha256"] = hashlib.sha256(raw).hexdigest()
                try:
                    child = json.loads(raw)
                except ValueError:
                    verify(False, "fixture_child_missing")
                verify(isinstance(child, dict) and type(child.get("pid")) is int and child["pid"] > 0
                       and isinstance(child.get("env"), dict), "fixture_child_missing")
                pid = case / "pid.txt"
                verify(pid.is_file() and pid.read_bytes() == f"{child['pid']}\n".encode(),
                       "fixture_pid_mismatch")
                observed = child["env"]
                row.update(pid=child["pid"], observed_mode=observed.get("FRANKENLIBC_MODE"),
                           argv=child.get("launch_argv"), child_argv=child.get("argv"),
                           providers=child.get("providers"))
                verify(child.get("argv") == [binary], "fixture_binary_mismatch")
                verify(row["observed_mode"] == declared, "fixture_mode_mismatch")
                verify(row["argv"] == runner + [binary]
                       and observed.get("FLC_PROBE_ROUTE") == (None if route == "direct" else route),
                       "fixture_runner_missing")
                verify(observed.get("FRANKENLIBC_LOG") == str(case / "runtime.jsonl"), "fixture_log_mismatch")
                verify(observed.get("LD_PRELOAD") == ":".join(preload) and child.get("providers") == preload
                       and not (case / "stderr.txt").read_bytes(),
                       "fixture_preload_mismatch")
                verify(observed.get("FRANKENLIBC_TEST_LIBRARY") == (provider if name == "fixture_startup" else None)
                       and observed.get("FRANKENLIBC_ALLOCATOR_PROVIDER") == (provider if allocator else None)
                       and observed.get("FRANKENLIBC_ALLOCATOR_RECORD") == (str(case / "provider.tsv") if allocator else None),
                       "fixture_provider_mismatch")
    return sorted(routes)


if mode != "validate-only":
    fail("unknown_mode", f"only --validate-only is supported; got {mode}")

require(contract_path.is_file(), "contract_missing", f"missing contract: {contract_path}")
contract = load_json(contract_path)
require(contract.get("schema_version") == EXPECTED_SCHEMA, "schema_version", "unexpected schema_version", actual=contract.get("schema_version"))
require(contract.get("generated_by_bead") == EXPECTED_BEAD, "generated_by_bead", "unexpected generated_by_bead", actual=contract.get("generated_by_bead"))
require(set(contract.get("source_todo_ids", [])) == EXPECTED_TODOS, "todo_set_drift", "source TODO ids drifted", actual=contract.get("source_todo_ids"))
require(contract.get("canonical_command") == EXPECTED_COMMAND, "canonical_command", "unexpected canonical_command", actual=contract.get("canonical_command"))

inputs = contract.get("input_artifacts")
require(isinstance(inputs, list) and inputs, "input_artifact_missing", "missing input inventory")
for rel in inputs:
    as_non_empty_string(rel, "input_artifact")
    require((root / rel).is_file(), "input_artifact_missing", f"input artifact missing: {rel}", artifact=rel)
for rel in ("docs/architecture_investigation_todo.md", "tests/conformance/architecture_todo_reconciliation.v1.json",
            "tests/conformance/runtime_env_inventory.v1.json", "scripts/gentoo/log_parser.py",
            "scripts/gentoo/log_validator.py", "scripts/gentoo/log_stats.py", "scripts/ws8_build.py"):
    require(rel in inputs, "input_artifact_missing", f"missing validation input: {rel}", artifact=rel)

policy = contract.get("coverage_policy", {})
require(policy.get("env_key") == "FRANKENLIBC_MODE", "policy_env_key", "coverage policy must target FRANKENLIBC_MODE")
require(set(policy.get("allowed_modes", [])) == {"strict", "hardened"}, "policy_allowed_modes", "allowed modes must be strict+hardened")
require(policy.get("process_immutable_after_startup") is True, "policy_immutability", "process immutability must be explicit")
require(policy.get("subprocess_rows_must_override_inherited_mode") is True, "policy_override", "subprocess override policy must be explicit")
require(policy.get("startup_evidence_required") is True, "policy_startup_evidence", "startup evidence policy must be explicit")
require(policy.get("trace_id_required") is True, "policy_trace_id", "trace id policy must be explicit")
require(policy.get("ambient_tz_dependency_allowed") is False, "policy_tz", "ambient TZ dependency must be forbidden")
require(policy.get("mismatch_behavior_required") is True, "policy_mismatch", "mismatch behavior policy must be explicit")

rows = contract.get("coverage_rows")
require(isinstance(rows, list) and rows, "coverage_rows_missing", "coverage_rows must be non-empty")
campaign_ids = [as_non_empty_string(row.get("campaign_id"), f"coverage_rows[{idx}].campaign_id") for idx, row in enumerate(rows)]
require(set(campaign_ids) == REQUIRED_CAMPAIGNS, "campaign_set_drift", "coverage campaign set drifted", declared=campaign_ids, expected=sorted(REQUIRED_CAMPAIGNS))
require(len(campaign_ids) == len(set(campaign_ids)), "duplicate_campaign", "coverage campaign ids must be unique", declared=campaign_ids)

for idx, row in enumerate(rows):
    prefix = f"coverage_rows[{idx}]"
    campaign_id = as_non_empty_string(row.get("campaign_id"), f"{prefix}.campaign_id")
    as_non_empty_string(row.get("launch_surface"), f"{prefix}.launch_surface")
    as_non_empty_string(row.get("subprocess_launcher"), f"{prefix}.subprocess_launcher")
    as_non_empty_string(row.get("startup_evidence_event"), f"{prefix}.startup_evidence_event")
    mismatch = as_non_empty_string(row.get("mismatch_behavior"), f"{prefix}.mismatch_behavior")
    trace_template = as_non_empty_string(row.get("evidence_trace_id_template"), f"{prefix}.evidence_trace_id_template")
    require(row.get("sets_frankenlibc_mode") is True, "mode_env_not_set", f"{campaign_id}: FRANKENLIBC_MODE must be set before subprocess launch", campaign_id=campaign_id)
    require(row.get("logs_startup_mode") is True, "startup_evidence_missing", f"{campaign_id}: startup-mode evidence is required", campaign_id=campaign_id)
    require("mode" in trace_template or "runtime_mode" in trace_template or "{seq}" in trace_template, "trace_id_mode_blind", f"{campaign_id}: trace id template must include mode/runtime/seq join key", campaign_id=campaign_id, trace_template=trace_template)
    require(mismatch != "none", "mismatch_behavior_missing", f"{campaign_id}: mismatch behavior must be explicit", campaign_id=campaign_id)

    controls = row.get("ambient_env_controls", {})
    require(controls.get("tz_dependency") is False, "ambient_tz_dependency", f"{campaign_id}: runtime-mode coverage must not depend on ambient TZ", campaign_id=campaign_id)
    require(controls.get("inherited_frankenlibc_mode_is_overridden") is True, "inherited_mode_not_overridden", f"{campaign_id}: inherited FRANKENLIBC_MODE must be overridden", campaign_id=campaign_id)

    source_checks = row.get("source_checks")
    require(isinstance(source_checks, list) and source_checks, "source_checks_missing", f"{campaign_id}: source_checks must be non-empty", campaign_id=campaign_id)
    if campaign_id == "c_fixture_suite":
        require([check.get("path") for check in source_checks] == [LAUNCHER, "scripts/ws8_build.py"],
                "fixture_dispatch", "fixture evidence must bind to the production suite and runtime validation")
    for check_idx, check in enumerate(source_checks):
        rel = as_non_empty_string(check.get("path"), f"{prefix}.source_checks[{check_idx}].path")
        path = root / rel
        require(path.is_file(), "source_path_missing", f"{campaign_id}: source path missing: {rel}", campaign_id=campaign_id, path=rel)
        require(rel in inputs, "input_artifact_missing", f"source absent from input inventory: {rel}")
        text = path.read_text(encoding="utf-8")
        tokens = check.get("tokens")
        require(isinstance(tokens, list) and tokens, "source_tokens_missing", f"{campaign_id}: source tokens must be non-empty", campaign_id=campaign_id, path=rel)
        for token in tokens:
            token = as_non_empty_string(token, f"{prefix}.source_checks[{check_idx}].token")
            require(token in text, "source_token_missing", f"{campaign_id}: source token missing in {rel}: {token}", campaign_id=campaign_id, path=rel, token=token)

summary = contract.get("summary", {})
require(summary.get("coverage_row_count") == len(rows), "summary_row_count", "summary coverage_row_count drifted", declared=summary.get("coverage_row_count"), actual=len(rows))
require(summary.get("subprocess_row_count") == len(rows), "summary_subprocess_count", "summary subprocess_row_count drifted", declared=summary.get("subprocess_row_count"), actual=len(rows))
require(summary.get("startup_evidence_row_count") == len(rows), "summary_startup_count", "summary startup_evidence_row_count drifted", declared=summary.get("startup_evidence_row_count"), actual=len(rows))
require(summary.get("ambient_tz_dependent_row_count") == 0, "summary_tz_count", "summary ambient_tz_dependent_row_count must stay zero", declared=summary.get("ambient_tz_dependent_row_count"))
require(summary.get("mismatch_behavior_row_count") == len(rows), "summary_mismatch_count", "summary mismatch_behavior_row_count drifted", declared=summary.get("mismatch_behavior_row_count"), actual=len(rows))

negative_signatures = {
    test.get("expected_failure_signature")
    for test in contract.get("negative_tests", [])
    if isinstance(test, dict)
}
for signature in ["startup_evidence_missing", "ambient_tz_dependency", "source_token_missing",
                  "fixture_mode_missing", "fixture_mode_mismatch", "fixture_preload_mismatch",
                  "fixture_runner_missing", "fixture_child_missing", "fixture_pid_mismatch", "fixture_provider_mismatch",
                  "fixture_log_mismatch"]:
    require(signature in negative_signatures, "negative_test_missing", f"missing negative test declaration for {signature}", expected_signature=signature)

try:
    routes = probe_launches()
except (OSError, subprocess.SubprocessError) as exc:
    fail("fixture_probe_setup", str(exc))

finish(
    "pass",
    "none",
    "runtime-mode evidence logging coverage validated",
    coverage_rows=len(rows),
    campaigns=sorted(campaign_ids),
    routes=routes,
    startup_evidence_rows=summary.get("startup_evidence_row_count"),
)
PY

echo "PASS: runtime-mode evidence logging coverage validated"
