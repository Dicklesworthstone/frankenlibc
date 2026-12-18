#!/usr/bin/env bash
# check_healing_oracle.sh — live deployed-ABI healing gate (bd-l93x.4)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "${ROOT}"
unset LD_PRELOAD LD_AUDIT

# CI already measured the release. A direct invocation uses the same
# preflight and RCH-built probe before reserving a worker for the Rust tests.
prepare_inputs() {
  python3 -B - <<'PY'
import subprocess
import sys

sys.path.insert(0, "scripts")
from ws8_build import prepare_healing_inputs

try:
    print(*prepare_healing_inputs())
except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as exc:
    print(f"Cannot prepare healing inputs: {exc}", file=sys.stderr)
    sys.exit(2)
PY
}

if [[ $# == 0 ]]; then
  command -v rch >/dev/null || { echo "FAIL: rch is required" >&2; exit 1; }
  pins="$(prepare_inputs)"
  read -r library_sha probe_sha <<< "$pins"
  export RCH_BUILD_TIMEOUT_SEC="${RCH_BUILD_TIMEOUT_SEC:-1800}"
  exec rch exec --require-remote --job --result-dir target/conformance -- \
    bash scripts/check_healing_oracle.sh --worker "$library_sha" "$probe_sha"
elif [[ $# == 1 && "$1" == --prepare ]]; then
  prepare_inputs
  exit 0
elif [[ $# == 3 && "$1" == --worker && "$2" =~ ^[0-9a-f]{64}$ && "$3" =~ ^[0-9a-f]{64}$ ]]; then
  export FRANKENLIBC_HEALING_LIBRARY="$ROOT/ci-artifacts/$2.elf" E2E_EXPECTED_LIBRARY_SHA256="$2"
  export FRANKENLIBC_HEALING_PROBE="$ROOT/ci-artifacts/$3.elf" E2E_EXPECTED_HEALING_PROBE_SHA256="$3"
elif [[ $# != 1 || "$1" != --verify-only ]]; then
  echo "usage: $0 [--prepare | --verify-only]" >&2
  exit 2
fi
: "${FRANKENLIBC_HEALING_LIBRARY:?explicit release ABI library required}"
: "${FRANKENLIBC_HEALING_PROBE:?explicit compiled C probe required}"
if [[ -n "${FRANKENLIBC_E2E_LIB_PATH:-}" && ! "$FRANKENLIBC_HEALING_LIBRARY" -ef "$FRANKENLIBC_E2E_LIB_PATH" ]]; then
  echo "FAIL: conflicting healing and E2E library pins" >&2
  exit 2
fi
verify_pin() {
  local path="$1" expected="$2" actual
  [[ -n "$expected" ]] || return 0
  actual="$(sha256sum -- "$path")"
  if [[ ! "$expected" =~ ^[0-9a-f]{64}$ || "${actual%% *}" != "$expected" ]]; then
    echo "FAIL: healing input SHA-256 mismatch: $path" >&2
    exit 2
  fi
}
verify_pin "$FRANKENLIBC_HEALING_LIBRARY" "${E2E_EXPECTED_LIBRARY_SHA256:-}"
verify_pin "$FRANKENLIBC_HEALING_PROBE" "${E2E_EXPECTED_HEALING_PROBE_SHA256:-}"
OUT_DIR="${FRANKENLIBC_HEALING_OUT_DIR:-${ROOT}/target/conformance}"
BASELINE="${ROOT}/tests/conformance/healing_oracle_report.v1.json"
CURRENT="${OUT_DIR}/healing_oracle.current.v1.json"
REPORT="${OUT_DIR}/healing_oracle_gate.report.json"
LOG="${OUT_DIR}/healing_oracle.log.jsonl"
GATE_LOG="${OUT_DIR}/healing_oracle_gate.log.jsonl"
SOURCE_MANIFEST="${OUT_DIR}/healing_build_sources.sha256"

mkdir -p "${OUT_DIR}"

if [[ "${1:-}" != "--verify-only" ]]; then
# Bind a build invocation to actual source bytes, including dirty working-tree
# changes. A revision alone would incorrectly identify an uncommitted fix.
{
  sha256sum Cargo.toml Cargo.lock rust-toolchain.toml scripts/check_healing_oracle.sh \
    tests/integration/fixture_malloc.c tests/integration/allocator_provider.h
  rg --files -0 crates .cargo | sort -z | xargs -0 sha256sum
} > "${SOURCE_MANIFEST}"
git rev-parse HEAD > "${OUT_DIR}/healing_source_revision.txt"
fi

if [[ ! -f "${BASELINE}" ]]; then
  echo "FAIL: baseline report missing at ${BASELINE}" >&2
  exit 1
fi

if [[ "${1:-}" != "--verify-only" ]]; then
BUILD_DIR="${CARGO_TARGET_DIR:-${ROOT}/target}"
# Bound compiler memory on shared workers; this does not change test coverage.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
cargo build --locked --keep-going -p frankenlibc-harness --bin harness --target-dir "${BUILD_DIR}"
export FRANKENLIBC_HARNESS_BIN="${BUILD_DIR}/debug/harness"
cargo test --no-fail-fast -p frankenlibc-harness --lib healing_oracle --target-dir "${BUILD_DIR}" \
  2>&1 | tee "${OUT_DIR}/healing_unit_tests.log"
rg -q 'test result: ok\. [1-9][0-9]* passed;' "${OUT_DIR}/healing_unit_tests.log"
cargo test --no-fail-fast -p frankenlibc-harness --test verify_membrane_cli_contract_test --target-dir "${BUILD_DIR}" \
  2>&1 | tee "${OUT_DIR}/healing_cli_tests.log"
rg -q 'test result: ok\. [1-9][0-9]* passed;' "${OUT_DIR}/healing_cli_tests.log"
cargo test --no-fail-fast -p frankenlibc-harness --test healing_oracle_test --target-dir "${BUILD_DIR}" \
  2>&1 | tee "${OUT_DIR}/healing_integration_tests.log"
rg -q 'test result: ok\. [1-9][0-9]* passed;' "${OUT_DIR}/healing_integration_tests.log"
fi

# Verification-only still executes every C case and checks every observation.
# It requires explicit artifacts and makes no claim that it built them.
: "${FRANKENLIBC_HARNESS_BIN:?explicit harness binary required}"

# A compatibility-only lookup must reach the requested file. Exercise the
# loader separately so a failure here cannot be mistaken for a failed repair.
# Use the libc mapped by an unpreloaded process, including on multiarch hosts.
host_libc=$(env -u LD_AUDIT -u LD_PRELOAD python3 - <<'PY'
from pathlib import Path
paths = {line.split(None, 5)[-1].strip() for line in Path("/proc/self/maps").read_text().splitlines()
         if line.endswith("/libc.so.6")}
if len(paths) != 1:
    raise SystemExit("FAIL: could not identify host libc")
print(paths.pop())
PY
)
lookup_log="${OUT_DIR}/healing_cfree_lookup.log"
timeout --signal=KILL 10s env -u LD_AUDIT -u LD_PRELOAD -u FRANKENLIBC_MODE \
  "${FRANKENLIBC_HEALING_PROBE}" --check-cfree-lookup "$host_libc" | tee "$lookup_log"
for mode in strict hardened; do
  timeout --signal=KILL 10s env -u LD_AUDIT LD_PRELOAD="${FRANKENLIBC_HEALING_LIBRARY}" \
    FRANKENLIBC_MODE="${mode}" "${FRANKENLIBC_HEALING_PROBE}" \
    --check-cfree-lookup "${FRANKENLIBC_HEALING_LIBRARY}" | tee -a "$lookup_log"
done

# Every new subprocess must echo this run's ID. A successful no-op must
# never be able to certify an old report and log left in the output directory.
FRANKENLIBC_HEALING_RUN_ID=$(python3 -c 'import secrets; print(secrets.token_hex(16))')
export FRANKENLIBC_HEALING_RUN_ID
RUN_CMD=("${FRANKENLIBC_HARNESS_BIN}" verify-membrane
  --library "${FRANKENLIBC_HEALING_LIBRARY}"
  --probe "${FRANKENLIBC_HEALING_PROBE}"
  --mode both
  --campaign healing_oracle
  --fail-on-mismatch
)

"${RUN_CMD[@]}" --output "${CURRENT}" --log "${LOG}"
verify_pin "$FRANKENLIBC_HEALING_LIBRARY" "${E2E_EXPECTED_LIBRARY_SHA256:-}"
verify_pin "$FRANKENLIBC_HEALING_PROBE" "${E2E_EXPECTED_HEALING_PROBE_SHA256:-}"
if [[ "${1:-}" != "--verify-only" ]]; then
  sha256sum --check --quiet "${SOURCE_MANIFEST}"
fi

if [[ ! -s "${CURRENT}" ]]; then
  echo "FAIL: generated current report missing or empty at ${CURRENT}" >&2
  exit 1
fi
if ! jq empty "${CURRENT}" >/dev/null 2>&1; then
  echo "FAIL: generated current report is not valid JSON at ${CURRENT}" >&2
  exit 1
fi

python3 - "${BASELINE}" "${CURRENT}" "${REPORT}" "${GATE_LOG}" "${LOG}" \
  "${FRANKENLIBC_HEALING_LIBRARY}" "${FRANKENLIBC_HEALING_PROBE}" \
  "${FRANKENLIBC_HARNESS_BIN}" "$host_libc" "$lookup_log" <<'PY'
import hashlib
import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

baseline_path, current_path, report_path, gate_log_path, log_path, library, probe, harness, host, lookup_log = sys.argv[1:]
run_id = os.environ["FRANKENLIBC_HEALING_RUN_ID"]
version = {"x86_64": "GLIBC_2.2.5", "aarch64": "GLIBC_2.17"}[platform.machine()]

with open(baseline_path, "r", encoding="utf-8") as f:
    baseline = json.load(f)
with open(current_path, "r", encoding="utf-8") as f:
    current = json.load(f)

required_top = ["schema_version", "bead", "campaign", "mode", "summary", "cases"]
required_summary = [
    "total_cases",
    "passed",
    "failed",
    "detected",
    "repaired",
    "posix_valid",
    "evidence_logged",
    "pass_rate_percent",
]

def check_shape(doc, name):
    issues = []
    for key in required_top:
        if key not in doc:
            issues.append(f"{name}: missing top-level key '{key}'")
    if doc.get("schema_version") != "v1":
        issues.append(f"{name}: schema_version must be v1")
    if doc.get("bead") != "bd-l93x.4":
        issues.append(f"{name}: bead must be bd-l93x.4")
    if not isinstance(doc.get("cases"), list):
        issues.append(f"{name}: cases must be an array")
    if not isinstance(doc.get("summary"), dict):
        issues.append(f"{name}: summary must be object")
    else:
        for key in required_summary:
            if key not in doc["summary"]:
                issues.append(f"{name}: summary missing '{key}'")
    return issues

shape_issues = check_shape(baseline, "baseline") + check_shape(current, "current")

baseline_cases = {row["trace_id"]: row for row in baseline.get("cases", []) if "trace_id" in row}
current_cases = {row["trace_id"]: row for row in current.get("cases", []) if "trace_id" in row}

regressions = []
for trace_id, row in current_cases.items():
    if trace_id not in baseline_cases:
        continue
    old_status = baseline_cases[trace_id].get("status")
    new_status = row.get("status")
    if old_status == "pass" and new_status != "pass":
        regressions.append({
            "trace_id": trace_id,
            "case_id": row.get("case_id"),
            "symbol": row.get("symbol"),
            "mode": row.get("mode"),
            "old_status": old_status,
            "new_status": new_status,
        })

missing_from_current = [trace_id for trace_id in baseline_cases if trace_id not in current_cases]

rows = current.get("cases", [])
summary = current.get("summary", {})
computed = {
    "total_cases": len(rows),
    "passed": sum(1 for row in rows if row.get("status") == "pass"),
    "failed": sum(1 for row in rows if row.get("status") != "pass"),
    "detected": sum(1 for row in rows if row.get("detected") is True),
    "repaired": sum(1 for row in rows if row.get("repaired") is True),
    "posix_valid": sum(1 for row in rows if row.get("posix_valid") is True),
    "evidence_logged": sum(1 for row in rows if row.get("evidence_logged") is True),
}

summary_mismatches = []
for key, value in computed.items():
    if type(summary.get(key)) is not int or summary.get(key) != value:
        summary_mismatches.append(f"summary.{key}={summary.get(key)} != computed={value}")
rate = 100.0 * computed["passed"] / len(rows) if rows else 0.0
if summary.get("pass_rate_percent") != rate:
    summary_mismatches.append(f"wrong pass_rate_percent, expected {rate}")

mode_values = {row.get("mode") for row in rows}
mode_coverage_ok = mode_values == {"strict", "hardened"} and all(
    sum(row.get("mode") == mode for row in rows) == 14 for mode in mode_values
)

# A green aggregate cannot stand in for the observation of a specific repair.
evidence_errors = []
lookups = Path(lookup_log).read_text().splitlines()
if lookups != [f"cfree: default=absent {version}=resolved GLIBC_0.0=absent provider={path}"
               for path in (host, library, library)]:
    evidence_errors.append("missing or incorrect host/strict/hardened cfree lookup")
if len(baseline_cases) != 28 or len(baseline["cases"]) != 28 or current_cases.keys() != baseline_cases.keys():
    evidence_errors.append("expected the exact 28 baseline traces")
library, probe = str(Path(library).resolve(strict=True)), str(Path(probe).resolve(strict=True))
if (current.get("library") != library or current.get("campaign") != "healing_oracle" or
        current.get("mode") != "both"):
    evidence_errors.append("wrong library, campaign or mode")

def matches(left, right, fields):
    # Python otherwise considers false == 0 and true == 1, even inside dicts.
    return all(k in left and k in right and
               json.dumps(left[k], sort_keys=True) == json.dumps(right[k], sort_keys=True)
               for k in fields)

def valid_observation(obs, expected, hardened):
    # The strict control watches the same numeric action as its fault case.
    # The counter delta, not the action ID, distinguishes a repair.
    if not matches(obs, expected, ("case_id", "mode", "action", "errno", "value", "prefix", "nul")):
        return False
    before, after = obs.get("counter_before"), obs.get("counter_after")
    if not all(type(n) is int and 0 <= n < (1 << 64) - 1 for n in (before, after)):
        return False
    if after - before != int(hardened) or type(obs.get("same_pointer")) is not bool:
        return False
    if hardened and obs["action"] == 5 and obs["same_pointer"]:
        return False
    # Guard contents can vary between processes. Check bounds and preservation
    # without baking a process-specific canary into the expected results.
    for key in ("guard_before", "guard_after"):
        guard = obs.get(key)
        if not isinstance(guard, list) or len(guard) != 8 or not all(
                type(byte) is int and 0 <= byte <= 255 for byte in guard):
            return False
    if obs["action"] in (1, 2):
        return obs["guard_after"] == (obs["guard_before"] if hardened else list(b"IJKLMNOP"))
    return True

with open(log_path, encoding="utf-8") as f:
    events = [json.loads(line) for line in f if line.strip()]
records = [e for e in events if e["event"] == "healing_oracle.case_result"]
by_id = {e["trace_id"]: e for e in records}
if len(records) != 28 or len(by_id) != 28 or by_id.keys() != current_cases.keys():
    evidence_errors.append("expected exactly one log record per live trace")
if (len(events) != 29 or events[-1]["event"] != "healing_oracle.summary" or
        events[-1].get("outcome") != "pass" or events[-1].get("mode") != "both" or
        not matches(events[-1]["details"], summary, required_summary)):
    evidence_errors.append("expected one matching final summary")
hashes = {key: hashlib.sha256(Path(path).read_bytes()).hexdigest()
          for key, path in [("library_sha256", library), ("probe_sha256", probe)]}
if any(current.get(key) != value for key, value in hashes.items()):
    evidence_errors.append("report does not match library and probe")
for trace, row in current_cases.items():
    expected = baseline_cases.get(trace, {})
    event = by_id.get(trace, {})
    detail = event.get("details", {})
    obs = row.get("observation") or {}
    if obs.get("run_id") != run_id:
        evidence_errors.append(f"{trace}: missing or stale healing run ID")
    if obs.get("cfree_version") != (version if row.get("symbol") == "cfree" else None):
        evidence_errors.append(f"{trace}: incorrect cfree lookup version")
    hardened = row.get("mode") == "hardened"
    if not matches(row, expected, ("case_id", "mode", "symbol", "api_family", "condition",
                                    "input_kind", "posix_valid", "expected_action", "evidence_kind")):
        evidence_errors.append(f"{trace}: case contract changed")
    command = ["timeout", "--signal=KILL", "10s", "env", f"LD_PRELOAD={library}",
               f"FRANKENLIBC_MODE={row.get('mode')}", probe, "--healing-case",
               row.get("case_id"), library]
    if row.get("command") != command or type(row.get("exit_code")) is not int or row["exit_code"] != 0:
        evidence_errors.append(f"{trace}: invalid probe invocation")
    if (type(event.get("latency_ns")) is not int or event["latency_ns"] <= 0 or
        detail.get("latency_measured") is not True or
        detail.get("latency_scope") != "probe_subprocess" or
        type(detail.get("counter_delta")) is not int or detail["counter_delta"] != int(hardened)):
        evidence_errors.append(f"{trace}: invalid subprocess duration or counter delta")
    if any(detail.get(k) != value for k, value in hashes.items()):
        evidence_errors.append(f"{trace}: missing or mismatched artifact hash")
    if (event.get("mode") != row.get("mode") or event.get("outcome") != "pass" or
        event.get("symbol") != row.get("symbol") or event.get("healing_action") != row.get("expected_action") or
        not matches(detail, row, ("case_id", "command", "observation", "exit_code", "condition",
            "expected_action", "observed_action", "contract_valid", "evidence_logged", "detected",
            "repaired", "posix_valid", "evidence_kind"))):
        evidence_errors.append(f"{trace}: report and case log disagree")
    if (row.get("observed_action") != row.get("expected_action") or
        row.get("detected") is not hardened or row.get("repaired") is not hardened or
        row.get("contract_valid") is not True or row.get("evidence_logged") is not True or
        not valid_observation(obs, expected.get("observation", {}), hardened)):
        evidence_errors.append(f"{trace}: wrong action, counter delta or observation")

def digest(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

# Defaults alone missed string copies that logged a denial after writing.
# Use a fresh process for every disposition, with no inherited mode or log.
policy_cases = []
for case_id, action, code in (
    ("buffer-overflow-strcpy", "TruncateWithNull", 2),
    ("buffer-overflow-strncpy", "ClampSize", 1),
    ("bounds-exceeded-memcpy", "ClampSize", 1),
    ("bounds-exceeded-memmove", "ClampSize", 1),
):
    symbol = case_id.rsplit("-", 1)[1]
    controls = [("deny", "deny"), ("heal", "heal"), ("escalate", "escalate")]
    if symbol in ("strcpy", "strncpy"):
        controls.extend([("log_only", "log_only"), ("deny,UnknownKind=deny", "heal")])
    for spec, expected_policy in controls:
        policy_log = Path(report_path).parent / f"policy-{run_id}-{len(policy_cases)}.jsonl"
        env = {
            "FRANKENLIBC_HEALING_RUN_ID": run_id, "FRANKENLIBC_MODE": "hardened",
            "FRANKENLIBC_LOG": str(policy_log), "LD_PRELOAD": library,
            "FRANKENLIBC_HEALING_ACTION_POLICY": f"{action}={spec}",
        }
        cmd = [probe, "--healing-case", case_id, library]
        item = {"case_id": case_id, "policy": env["FRANKENLIBC_HEALING_ACTION_POLICY"],
                "command": cmd, "log": str(policy_log), "passed": False}
        policy_cases.append(item)
        try:
            proc = subprocess.run(cmd, env=env, capture_output=True, timeout=10, check=False)
            item.update(exit_code=proc.returncode, stderr=proc.stderr.decode(errors="replace"))
            if proc.returncode:
                raise ValueError(f"probe exited {proc.returncode}")
            observation = json.loads(proc.stdout)
            item["observation"] = observation
            item["log_sha256"] = digest(policy_log)
            policy_records = [json.loads(line) for line in policy_log.read_bytes().splitlines()]
            repairs = [r for r in policy_records if r.get("symbol") == symbol and r.get("event") == "repair"]
            if len(repairs) != 1:
                raise ValueError(f"expected one repair record, got {len(repairs)}")
            repair = repairs[0]
            blocked = expected_policy in ("deny", "log_only")
            expected_prefix = 0 if blocked else 7 if code == 2 else 8
            expected_nul = 7 if not blocked and code == 2 else -1
            outcome = {"deny": "deny", "log_only": "observe"}.get(expected_policy, "repair")
            if (observation["case_id"] != case_id or observation["run_id"] != run_id
                    or observation["mode"] != "hardened" or observation["action"] != code
                    or observation["counter_after"] - observation["counter_before"] != 1
                    or observation["errno"] != 0 or observation["value"] != 1
                    or len(observation["guard_before"]) != 8
                    or observation["guard_after"] != observation["guard_before"]):
                raise ValueError("case, counter, return, errno or guard mismatch")
            if (repair["runtime_mode"] != "hardened" or repair["healing_action"] != action
                    or repair["action_policy"] != expected_policy or repair["outcome"] != outcome):
                raise ValueError("policy record mismatch")
            if (observation["prefix"], observation["nul"]) != (expected_prefix, expected_nul):
                raise ValueError(f"observed prefix/NUL {observation['prefix']}/{observation['nul']}, "
                                 f"expected {expected_prefix}/{expected_nul}")
            if repair["details"]["truncated" if code == 2 else "clamped"] != expected_prefix:
                raise ValueError("recorded byte count differs from observed effect")
            item["passed"] = True
        except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as exc:
            item["error"] = str(exc)
            evidence_errors.append(f"{case_id} {spec}: {exc}")

if len(policy_cases) != 16 or any(digest(path) != hashes[key] for key, path in
                                  (("library_sha256", library), ("probe_sha256", probe))):
    evidence_errors.append("incomplete policy matrix or changed library/probe")

report = {
    "schema_version": "v1",
    "bead": "bd-l93x.4",
    "run_id": run_id,
    "policy_cases": policy_cases,
    "cfree_lookup": {
        "version": version,
        "host": host,
        "preload": library,
        "modes": ["strict", "hardened"],
        "log": lookup_log,
    },
    "hashes": {**hashes, "host_sha256": digest(host), "harness_sha256": digest(harness),
               "lookup_sha256": digest(lookup_log), "baseline_sha256": digest(baseline_path),
               "log_sha256": digest(log_path), "current_sha256": digest(current_path)},
    "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    "artifacts": {
        "baseline": baseline_path,
        "current": current_path,
    },
    "checks": {
        "shape_valid": "pass" if not shape_issues else "fail",
        "no_pass_to_nonpass_regressions": "pass" if not regressions else "fail",
        "no_missing_baseline_cases": "pass" if not missing_from_current else "fail",
        "summary_consistent": "pass" if not summary_mismatches else "fail",
        "strict_and_hardened_covered": "pass" if mode_coverage_ok else "fail",
        "case_evidence_matches": "pass" if not evidence_errors else "fail",
    },
    "counts": {
        "policy_cases": len(policy_cases),
        "policy_passed": sum(case["passed"] for case in policy_cases),
        "baseline_case_count": len(baseline_cases),
        "current_case_count": len(current_cases),
        "regression_count": len(regressions),
        "missing_from_current_count": len(missing_from_current),
    },
    "shape_issues": shape_issues,
    "evidence_errors": evidence_errors,
    "summary_mismatches": summary_mismatches,
    "regressions": regressions,
    "missing_from_current": missing_from_current[:100],
}

with open(report_path, "w", encoding="utf-8") as f:
    json.dump(report, f, indent=2, sort_keys=True)

gate_log = {
    "run_id": run_id,
    "hashes": report["hashes"],
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "trace_id": "bd-l93x.4::healing_oracle_gate",
    "level": "INFO",
    "event": "healing_oracle_gate",
    "mode": "strict+hardened",
    "api_family": "membrane",
    "symbol": "healing_oracle",
    "decision_path": "generate->compare->report",
    "healing_action": "none",
    "errno": 0,
    "latency_ns": 0,
    "artifact_refs": [baseline_path, current_path, report_path],
    "case_count": len(rows),
    "pass_count": computed["passed"],
    "fail_count": computed["failed"],
    "policy_case_count": len(policy_cases),
    "policy_fail_count": sum(not case["passed"] for case in policy_cases),
}
with open(gate_log_path, "w", encoding="utf-8") as f:
    f.write(json.dumps(gate_log, sort_keys=True) + "\n")
    for event in records:
        # Retain the original case log and bind each gate record to the
        # additional artifacts checked here, including the host control.
        event["run_id"] = run_id
        event["hashes"] = report["hashes"]
        event["evidence_id"] = f'{run_id}/{event["trace_id"]}'
        if event.get("symbol") == "cfree":
            event["cfree_lookup"] = report["cfree_lookup"]
        f.write(json.dumps(event, sort_keys=True) + "\n")

if shape_issues:
    print("FAIL: healing oracle shape issues detected", file=sys.stderr)
    for issue in shape_issues:
        print(f"  - {issue}", file=sys.stderr)
    sys.exit(1)
if regressions:
    print(f"FAIL: found {len(regressions)} pass->nonpass regressions", file=sys.stderr)
    sys.exit(1)
if missing_from_current:
    print(
        f"FAIL: current report missing {len(missing_from_current)} baseline cases",
        file=sys.stderr,
    )
    sys.exit(1)
if summary_mismatches:
    print("FAIL: summary consistency issues detected", file=sys.stderr)
    for issue in summary_mismatches:
        print(f"  - {issue}", file=sys.stderr)
    sys.exit(1)
if not mode_coverage_ok:
    print("FAIL: strict+hardened coverage missing in current report", file=sys.stderr)
    sys.exit(1)
if evidence_errors:
    for issue in evidence_errors:
        print(f"FAIL: {issue}", file=sys.stderr)
    sys.exit(1)
if len(rows) != 28 or computed["failed"] != 0:
    print("FAIL: expected 28 executed, passing live ABI cases", file=sys.stderr)
    sys.exit(1)
if any(not row.get("observation") or row.get("exit_code") != 0 for row in rows):
    print("FAIL: missing successful subprocess observations", file=sys.stderr)
    sys.exit(1)

print(
    "PASS: healing oracle gate "
    f"(cases={len(rows)}, pass={computed['passed']}, fail={computed['failed']}, policy={len(policy_cases)})"
)
PY

echo "PASS: wrote healing oracle report ${REPORT}"
echo "PASS: wrote healing oracle gate log ${GATE_LOG}"
