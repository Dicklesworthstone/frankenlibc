#!/usr/bin/env bash
# check_interactive_dashboard_inspector.sh — E2E & PTY gate for bd-reality-202609-lx578q.64 / .65
# Drives the optional frankentui-ui interactive dashboard through a real pseudo-terminal (PTY)
# and redirected stdout, compares projections against an independent raw-JSONL computation,
# checks all named negative controls, verifies existing machine-readable outputs, and asserts
# zero companion UI dependencies in shipped runtime crates.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
HARNESS_BIN="${FRANKENLIBC_HARNESS_BIN:-}"
REPORT="$REPO_ROOT/target/conformance/interactive_dashboard_inspector.report.json"
LOG="$REPO_ROOT/target/conformance/interactive_dashboard_inspector.log.jsonl"
FEATURE_FLAGS="${FRANKENLIBC_INSPECTOR_FEATURES:-default(asupersync-tooling,frankentui-ui)}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --harness-bin)
            HARNESS_BIN="$2"
            shift 2
            ;;
        --report)
            REPORT="$2"
            shift 2
            ;;
        --log)
            LOG="$2"
            shift 2
            ;;
        --features)
            FEATURE_FLAGS="$2"
            shift 2
            ;;
        -h|--help)
            echo "usage: $0 [--harness-bin path] [--report path] [--log path] [--features label]"
            exit 0
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

if [ -z "$HARNESS_BIN" ]; then
    for cand in \
        "$REPO_ROOT/target/debug/harness" \
        "$REPO_ROOT/target/release/harness" \
        "${CARGO_TARGET_DIR:-/nonexistent}/debug/harness" \
        "${CARGO_TARGET_DIR:-/nonexistent}/release/harness"; do
        if [ -x "$cand" ]; then
            HARNESS_BIN="$cand"
            break
        fi
    done
fi

if [ -z "$HARNESS_BIN" ] || [ ! -x "$HARNESS_BIN" ]; then
    echo "FAIL: compiled harness binary not found (pass --harness-bin or set FRANKENLIBC_HARNESS_BIN)" >&2
    exit 1
fi

mkdir -p "$(dirname "$REPORT")" "$(dirname "$LOG")"

python3 - "$REPO_ROOT" "$HARNESS_BIN" "$REPORT" "$LOG" "$FEATURE_FLAGS" <<'PY'
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import pathlib
import pty
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time
from datetime import datetime, timezone

repo_root = pathlib.Path(sys.argv[1]).resolve()
harness_bin = pathlib.Path(sys.argv[2]).resolve()
report_path = pathlib.Path(sys.argv[3]).resolve()
log_path = pathlib.Path(sys.argv[4]).resolve()
feature_flags = sys.argv[5]


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


try:
    source_commit = subprocess.check_output(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        text=True,
        stderr=subprocess.DEVNULL,
    ).strip()
except Exception:
    source_commit = "unknown"

binary_hash = sha256_file(harness_bin)
source_hash = sha256_file(
    repo_root / "crates" / "frankenlibc-harness" / "src" / "observability_dashboard.rs"
)


def set_winsize(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


def read_available(fd: int, wait_s: float = 0.5) -> str:
    chunks: list[bytes] = []
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        r, _, _ = select.select([fd], [], [], 0.05)
        if not r:
            if chunks:
                break
            continue
        try:
            data = os.read(fd, 65536)
        except OSError:
            break
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def independent_project_raw_jsonl(jsonl_path: pathlib.Path) -> dict:
    """Independently compute deduplicated row counts, parity numerator/denominator,
    latency scope breakdown, repair sums, and disable reasons directly from raw JSONL."""
    valid_sources = {"fixture_check", "independent_reference", "actual_c_execution"}
    cases: dict[tuple[str, str, str, str, str], dict] = {}
    truncated = 0
    for raw in jsonl_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if not isinstance(obj, dict):
                truncated += 1
                continue
        except json.JSONDecodeError:
            truncated += 1
            continue
        key = (
            str(obj.get("run_id") or obj.get("scenario_id") or "default_run"),
            str(obj.get("provider") or obj.get("reference_provider") or obj.get("controller_id") or "unknown_provider"),
            str(obj.get("mode") or obj.get("runtime_mode") or "unknown").lower(),
            str(obj.get("family") or obj.get("api_family") or "unknown"),
            str(obj.get("case_id") or obj.get("case") or obj.get("symbol") or "unknown"),
        )
        fp = json.dumps(obj, sort_keys=True, separators=(",", ":"))
        rec = cases.setdefault(
            key,
            {
                "fps": set(),
                "outcome": "unknown",
                "source": "unknown",
                "stale": False,
                "paired_lat": [],
                "stress_lat": [],
                "repairs": 0,
                "repair_cost_ns": 0,
            },
        )
        if fp in rec["fps"]:
            continue
        rec["fps"].add(fp)
        if obj.get("stale") or str(obj.get("run_freshness", "")).lower() == "stale":
            rec["stale"] = True
        src = str(obj.get("evidence_source") or "").lower()
        if obj.get("copied_rpc_text") or obj.get("rpc_copied_text") or "rpc_copied" in src:
            src = "rpc_copied_text"
        elif obj.get("missing_reference") or obj.get("reference_present") is False:
            src = "missing_reference"
        elif not src and isinstance(obj.get("pass"), bool):
            src = "legacy_boolean_no_provenance"
        elif not src:
            src = "unknown"
        rec["source"] = src

        raw_out = str(obj.get("outcome") or "").lower()
        exp_e = obj.get("expected_errno")
        act_e = obj.get("actual_errno") if "actual_errno" in obj else obj.get("errno")
        exp_o = obj.get("expected_output") if "expected_output" in obj else obj.get("expected")
        act_o = obj.get("actual_output") if "actual_output" in obj else obj.get("actual")
        if src in {"rpc_copied_text", "missing_reference", "legacy_boolean_no_provenance"}:
            rec["outcome"] = "unknown"
        elif raw_out in {"skip", "skipped"}:
            rec["outcome"] = "skip"
        elif src == "expected_policy_divergence" or raw_out == "expected_policy_divergence":
            rec["outcome"] = "expected_policy_divergence"
        elif exp_e is not None and act_e is not None and exp_e != act_e:
            rec["outcome"] = "fail" if src in valid_sources else "unknown"
        elif src not in valid_sources:
            rec["outcome"] = "unknown"
        elif exp_o is not None and act_o is not None and str(exp_o) != str(act_o):
            rec["outcome"] = "fail"
        elif raw_out in {"pass", "passed", "ok"}:
            rec["outcome"] = "pass"
        elif raw_out in {"fail", "failed", "error", "mismatch"}:
            rec["outcome"] = "fail"
        else:
            rec["outcome"] = "unknown"

        if "latency_ns" in obj and isinstance(obj["latency_ns"], int):
            if obj.get("stress_only") or str(obj.get("latency_scope", "")).lower() == "stress_only":
                rec["stress_lat"].append(obj["latency_ns"])
            else:
                rec["paired_lat"].append(obj["latency_ns"])
        if obj.get("healing_action"):
            cnt = int(obj.get("repair_count", 1))
            rec["repairs"] += cnt
            rec["repair_cost_ns"] += int(obj.get("repair_cost_ns", obj.get("latency_ns", 0)))

    counts = {"pass": 0, "fail": 0, "skip": 0, "expected_policy_divergence": 0, "unknown": 0}
    runs = set()
    provs = set()
    stale_cnt = 0
    paired_cases = 0
    stress_cases = 0
    repairs = 0
    repair_cost_ns = 0
    for key, rec in cases.items():
        runs.add(key[0])
        provs.add(key[1])
        counts[rec["outcome"]] += 1
        if rec["stale"]:
            stale_cnt += 1
        if rec["paired_lat"]:
            paired_cases += 1
        elif rec["stress_lat"]:
            stress_cases += 1
        repairs += rec["repairs"]
        repair_cost_ns += rec["repair_cost_ns"]

    denom = counts["pass"] + counts["fail"]
    reasons = []
    if denom == 0:
        reasons.append("zero_eligible_observations")
    if len(runs) > 1:
        reasons.append("mixed_run_ids")
    if len(provs) > 1:
        reasons.append("mixed_providers")
    if stale_cnt > 0:
        reasons.append("stale_run_present")
    return {
        "total_cases": len(cases),
        "pass_count": counts["pass"],
        "fail_count": counts["fail"],
        "skip_count": counts["skip"],
        "expected_policy_divergence_count": counts["expected_policy_divergence"],
        "unknown_count": counts["unknown"],
        "observed_parity_numerator": counts["pass"],
        "eligible_parity_denominator": denom,
        "parity_percentage_disabled": len(reasons) > 0,
        "parity_disable_reasons": reasons,
        "paired_latency_eligible_cases": paired_cases,
        "stress_only_latency_cases": stress_cases,
        "total_repairs": repairs,
        "total_repair_cost_ns": repair_cost_ns,
        "truncated_lines": truncated,
    }


records: list[dict] = []
failures: list[str] = []


def record_case(
    case_id: str,
    invocation: str,
    expected_outcome: str,
    actual_outcome: str,
    exit_code: int,
    duration_ms: int,
    terminal_dims: str,
    input_seq: str,
    selected_case_ids: list[str],
    expected_proj: dict,
    actual_proj: dict,
    first_failing_field: str | None = None,
) -> None:
    passed = (expected_outcome == actual_outcome) and (first_failing_field is None)
    if not passed:
        failures.append(f"{case_id}: {first_failing_field or actual_outcome}")
    records.append(
        {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "trace_id": f"interactive_inspector::{case_id}",
            "issue_id": "bd-reality-202609-lx578q.65",
            "case_id": case_id,
            "invocation": invocation,
            "source_commit": source_commit,
            "source_hash": source_hash,
            "binary_path": str(harness_bin),
            "binary_hash": binary_hash,
            "feature_flags": feature_flags,
            "terminal_dimensions": terminal_dims,
            "input_sequence": input_seq,
            "selected_case_ids": selected_case_ids,
            "expected_outcome": expected_outcome,
            "actual_outcome": actual_outcome,
            "expected_projection": expected_proj,
            "actual_projection": actual_proj,
            "exit_code": exit_code,
            "duration_ms": duration_ms,
            "first_failing_field": first_failing_field,
            "status": "pass" if passed else "fail",
        }
    )


tmp_dir = pathlib.Path(tempfile.mkdtemp(prefix="frankenlibc-inspector-e2e-"))
try:
    # 1. Valid comprehensive control with all parity/latency/healing/edge rows + PTY drive
    comprehensive = tmp_dir / "comprehensive.jsonl"
    comp_rows = [
        {
            "run_id": "e2e_run_1",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "string",
            "case_id": "shared_name",
            "symbol": "strlen",
            "evidence_source": "independent_reference",
            "outcome": "pass",
            "expected_output": "5",
            "actual_output": "5",
            "expected_errno": 0,
            "actual_errno": 0,
            "latency_ns": 110,
            "artifact_refs": ["tests/conformance/fixtures/string.json"],
        },
        # Duplicate record -> must NOT double count
        {
            "run_id": "e2e_run_1",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "string",
            "case_id": "shared_name",
            "symbol": "strlen",
            "evidence_source": "independent_reference",
            "outcome": "pass",
            "expected_output": "5",
            "actual_output": "5",
            "expected_errno": 0,
            "actual_errno": 0,
            "latency_ns": 110,
            "artifact_refs": ["tests/conformance/fixtures/string.json"],
        },
        # Same-named case in stdio with mismatched errno under matching output -> Fail
        {
            "run_id": "e2e_run_1",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "stdio",
            "case_id": "shared_name",
            "symbol": "fputs",
            "evidence_source": "actual_c_execution",
            "outcome": "pass",
            "expected_output": "EOF",
            "actual_output": "EOF",
            "expected_errno": 9,
            "actual_errno": 0,
            "latency_ns": 540,
            "artifact_refs": ["tests/integration/fixture_stdio.c"],
        },
        # Hardened costly repair failure with pointer + secret token
        {
            "run_id": "e2e_run_1",
            "provider": "glibc_2.39",
            "mode": "hardened",
            "family": "malloc",
            "case_id": "uaf_costly",
            "symbol": "free",
            "evidence_source": "actual_c_execution",
            "outcome": "fail",
            "expected_output": "abort 0x7fffdeadbeef00 token=s3cr3t Authorization: Bearer authjwt88",
            "actual_output": "healed 0x555512345678 Bearer myjwt99",
            "expected_errno": 0,
            "actual_errno": 22,
            "latency_ns": 1900,
            "healing_action": "QuarantineFree",
            "repair_count": 3,
            "repair_cost_ns": 5700,
            "artifact_refs": ["target/conformance/healing_oracle.current.v1.json"],
        },
        # Literal SKIP
        {
            "run_id": "e2e_run_1",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "math",
            "case_id": "literal_skip",
            "evidence_source": "fixture_check",
            "outcome": "skip",
        },
        # Absent reference -> Unknown (NOT skip, NOT pass)
        {
            "run_id": "e2e_run_1",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "math",
            "case_id": "absent_ref",
            "missing_reference": True,
            "outcome": "pass",
        },
        # Legacy boolean without provenance -> Unknown
        {
            "run_id": "e2e_run_1",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "ctype",
            "case_id": "legacy_bool",
            "pass": True,
        },
        # RPC with copied text -> Unknown (NOT pass)
        {
            "run_id": "e2e_run_1",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "net",
            "case_id": "rpc_copied",
            "evidence_source": "rpc_copied_text",
            "copied_rpc_text": True,
            "outcome": "pass",
        },
        # Expected policy divergence
        {
            "run_id": "e2e_run_1",
            "provider": "glibc_2.39",
            "mode": "hardened",
            "family": "malloc",
            "case_id": "expected_div",
            "evidence_source": "expected_policy_divergence",
            "outcome": "expected_policy_divergence",
            "healing_action": "ClampSize",
            "repair_count": 1,
            "repair_cost_ns": 350,
        },
        # Stress-only timing
        {
            "run_id": "e2e_run_1",
            "provider": "glibc_2.39",
            "mode": "hardened",
            "family": "malloc",
            "case_id": "stress_only_case",
            "evidence_source": "fixture_check",
            "outcome": "skip",
            "stress_only": True,
            "latency_ns": 88000,
        },
    ]
    comprehensive.write_text(
        "\n".join(json.dumps(r) for r in comp_rows) + '\n{"run_id":"truncated_tail',
        encoding="utf-8",
    )
    expected_indep = independent_project_raw_jsonl(comprehensive)

    # Case 1: Redirected stdout (no control escapes) + exact independent projection check
    t0 = time.monotonic()
    proj1_path = tmp_dir / "proj1.json"
    cmd1 = [
        str(harness_bin),
        "inspect-dashboard",
        "--input",
        str(comprehensive),
        "--width",
        "120",
        "--height",
        "36",
        "--json-out",
        str(proj1_path),
    ]
    res1 = subprocess.run(cmd1, capture_output=True, text=True, check=False)
    dur1 = int((time.monotonic() - t0) * 1000)
    proj1 = json.loads(proj1_path.read_text(encoding="utf-8")) if proj1_path.exists() else {}
    actual_sum = {k: proj1.get("summary", {}).get(k) for k in expected_indep}
    fail_field = None
    if res1.returncode != 0:
        fail_field = "exit_code"
    elif "\x1b" in res1.stdout:
        fail_field = "redirected_stdout_ansi_escape"
    elif "0x7fffdeadbeef00" in res1.stdout or "s3cr3t" in res1.stdout or "myjwt99" in res1.stdout or "authjwt88" in res1.stdout:
        fail_field = "unredacted_secret_or_pointer"
    else:
        for k, exp_v in expected_indep.items():
            if actual_sum.get(k) != exp_v:
                fail_field = f"summary.{k}"
                break
    record_case(
        "redirected_stdout_and_independent_projection",
        " ".join(cmd1),
        "pass",
        "pass" if fail_field is None else "fail",
        res1.returncode,
        dur1,
        "120x36",
        "none",
        [proj1.get("selected_case_id") or ""],
        expected_indep,
        actual_sum,
        fail_field,
    )

    # Case 2: Interactive PTY navigation, mode/family filter, timing sort, diff view, resize, clean quit
    t0 = time.monotonic()
    proj_pty_path = tmp_dir / "proj_pty.json"
    master, slave = pty.openpty()
    set_winsize(slave, 36, 120)
    orig_attrs = termios.tcgetattr(slave)
    cmd_pty = [
        str(harness_bin),
        "inspect-dashboard",
        "--interactive",
        "--input",
        str(comprehensive),
        "--json-out",
        str(proj_pty_path),
    ]
    proc = subprocess.Popen(cmd_pty, stdin=slave, stdout=slave, stderr=slave, close_fds=True)
    transcript = read_available(master, 1.5)
    for k in [b"j", b"\x1b", b"m", b"f", b"s", b"d"]:
        os.write(master, k)
        transcript += read_available(master, 0.45)
    set_winsize(slave, 16, 60)
    os.write(master, b"w")
    transcript += read_available(master, 0.45)
    os.write(master, b"q")
    transcript += read_available(master, 0.8)
    rc_pty = proc.wait(timeout=10)
    after_attrs = termios.tcgetattr(slave)
    os.close(master)
    os.close(slave)
    dur_pty = int((time.monotonic() - t0) * 1000)

    proj_pty = json.loads(proj_pty_path.read_text(encoding="utf-8")) if proj_pty_path.exists() else {}
    cmds_applied = proj_pty.get("commands_applied", [])
    fail_pty = None
    if rc_pty != 0:
        fail_pty = "exit_code"
    elif "[120x36]" not in transcript:
        fail_pty = "initial_120x36_frame_missing"
    elif "[60x16]" not in transcript:
        fail_pty = "resized_60x16_frame_missing"
    elif (after_attrs[3] & termios.ICANON) != (orig_attrs[3] & termios.ICANON) or (after_attrs[3] & termios.ECHO) != (orig_attrs[3] & termios.ECHO):
        fail_pty = "tty_not_restored"
    else:
        for req in ["move_down", "cycle_mode", "cycle_family", "cycle_sort:paired_latency", "toggle_diff:true", "resize:60x16", "quit"]:
            if req not in cmds_applied:
                fail_pty = f"missing_command:{req}"
                break
    record_case(
        "pty_interactive_nav_diff_resize_clean_exit",
        " ".join(cmd_pty),
        "pass",
        "pass" if fail_pty is None else "fail",
        rc_pty,
        dur_pty,
        "120x36->60x16",
        "j,m,f,s,d,TIOCSWINSZ(60x16)+w,q",
        [proj1.get("selected_case_id") or "", proj_pty.get("selected_case_id") or ""],
        {"commands": ["move_down", "cycle_mode", "cycle_family", "cycle_sort:paired_latency", "toggle_diff:true", "resize:60x16", "quit"]},
        {"commands": cmds_applied, "selected_case_id": proj_pty.get("selected_case_id")},
        fail_pty,
    )

    # Case 3: Negative control — mixed runs + replaced provider + stale + stress-only + missing latency
    mixed_path = tmp_dir / "mixed_stale.jsonl"
    mixed_rows = [
        {
            "run_id": "run_old",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "string",
            "case_id": "c1",
            "evidence_source": "independent_reference",
            "outcome": "pass",
            "stale": True,
            "stress_only": True,
            "latency_ns": 5500,
        },
        {
            "run_id": "run_new",
            "provider": "musl_alt",
            "mode": "strict",
            "family": "string",
            "case_id": "c2",
            "evidence_source": "independent_reference",
            "outcome": "pass",
        },
    ]
    mixed_path.write_text("\n".join(json.dumps(r) for r in mixed_rows), encoding="utf-8")
    exp_mixed = independent_project_raw_jsonl(mixed_path)
    t0 = time.monotonic()
    cmd_mix = [str(harness_bin), "inspect-dashboard", "--input", str(mixed_path), "--format", "json"]
    res_mix = subprocess.run(cmd_mix, capture_output=True, text=True, check=False)
    dur_mix = int((time.monotonic() - t0) * 1000)
    proj_mix = json.loads(res_mix.stdout) if res_mix.returncode == 0 else {}
    fail_mix = None
    if res_mix.returncode != 0:
        fail_mix = "exit_code"
    elif not proj_mix.get("summary", {}).get("parity_percentage_disabled"):
        fail_mix = "parity_percentage_not_disabled"
    elif proj_mix.get("summary", {}).get("parity_percentage") is not None:
        fail_mix = "parity_percentage_not_null"
    elif not proj_mix.get("summary", {}).get("latency_ranking_disabled"):
        fail_mix = "latency_ranking_not_disabled"
    elif len(proj_mix.get("visible_rows", [])) != 2:
        fail_mix = "raw_rows_not_preserved"
    record_case(
        "negative_mixed_runs_replaced_provider_stale_stress_only",
        " ".join(cmd_mix),
        "disabled_with_raw_rows_preserved",
        "disabled_with_raw_rows_preserved" if fail_mix is None else "fail",
        res_mix.returncode,
        dur_mix,
        "120x36",
        "none",
        [proj_mix.get("selected_case_id") or ""],
        exp_mixed,
        proj_mix.get("summary", {}),
        fail_mix,
    )

    # Case 4: Negative control — zero eligible denominator (only skip + unknown + rpc copied + absent ref)
    zero_path = tmp_dir / "zero_denom.jsonl"
    zero_rows = [
        {"run_id": "r0", "provider": "glibc_2.39", "mode": "strict", "family": "math", "case_id": "sk", "evidence_source": "fixture_check", "outcome": "skip"},
        {"run_id": "r0", "provider": "glibc_2.39", "mode": "strict", "family": "math", "case_id": "ab", "missing_reference": True, "outcome": "pass"},
        {"run_id": "r0", "provider": "glibc_2.39", "mode": "strict", "family": "net", "case_id": "rpc", "copied_rpc_text": True, "outcome": "pass"},
        {"run_id": "r0", "provider": "glibc_2.39", "mode": "strict", "family": "ctype", "case_id": "leg", "pass": True},
    ]
    zero_path.write_text("\n".join(json.dumps(r) for r in zero_rows), encoding="utf-8")
    exp_zero = independent_project_raw_jsonl(zero_path)
    t0 = time.monotonic()
    cmd_zero = [str(harness_bin), "inspect-dashboard", "--input", str(zero_path), "--format", "json"]
    res_zero = subprocess.run(cmd_zero, capture_output=True, text=True, check=False)
    dur_zero = int((time.monotonic() - t0) * 1000)
    proj_zero = json.loads(res_zero.stdout) if res_zero.returncode == 0 else {}
    fail_zero = None
    if res_zero.returncode != 0:
        fail_zero = "exit_code"
    elif proj_zero.get("summary", {}).get("eligible_parity_denominator") != 0:
        fail_zero = "eligible_parity_denominator"
    elif proj_zero.get("summary", {}).get("unknown_count") != 3:
        fail_zero = "unknown_count"
    elif proj_zero.get("summary", {}).get("skip_count") != 1:
        fail_zero = "skip_count"
    elif not proj_zero.get("summary", {}).get("parity_percentage_disabled"):
        fail_zero = "parity_percentage_not_disabled"
    record_case(
        "negative_zero_denominator_skip_vs_absent_rpc_legacy",
        " ".join(cmd_zero),
        "zero_denom_disabled",
        "zero_denom_disabled" if fail_zero is None else "fail",
        res_zero.returncode,
        dur_zero,
        "120x36",
        "none",
        [proj_zero.get("selected_case_id") or ""],
        exp_zero,
        proj_zero.get("summary", {}),
        fail_zero,
    )

    # Case 5: Error-path PTY terminal restoration
    t0 = time.monotonic()
    m2, s2 = pty.openpty()
    set_winsize(s2, 24, 80)
    orig2 = termios.tcgetattr(s2)
    cmd_err = [str(harness_bin), "inspect-dashboard", "--interactive", "--input", str(tmp_dir / "missing.jsonl")]
    p2 = subprocess.Popen(cmd_err, stdin=s2, stdout=s2, stderr=s2, close_fds=True)
    _ = read_available(m2, 1.0)
    rc2 = p2.wait(timeout=10)
    after2 = termios.tcgetattr(s2)
    os.close(m2)
    os.close(s2)
    dur2 = int((time.monotonic() - t0) * 1000)
    fail_err = None
    if rc2 == 0:
        fail_err = "expected_nonzero_exit"
    elif (after2[3] & termios.ICANON) != (orig2[3] & termios.ICANON) or (after2[3] & termios.ECHO) != (orig2[3] & termios.ECHO):
        fail_err = "error_path_tty_not_restored"
    record_case(
        "negative_error_exit_restores_pty_termios",
        " ".join(cmd_err),
        "nonzero_exit_tty_restored",
        "nonzero_exit_tty_restored" if fail_err is None else "fail",
        rc2,
        dur2,
        "80x24",
        "none",
        [],
        {"exit_nonzero": True, "tty_restored": True},
        {"exit_code": rc2, "tty_restored": fail_err != "error_path_tty_not_restored"},
        fail_err,
    )

    # Case 6: Existing machine-readable outputs continue to parse + runtime crate boundary
    t0 = time.monotonic()
    cap_dir = tmp_dir / "cap_bundle"
    cmd_cap = [
        str(harness_bin),
        "observability-capture",
        "--out-dir",
        str(cap_dir),
        "--bead-id",
        "bd-reality-202609-lx578q.65",
        "--run-id",
        "compat_check",
        "--mode",
        "hardened",
        "--seed-sample",
    ]
    res_cap = subprocess.run(cmd_cap, capture_output=True, text=True, check=False)
    dur_cap = int((time.monotonic() - t0) * 1000)
    fail_compat = None
    if res_cap.returncode != 0:
        fail_compat = "capture_exit_code"
    else:
        try:
            _ = json.loads((cap_dir / "observability_dashboard.current.v1.json").read_text(encoding="utf-8"))
            _ = json.loads((cap_dir / "observability_dashboard.grafana.json").read_text(encoding="utf-8"))
            prom = (cap_dir / "observability_dashboard.prom").read_text(encoding="utf-8")
            statsd = (cap_dir / "observability_dashboard.statsd").read_text(encoding="utf-8")
            alerts = (cap_dir / "observability_dashboard.alerts.yaml").read_text(encoding="utf-8")
            if "frankenlibc_validations_total" not in prom:
                fail_compat = "prometheus_missing_metric"
            elif "frankenlibc.allocator.allocations_total" not in statsd:
                fail_compat = "statsd_missing_metric"
            elif "FrankenLibCAllocatorArenaPressure" not in alerts:
                fail_compat = "alerts_yaml_missing_rule"
        except Exception as exc:
            fail_compat = f"parse_error:{exc}"
    if fail_compat is None:
        for rel in [
            "crates/frankenlibc-abi/Cargo.toml",
            "crates/frankenlibc-core/Cargo.toml",
            "crates/frankenlibc-membrane/Cargo.toml",
        ]:
            txt = (repo_root / rel).read_text(encoding="utf-8")
            for forbidden in ("ftui-", "frankentui", "asupersync"):
                if forbidden in txt:
                    fail_compat = f"companion_dep_in_{rel}:{forbidden}"
                    break
    record_case(
        "existing_machine_outputs_and_runtime_crate_boundary",
        " ".join(cmd_cap),
        "pass",
        "pass" if fail_compat is None else "fail",
        res_cap.returncode,
        dur_cap,
        "noninteractive",
        "none",
        [],
        {"outputs_parse": True, "runtime_crates_clean": True},
        {"fail_compat": fail_compat},
        fail_compat,
    )
finally:
    shutil.rmtree(tmp_dir, ignore_errors=True)

with log_path.open("w", encoding="utf-8") as fh:
    for rec in records:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")

report = {
    "schema_version": "interactive_dashboard_inspector_gate.v1",
    "bead": "bd-reality-202609-lx578q.65",
    "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "source_commit": source_commit,
    "source_hash": source_hash,
    "binary_path": str(harness_bin),
    "binary_hash": binary_hash,
    "feature_flags": feature_flags,
    "total_cases": len(records),
    "passed_cases": sum(1 for r in records if r["status"] == "pass"),
    "failed_cases": len(failures),
    "failures": failures,
    "before_after_admitted_sets": {
        "before_bd_64_65": {
            "interactive_inspector_subcommand": False,
            "honest_verdict_disqualification": False,
            "pty_resize_and_tty_restoration_verified": False,
            "admitted_misleading_cases_unflagged": [
                "legacy_boolean_without_provenance",
                "rpc_copied_text",
                "absent_reference_as_pass",
                "errno_mismatch_under_matching_output",
                "mixed_run_ids_and_providers",
                "stale_run_percentages",
                "stress_only_in_paired_latency",
            ],
        },
        "after_bd_64_65": {
            "interactive_inspector_subcommand": True,
            "honest_verdict_disqualification": True,
            "pty_resize_and_tty_restoration_verified": True,
            "accepted_cases": [r["case_id"] for r in records if r["status"] == "pass"],
            "rejected_or_disabled_misleading_inputs": [
                "legacy_boolean_without_provenance -> unknown",
                "rpc_copied_text -> unknown",
                "absent_reference -> unknown (distinct from literal SKIP)",
                "errno_mismatch_under_matching_output -> fail",
                "mixed_run_ids / mixed_providers / stale_run -> aggregate disabled, raw rows preserved",
                "stress_only_timing -> excluded from paired latency ranking",
                "zero_eligible_observations -> parity percentage disabled",
            ],
        },
    },
    "status": "pass" if not failures else "fail",
}
report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

print(
    f"Interactive dashboard inspector E2E: total={report['total_cases']} "
    f"passed={report['passed_cases']} failed={report['failed_cases']} "
    f"status={report['status']}"
)
if failures:
    for f in failures:
        print(f"  FAIL: {f}", file=sys.stderr)
    sys.exit(1)
PY
