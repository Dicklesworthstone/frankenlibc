#!/usr/bin/env bash
# check_loom_mutation_kills.sh — Production loom mutation-kill & anti-inflation gate
# (bd-reality-202609-lx578q.96 / bd-reality-202609-lx578q.97)
#
# Proves that `crates/frankenlibc-membrane/tests/loom_concurrency_proofs.rs`
# model-checks the REAL production `EbrCollector`, `QuarantineEbr`, `SeqLock`,
# `RcuCell`, `QsbrRegistry`, and `ShardEpochTable`+`TlsValidationCache` types
# and catches real Release/SeqCst -> Relaxed memory-ordering downgrades at
# loom runtime (not merely compile-time build.rs site-count checks).
#
# Usage:
#   # Offload via RCH (default; requires healthy remote worker):
#   bash scripts/check_loom_mutation_kills.sh [--worker <ID>]
#
#   # Internal worker-side execution (invoked by RCH --job):
#   bash scripts/check_loom_mutation_kills.sh --on-worker [--target-dir <DIR>]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ON_WORKER=0
WORKER_ID=""
TARGET_DIR=""
REPORT_REL="target/conformance/production_formal_proofs.report.json"
LOG_REL="target/conformance/production_formal_proofs.log.jsonl"

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --on-worker) ON_WORKER=1; shift ;;
        --worker) WORKER_ID="$2"; shift 2 ;;
        --target-dir) TARGET_DIR="$2"; shift 2 ;;
        -h|--help)
            echo "usage: $0 [--worker WORKER_ID] [--on-worker] [--target-dir DIR]"
            exit 0
            ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

if [[ "${ON_WORKER}" -eq 0 ]]; then
    mkdir -p "${REPO_ROOT}/target/conformance"
    rch_args=(exec --job --require-remote --result-dir target/conformance)
    if [[ -n "${WORKER_ID}" ]]; then
        rch_args+=(--worker "${WORKER_ID}")
    fi
    exec rch "${rch_args[@]}" -- bash scripts/check_loom_mutation_kills.sh --on-worker
fi

mkdir -p "${REPO_ROOT}/target/conformance"

# Pick an already-warm worker-scoped target dir if present, else use a dedicated
# worker-local directory (never /tmp to avoid remote /tmp disk quota limits).
if [[ -z "${TARGET_DIR}" ]]; then
    existing_pool="$(ls -dt "${REPO_ROOT}"/.rch-target-*-pool-2610ba7a0ed87fef3172c283e47ce3f4 2>/dev/null | head -n 1 || true)"
    if [[ -n "${existing_pool}" && -d "${existing_pool}" ]]; then
        TARGET_DIR="${existing_pool}"
    else
        TARGET_DIR="${REPO_ROOT}/.rch-target-loom-mutants"
    fi
fi

python3 -u - "${REPO_ROOT}" "${TARGET_DIR}" "${REPORT_REL}" "${LOG_REL}" <<'PY'
from __future__ import annotations

import json
import os
import pathlib
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

repo_root = pathlib.Path(sys.argv[1]).resolve()
target_dir = pathlib.Path(sys.argv[2]).resolve()
report_path = repo_root / sys.argv[3]
log_path = repo_root / sys.argv[4]

build_rs = repo_root / "crates" / "frankenlibc-membrane" / "build.rs"
orig_build_rs = build_rs.read_text(encoding="utf-8")

def run_loom_test(test_filter: str | None) -> dict:
    env = os.environ.copy()
    env["RUSTFLAGS"] = "--cfg frankenlibc_loom"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env.setdefault("CARGO_PROFILE_DEV_DEBUG", "line-tables-only")
    env.setdefault("CARGO_PROFILE_TEST_DEBUG", "line-tables-only")
    cmd = [
        "cargo",
        "test",
        "-j",
        "2",
        "-p",
        "frankenlibc-membrane",
        "--features",
        "loom-model",
        "--test",
        "loom_concurrency_proofs",
    ]
    if test_filter:
        cmd.extend(["--", "--exact", test_filter, "--nocapture"])
    else:
        cmd.extend(["--", "--nocapture"])
    t0 = time.monotonic()
    proc = subprocess.run(
        cmd,
        cwd=repo_root,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return {
        "cmd": cmd,
        "exit_code": proc.returncode,
        "duration_ms": int((time.monotonic() - t0) * 1000),
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }

def adjust_build_rs_counts(text: str, rel_path: str, old_field: str, new_field: str) -> str:
    # Adjust only the single target MemoryModelSource block so compile-time
    # BarrierMap auditing lets the runtime loom mutant compile and execute.
    marker = f'relative_path: "{rel_path}"'
    idx = text.find(marker)
    if idx < 0:
        raise RuntimeError(f"could not locate {marker} in build.rs")
    block_end = text.find("stop_at_cfg_test:", idx)
    if block_end < 0:
        raise RuntimeError(f"could not locate end of {marker} block in build.rs")
    block = text[idx:block_end]

    def bump(b: str, field: str, delta: int) -> str:
        pat = re.compile(rf"({field}:\s*)(\d+)(,)")
        m = pat.search(b)
        if not m:
            raise RuntimeError(f"missing {field} in {marker} block")
        val = int(m.group(2)) + delta
        if val < 0:
            raise RuntimeError(f"negative count for {field} in {marker}")
        return b[:m.start()] + f"{m.group(1)}{val}{m.group(3)}" + b[m.end():]

    block = bump(block, old_field, -1)
    block = bump(block, new_field, +1)
    return text[:idx] + block + text[block_end:]

events: list[dict] = []

def log_event(event: str, payload: dict) -> None:
    events.append({
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "bead_id": "bd-reality-202609-lx578q.97",
        "event": event,
        **payload,
    })

# 1. Clean baseline run (all 7 tests must compile and pass with explored > 0).
clean = run_loom_test(None)
combined_clean = clean["stdout"] + "\n" + clean["stderr"]
schedules: dict[str, int] = {}
for m in re.finditer(r"loom_schedules_explored:([a-z0-9_]+)=(\d+)", combined_clean):
    schedules[m.group(1)] = int(m.group(2))
m_res = re.search(r"test result: ok\. (\d+) passed; (\d+) failed;", combined_clean)
clean_passed = int(m_res.group(1)) if m_res else 0
clean_ok = (
    clean["exit_code"] == 0
    and clean_passed >= 7
    and len(schedules) >= 6
    and all(v > 1 for v in schedules.values())
    and "loom_mutant_relaxed_publish_caught=true" in combined_clean
)
log_event("clean_baseline", {
    "ok": clean_ok,
    "exit_code": clean["exit_code"],
    "passed": clean_passed,
    "schedules_explored": schedules,
    "duration_ms": clean["duration_ms"],
})
if not clean_ok:
    print(combined_clean, file=sys.stderr)
    raise SystemExit("FAIL: clean baseline production loom proofs failed")

# 2. Four real source-level ordering downgrade mutants executed at loom runtime.
mutants = [
    {
        "id": "mutant_1_ebr_relaxed_epoch_store",
        "file": "crates/frankenlibc-membrane/src/ebr.rs",
        "build_rel": "src/ebr.rs",
        "old": "self.global_epoch.store(new_epoch, Ordering::SeqCst);",
        "new": "self.global_epoch.store(new_epoch, Ordering::Relaxed);",
        "old_field": "seq_cst",
        "new_field": "relaxed",
        "test": "loom_production_ebr_three_epoch_grace_period_forbids_uaf",
        "expected_marker": "ORDERING VIOLATION: EbrCollector",
    },
    {
        "id": "mutant_2_seqlock_relaxed_version_commit",
        "file": "crates/frankenlibc-membrane/src/seqlock.rs",
        "build_rel": "src/seqlock.rs",
        "old": "let new_version = self.version.fetch_add(1, Ordering::Release) + 1;",
        "new": "let new_version = self.version.fetch_add(1, Ordering::Relaxed) + 1;",
        "old_field": "release",
        "new_field": "relaxed",
        "test": "loom_production_seqlock_reader_no_torn_snapshot",
        "expected_marker": "ORDERING VIOLATION: SeqLock::version",
    },
    {
        "id": "mutant_3_rcu_relaxed_epoch_publish",
        "file": "crates/frankenlibc-membrane/src/rcu.rs",
        "build_rel": "src/rcu.rs",
        "old": "            // publication of the snapshot/epoch pair or retain this lock.\n            let previous = std::mem::replace(&mut *guard, replacement);\n            self.epoch.store(new_epoch, Ordering::Release);",
        "new": "            // publication of the snapshot/epoch pair or retain this lock.\n            let previous = std::mem::replace(&mut *guard, replacement);\n            self.epoch.store(new_epoch, Ordering::Relaxed);",
        "old_field": "release",
        "new_field": "relaxed",
        "test": "loom_production_rcu_cell_and_reader_publish_consistency",
        "expected_marker": "ORDERING VIOLATION: RcuCell::epoch",
    },
    {
        "id": "mutant_4_tls_cache_relaxed_shard_bump",
        "file": "crates/frankenlibc-membrane/src/tls_cache.rs",
        "build_rel": "src/tls_cache.rs",
        "old": "let _ = self.epochs[idx].0.fetch_add(1, Ordering::Release);",
        "new": "let _ = self.epochs[idx].0.fetch_add(1, Ordering::Relaxed);",
        "old_field": "release",
        "new_field": "relaxed",
        "test": "loom_production_tls_cache_shard_epoch_prevents_stale_valid_hit",
        "expected_marker": "ORDERING VIOLATION: TlsValidationCache",
    },
]

mutant_results: list[dict] = []
all_killed = True

for spec in mutants:
    src_path = repo_root / spec["file"]
    orig_src = src_path.read_text(encoding="utf-8")
    if orig_src.count(spec["old"]) != 1:
        raise RuntimeError(f"{spec['id']}: expected exactly 1 occurrence of target in {spec['file']}")
    mutated_src = orig_src.replace(spec["old"], spec["new"], 1)
    mutated_build = adjust_build_rs_counts(
        orig_build_rs, spec["build_rel"], spec["old_field"], spec["new_field"]
    )
    try:
        src_path.write_text(mutated_src, encoding="utf-8")
        build_rs.write_text(mutated_build, encoding="utf-8")
        res = run_loom_test(spec["test"])
    finally:
        src_path.write_text(orig_src, encoding="utf-8")
        build_rs.write_text(orig_build_rs, encoding="utf-8")

    combined = res["stdout"] + "\n" + res["stderr"]
    compiled_and_ran = "running 1 test" in combined
    marker_hit = spec["expected_marker"] in combined
    killed = res["exit_code"] != 0 and compiled_and_ran and marker_hit
    if not killed:
        all_killed = False

    row = {
        "id": spec["id"],
        "file": spec["file"],
        "test": spec["test"],
        "exit_code": res["exit_code"],
        "compiled_and_ran": compiled_and_ran,
        "marker_hit": marker_hit,
        "killed": killed,
        "duration_ms": res["duration_ms"],
        "tail": combined[-600:],
    }
    mutant_results.append(row)
    log_event("mutant_result", {k: v for k, v in row.items() if k != "tail"})
    print(
        f"[{'KILLED' if killed else 'SURVIVED'}] {spec['id']} "
        f"(exit={res['exit_code']}, ran={compiled_and_ran}, marker={marker_hit}, {res['duration_ms']}ms)"
    )

# 3. Verify clean repo tree post-restoration (zero residual mutations).
if build_rs.read_text(encoding="utf-8") != orig_build_rs:
    raise RuntimeError("build.rs failed restoration check")

report = {
    "schema_version": 1,
    "bead_id": "bd-reality-202609-lx578q.97",
    "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "clean_baseline": {
        "ok": clean_ok,
        "passed": clean_passed,
        "schedules_explored": schedules,
        "duration_ms": clean["duration_ms"],
    },
    "mutation_kills": {
        "total": len(mutant_results),
        "killed": sum(1 for r in mutant_results if r["killed"]),
        "all_killed": all_killed,
        "results": mutant_results,
    },
    "status": "pass" if (clean_ok and all_killed) else "fail",
}

report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
log_path.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")

if not all_killed:
    raise SystemExit("FAIL: one or more production concurrency mutants survived loom")

print(
    f"PASS: check_loom_mutation_kills "
    f"(clean_passed={clean_passed}, schedules={schedules}, mutants_killed={report['mutation_kills']['killed']}/{report['mutation_kills']['total']})"
)
PY
