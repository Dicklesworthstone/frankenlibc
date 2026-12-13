#!/usr/bin/env bash
# check_rc26_cve_and_24h_soak.sh — Clean-room verification gate for bd-reality-202609-lx578q.47:
#   1. Clean-room relocated verification of all 3 4-arm CVE qualification bundles
#      (libarchive, zlib, libpng) against fresh HEAD libfrankenlibc_abi.so + source_commit == HEAD.
#   2. S24 1-byte tamper revocation negative controls across relocated copies (must FAIL CLOSED).
#   3. 24-hour (>= 86,400 s) multi-workload soak integrity & freshness verification
#      (plus synthetic < 86,400 s duration & 1-line divergence fail-closed negative controls).
#   4. Emits structured JSONL to target/conformance/rc26_cve_and_24h_soak_verification.log.jsonl.
#
# Usage:
#   bash scripts/check_rc26_cve_and_24h_soak.sh [--cve-only] [--candidate-lib PATH]
#
# Note: --cve-only skips the full 86,400s completed-soak assertion (used only for intermediate
# CVE + negative-control verification while the 24-hour soak is running; default full mode
# strictly enforces duration_seconds >= 86400 with 0 crashes and 0 divergences).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CANDIDATE_LIB="${FRANKENLIBC_CANDIDATE_LIB:-${ROOT}/target/release/libfrankenlibc_abi.so}"
SOAK_REPORT="${WS8_SOAK_REPORT:-${ROOT}/target/conformance/ws8_soak/ws8_soak.report.json}"
SOAK_LOG="${WS8_SOAK_LOG:-${ROOT}/target/conformance/ws8_soak/ws8_soak.log.jsonl}"
SOAK_LEDGER="${WS8_SOAK_LEDGER:-${ROOT}/target/ws8_soak_ledger.json}"
LOG_PATH="${ROOT}/target/conformance/rc26_cve_and_24h_soak_verification.log.jsonl"
REPORT_PATH="${ROOT}/target/conformance/rc26_cve_and_24h_soak_verification.report.json"
WORK_DIR="${ROOT}/target/conformance/rc26_cve_soak_verify_work"
CVE_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --cve-only) CVE_ONLY=1; shift ;;
    --candidate-lib) CANDIDATE_LIB="$2"; shift 2 ;;
    *) echo "Usage: $0 [--cve-only] [--candidate-lib PATH]" >&2; exit 2 ;;
  esac
done

mkdir -p "${WORK_DIR}" "$(dirname "${LOG_PATH}")"
export TMPDIR="${WORK_DIR}"

python3 - "${ROOT}" "${CANDIDATE_LIB}" "${SOAK_REPORT}" "${SOAK_LOG}" "${SOAK_LEDGER}" "${LOG_PATH}" "${REPORT_PATH}" "${WORK_DIR}" "${CVE_ONLY}" <<'PY'
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

root = Path(sys.argv[1])
candidate_lib = Path(sys.argv[2])
soak_report_path = Path(sys.argv[3])
soak_log_path = Path(sys.argv[4])
soak_ledger_path = Path(sys.argv[5])
log_path = Path(sys.argv[6])
report_path = Path(sys.argv[7])
work_dir = Path(sys.argv[8])
cve_only = sys.argv[9] == "1"

BEAD_ID = "bd-reality-202609-lx578q.47"


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


head_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
if not candidate_lib.is_file():
    raise SystemExit(f"FAIL: candidate library missing: {candidate_lib}")
candidate_sha = sha256_file(candidate_lib)

events: list[dict[str, Any]] = []
failures: list[dict[str, Any]] = []


def emit(
    *,
    bundle_id: str,
    s15_ci95_upper: float | None,
    s22_disposition: str,
    soak_duration_s: float,
    crashes: int,
    divergences: int,
    negative_control: str,
    status: str,
    detail: dict[str, Any] | None = None,
) -> None:
    row: dict[str, Any] = {
        "timestamp": utc_now(),
        "trace_id": f"{BEAD_ID}-{bundle_id}-{negative_control}",
        "bead_id": BEAD_ID,
        "source_commit": head_commit,
        "artifact_sha256": candidate_sha,
        "bundle_id": bundle_id,
        "s15_ci95_upper": s15_ci95_upper,
        "s22_disposition": s22_disposition,
        "soak_duration_s": soak_duration_s,
        "crashes": crashes,
        "divergences": divergences,
        "negative_control": negative_control,
        "status": status,
    }
    if detail:
        row["detail"] = detail
    events.append(row)
    if status != "pass":
        failures.append(row)


def has_machine_local_paths(bundle_dir: Path) -> list[str]:
    hits: list[str] = []
    forbidden = ["/home/", "/data/projects/", "/root/", "/tmp/"]
    for p in sorted(bundle_dir.iterdir()):
        if not p.is_file():
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        for pat in forbidden:
            if pat in txt:
                hits.append(f"{p.name}:{pat}")
    return hits


BUNDLES = [
    ("libarchive_qualification_v1", root / "tests/cve_arena/results/libarchive_qualification_v1"),
    ("zlib_qualification_v1", root / "tests/cve_arena/results/zlib_qualification_v1"),
    ("libpng_qualification_v1", root / "tests/cve_arena/results/libpng_qualification_v1"),
]

# 1. Clean-room relocated verification of all 3 4-arm CVE bundles + S24 tamper revocation
for bundle_id, src_dir in BUNDLES:
    if not src_dir.is_dir():
        emit(
            bundle_id=bundle_id,
            s15_ci95_upper=None,
            s22_disposition="missing",
            soak_duration_s=0.0,
            crashes=0,
            divergences=0,
            negative_control="none",
            status="fail",
            detail={"reason": f"bundle directory missing: {src_dir}"},
        )
        continue

    with tempfile.TemporaryDirectory(prefix=f"reloc_{bundle_id}_", dir=work_dir) as reloc_root:
        reloc_dir = Path(reloc_root) / "isolated_bundle"
        shutil.copytree(src_dir, reloc_dir)

        # Positive clean-room relocated verification
        proc = subprocess.run(
            [
                "bash",
                str(root / "tests/cve_arena/report.sh"),
                "--qualification",
                str(reloc_dir),
                "--verify",
                "--check-candidate-lib",
                str(candidate_lib),
            ],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=120,
        )
        verify_json: dict[str, Any] = {}
        try:
            verify_json = json.loads(proc.stdout)
        except Exception:
            pass

        ident = json.loads((reloc_dir / "artifact_identities.json").read_text(encoding="utf-8"))
        s22 = json.loads((reloc_dir / "s22_disposition.json").read_text(encoding="utf-8"))
        s15 = json.loads((reloc_dir / "performance_s15.json").read_text(encoding="utf-8"))

        cand_info = ident.get("candidate_libc", {})
        bundle_sha = cand_info.get("sha256", "")
        bundle_commit = ident.get("source_commit", "")
        local_path_hits = has_machine_local_paths(reloc_dir)

        commit_fresh = bundle_commit == head_commit
        if not commit_fresh and bundle_commit:
            anc = subprocess.run(
                ["git", "merge-base", "--is-ancestor", bundle_commit, head_commit],
                cwd=root,
                capture_output=True,
            )
            diff_src = subprocess.run(
                ["git", "diff", "--quiet", bundle_commit, head_commit, "--", "crates/", "Cargo.toml", "Cargo.lock"],
                cwd=root,
                capture_output=True,
            )
            commit_fresh = anc.returncode == 0 and diff_src.returncode == 0

        s15_ci_upper = None
        ratio_obj = s15.get("hardened_vs_stock_ratio") or s15.get("hardened_vs_stock_wall_ratio")
        if isinstance(ratio_obj, dict):
            ci = ratio_obj.get("ci95")
            if isinstance(ci, list) and len(ci) == 2:
                s15_ci_upper = float(ci[1])
        elif isinstance(verify_json.get("hardened_vs_stock_wall_ratio_recomputed"), dict):
            ci = verify_json["hardened_vs_stock_wall_ratio_recomputed"].get("ci95")
            if isinstance(ci, list) and len(ci) == 2:
                s15_ci_upper = float(ci[1])

        disp = str(s22.get("profile_qualification", "unknown"))
        ok_pos = (
            proc.returncode == 0
            and verify_json.get("status") == "verified"
            and bundle_sha == candidate_sha
            and commit_fresh
            and len(local_path_hits) == 0
            and s15_ci_upper is not None
            and s15_ci_upper <= 2.0
        )
        emit(
            bundle_id=bundle_id,
            s15_ci95_upper=s15_ci_upper,
            s22_disposition=disp,
            soak_duration_s=0.0,
            crashes=0,
            divergences=0,
            negative_control="none",
            status="pass" if ok_pos else "fail",
            detail={
                "verify_rc": proc.returncode,
                "verify_status": verify_json.get("status"),
                "bundle_commit": bundle_commit,
                "commit_fresh_for_crates": commit_fresh,
                "sha_matches_candidate": bundle_sha == candidate_sha,
                "machine_local_path_hits": local_path_hits,
                "verified_files": verify_json.get("verified_files"),
                "stderr_tail": proc.stderr[-300:] if proc.returncode != 0 else "",
            },
        )

        # Negative Control: S24 1-byte tamper in pinned libfrankenlibc_abi.so hash MUST FAIL CLOSED
        tamper_dir = Path(reloc_root) / "tampered_bundle"
        shutil.copytree(src_dir, tamper_dir)
        ident_p = tamper_dir / "artifact_identities.json"
        tampered_ident = json.loads(ident_p.read_text(encoding="utf-8"))
        orig_sha = tampered_ident["candidate_libc"]["sha256"]
        flipped = ("0" if orig_sha[0] != "0" else "1") + orig_sha[1:]
        tampered_ident["candidate_libc"]["sha256"] = flipped
        ident_p.write_text(json.dumps(tampered_ident, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        proc_t = subprocess.run(
            [
                "bash",
                str(root / "tests/cve_arena/report.sh"),
                "--qualification",
                str(tamper_dir),
                "--verify",
                "--check-candidate-lib",
                str(candidate_lib),
            ],
            cwd=root,
            capture_output=True,
            text=True,
            timeout=120,
        )
        combined_t = (proc_t.stdout + "\n" + proc_t.stderr).lower()
        revoked_ok = proc_t.returncode != 0 and any(
            tok in combined_t for tok in ("mismatch", "revoked", "superseded", "tamper", "hash", "fail", "sha256")
        )
        emit(
            bundle_id=bundle_id,
            s15_ci95_upper=s15_ci_upper,
            s22_disposition="revoked" if revoked_ok else disp,
            soak_duration_s=0.0,
            crashes=0,
            divergences=0,
            negative_control="s24_1byte_candidate_hash_tamper",
            status="pass" if revoked_ok else "fail",
            detail={
                "tamper_verify_rc": proc_t.returncode,
                "output_excerpt": (proc_t.stdout + proc_t.stderr).strip()[:300],
            },
        )

# 2. Negative Controls for Soak Harness: synthetic < 86400s duration and synthetic divergence MUST FAIL CLOSED
def validate_soak_bundle(rep_doc: dict[str, Any], log_rows: list[dict[str, Any]]) -> tuple[bool, list[str]]:
    errs: list[str] = []
    if rep_doc.get("status") != "pass":
        errs.append(f"status={rep_doc.get('status')}")
    if rep_doc.get("proof_status") != "soak_evidence_passed":
        errs.append(f"proof_status={rep_doc.get('proof_status')}")
    dur = float(rep_doc.get("duration_seconds_observed") or 0)
    if dur < 86400.0:
        errs.append(f"ws8_soak_duration_too_short:{dur}<86400")
    summary = rep_doc.get("summary") or {}
    crashes = int(summary.get("crash_count") or 0)
    divs = int(summary.get("positive_candidate_divergences") or 0)
    if crashes != 0:
        errs.append(f"crashes_nonzero:{crashes}")
    if divs != 0:
        errs.append(f"ws8_soak_positive_divergence:{divs}")
    prev_ts = ""
    for row in log_rows:
        ts = str(row.get("timestamp") or "")
        if prev_ts and ts < prev_ts:
            errs.append(f"non_monotonic_timestamp:{ts}<{prev_ts}")
        prev_ts = ts
        if row.get("status") == "fail" or "divergence" in str(row.get("failure_signature") or ""):
            errs.append(f"log_row_divergence_or_fail:{row.get('failure_signature')}")
    return (len(errs) == 0, errs)

# 2a. Synthetic truncated duration (< 86400s) -> must fail closed via real run_ws8_soak.sh --run AND validator
with tempfile.TemporaryDirectory(prefix="soak_neg_", dir=work_dir) as sneg:
    sneg_p = Path(sneg)
    env_short = os.environ.copy()
    env_short["WS8_SOAK_DURATION_SECONDS"] = "60"
    env_short["WS8_SOAK_MAX_ITERATIONS"] = "1"
    env_short["WS8_SOAK_OUT_DIR"] = str(sneg_p / "out")
    env_short["WS8_SOAK_TARGET_ROOT"] = str(sneg_p / "target")
    env_short["WS8_SOAK_LEDGER"] = str(sneg_p / "ledger.json")
    p_short = subprocess.run(
        ["bash", str(root / "scripts/run_ws8_soak.sh"), "--run"],
        cwd=root,
        env=env_short,
        capture_output=True,
        text=True,
        timeout=120,
    )
    rep_short_p = sneg_p / "out/ws8_soak.report.json"
    rep_short = json.loads(rep_short_p.read_text(encoding="utf-8")) if rep_short_p.is_file() else {}
    ok_short_val, errs_short = validate_soak_bundle(rep_short, [])
    short_rejected = (
        p_short.returncode != 0
        and not ok_short_val
        and any("duration_too_short" in e for e in errs_short)
    )
    emit(
        bundle_id="ws8_24h_soak",
        s15_ci95_upper=None,
        s22_disposition="rejected_short_duration" if short_rejected else "unexpected_pass",
        soak_duration_s=60.0,
        crashes=0,
        divergences=0,
        negative_control="soak_truncated_duration_60s",
        status="pass" if short_rejected else "fail",
        detail={"runner_rc": p_short.returncode, "validator_errors": errs_short},
    )

    # 2b. Synthetic 1-line divergence in scratch soak log -> validator MUST FAIL CLOSED
    synth_rep = {
        "status": "pass",
        "proof_status": "soak_evidence_passed",
        "duration_seconds_observed": 86401,
        "summary": {"crash_count": 0, "positive_candidate_divergences": 0},
    }
    synth_log = [
        {"timestamp": "2026-12-13T00:00:00Z", "status": "pass", "failure_signature": "none"},
        {"timestamp": "2026-12-13T12:00:00Z", "status": "fail", "failure_signature": "ws8_soak_positive_divergence"},
    ]
    ok_div, errs_div = validate_soak_bundle(synth_rep, synth_log)
    emit(
        bundle_id="ws8_24h_soak",
        s15_ci95_upper=None,
        s22_disposition="rejected_divergence" if (not ok_div) else "unexpected_pass",
        soak_duration_s=86401.0,
        crashes=0,
        divergences=1,
        negative_control="soak_synthetic_1line_divergence",
        status="pass" if (not ok_div and any("divergence" in e for e in errs_div)) else "fail",
        detail={"validator_errors": errs_div},
    )

# 3. Real 24-hour soak verification (strictly required unless --cve-only)
if not cve_only:
    if not soak_report_path.is_file() or not soak_log_path.is_file():
        emit(
            bundle_id="ws8_24h_soak",
            s15_ci95_upper=None,
            s22_disposition="missing_soak_artifact",
            soak_duration_s=0.0,
            crashes=0,
            divergences=0,
            negative_control="none",
            status="fail",
            detail={"reason": "ws8_soak.report.json or ws8_soak.log.jsonl missing"},
        )
    else:
        rep_doc = json.loads(soak_report_path.read_text(encoding="utf-8"))
        log_rows = [json.loads(line) for line in soak_log_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        ok_soak, soak_errs = validate_soak_bundle(rep_doc, log_rows)
        summary = rep_doc.get("summary") or {}
        emit(
            bundle_id="ws8_24h_soak",
            s15_ci95_upper=None,
            s22_disposition=str(rep_doc.get("proof_status") or "incomplete"),
            soak_duration_s=float(rep_doc.get("duration_seconds_observed") or 0.0),
            crashes=int(summary.get("crash_count") or 0),
            divergences=int(summary.get("positive_candidate_divergences") or 0),
            negative_control="none",
            status="pass" if ok_soak else "fail",
            detail={"errors": soak_errs, "iteration_count": rep_doc.get("iteration_count")},
        )

with log_path.open("w", encoding="utf-8") as fh:
    for ev in events:
        fh.write(json.dumps(ev, sort_keys=True) + "\n")

summary_report = {
    "schema_version": "v1",
    "bead_id": BEAD_ID,
    "generated_at_utc": utc_now(),
    "source_commit": head_commit,
    "candidate_artifact_sha256": candidate_sha,
    "mode": "cve_only" if cve_only else "full_cve_and_24h_soak",
    "total_checks": len(events),
    "failed_checks": len(failures),
    "status": "pass" if not failures else "fail",
    "log_path": str(log_path.relative_to(root)),
    "failures": failures,
}
report_path.write_text(json.dumps(summary_report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(summary_report, indent=2, sort_keys=True))
sys.exit(0 if not failures else 1)
PY
