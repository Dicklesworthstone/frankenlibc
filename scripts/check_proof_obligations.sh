#!/usr/bin/env bash
# CI gate: Automated core safety proof-execution & anti-tautology negative-mutant gate
# (bd-reality-202609-lx578q.27 / bd-reality-202609-lx578q.28).
#
# Executes every committed formal verification artifact referenced as `discharged`
# in tests/conformance/proof_obligations_binder.v1.json, verifies pinned SHA-256s,
# rejects any skipped/unknown/zero-assertion run, proves all 4+ negative mutants are
# caught with concrete counterexamples, verifies all unmechanized rows remain
# honestly `deferred`, and emits target/conformance/proof_obligations_execution.log.jsonl.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BINDER="${FRANKENLIBC_PROOF_BINDER:-${ROOT}/tests/conformance/proof_obligations_binder.v1.json}"
VERIFIER="${ROOT}/docs/proofs/mechanized/verify_core_proofs.py"
OUT_DIR="${ROOT}/target/conformance"
REPORT="${OUT_DIR}/proof_obligations_execution.report.json"
LOG="${OUT_DIR}/proof_obligations_execution.log.jsonl"
SOLVER_LOG="${OUT_DIR}/mechanized_solver_proofs.log.jsonl"

mkdir -p "${OUT_DIR}"

python3 - "${ROOT}" "${BINDER}" "${VERIFIER}" "${REPORT}" "${LOG}" "${SOLVER_LOG}" <<'PY'
import datetime
import hashlib
import json
import os
import pathlib
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
binder_path = pathlib.Path(sys.argv[2])
verifier_path = pathlib.Path(sys.argv[3])
report_path = pathlib.Path(sys.argv[4])
log_path = pathlib.Path(sys.argv[5])
solver_log_path = pathlib.Path(sys.argv[6])

def sha256_file(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

if not binder_path.is_file():
    sys.exit(f"FAIL: missing proof obligations binder: {binder_path}")
if not verifier_path.is_file():
    sys.exit(f"FAIL: missing executable formal verifier: {verifier_path}")

binder = json.loads(binder_path.read_text(encoding="utf-8"))
obligations = binder.get("obligations", [])
all_binder_ids = [str(o.get("id", "")) for o in obligations]
if len(set(all_binder_ids)) != len(all_binder_ids) or any(not oid for oid in all_binder_ids):
    sys.exit("FAIL: binder contains duplicate or empty obligation IDs")
discharged_rows = [o for o in obligations if o.get("status") == "discharged"]
deferred_rows = [o for o in obligations if o.get("status") == "deferred"]

if len(discharged_rows) < 7:
    sys.exit(f"FAIL: expected >= 7 genuinely scoped Z3-discharged obligations, found {len(discharged_rows)}")
if len(discharged_rows) + len(deferred_rows) != len(obligations):
    sys.exit("FAIL: binder contains obligation with status outside {discharged, deferred}")

# Verify every deferred row stays explicitly documented
for o in deferred_rows:
    oid = o.get("id", "?")
    if not str(o.get("deferred_reason", "")).strip() or not str(o.get("target_bead", "")).strip():
        sys.exit(f"FAIL: deferred obligation {oid} missing deferred_reason or target_bead")

# Verify every discharged row pins real committed artifacts with matching SHA-256s
# AND passes the anti-inflation proof-scope linter (bd-reality-202609-lx578q.96).
discharged_ids = set()
for o in discharged_rows:
    oid = str(o.get("id", ""))
    discharged_ids.add(oid)
    mp = o.get("mechanized_proof")
    if not isinstance(mp, dict):
        sys.exit(f"FAIL: discharged obligation {oid} missing mechanized_proof metadata (possible false discharge)")
    scope_families = o.get("scope", {}).get("families", []) if isinstance(o.get("scope"), dict) else []
    method = str(mp.get("method", ""))
    code_extracted = bool(mp.get("code_extracted", False))
    if isinstance(scope_families, list) and "all" in scope_families and method.startswith("z3_smt_") and not code_extracted:
        sys.exit(
            f"FAIL: proof_class_inflation_scope_mismatch: {oid} claims families=['all'] "
            f"discharged by standalone algebraic SMT ({method!r}) without code_extracted=true"
        )
    artifacts = mp.get("artifacts", [])
    if not artifacts:
        sys.exit(f"FAIL: discharged obligation {oid} lists zero mechanized_proof.artifacts")
    for art in artifacts:
        rel = str(art.get("path", ""))
        expected_sha = str(art.get("sha256", ""))
        rel_p = pathlib.PurePosixPath(rel)
        if not rel or rel.startswith("/") or ".." in rel_p.parts:
            sys.exit(f"FAIL: discharged obligation {oid} has illegal artifact path {rel!r}")
        full = (root / rel).resolve()
        if not full.is_relative_to(root.resolve()) or not full.is_file():
            sys.exit(f"FAIL: discharged obligation {oid} missing or escaped artifact {rel}")
        actual_sha = sha256_file(full)
        if actual_sha != expected_sha:
            sys.exit(f"FAIL: SHA-256 mismatch for {oid} artifact {rel}: expected {expected_sha}, got {actual_sha}")
        if "loom" in rel_p.name.lower() and rel_p.suffix == ".rs":
            loom_src = full.read_text(encoding="utf-8")
            if "use frankenlibc_membrane::" not in loom_src:
                sys.exit(
                    f"FAIL: unbound_toy_loom_model: {oid} artifact {rel} does not import "
                    "production `frankenlibc_membrane::` types"
                )

# Execute the formal verifier live (fail closed on nonzero exit, unknown, or 0 assertions)
cp = subprocess.run(
    ["python3", str(verifier_path), "--json-out", str(report_path)],
    cwd=str(root),
    capture_output=True,
    text=True,
)
if cp.returncode != 0:
    sys.exit(f"FAIL: formal verifier exited {cp.returncode}\nstdout={cp.stdout}\nstderr={cp.stderr}")

exec_report = json.loads(report_path.read_text(encoding="utf-8"))
if exec_report.get("status") != "pass":
    sys.exit(f"FAIL: verifier report status != pass: {exec_report.get('status')}")
solver_name = str(exec_report.get("solver_name", ""))
solver_version = str(exec_report.get("solver_version", ""))
if solver_name != "z3" or "Z3" not in solver_version:
    sys.exit(f"FAIL: external z3 solver execution required; got solver_name={solver_name!r}, solver_version={solver_version!r}")
stdio_smt = exec_report.get("stdio_tables_smt")
if (
    not isinstance(stdio_smt, dict)
    or stdio_smt.get("solver_name") != "z3"
    or stdio_smt.get("solver_result") != "unsat"
    or int(stdio_smt.get("check_sat_count", 0)) < 4
):
    sys.exit(f"FAIL: stdio_tables.smt2 unsat-of-negation verification failed: {stdio_smt}")

exec_obligations = exec_report.get("obligations", [])
exec_sublemmas = exec_report.get("sublemmas", [])
if len(exec_sublemmas) < 3:
    sys.exit(f"FAIL: expected >= 3 verified narrow sublemmas (PO-01a/02a/03a), found {len(exec_sublemmas)}")
verified_by_id = {o["obligation_id"]: o for o in exec_obligations}
if len(verified_by_id) != len(exec_obligations):
    sys.exit("FAIL: verifier report contains duplicate obligation_id entries")
if len(discharged_ids) != len(discharged_rows) or set(verified_by_id.keys()) != discharged_ids:
    sys.exit(
        f"FAIL: discharged obligations in binder {sorted(discharged_ids)} != "
        f"executed verifier obligations {sorted(verified_by_id.keys())}"
    )

mutants_doc = exec_report.get("negative_mutants", {})
mutants_list = mutants_doc.get("mutants", [])
if (
    not mutants_doc.get("all_mutants_rejected")
    or not isinstance(mutants_list, list)
    or int(mutants_doc.get("count", 0)) < 4
    or len(mutants_list) != int(mutants_doc.get("count", 0))
):
    sys.exit(f"FAIL: anti-tautology negative mutants incomplete: {mutants_doc}")
mutant_obligation_ids = set()
for m in mutants_list:
    if not m.get("rejected") or not m.get("counterexample"):
        sys.exit(f"FAIL: negative mutant {m.get('mutant_id')} lacked rejection counterexample")
    if isinstance(m.get("obligation_id"), str) and m.get("obligation_id"):
        mutant_obligation_ids.add(m["obligation_id"])
if not discharged_ids.issubset(mutant_obligation_ids):
    missing_mut = sorted(discharged_ids - mutant_obligation_ids)
    sys.exit(f"FAIL: discharged obligations missing anti-tautology negative mutant: {missing_mut}")

now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
verifier_ver = exec_report["verifier_version"]
verifier_sha = exec_report["verifier_sha256"]
log_rows = []

for o in discharged_rows:
    oid = o["id"]
    vres = verified_by_id[oid]
    if vres.get("status") != "proved":
        sys.exit(f"FAIL: obligation {oid} status={vres.get('status')} (unknown/skipped forbidden)")
    raw_acount = vres.get("assertion_count")
    if type(raw_acount) is not int or raw_acount <= 0:
        sys.exit(f"FAIL: obligation {oid} invalid or zero assertion_count={raw_acount!r}")
    acount = raw_acount
    art_sha = vres["smt2_artifact"]["sha256"]
    pinned_shas = {a["sha256"] for a in o["mechanized_proof"]["artifacts"]}
    if art_sha not in pinned_shas:
        sys.exit(f"FAIL: obligation {oid} executed smt2 sha256 {art_sha} not pinned in binder")
    log_rows.append({
        "timestamp": now,
        "trace_id": f"rc28-proof-{oid.lower()}",
        "bead_id": "bd-reality-202609-lx578q.28",
        "event": "proof_obligation_executed",
        "obligation_id": oid,
        "verifier_version": verifier_ver,
        "exit_status": 0,
        "status": "proved",
        "method": vres["method"],
        "assertion_count": acount,
        "elapsed_ms": vres["elapsed_ms"],
        "mutant_rejection_status": f"all_{len(mutants_list)}_mutants_rejected",
        "artifact_sha256": art_sha,
        "verifier_sha256": verifier_sha,
        "artifact_refs": [a["path"] for a in o["mechanized_proof"]["artifacts"]],
    })

for m in mutants_doc["mutants"]:
    log_rows.append({
        "timestamp": now,
        "trace_id": f"rc28-mutant-{m['mutant_id']}",
        "bead_id": "bd-reality-202609-lx578q.28",
        "event": "negative_mutant_rejected",
        "obligation_id": m["obligation_id"],
        "mutant_id": m["mutant_id"],
        "verifier_version": verifier_ver,
        "exit_status": 0,
        "assertion_count": int(m.get("assertions_before_counterexample", m.get("states_explored", 1))),
        "elapsed_ms": m["elapsed_ms"],
        "mutant_rejection_status": "rejected_with_counterexample",
        "artifact_sha256": verifier_sha,
        "counterexample": m["counterexample"],
    })

log_rows.append({
    "timestamp": now,
    "trace_id": "rc28-summary",
    "bead_id": "bd-reality-202609-lx578q.28",
    "event": "proof_obligations_gate_summary",
    "obligation_id": "ALL_DISCHARGED",
    "verifier_version": verifier_ver,
    "exit_status": 0,
    "discharged_count": len(discharged_rows),
    "deferred_count": len(deferred_rows),
    "assertion_count": int(exec_report["total_assertions"]),
    "elapsed_ms": exec_report["elapsed_ms"],
    "mutant_rejection_status": f"all_{len(mutants_list)}_mutants_rejected",
    "artifact_sha256": sha256_file(binder_path),
    "status": "pass",
})

with log_path.open("w", encoding="utf-8") as fh:
    for row in log_rows:
        fh.write(json.dumps(row, sort_keys=True) + "\n")

git_rev = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(root), capture_output=True, text=True, check=False)
source_commit = git_rev.stdout.strip() if git_rev.returncode == 0 else "unknown"
loom_schedules = int(os.environ.get("FRANKENLIBC_LOOM_SCHEDULES_EXPLORED", "0"))
solver_rows = []
for o in discharged_rows:
    oid = o["id"]
    vres = verified_by_id[oid]
    smt = vres["smt2_artifact"]
    solver_rows.append({
        "timestamp": now,
        "trace_id": f"rc41-z3-{oid.lower()}",
        "bead_id": "bd-reality-202609-lx578q.41",
        "source_commit": source_commit,
        "obligation_id": oid,
        "solver_name": smt.get("solver_name", solver_name),
        "solver_version": smt.get("solver_version", solver_version),
        "query_sha256": smt["sha256"],
        "solver_result": smt.get("solver_result", "unsat"),
        "loom_schedules_explored": loom_schedules if oid == "PO-09" else 0,
        "mutant_id": "none",
        "status": "pass",
    })
solver_rows.append({
    "timestamp": now,
    "trace_id": "rc41-z3-stdio-tables",
    "bead_id": "bd-reality-202609-lx578q.41",
    "source_commit": source_commit,
    "obligation_id": "STDIO-TABLES",
    "solver_name": stdio_smt["solver_name"],
    "solver_version": stdio_smt["solver_version"],
    "query_sha256": stdio_smt["sha256"],
    "solver_result": stdio_smt["solver_result"],
    "loom_schedules_explored": 0,
    "mutant_id": "none",
    "status": "pass",
})
for m in mutants_doc["mutants"]:
    solver_rows.append({
        "timestamp": now,
        "trace_id": f"rc41-mutant-{m['mutant_id']}",
        "bead_id": "bd-reality-202609-lx578q.41",
        "source_commit": source_commit,
        "obligation_id": m["obligation_id"],
        "solver_name": m.get("solver_name", solver_name),
        "solver_version": solver_version,
        "query_sha256": verifier_sha,
        "solver_result": "sat_counterexample_rejected",
        "loom_schedules_explored": loom_schedules if m["obligation_id"] == "PO-09" else 0,
        "mutant_id": m["mutant_id"],
        "status": "pass",
    })
with solver_log_path.open("w", encoding="utf-8") as fh:
    for row in solver_rows:
        fh.write(json.dumps(row, sort_keys=True) + "\n")

print(
    f"PASS: check_proof_obligations (solver={solver_version}, discharged={len(discharged_rows)}/{len(obligations)}, "
    f"deferred={len(deferred_rows)}, assertions={exec_report['total_assertions']}, "
    f"mutants_rejected={len(mutants_list)}/{len(mutants_list)}, log={log_path.relative_to(root)}, solver_log={solver_log_path.relative_to(root)})"
)
PY
