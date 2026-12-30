#!/usr/bin/env bash
# CI gate: Automated core safety proof-execution & anti-tautology negative-mutant gate
# (bd-reality-202609-lx578q.27 / bd-reality-202609-lx578q.28).
#
# Executes every committed formal verification artifact referenced as `discharged`
# in tests/conformance/proof_obligations_binder.v1.json, verifies pinned SHA-256s,
# rejects any skipped/unknown/zero-assertion run, checks the negative controls,
# verifies unmechanized rows remain deferred and emits the proof execution logs.
# --replay-json repeats the run on stdout without replacing the evidence under review.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BINDER="${FRANKENLIBC_PROOF_BINDER:-${ROOT}/tests/conformance/proof_obligations_binder.v1.json}"
VERIFIER="${ROOT}/docs/proofs/mechanized/verify_core_proofs.py"
OUT_DIR="${ROOT}/target/conformance"
REPORT="${OUT_DIR}/proof_obligations_execution.report.json"
LOG="${OUT_DIR}/proof_obligations_execution.log.jsonl"
SOLVER_LOG="${OUT_DIR}/mechanized_solver_proofs.log.jsonl"

if (( $# == 0 )); then
    mkdir -p "${OUT_DIR}"
elif [[ $# != 1 || "$1" != --replay-json ]]; then
    echo "usage: check_proof_obligations.sh [--replay-json]" >&2
    exit 2
fi

python3 -IB - "${ROOT}" "${BINDER}" "${VERIFIER}" "${REPORT}" "${LOG}" "${SOLVER_LOG}" "$@" <<'PY'
import datetime
import hashlib
import json
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
sys.path.insert(0, str(root / "scripts"))
from check_provenance_dag import parse
from claim_reconciliation import solver_observation, sublemma_observations
from generate_proof_obligations_binder import SECTIONS, check_source_anchors, reviewed_binder, source_coverage

binder_path = pathlib.Path(sys.argv[2])
verifier_path = pathlib.Path(sys.argv[3])
report_path = pathlib.Path(sys.argv[4])
log_path = pathlib.Path(sys.argv[5])
solver_log_path = pathlib.Path(sys.argv[6])

def sha256_file(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def revision():
    git = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, timeout=10)
    return git.stdout.strip() if git.returncode == 0 else "unknown"

source_commit = revision()
if not binder_path.is_file():
    sys.exit(f"FAIL: missing proof obligations binder: {binder_path}")
if not verifier_path.is_file():
    sys.exit(f"FAIL: missing executable formal verifier: {verifier_path}")

binder_bytes = binder_path.read_bytes()
binder_sha = hashlib.sha256(binder_bytes).hexdigest()
try:
    binder = parse(binder_bytes)
except ValueError as exc:
    sys.exit(f"FAIL: invalid binder JSON: {exc}")
obligations = binder.get("obligations", [])
if not isinstance(obligations, list) or not all(isinstance(o, dict) for o in obligations):
    sys.exit("FAIL: invalid binder obligations")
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

# Check the entire reviewed set before running the solver. Matching only
# executed IDs cannot catch a dropped deferral or a substituted theorem.
try:
    # Snapshot all citations, even the ones outside the design crosswalk.
    # A declaration can stay at the same line while its body changes.
    source_files = check_source_anchors(reviewed_binder(binder), root)
    coverage = source_coverage(binder, root, dict(source_files_sha256=source_files))
except (KeyError, OSError, TypeError, ValueError, AttributeError) as exc:
    sys.exit(f"FAIL: proof scope review: {exc}")
documents = {row["document"]: row["document_sha256"] for row in coverage["requirements"]}
if set(documents) != {filename for filename, _ in SECTIONS.values()}:
    sys.exit("FAIL: incomplete proof source review")

# Execute the formal verifier live (fail closed on nonzero exit, unknown, or 0 assertions)
cp = subprocess.run(
    [sys.executable, "-B", str(verifier_path)],
    cwd=str(root),
    capture_output=True,
    text=True,
    timeout=110,
)
if cp.returncode != 0:
    if cp.returncode == 2 and "skipped_missing_solver" in cp.stderr:
        print(cp.stderr, file=sys.stderr, end="")
        sys.exit(2)
    sys.exit(f"FAIL: formal verifier exited {cp.returncode}\nstdout={cp.stdout}\nstderr={cp.stderr}")

exec_report = parse(cp.stdout)
if (source_commit != revision() or binder_sha != sha256_file(binder_path)
        or any(sha256_file(root / path) != digest for path, digest in documents.items())
        or exec_report["verifier_sha256"] != sha256_file(verifier_path)):
    sys.exit("FAIL: source, binder or verifier changed during proof execution")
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
partial = {o["partial_sublemma"]["id"]: o for o in deferred_rows if "partial_sublemma" in o}
sublemmas = {row["obligation_id"]: row for row in exec_sublemmas}
if len(sublemmas) != len(exec_sublemmas) or sublemmas.keys() != partial.keys() or len(sublemmas) < 3:
    sys.exit("FAIL: executed narrow sublemmas differ from reviewed deferrals")
for key, parent in partial.items():
    result = sublemmas[key]
    if (result.get("status") != "proved" or type(result.get("assertion_count")) is not int
            or result["assertion_count"] <= 0):
        sys.exit(f"FAIL: missing or empty sublemma proof: {key}")
    pins = {a["path"]: a["sha256"] for a in parent["partial_sublemma"]["artifacts"]}
    queries = [result["smt2_artifact"]]
    if parent["id"] == "PO-01":
        queries.append(stdio_smt)
    if ({q["path"]: q["sha256"] for q in queries} != pins
            or any(sha256_file(root / path) != sha for path, sha in pins.items())):
        sys.exit(f"FAIL: narrow proof differs from reviewed artifacts: {key}")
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
    mutants_doc.get("all_mutants_rejected") is not True
    or not isinstance(mutants_list, list)
    or type(mutants_doc.get("count")) is not int
    or mutants_doc["count"] < 16
    or len(mutants_list) != mutants_doc["count"]
):
    sys.exit(f"FAIL: anti-tautology negative mutants incomplete: {mutants_doc}")
mutant_obligation_ids = set()
mutant_ids = set()
clean_queries = [o["smt2_artifact"] for o in exec_obligations + exec_sublemmas] + [stdio_smt]
clean_by_digest = {query["sha256"]: query for query in clean_queries}
query_owner = {o["smt2_artifact"]["sha256"]: o["obligation_id"] for o in exec_obligations}
query_owner.update({sublemmas[key]["smt2_artifact"]["sha256"]: parent["id"]
                    for key, parent in partial.items()})
query_owner[stdio_smt["sha256"]] = "PO-01"
for m in mutants_list:
    mid = m.get("mutant_id")
    if not isinstance(mid, str) or not mid or mid == "none" or mid in mutant_ids:
        sys.exit(f"FAIL: missing or duplicate mutant ID {mid}")
    mutant_ids.add(mid)
    if m.get("rejected") is not True or not isinstance(m.get("counterexample"), dict) or not m["counterexample"]:
        sys.exit(f"FAIL: negative mutant {m.get('mutant_id')} lacked rejection counterexample")
    if m.get("obligation_id") not in all_binder_ids:
        sys.exit(f"FAIL: negative mutant {mid} has no binder obligation")
    mutant_obligation_ids.add(m["obligation_id"])
    if "solver_name" in m or "solver_verdicts" in m:
        verdicts = m.get("solver_verdicts")
        if (m.get("solver_name") != "z3" or not isinstance(verdicts, list) or "sat" not in verdicts
                or set(verdicts) - {"sat", "unsat"} or m["counterexample"].get("z3_verdicts") != verdicts
                or m["counterexample"].get("sat_detected") is not True):
            sys.exit(f"FAIL: negative mutant {mid} lacks a Z3 counterexample")
        query = m.get("query_sha256")
        baseline = clean_by_digest.get(m.get("clean_query_sha256"))
        if baseline and query_owner[baseline["sha256"]] != m["obligation_id"]:
            sys.exit(f"FAIL: negative mutant {mid} belongs to another obligation")
        if (not baseline or not isinstance(query, str) or not re.fullmatch("[0-9a-f]{64}", query)
                or query == baseline["sha256"]
                or pathlib.Path(baseline["path"]).name != m["counterexample"].get("mutated_file")):
            sys.exit(f"FAIL: negative mutant {mid} lacks distinct clean and changed query digests")
        clean = baseline["solver_results"]
        indices = [i for i, (before, after) in enumerate(zip(clean, verdicts))
                   if before == "unsat" and after == "sat"]
        if (len(clean) != len(verdicts) or not indices
                or indices != m["counterexample"].get("unsat_to_sat_indices")):
            sys.exit(f"FAIL: negative mutant {mid} lacks a newly satisfiable check")
if not discharged_ids.issubset(mutant_obligation_ids):
    missing_mut = sorted(discharged_ids - mutant_obligation_ids)
    sys.exit(f"FAIL: discharged obligations missing anti-tautology negative mutant: {missing_mut}")

now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
verifier_ver = exec_report["verifier_version"]
verifier_sha = exec_report["verifier_sha256"]
log_rows = []
solver_rows = []
execution_sha = hashlib.sha256(cp.stdout.encode()).hexdigest()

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
    # This gate never runs Loom. A separate production run must supply schedule counts.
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
        "loom_schedules_explored": 0,
        "mutant_id": "none",
        "status": "pass",
    })

# Bind the same source requirements used by release reconciliation to this
# invocation. The event envelope carries the execution digest. Query durations
# stay in the raw verifier report so independent replays compare stable facts.
observations = {row["obligation_id"]: solver_observation(
    row, verified_by_id[row["obligation_id"]], exec_report
) for row in solver_rows}
for observation in observations.values():
    observation.pop("elapsed_ms", None)
partial = sublemma_observations(obligations, exec_report, execution_sha)
for lemma in partial.values():
    lemma.pop("execution_sha256")
    for query in lemma["queries"]:
        query.pop("elapsed_ms", None)
try:
    coverage = source_coverage(binder, root, dict(
        source_commit=source_commit, observations=observations, sublemmas=partial,
        source_files_sha256=source_files,
    ))
except (OSError, ValueError) as exc:
    sys.exit(f"FAIL: proof scope review after execution: {exc}")
for requirement in coverage["requirements"]:
    if requirement["document_sha256"] != documents[requirement["document"]]:
        sys.exit("FAIL: source document changed during proof review")
    log_rows.append(dict(
        requirement, timestamp=now, trace_id=f"rc114-{requirement['source_id']}",
        bead_id="bd-reality-202609-lx578q.114", event="proof_source_requirement",
    ))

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
        "assertion_count": m.get("assertions_before_counterexample"),
        "states_explored": m.get("states_explored"),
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
    "source_documents": documents,
    "source_files_sha256": source_files,
    "source_requirements_reviewed": len(coverage["requirements"]),
    "source_coverage": coverage["status"],
    "unresolved_ids": coverage["unresolved_ids"],
    "sublemmas_verified": sorted(sublemmas),
    "assertion_count": int(exec_report["total_assertions"]),
    "elapsed_ms": exec_report["elapsed_ms"],
    "mutant_rejection_status": f"all_{len(mutants_list)}_mutants_rejected",
    "artifact_sha256": binder_sha,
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
        "solver_name": m.get("solver_name"),
        "solver_version": solver_version if "solver_name" in m else None,
        "verifier_sha256": verifier_sha,
        "query_sha256": m.get("query_sha256"),
        "clean_query_sha256": m.get("clean_query_sha256"),
        "solver_result": "sat_counterexample_rejected" if "solver_name" in m else None,
        "solver_verdicts": m.get("solver_verdicts"),
        "loom_schedules_explored": 0,
        "mutant_id": m["mutant_id"],
        "status": "pass",
    })
for row in solver_rows:
    if row["solver_name"] == "z3":
        row.update(solver_path=exec_report["solver_path"], solver_sha256=exec_report["solver_sha256"])
for row in log_rows + solver_rows:
    row.update(source_commit=source_commit, execution_sha256=execution_sha)
if sys.argv[7:] == ["--replay-json"]:
    print(json.dumps(dict(execution=exec_report, events=log_rows, solver=solver_rows), sort_keys=True))
    sys.exit(0)

report_path.write_text(cp.stdout, encoding="utf-8")
for path, records in ((log_path, log_rows), (solver_log_path, solver_rows)):
    with path.open("w", encoding="utf-8") as fh:
        for row in records:
            fh.write(json.dumps(row, sort_keys=True) + "\n")

print(
    f"PASS: check_proof_obligations (solver={solver_version}, discharged={len(discharged_rows)}/{len(obligations)}, "
    f"deferred={len(deferred_rows)}, unresolved_sources={len(coverage['unresolved_ids'])}, "
    f"assertions={exec_report['total_assertions']}, "
    f"mutants_rejected={len(mutants_list)}/{len(mutants_list)}, log={log_path.relative_to(root)}, solver_log={solver_log_path.relative_to(root)})"
)
PY
