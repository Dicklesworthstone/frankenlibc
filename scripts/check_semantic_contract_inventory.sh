#!/usr/bin/env bash
# check_semantic_contract_inventory.sh -- CI gate for bd-bp8fl.1.1
#
# Validates the semantic-contract inventory artifact and emits deterministic
# report/log artifacts under target/conformance.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARTIFACT="${FLC_SEMANTIC_INVENTORY_ARTIFACT:-${ROOT}/tests/conformance/semantic_contract_inventory.v1.json}"
SEED="${FLC_SEMANTIC_INVENTORY_SEED:-${ROOT}/tests/conformance/support_semantic_overlay.v1.json}"
REFRESH=0
if [[ $# -eq 1 && "$1" == "--refresh-surface" ]]; then
    REFRESH=1
elif [[ $# -ne 0 ]]; then
    echo "usage: $0 [--refresh-surface]" >&2
    exit 2
fi
OUT_DIR="${FLC_SEMANTIC_INVENTORY_REPORT_DIR:-${ROOT}/target/conformance}"
REPORT="${OUT_DIR}/semantic_contract_inventory.report.json"
LOG="${OUT_DIR}/semantic_contract_inventory.log.jsonl"

mkdir -p "${OUT_DIR}"

python3 - "${ROOT}" "${ARTIFACT}" "${SEED}" "${REPORT}" "${LOG}" "${REFRESH}" <<'PY'
import importlib.util
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

root = Path(sys.argv[1])
artifact_path = Path(sys.argv[2])
seed_path = Path(sys.argv[3])
report_path = Path(sys.argv[4])
log_path = Path(sys.argv[5])
refresh_surface = sys.argv[6] == "1"

errors = []
checks = {}

def load_json(path):
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception as exc:
        errors.append(f"{path}: {exc}")
        return None

artifact = load_json(artifact_path)
seed = load_json(seed_path)
support = load_json(root / "support_matrix.json")

# Fail-closed anti-inflation check (bd-reality-202609-lx578q.30):
# Cross-check every full_semantics symbol and every WrapsHostLibc->Implemented
# promotion directly against ground-truth support_matrix.json, inventory entries,
# host_delegation_census.v1.json, hard_parts_truth_table.v1.json, and executed
# strict+hardened differential receipts.
receipt_errors = []
receipts_override = os.environ.get("FLC_SEMANTIC_PROMOTION_RECEIPTS", "").strip()
if receipts_override:
    p_ov = Path(receipts_override)
    receipts_path = p_ov if p_ov.is_absolute() else (root / p_ov)
else:
    receipts_path = root / "tests/conformance/semantic_promotion_receipts.v1.json"

def _is_hex40(val):
    return isinstance(val, str) and len(val) == 40 and all(c in "0123456789abcdef" for c in val)

receipts_doc = None
receipts_map = {}
if receipts_override and not receipts_path.is_file():
    receipt_errors.append(f"semantic_promotion_receipts: override file not found: {receipts_path}")
elif receipts_path.is_file():
    r_doc = load_json(receipts_path)
    if (
        isinstance(r_doc, dict)
        and r_doc.get("schema_version") == "semantic_promotion_receipts.v1"
        and isinstance(r_doc.get("receipts"), dict)
    ):
        receipts_doc = r_doc
        sys.path.insert(0, str(root / "scripts"))
        from check_provenance_dag import read_receipts
        try:
            receipts_map = read_receipts(root, receipts_path)
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            receipt_errors.append(f"promotion provenance: {exc}")
    else:
        receipt_errors.append("semantic_promotion_receipts: malformed receipts artifact or wrong schema_version")

census_doc = load_json(root / "tests/conformance/host_delegation_census.v1.json")
if not isinstance(census_doc, dict) or not isinstance(census_doc.get("symbol_census"), list):
    receipt_errors.append("host_delegation_census.v1.json: malformed or missing symbol_census list")
    direct_host_syms = set()
else:
    direct_host_syms = {
        row["symbol"]
        for row in census_doc["symbol_census"]
        if isinstance(row, dict) and isinstance(row.get("symbol"), str)
    }

hp_doc = load_json(root / "tests/conformance/hard_parts_truth_table.v1.json")
if not isinstance(hp_doc, dict) or not isinstance(hp_doc.get("subsystems"), list):
    receipt_errors.append("hard_parts_truth_table.v1.json: malformed or missing subsystems list")
    hard_parts_wraps = set()
else:
    hard_parts_wraps = {
        req["symbol"]
        for sub in hp_doc["subsystems"]
        if isinstance(sub, dict)
        for req in (sub.get("support_expectations", {}).get("required_symbols", []) if isinstance(sub.get("support_expectations"), dict) else [])
        if isinstance(req, dict) and req.get("status") == "WrapsHostLibc" and isinstance(req.get("symbol"), str)
    }

support_status_by_sym = {
    row["symbol"]: row.get("status")
    for row in (support.get("symbols", []) if isinstance(support, dict) and isinstance(support.get("symbols"), list) else [])
    if isinstance(row, dict) and isinstance(row.get("symbol"), str)
}
contract_patterns = [
    pat
    for row in (artifact.get("entries", []) if isinstance(artifact, dict) and isinstance(artifact.get("entries"), list) else [])
    if isinstance(row, dict)
    for pat in (row.get("symbols", []) if isinstance(row.get("symbols"), list) else [])
    if isinstance(pat, str)
]

def _has_active_blocker(sym):
    return any(re.fullmatch(re.escape(p).replace(r"\*", ".*"), sym) for p in contract_patterns)

def _valid_receipt(sym):
    rec = receipts_map.get(sym)
    return (
        isinstance(rec, dict) and rec.get("dladdr_verified") is True
        and type(rec.get("strict_passed")) is int and rec["strict_passed"] > 0
        and type(rec.get("hardened_passed")) is int and rec["hardened_passed"] > 0
        and type(rec.get("strict_failed")) is int and rec["strict_failed"] == 0
        and type(rec.get("hardened_failed")) is int and rec["hardened_failed"] == 0
        and isinstance(rec.get("fixture_id"), str) and bool(rec["fixture_id"].strip())
        and _is_hex40(rec.get("source_commit"))
    )

surface = None
try:
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        "semantic_source_census", root / "scripts/generate_host_delegation_census.py"
    )
    source_census = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = source_census
    spec.loader.exec_module(source_census)
    surface = source_census.build_semantic_export_surface(
        root,
        root / "crates/frankenlibc-abi/src",
        root / "crates/frankenlibc-abi/version_scripts/libc.map",
        support,
        artifact,
    )
except Exception as exc:
    errors.append(f"exhaustive_export_surface: {exc}")
    checks["exhaustive_export_surface"] = "fail"

groups_to_check = (
    surface.get("groups", [])
    if (refresh_surface and isinstance(surface, dict))
    else (
        artifact.get("export_surface", {}).get("groups", [])
        if isinstance(artifact, dict) and isinstance(artifact.get("export_surface"), dict)
        else []
    )
)
if not isinstance(groups_to_check, list):
    receipt_errors.append("export_surface.groups must be a list")
    groups_to_check = []

for grp in groups_to_check:
    if not isinstance(grp, dict) or grp.get("semantic_status") != "full_semantics":
        continue
    if grp.get("backend_review") != "differential_verified_strict_hardened":
        receipt_errors.append(f"{grp.get('id')}: full_semantics requires backend_review=differential_verified_strict_hardened, got {grp.get('backend_review')}")
    if grp.get("support_status") not in ("Implemented", "RawSyscall"):
        receipt_errors.append(f"{grp.get('id')}: full_semantics requires Implemented/RawSyscall, got {grp.get('support_status')}")
    if grp.get("contract_ids"):
        receipt_errors.append(f"{grp.get('id')}: full_semantics cannot have active blocker contract_ids={grp.get('contract_ids')}")
    fn_profs = grp.get("function_profiles")
    if not isinstance(fn_profs, list) or not fn_profs:
        receipt_errors.append(f"{grp.get('id')}: full_semantics requires non-empty function_profiles")
    syms = grp.get("symbols")
    if not isinstance(syms, list):
        receipt_errors.append(f"{grp.get('id')}: full_semantics group symbols must be a list")
        continue
    for sym in syms:
        if sym in direct_host_syms:
            receipt_errors.append(f"{sym}: full_semantics forbidden for direct host delegation census symbol")
            continue
        if sym in hard_parts_wraps:
            receipt_errors.append(f"{sym}: full_semantics forbidden for hard_parts_truth_table WrapsHostLibc symbol")
            continue
        if support_status_by_sym.get(sym) not in ("Implemented", "RawSyscall"):
            receipt_errors.append(f"{sym}: support_matrix.json status={support_status_by_sym.get(sym)} incompatible with full_semantics")
            continue
        if _has_active_blocker(sym):
            receipt_errors.append(f"{sym}: active semantic blocker contract forbids full_semantics")
            continue
        if not _valid_receipt(sym):
            receipt_errors.append(f"{sym}: missing or invalid strict+hardened differential receipt")

if isinstance(receipts_doc, dict):
    wraps_list = receipts_doc.get("wraps_host_promoted_symbols", [])
    if not isinstance(wraps_list, list):
        receipt_errors.append("wraps_host_promoted_symbols must be a list")
    else:
        for sym in wraps_list:
            rec = receipts_map.get(sym)
            if (
                sym in direct_host_syms
                or sym in hard_parts_wraps
                or support_status_by_sym.get(sym) not in ("Implemented", "WrapsHostLibc")
                or _has_active_blocker(sym)
                or not _valid_receipt(sym)
                or not (isinstance(rec, dict) and rec.get("dladdr_verified") is True)
            ):
                receipt_errors.append(f"{sym}: invalid WrapsHostLibc -> Implemented promotion entry")

if receipt_errors:
    checks["promotion_receipt_anti_inflation"] = "fail"
    errors.extend(receipt_errors[:20])
else:
    checks["promotion_receipt_anti_inflation"] = "pass"

if surface is not None and checks.get("exhaustive_export_surface") != "fail":
    if refresh_surface and checks["promotion_receipt_anti_inflation"] == "pass":
        artifact["export_surface"] = surface
        artifact_path.write_text(json.dumps(artifact, indent=2) + "\n", encoding="utf-8")
    if artifact.get("export_surface") != surface:
        errors.append("exhaustive_export_surface: missing, stale, incomplete or promoted export groups; review inputs then --refresh-surface")
        checks["exhaustive_export_surface"] = "fail"
    else:
        checks["exhaustive_export_surface"] = "pass"

if artifact is None or seed is None:
    checks["json_parse"] = "fail"
else:
    checks["json_parse"] = "pass"

entries = artifact.get("entries", []) if isinstance(artifact, dict) else []
summary = artifact.get("summary", {}) if isinstance(artifact, dict) else {}

if artifact and artifact.get("schema_version") == "v1" and artifact.get("bead") == "bd-bp8fl.1.1":
    checks["top_level_shape"] = "pass"
else:
    checks["top_level_shape"] = "fail"
    errors.append("artifact must declare schema_version=v1 and bead=bd-bp8fl.1.1")

if entries and all(isinstance(row, dict) for row in entries):
    checks["entries_present"] = "pass"
else:
    checks["entries_present"] = "fail"
    errors.append("entries must be a non-empty array of objects")

required_fields = [
    "id",
    "surface",
    "symbols",
    "module",
    "source_path",
    "source_line",
    "line_marker",
    "support_matrix_status",
    "semantic_class",
    "contract_kind",
    "current_behavior",
    "user_risk",
    "required_followup",
    "evidence_artifacts",
]
for row in entries:
    row_id = row.get("id", "<missing id>")
    for field in required_fields:
        if field not in row:
            errors.append(f"{row_id}: missing field {field}")
    if row.get("semantic_class") not in artifact.get("semantic_contract_classes", {}):
        errors.append(f"{row_id}: unrecognized semantic class cannot establish parity")
    if row.get("review_status") != "source_observed_semantics_unqualified":
        errors.append(f"{row_id}: source observation cannot be promoted to qualified semantics")
if not any("missing field" in err for err in errors):
    checks["entry_schema"] = "pass"
else:
    checks["entry_schema"] = "fail"

policy = artifact.get("claim_policy", {}) if isinstance(artifact, dict) else {}
if (
    policy.get("support_matrix_stub_zero_is_not_full_parity") is True
    and policy.get("full_replacement_claim_requires_exhaustive_inventory") is True
    and policy.get("readme_feature_parity_release_notes_may_advance_without_machine_evidence") is False
    and not any("promoted to qualified" in err or "unrecognized semantic class" in err for err in errors)
):
    checks["semantic_claim_boundary"] = "pass"
else:
    checks["semantic_claim_boundary"] = "fail"
    errors.append("semantic_claim_boundary: unknown/source-only entries cannot establish full semantic parity")

ids = [row.get("id") for row in entries]
if len(ids) == len(set(ids)):
    checks["unique_ids"] = "pass"
else:
    checks["unique_ids"] = "fail"
    errors.append("entry ids must be unique")

seed_ids = {
    row.get("id")
    for row in seed.get("audited_entries", [])
    if isinstance(row, dict) and row.get("id")
} if isinstance(seed, dict) else set()
inventory_seed_ids = {
    row.get("seed_overlay_id")
    for row in entries
    if row.get("seed_overlay_id")
}
missing_seed_ids = sorted(seed_ids - inventory_seed_ids)
if not missing_seed_ids:
    checks["seed_overlay_coverage"] = "pass"
else:
    checks["seed_overlay_coverage"] = "fail"
    errors.append("missing seed overlay ids: " + ", ".join(missing_seed_ids))

class_counts = Counter(row.get("semantic_class") for row in entries)
source_counts = Counter(row.get("source_path") for row in entries)
if summary.get("entry_count") == len(entries) and summary.get("by_semantic_class") == dict(class_counts):
    checks["summary_counts"] = "pass"
else:
    checks["summary_counts"] = "fail"
    errors.append("summary entry_count or by_semantic_class does not match entries")

if summary.get("by_source_path") == dict(source_counts):
    checks["source_summary_counts"] = "pass"
else:
    checks["source_summary_counts"] = "fail"
    errors.append("summary by_source_path does not match entries")

source_errors = []
for row in entries:
    source = root / row.get("source_path", "")
    marker = row.get("line_marker", "")
    if not source.exists():
        source_errors.append(f"{row.get('id')}: missing source {source}")
        continue
    text = source.read_text(encoding="utf-8")
    lines = text.splitlines()
    line = row.get("source_line")
    if (
        type(line) is not int
        or not 1 <= line <= len(lines)
        or not marker
        or marker not in lines[line - 1]
    ):
        source_errors.append(f"{row.get('id')}: marker not found at source_line {line}: {marker}")
    evidence = row.get("evidence_artifacts", [])
    if (
        row.get("source_path") not in evidence
        or any(not isinstance(item, str) or not (root / item).is_file() for item in evidence)
    ):
        source_errors.append(f"{row.get('id')}: missing referenced evidence artifact")
if source_errors:
    checks["source_markers"] = "fail"
    errors.extend(source_errors)
else:
    checks["source_markers"] = "pass"

raw_rch_source = os.environ.get("RCH_BUILD_SOURCE", "")
if raw_rch_source:
    m_rch = re.fullmatch(r"([0-9a-f]{40})(?:-dirty|-overlay-[0-9a-f]{64})?", raw_rch_source)
    if m_rch:
        source_commit = m_rch.group(1)
    else:
        source_commit = raw_rch_source
        errors.append("invalid declared RCH_BUILD_SOURCE")
else:
    try:
        source_commit = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=root, text=True
        ).strip()
    except Exception:
        source_commit = "unknown"

status = "pass" if not errors else "fail"
report = {
    "schema_version": "v1",
    "bead": "bd-bp8fl.1.1",
    "status": status,
    "checks": checks,
    "entry_count": len(entries),
    "seed_overlay_entries": len(seed_ids),
    "seed_overlay_covered": len(inventory_seed_ids & seed_ids),
    "semantic_class_counts": dict(class_counts),
    "source_path_counts": dict(source_counts),
    "export_surface_summary": surface.get("summary", {}) if surface else {},
    "semantic_review_complete": False,
    "errors": errors,
    "artifact_refs": [
        "tests/conformance/semantic_contract_inventory.v1.json",
        "tests/conformance/support_semantic_overlay.v1.json",
    ],
    "source_commit": source_commit,
}
report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

log_event = {
    "trace_id": "bd-bp8fl.1.1-semantic-contract-inventory",
    "bead_id": "bd-bp8fl.1.1",
    "scenario_id": "semantic-contract-inventory-gate",
    "runtime_mode": "not_applicable",
    "replacement_level": "L0_interpose_and_L1_planning",
    "api_family": "semantic_contract_inventory",
    "symbol": "*",
    "oracle_kind": "artifact_shape_seed_source_cross_reference",
    "expected": "all checks pass",
    "actual": status,
    "errno": None,
    "decision_path": list(checks.keys()),
    "healing_action": "none",
    "latency_ns": 0,
    "artifact_refs": report["artifact_refs"] + [
        "target/conformance/semantic_contract_inventory.report.json",
        "target/conformance/semantic_contract_inventory.log.jsonl",
    ],
    "source_commit": source_commit,
    "target_dir": str(root / "target/conformance"),
    "failure_signature": "; ".join(errors),
    "entry_count": len(entries),
    "semantic_class_counts": dict(class_counts),
}
log_path.write_text(json.dumps(log_event, sort_keys=True) + "\n", encoding="utf-8")

print(json.dumps(report, indent=2, sort_keys=True))
sys.exit(0 if status == "pass" else 1)
PY
