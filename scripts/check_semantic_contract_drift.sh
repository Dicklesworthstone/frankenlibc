#!/usr/bin/env bash
# check_semantic_contract_drift.sh -- CI gate for bd-bp8fl.1.3
#
# Fails when semantic contract annotations for no-op/fallback/unsupported/
# bootstrap surfaces drift away from the inventory and semantic overlay.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARTIFACT="${FLC_SEMANTIC_DRIFT_ARTIFACT:-${ROOT}/tests/conformance/semantic_contract_drift_scan.v1.json}"
OUT_DIR="${FLC_SEMANTIC_DRIFT_OUT_DIR:-${ROOT}/target/conformance}"
REPORT="${OUT_DIR}/semantic_contract_drift_scan.report.json"
LOG="${OUT_DIR}/semantic_contract_drift_scan.log.jsonl"

mkdir -p "${OUT_DIR}"

python3 - "${ROOT}" "${ARTIFACT}" "${REPORT}" "${LOG}" <<'PY'
import fnmatch
import hashlib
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
report_path = Path(sys.argv[3])
log_path = Path(sys.argv[4])

errors = []
checks = {}
events = []
allowed_drift = []
newly_found_drift = []

def rel(path):
    path = Path(path)
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)

def resolve_path(value):
    path = Path(value)
    if path.is_absolute():
        return path
    return root / path

def load_json(path, label):
    try:
        with path.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception as exc:
        errors.append(f"{label}: failed to parse {path}: {exc}")
        return None

def read_text(path, label):
    try:
        return path.read_text(encoding="utf-8")
    except Exception as exc:
        errors.append(f"{label}: failed to read {path}: {exc}")
        return ""

def file_sha256(path):
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except Exception:
        return None

def git_head():
    raw = os.environ.get("RCH_BUILD_SOURCE", "")
    if raw:
        m = re.fullmatch(r"([0-9a-f]{40})(?:-dirty|-overlay-[0-9a-f]{64})?", raw)
        if m:
            return m.group(1)
        raise ValueError("RCH_BUILD_SOURCE must be a full source object ID")
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=root,
            text=True,
        ).strip()
    except Exception:
        return "unknown"

artifact = load_json(artifact_path, "artifact")
if artifact is None:
    artifact = {}

inputs = artifact.get("inputs", {})
artifact_refs = sorted(str(value) for value in inputs.values())
source_commit = git_head()
trace_seed = "|".join(
    [
        artifact.get("bead", "bd-bp8fl.1.3"),
        source_commit,
        str(file_sha256(artifact_path) or "missing"),
    ]
)
trace_id = hashlib.sha256(trace_seed.encode("utf-8")).hexdigest()[:20]

def event(scanner_rule, symbol="*", file_path="", expected_contract="", actual_contract="", failure_signature="", status="pass"):
    row = {
        "trace_id": trace_id,
        "bead_id": artifact.get("bead", "bd-bp8fl.1.3"),
        "scanner_rule": scanner_rule,
        "symbol": symbol,
        "file_path": file_path,
        "expected_contract": expected_contract,
        "actual_contract": actual_contract,
        "artifact_refs": artifact_refs,
        "source_commit": source_commit,
        "failure_signature": failure_signature,
        "status": status,
    }
    events.append(row)
    return row

def fail(scanner_rule, message, symbol="*", file_path="", expected_contract="", actual_contract="", failure_signature=""):
    errors.append(message)
    event(
        scanner_rule,
        symbol=symbol,
        file_path=file_path,
        expected_contract=expected_contract,
        actual_contract=actual_contract,
        failure_signature=failure_signature or scanner_rule,
        status="fail",
    )

def env_path(name, input_key):
    override = os.environ.get(name)
    if override:
        return resolve_path(override)
    value = inputs.get(input_key)
    if not value:
        return root / "__missing_input__" / input_key
    return resolve_path(value)

inventory_path = env_path("FLC_SEMANTIC_DRIFT_INVENTORY", "semantic_contract_inventory")
join_path = env_path("FLC_SEMANTIC_DRIFT_JOIN", "semantic_contract_symbol_join")
overlay_path = env_path("FLC_SEMANTIC_DRIFT_OVERLAY", "support_semantic_overlay")
support_matrix_path = env_path("FLC_SEMANTIC_DRIFT_SUPPORT_MATRIX", "support_matrix")
version_script_path = env_path("FLC_SEMANTIC_DRIFT_VERSION_SCRIPT", "version_script")
readme_path = env_path("FLC_SEMANTIC_DRIFT_README", "readme")
feature_parity_path = env_path("FLC_SEMANTIC_DRIFT_FEATURE_PARITY", "feature_parity")

inventory = load_json(inventory_path, "semantic_contract_inventory")
join = load_json(join_path, "semantic_contract_symbol_join")
overlay = load_json(overlay_path, "support_semantic_overlay")
support = load_json(support_matrix_path, "support_matrix")

if all(value is not None for value in [artifact, inventory, join, overlay, support]):
    checks["json_parse"] = "pass"
else:
    checks["json_parse"] = "fail"

required_inputs = {
    "semantic_contract_inventory",
    "semantic_contract_symbol_join",
    "support_semantic_overlay",
    "support_matrix",
    "version_script",
    "readme",
    "feature_parity",
}
required_log_fields = [
    "trace_id",
    "bead_id",
    "scanner_rule",
    "symbol",
    "file_path",
    "expected_contract",
    "actual_contract",
    "artifact_refs",
    "source_commit",
    "failure_signature",
]
if (
    artifact.get("schema_version") == "v1"
    and artifact.get("bead") == "bd-bp8fl.1.3"
    and required_inputs <= set(inputs)
    and artifact.get("required_log_fields") == required_log_fields
    and isinstance(artifact.get("scanner_rules"), list)
):
    checks["artifact_shape"] = "pass"
    event("artifact_shape")
else:
    checks["artifact_shape"] = "fail"
    fail(
        "artifact_shape",
        "artifact must declare schema_version=v1, bead=bd-bp8fl.1.3, required inputs, scanner rules, and required log fields",
        expected_contract="complete semantic contract drift manifest",
        actual_contract="manifest shape mismatch",
        failure_signature="artifact_shape",
    )

inventory_entries = inventory.get("entries", []) if isinstance(inventory, dict) else []
join_entries = join.get("entries", []) if isinstance(join, dict) else []
join_summary = join.get("summary", {}) if isinstance(join, dict) else {}

try:
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        "semantic_source_census", root / "scripts/generate_host_delegation_census.py"
    )
    source_census = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = source_census
    spec.loader.exec_module(source_census)
    surface = source_census.build_semantic_export_surface(
        root, root / "crates/frankenlibc-abi/src", version_script_path, support, inventory
    )
    if inventory.get("export_surface") != surface:
        raise ValueError("declared exports/profile membership/unknown contracts differ")
    checks["exhaustive_export_surface"] = "pass"
    event("exhaustive_export_surface", expected_contract="complete receipt-backed export inventory", actual_contract=str(surface["summary"]))
except Exception as exc:
    checks["exhaustive_export_surface"] = "fail"
    fail("exhaustive_export_surface", str(exc), failure_signature="stale_semantic_export_surface")

# Fail-closed anti-inflation check (bd-reality-202609-lx578q.30):
# Cross-check every full_semantics symbol & WrapsHostLibc->Implemented promotion
# directly against ground-truth support_matrix.json, inventory entries,
# host_delegation_census.v1.json, hard_parts_truth_table.v1.json, and executed
# strict+hardened differential receipts.
receipts_override = os.environ.get("FLC_SEMANTIC_PROMOTION_RECEIPTS", "").strip()
receipts_path = (
    resolve_path(receipts_override)
    if receipts_override
    else (root / "tests" / "conformance" / "semantic_promotion_receipts.v1.json")
)

def _is_hex40(val):
    return isinstance(val, str) and len(val) == 40 and all(c in "0123456789abcdef" for c in val)

receipt_violations = 0
receipts_doc = None
receipts_map = {}
if receipts_override and not receipts_path.is_file():
    receipt_violations += 1
    fail(
        "promotion_receipt_anti_inflation",
        f"FLC_SEMANTIC_PROMOTION_RECEIPTS override not found: {receipts_path}",
        expected_contract="readable semantic_promotion_receipts.v1 artifact",
        actual_contract="missing override path",
        failure_signature="missing_promotion_receipts",
    )
elif receipts_path.is_file():
    try:
        r_doc = json.loads(receipts_path.read_text(encoding="utf-8"))
    except Exception as exc:
        r_doc = None
        receipt_violations += 1
        fail(
            "promotion_receipt_anti_inflation",
            f"semantic_promotion_receipts JSON parse error: {exc}",
            expected_contract="valid semantic_promotion_receipts.v1 JSON",
            actual_contract="malformed JSON",
            failure_signature="malformed_promotion_receipts",
        )
    if isinstance(r_doc, dict) and r_doc.get("schema_version") == "semantic_promotion_receipts.v1" and isinstance(r_doc.get("receipts"), dict):
        receipts_doc = r_doc
        try:
            receipts_map = source_census.verified_promotions(root, receipts_path)
        except Exception as exc:
            receipt_violations += 1
            fail("promotion_receipt_anti_inflation", str(exc),
                 failure_signature="invalid_promotion_provenance")
    elif r_doc is not None:
        receipt_violations += 1
        fail(
            "promotion_receipt_anti_inflation",
            "semantic_promotion_receipts missing schema_version=semantic_promotion_receipts.v1 or receipts dict",
            expected_contract="schema_version=semantic_promotion_receipts.v1 + receipts object",
            actual_contract=str(type(r_doc).__name__),
            failure_signature="malformed_promotion_receipts",
        )

census_doc_for_receipts = load_json(root / "tests" / "conformance" / "host_delegation_census.v1.json", "host_delegation_census")
if not isinstance(census_doc_for_receipts, dict) or not isinstance(census_doc_for_receipts.get("symbol_census"), list):
    receipt_violations += 1
    fail(
        "promotion_receipt_anti_inflation",
        "host_delegation_census.v1.json missing symbol_census list",
        expected_contract="valid host_delegation_census.v1.json",
        actual_contract="malformed census",
        failure_signature="malformed_host_census",
    )
    direct_host_syms = set()
else:
    direct_host_syms = {
        row["symbol"]
        for row in census_doc_for_receipts["symbol_census"]
        if isinstance(row, dict) and isinstance(row.get("symbol"), str)
    }

hp_doc_for_receipts = load_json(root / "tests" / "conformance" / "hard_parts_truth_table.v1.json", "hard_parts_truth_table")
if not isinstance(hp_doc_for_receipts, dict) or not isinstance(hp_doc_for_receipts.get("subsystems"), list):
    receipt_violations += 1
    fail(
        "promotion_receipt_anti_inflation",
        "hard_parts_truth_table.v1.json missing subsystems list",
        expected_contract="valid hard_parts_truth_table.v1.json",
        actual_contract="malformed hard_parts truth table",
        failure_signature="malformed_hard_parts_truth_table",
    )
    hard_parts_wraps_syms = set()
else:
    hard_parts_wraps_syms = {
        req["symbol"]
        for sub in hp_doc_for_receipts["subsystems"]
        if isinstance(sub, dict)
        for req in (sub.get("support_expectations", {}).get("required_symbols", []) if isinstance(sub.get("support_expectations"), dict) else [])
        if isinstance(req, dict) and req.get("status") == "WrapsHostLibc" and isinstance(req.get("symbol"), str)
    }

support_status_map = {
    row["symbol"]: row.get("status")
    for row in (support.get("symbols", []) if isinstance(support, dict) and isinstance(support.get("symbols"), list) else [])
    if isinstance(row, dict) and isinstance(row.get("symbol"), str)
}
blocker_patterns_all = [
    pat
    for row in inventory_entries
    if isinstance(row, dict)
    for pat in (row.get("symbols", []) if isinstance(row.get("symbols"), list) else [])
    if isinstance(pat, str)
]

def _drift_valid_receipt(sym):
    rec = receipts_map.get(sym) if isinstance(receipts_map, dict) else None
    return (
        sym not in direct_host_syms
        and sym not in hard_parts_wraps_syms
        and isinstance(rec, dict) and rec.get("dladdr_verified") is True
        and type(rec.get("strict_passed")) is int and rec["strict_passed"] > 0
        and type(rec.get("hardened_passed")) is int and rec["hardened_passed"] > 0
        and type(rec.get("strict_failed")) is int and rec["strict_failed"] == 0
        and type(rec.get("hardened_failed")) is int and rec["hardened_failed"] == 0
        and isinstance(rec.get("fixture_id"), str) and bool(rec["fixture_id"].strip())
        and _is_hex40(rec.get("source_commit"))
    )

exp_groups = (
    inventory.get("export_surface", {}).get("groups", [])
    if isinstance(inventory, dict) and isinstance(inventory.get("export_surface"), dict)
    else []
)
if not isinstance(exp_groups, list):
    receipt_violations += 1
    exp_groups = []
full_sem_checked = 0
for grp in exp_groups:
    if not isinstance(grp, dict) or grp.get("semantic_status") != "full_semantics":
        continue
    fn_profs = grp.get("function_profiles")
    if (
        grp.get("backend_review") != "differential_verified_strict_hardened"
        or grp.get("support_status") not in ("Implemented", "RawSyscall")
        or grp.get("contract_ids")
        or not isinstance(fn_profs, list)
        or not fn_profs
    ):
        receipt_violations += 1
        fail(
            "promotion_receipt_anti_inflation",
            f"{grp.get('id')}: invalid full_semantics group review={grp.get('backend_review')} status={grp.get('support_status')} contracts={grp.get('contract_ids')}",
            expected_contract="differential_verified_strict_hardened + Implemented/RawSyscall + function_profiles + 0 active blockers",
            actual_contract=f"review={grp.get('backend_review')} status={grp.get('support_status')} contracts={grp.get('contract_ids')}",
            failure_signature="unbacked_full_semantics_promotion",
        )
        continue
    grp_syms = grp.get("symbols")
    if not isinstance(grp_syms, list):
        receipt_violations += 1
        continue
    for sym in grp_syms:
        full_sem_checked += 1
        has_blocker = any(re.fullmatch(re.escape(p).replace(r"\*", ".*"), sym) for p in blocker_patterns_all)
        ok_rec = (
            _drift_valid_receipt(sym)
            and support_status_map.get(sym) in ("Implemented", "RawSyscall")
            and not has_blocker
        )
        if not ok_rec:
            receipt_violations += 1
            if receipt_violations <= 10:
                fail(
                    "promotion_receipt_anti_inflation",
                    f"{sym}: promoted to full_semantics without valid executed strict+hardened differential receipt or ground-truth status",
                    symbol=sym,
                    file_path=rel(inventory_path),
                    expected_contract="executed strict+hardened receipt (passed>0, failed==0, hex40 commit, non-host, non-hard-parts, native status)",
                    actual_contract="missing or invalid receipt/status",
                    failure_signature="unbacked_full_semantics_promotion",
                )
if isinstance(receipts_doc, dict):
    wraps_syms = receipts_doc.get("wraps_host_promoted_symbols", [])
    if not isinstance(wraps_syms, list):
        receipt_violations += 1
        fail(
            "promotion_receipt_anti_inflation",
            "wraps_host_promoted_symbols must be a list",
            expected_contract="list of promoted symbol names",
            actual_contract=type(wraps_syms).__name__,
            failure_signature="malformed_promotion_receipts",
        )
    else:
        for sym in wraps_syms:
            rec = receipts_map.get(sym) if isinstance(receipts_map, dict) else None
            has_blocker = any(
                re.fullmatch(re.escape(p).replace(r"\*", ".*"), sym)
                for p in blocker_patterns_all
            )
            if not (
                _drift_valid_receipt(sym)
                and isinstance(rec, dict)
                and rec.get("dladdr_verified") is True
                and not has_blocker
                and support_status_map.get(sym) in ("Implemented", "WrapsHostLibc")
            ):
                receipt_violations += 1
                if receipt_violations <= 10:
                    fail(
                        "promotion_receipt_anti_inflation",
                        f"{sym}: WrapsHostLibc -> Implemented promotion lacks valid strict+hardened differential receipt or violates hard_parts/census",
                        symbol=sym,
                        file_path="support_matrix.json",
                        expected_contract="executed strict+hardened differential receipt (passed>0, failed==0, fixture_id, hex40 source_commit)",
                        actual_contract="missing or invalid receipt",
                        failure_signature="unbacked_wraps_host_promotion",
                    )
checks["promotion_receipt_anti_inflation"] = "pass" if receipt_violations == 0 else "fail"
if receipt_violations == 0:
    event(
        "promotion_receipt_anti_inflation",
        expected_contract="every full_semantics & WrapsHostLibc->Implemented promotion backed by executed strict+hardened receipt",
        actual_contract=f"verified {full_sem_checked} full_semantics symbols, 0 unbacked promotions",
    )

if version_script_path.exists() and join_path.exists():
    checks["abi_export_input_presence"] = "pass"
    event(
        "abi_export_input_presence",
        file_path=rel(version_script_path),
        expected_contract="version script and semantic join artifact present",
        actual_contract="inputs present",
    )
else:
    checks["abi_export_input_presence"] = "fail"
    fail(
        "abi_export_input_presence",
        "ABI export inputs are missing",
        file_path=rel(version_script_path),
        expected_contract="version script and semantic join artifact present",
        actual_contract="missing input",
        failure_signature="missing_abi_export_input",
    )

def marker_positions(lines, marker):
    return [idx + 1 for idx, line in enumerate(lines) if marker in line]

radius = int(artifact.get("source_marker_radius_lines", 80))
tracked_windows = {}
marker_failures = 0
for row in inventory_entries:
    row_id = str(row.get("id", ""))
    source_path = resolve_path(row.get("source_path", ""))
    source_rel = rel(source_path)
    marker = str(row.get("line_marker", ""))
    expected_line = int(row.get("source_line", 0) or 0)
    symbols = row.get("symbols") or ["*"]
    symbol = str(symbols[0])
    if not source_path.exists():
        marker_failures += 1
        fail(
            "inventory_marker_freshness",
            f"{row_id}: source_path does not exist: {source_rel}",
            symbol=symbol,
            file_path=source_rel,
            expected_contract=marker,
            actual_contract="missing source file",
            failure_signature="missing_inventory_source",
        )
        continue
    lines = read_text(source_path, f"{row_id} source").splitlines()
    positions = marker_positions(lines, marker)
    nearby = [line for line in positions if abs(line - expected_line) <= radius]
    if not marker or not nearby:
        marker_failures += 1
        fail(
            "inventory_marker_freshness",
            f"{row_id}: stale line_marker near line {expected_line}: {marker!r}",
            symbol=symbol,
            file_path=source_rel,
            expected_contract=marker,
            actual_contract="marker missing near recorded source_line",
            failure_signature="stale_inventory_marker",
        )
        continue
    nearest = min(nearby, key=lambda line: abs(line - expected_line))
    tracked_windows.setdefault(source_rel, []).append(
        {
            "inventory_id": row_id,
            "start": max(1, nearest - radius),
            "end": nearest + radius,
            "semantic_class": row.get("semantic_class", ""),
            "symbols": [str(symbol_value) for symbol_value in (row.get("symbols") or ["*"])],
            "line_marker": marker,
            "source_line": nearest,
        }
    )
    event(
        "inventory_marker_freshness",
        symbol=symbol,
        file_path=f"{source_rel}:{nearest}",
        expected_contract=marker,
        actual_contract=lines[nearest - 1].strip(),
    )

checks["inventory_marker_freshness"] = "pass" if marker_failures == 0 else "fail"

def pattern_matches(patterns, text):
    lowered = text.lower()
    for pattern in patterns:
        if pattern.lower() in lowered:
            return pattern
    return None

term_patterns = []
for term in artifact.get("contract_terms", []):
    for pattern in term.get("patterns", []):
        term_patterns.append((term.get("id", "contract_term"), str(pattern)))
annotation_markers = [str(marker) for marker in artifact.get("annotation_markers", [])]
suffixes = set(str(suffix) for suffix in artifact.get("source_scan_suffixes", [".rs"]))

def scan_files():
    roots = artifact.get("source_scan_roots", [])
    seen = set()
    for raw in roots:
        path = resolve_path(str(raw))
        if path.is_file():
            candidates = [path]
        elif path.is_dir():
            candidates = [item for item in path.rglob("*") if item.is_file()]
        else:
            continue
        for item in candidates:
            if item in seen:
                continue
            if suffixes and item.suffix not in suffixes:
                continue
            seen.add(item)
            yield item

def tracked_match(source_rel, line_no, text):
    for window in tracked_windows.get(source_rel, []):
        if window["start"] <= line_no <= window["end"]:
            return window
        if window["line_marker"] and window["line_marker"] in text:
            return window
    return None

def allowlist_match(source_rel, line_no, text, term_id):
    for row in artifact.get("intentional_false_positive_allowlist", []):
        symbol = str(row.get("symbol", ""))
        reason = str(row.get("evidence_reason", ""))
        file_pattern = str(row.get("file_path", ""))
        pattern = str(row.get("pattern", ""))
        if not symbol or not reason or not file_pattern or not pattern:
            fail(
                "source_contract_annotation_drift",
                f"allowlist row is missing symbol/evidence_reason/file_path/pattern: {row}",
                file_path=source_rel,
                expected_contract="explicit false-positive allowlist with evidence",
                actual_contract="incomplete allowlist row",
                failure_signature="invalid_false_positive_allowlist",
            )
            continue
        if not (source_rel == file_pattern or fnmatch.fnmatchcase(source_rel, file_pattern)):
            continue
        try:
            if not re.search(pattern, text, flags=re.IGNORECASE):
                continue
        except re.error as exc:
            fail(
                "source_contract_annotation_drift",
                f"allowlist regex does not compile for {source_rel}: {exc}",
                symbol=symbol,
                file_path=source_rel,
                expected_contract="valid allowlist regex",
                actual_contract=pattern,
                failure_signature="invalid_false_positive_allowlist_regex",
            )
            continue
        allowed = {
            "symbol": symbol,
            "file_path": f"{source_rel}:{line_no}",
            "contract_class": row.get("contract_class", term_id),
            "evidence_reason": reason,
            "matched_text": text.strip(),
        }
        allowed_drift.append(allowed)
        event(
            "source_contract_annotation_drift",
            symbol=symbol,
            file_path=f"{source_rel}:{line_no}",
            expected_contract="explicit allowlist false positive",
            actual_contract=text.strip(),
        )
        return allowed
    return None

untracked_count = 0
for source_path in scan_files():
    source_rel = rel(source_path)
    lines = read_text(source_path, "source scan").splitlines()
    for line_no, line in enumerate(lines, start=1):
        term = None
        for term_id, pattern in term_patterns:
            if pattern.lower() in line.lower():
                term = (term_id, pattern)
                break
        if term is None:
            continue
        marker = pattern_matches(annotation_markers, line)
        if marker is None:
            continue
        window = tracked_match(source_rel, line_no, line)
        if window:
            event(
                "source_contract_annotation_drift",
                symbol=",".join(window["symbols"]),
                file_path=f"{source_rel}:{line_no}",
                expected_contract=window["semantic_class"],
                actual_contract=line.strip(),
            )
            continue
        if allowlist_match(source_rel, line_no, line, term[0]):
            continue
        untracked_count += 1
        drift = {
            "file_path": f"{source_rel}:{line_no}",
            "contract_class": term[0],
            "matched_term": term[1],
            "annotation_marker": marker,
            "line": line.strip(),
        }
        newly_found_drift.append(drift)
        fail(
            "source_contract_annotation_drift",
            f"untracked semantic contract annotation at {source_rel}:{line_no}: {line.strip()}",
            file_path=f"{source_rel}:{line_no}",
            expected_contract="semantic inventory row or explicit symbol allowlist",
            actual_contract=line.strip(),
            failure_signature="untracked_contract_annotation",
        )

checks["source_contract_annotation_drift"] = "pass" if untracked_count == 0 else "fail"

support_stub_count = None
if isinstance(support, dict):
    support_stub_count = sum(row.get("status") == "Stub" for row in support.get("symbols", []))

def _advance_rust_literal(text, i):
    n = len(text)
    ch = text[i]
    # Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#
    if ch in ("r", "b", "c"):
        j = i
        if ch in ("b", "c") and j + 1 < n and text[j + 1] == "r":
            j += 1
        if text[j] == "r":
            k = j + 1
            while k < n and text[k] == "#":
                k += 1
            if k < n and text[k] == '"':
                hashes = k - (j + 1)
                closing = '"' + ("#" * hashes)
                end = text.find(closing, k + 1)
                return n if end < 0 else end + len(closing)
    if ch == '"':
        i += 1
        while i < n:
            if text[i] == "\\":
                i += 2
                continue
            if text[i] == '"':
                return i + 1
            i += 1
        return i
    if ch == "'":
        # Char literal like '"', '\'', '\x22', '\u{22}' (distinguished from lifetimes `'a` / `'static`)
        if i + 2 < n and text[i + 1] != "\\" and text[i + 2] == "'":
            return i + 3
        if i + 1 < n and text[i + 1] == "\\":
            if i + 3 < n and text[i + 3] == "'":
                return i + 4
            if i + 5 < n and text[i + 2] == "x" and text[i + 5] == "'":
                return i + 6
            if i + 3 < n and text[i + 2] == "u" and text[i + 3] == "{":
                close = text.find("}'", i + 4)
                if close != -1 and close - (i + 4) <= 8:
                    return close + 2
    return None

def _split_cfg_args(expr):
    parts = []
    depth = 0
    start = 0
    idx = 0
    while idx < len(expr):
        lit_end = _advance_rust_literal(expr, idx)
        if lit_end is not None:
            idx = lit_end
            continue
        ch = expr[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            part = expr[start:idx].strip()
            if part:
                parts.append(part)
            start = idx + 1
        idx += 1
    tail = expr[start:].strip()
    if tail:
        parts.append(tail)
    return parts

def _cfg_requires_debug_assertions(pred, negated=False):
    pred = pred.strip()
    if pred in ("debug_assertions", "test"):
        return not negated
    if pred.startswith("not(") and pred.endswith(")"):
        return _cfg_requires_debug_assertions(pred[4:-1], not negated)
    if pred.startswith("all(") and pred.endswith(")"):
        args = _split_cfg_args(pred[4:-1])
        if not negated:
            return any(_cfg_requires_debug_assertions(p, False) for p in args)
        return bool(args) and all(_cfg_requires_debug_assertions(p, True) for p in args)
    if pred.startswith("any(") and pred.endswith(")"):
        args = _split_cfg_args(pred[4:-1])
        if not negated:
            return bool(args) and all(_cfg_requires_debug_assertions(p, False) for p in args)
        return any(_cfg_requires_debug_assertions(p, True) for p in args)
    return False

def _strip_line_comment(line):
    i = 0
    while i < len(line):
        lit_end = _advance_rust_literal(line, i)
        if lit_end is not None:
            i = lit_end
            continue
        if line[i] == "/" and i + 1 < len(line) and line[i + 1] == "/":
            return line[:i].rstrip()
        i += 1
    return line.rstrip()

def _extract_balanced_parens(text, start):
    depth = 1
    cur = start
    while cur < len(text) and depth > 0:
        lit_end = _advance_rust_literal(text, cur)
        if lit_end is not None:
            cur = lit_end
            continue
        ch = text[cur]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        cur += 1
    if depth == 0:
        return text[start : cur - 1], cur
    return None, cur

def _attrs_require_debug_assertions(attrs_compact):
    idx = 0
    needle = "#[cfg("
    while True:
        pos = attrs_compact.find(needle, idx)
        if pos < 0:
            break
        pred, cur = _extract_balanced_parens(attrs_compact, pos + len(needle))
        if pred is not None and _cfg_requires_debug_assertions(pred):
            return True
        idx = cur
    idx = 0
    ca_needle = "#[cfg_attr("
    while True:
        pos = attrs_compact.find(ca_needle, idx)
        if pos < 0:
            return False
        body, cur = _extract_balanced_parens(attrs_compact, pos + len(ca_needle))
        if body is not None:
            parts = _split_cfg_args(body)
            if len(parts) >= 2 and any("no_mangle" in p or "export_name" in p for p in parts[1:]):
                if _cfg_requires_debug_assertions(parts[0]):
                    return True
        idx = cur

def find_debug_only_abi_symbols(text):
    debug_gated = set()
    release_exported = set()
    pending_attrs = []
    sym_re = re.compile(
        r'^(?:pub\s+(?:unsafe\s+)?extern\s+"C(?:-unwind)?"\s+fn|pub\s+static(?:\s+mut)?)\s+([A-Za-z_]\w*)\b'
    )
    for raw in text.splitlines():
        trimmed = _strip_line_comment(raw.strip())
        if not trimmed:
            continue
        if trimmed.startswith("#[") or (pending_attrs and not pending_attrs[-1].endswith("]")):
            pending_attrs.append(trimmed)
            continue
        m = sym_re.match(trimmed)
        if m:
            sym = m.group(1)
            compact = re.sub(r"\s+", "", "".join(pending_attrs))
            if _attrs_require_debug_assertions(compact):
                debug_gated.add(sym)
            else:
                release_exported.add(sym)
        pending_attrs = []
    return debug_gated - release_exported

_expected_synthetic = {
    "_IO_2_1_stdout_",
    "debug_all_sym",
    "debug_all_trailing_sym",
    "debug_double_neg_sym",
    "debug_cfg_attr_no_mangle_sym",
}
_synthetic_probe = find_debug_only_abi_symbols(
    "#[cfg(debug_assertions)] // trailing comment\npub static mut _IO_2_1_stdout_: usize = 0;\n"
    "#[cfg(all(debug_assertions, feature = \"owned-unwind-stub\"))]\npub unsafe extern \"C\" fn debug_all_sym() {}\n"
    "#[cfg(all(target_arch = \"x86_64\", debug_assertions))]\npub unsafe extern \"C\" fn debug_all_trailing_sym() {}\n"
    "#[cfg(not(not(debug_assertions)))]\npub unsafe extern \"C\" fn debug_double_neg_sym() {}\n"
    "#[cfg_attr(debug_assertions, unsafe(no_mangle))]\npub unsafe extern \"C\" fn debug_cfg_attr_no_mangle_sym() {}\n"
    "#[cfg(any(debug_assertions, feature = \"owned-unwind-stub\"))]\npub unsafe extern \"C\" fn release_feature_sym() {}\n"
    "#[cfg(any(feature = \"a\", debug_assertions, feature = \"b\"))]\npub unsafe extern \"C\" fn release_any_middle_sym() {}\n"
    "#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]\npub unsafe extern \"C\" fn ok_sym() {}\n"
)
if _synthetic_probe != _expected_synthetic:
    fail(
        "release_abi_export_presence",
        f"debug_assertions-only detector self-test failed: got {_synthetic_probe}",
        expected_contract=str(sorted(_expected_synthetic)),
        actual_contract=str(sorted(_synthetic_probe)),
        failure_signature="broken_debug_only_detector",
    )

abi_src_dir = root / "crates" / "frankenlibc-abi" / "src"
debug_only_across_abi = set()
release_across_abi = set()
if abi_src_dir.is_dir():
    for rs_file in sorted(abi_src_dir.glob("*.rs")):
        src_text = read_text(rs_file, "abi release export scan")
        file_debug_only = find_debug_only_abi_symbols(src_text)
        debug_only_across_abi.update(file_debug_only)
        for m in re.finditer(
            r'\b(?:extern\s+"C(?:-unwind)?"\s+fn|pub\s+static(?:\s+mut)?)\s+([A-Za-z_]\w*)\b',
            src_text,
        ):
            if m.group(1) not in file_debug_only:
                release_across_abi.add(m.group(1))

debug_only_violations = []
if isinstance(support, dict):
    for row in support.get("symbols", []):
        sym = str(row.get("symbol", ""))
        st = str(row.get("status", ""))
        if st in ("Implemented", "RawSyscall") and sym in debug_only_across_abi and sym not in release_across_abi:
            debug_only_violations.append(f"{sym} ({st})")
            fail(
                "release_abi_export_presence",
                f"symbol {sym} is classified {st} in support_matrix.json but gated on #[cfg(debug_assertions)]",
                symbol=sym,
                file_path="support_matrix.json",
                expected_contract="release ABI export present in not(debug_assertions)",
                actual_contract="debug_assertions-only ABI symbol",
                failure_signature="debug_assertions_only_implemented_symbol",
            )

if not debug_only_violations and _synthetic_probe == _expected_synthetic:
    checks["release_abi_export_presence"] = "pass"
    event(
        "release_abi_export_presence",
        expected_contract="zero Implemented/RawSyscall symbols gated exclusively on #[cfg(debug_assertions)]",
        actual_contract="0 debug-only Implemented/RawSyscall symbols (negative counterexample verified)",
    )
else:
    checks["release_abi_export_presence"] = "fail"

# Anti-hidden-stub AST/macro gate (bd-reality-202609-lx578q.42 / .43):
# Detect macro-generated stubs (*_stub!) and trivial constant/no-op/ENOSYS
# extern "C" exports, failing closed if any Implemented symbol lacks an
# explicit semantic_contract_inventory.v1.json entry.
hidden_stub_violations = 0
hidden_stub_detected_total = 0
try:
    stub_spec = importlib.util.spec_from_file_location(
        "stub_todo_debt_census", root / "scripts" / "generate_stub_todo_debt_census.py"
    )
    stub_mod = importlib.util.module_from_spec(stub_spec)
    sys.modules[stub_spec.name] = stub_mod
    stub_spec.loader.exec_module(stub_mod)

    # Synthetic negative-control self-test: injected constant/no-op/ENOSYS/macro stubs MUST be caught.
    _syn_checks = [
        ("constant_return", stub_mod._classify_trivial_export_body(" -1 ")[0]),
        ("void_noop", stub_mod._classify_trivial_export_body(" let _ = x; ")[0]),
        ("errno_constant_stub", stub_mod._classify_trivial_export_body(" unsafe { set_abi_errno(libc::ENOSYS) }; -1 ")[0]),
        (None, stub_mod._classify_trivial_export_body(" let _ = unsafe { arena_large_cache_purge() }; 1 ")[0]),
        ("xdr_fake", (stub_mod.MACRO_STUB_RE.match("xdr_stub!(xdr_fake);") or [None, None, None])[2]),
    ]
    if any(exp != got for exp, got in _syn_checks):
        hidden_stub_violations += 1
        fail(
            "hidden_stub_ast_macro_coverage",
            f"hidden-stub AST/macro detector self-test failed: {_syn_checks}",
            expected_contract="detect constant_return, void_noop, errno_constant_stub, macro_stub and ignore side-effect calls",
            actual_contract=str(_syn_checks),
            failure_signature="broken_hidden_stub_detector",
        )

    hidden_override = os.environ.get("FLC_SEMANTIC_DRIFT_HIDDEN_STUB_ROOT", "").strip()
    if hidden_override:
        scan_dir = resolve_path(hidden_override)
        # Scan temporary override root directly using the same AST/macro rules.
        override_support = {
            str(r.get("symbol", "")): r
            for r in (support.get("symbols", []) if isinstance(support, dict) else [])
            if isinstance(r, dict) and r.get("symbol")
        }
        override_patterns = stub_mod._load_semantic_contract_patterns(inventory_path)
        for rs_file in sorted(scan_dir.rglob("*.rs")):
            ft = read_text(rs_file, "hidden stub override scan")
            ti = ft.find("\n#[cfg(test)]")
            ft = ft[:ti] if ti != -1 else ft
            for ln_no, ln in enumerate(ft.splitlines(), start=1):
                mm = stub_mod.MACRO_STUB_RE.match(ln)
                if mm:
                    sym = mm.group(2)
                    hidden_stub_detected_total += 1
                    st = (override_support.get(sym) or {}).get("status", "Implemented")
                    covered = any(rx.match(sym) for rx, _, _ in override_patterns)
                    if st == "Implemented" and not covered:
                        hidden_stub_violations += 1
                        fail(
                            "hidden_stub_ast_macro_coverage",
                            f"undocumented macro stub {sym} ({mm.group(1)}!) at {rs_file}:{ln_no}",
                            symbol=sym,
                            file_path=f"{rs_file}:{ln_no}",
                            expected_contract="explicit semantic_contract_inventory.v1.json entry",
                            actual_contract=f"macro_stub:{mm.group(1)}",
                            failure_signature="undocumented_hidden_stub_implemented",
                        )
            for m_fn in stub_mod.ANY_EXPORT_FN_RE.finditer(ft):
                sym = m_fn.group(1)
                if stub_mod._attr_is_debug_or_test_only(stub_mod._extract_attr_block(ft, m_fn.start())):
                    continue
                br = ft.find("{", m_fn.end())
                if br == -1 or ";" in ft[m_fn.start() : br]:
                    continue
                dp = 0
                en = br
                for idx_c in range(br, len(ft)):
                    if ft[idx_c] == "{":
                        dp += 1
                    elif ft[idx_c] == "}":
                        dp -= 1
                        if dp == 0:
                            en = idx_c
                            break
                kind, excerpt = stub_mod._classify_trivial_export_body(ft[br + 1 : en])
                if kind and sym not in stub_mod.SPEC_EXACT_CONSTANT_EXPORTS:
                    hidden_stub_detected_total += 1
                    st = (override_support.get(sym) or {}).get("status", "Implemented")
                    covered = any(rx.match(sym) for rx, _, _ in override_patterns)
                    if st == "Implemented" and not covered:
                        hidden_stub_violations += 1
                        ln_no = ft[: m_fn.start()].count("\n") + 1
                        fail(
                            "hidden_stub_ast_macro_coverage",
                            f"undocumented {kind} stub {sym} at {rs_file}:{ln_no}: {excerpt}",
                            symbol=sym,
                            file_path=f"{rs_file}:{ln_no}",
                            expected_contract="explicit semantic_contract_inventory.v1.json entry",
                            actual_contract=f"{kind}:{excerpt}",
                            failure_signature="undocumented_hidden_stub_implemented",
                        )
    else:
        hs_abi_root = Path(os.environ["FLC_SEMANTIC_DRIFT_ABI_SRC"]) if os.environ.get("FLC_SEMANTIC_DRIFT_ABI_SRC") else (root / "crates" / "frankenlibc-abi" / "src")
        hs_sm_path = Path(os.environ["FLC_SEMANTIC_DRIFT_SUPPORT_MATRIX"]) if os.environ.get("FLC_SEMANTIC_DRIFT_SUPPORT_MATRIX") else None
        hs_sup = json.loads(hs_sm_path.read_text(encoding="utf-8")) if hs_sm_path else support
        sup_by_sym = {
            str(r.get("symbol", "")): r
            for r in (hs_sup.get("symbols", []) if isinstance(hs_sup, dict) else [])
            if isinstance(r, dict) and r.get("symbol")
        }
        hs_res = stub_mod.scan_hidden_ast_macro_stubs(
            hs_abi_root.parent if os.environ.get("FLC_SEMANTIC_DRIFT_ABI_SRC") else root,
            [hs_abi_root],
            sup_by_sym,
            inventory_path,
        )
        hidden_stub_detected_total = int(hs_res["unique_symbol_count"])
        for row in hs_res["entries"]:
            if row["undocumented_implemented"]:
                hidden_stub_violations += 1
                if hidden_stub_violations <= 15:
                    fail(
                        "hidden_stub_ast_macro_coverage",
                        f"undocumented {row['kind']} stub {row['symbol']} labeled Implemented at {row['path']}:{row['line']}",
                        symbol=row["symbol"],
                        file_path=f"{row['path']}:{row['line']}",
                        expected_contract="explicit semantic_contract_inventory.v1.json entry",
                        actual_contract=f"{row['kind']}:{row['body_excerpt']}",
                        failure_signature="undocumented_hidden_stub_implemented",
                    )
except Exception as exc:
    hidden_stub_violations += 1
    fail(
        "hidden_stub_ast_macro_coverage",
        f"hidden-stub AST/macro scanner error: {exc}",
        expected_contract="zero undocumented macro/constant/no-op stubs",
        actual_contract=str(exc),
        failure_signature="hidden_stub_scanner_error",
    )

if hidden_stub_violations == 0:
    checks["hidden_stub_ast_macro_coverage"] = "pass"
    event(
        "hidden_stub_ast_macro_coverage",
        expected_contract="zero undocumented macro/constant/no-op/ENOSYS stubs labeled Implemented",
        actual_contract=f"verified {hidden_stub_detected_total} hidden stubs, 0 undocumented Implemented stubs (negative self-test verified)",
    )
else:
    checks["hidden_stub_ast_macro_coverage"] = "fail"

overlay_policy = overlay.get("coverage_policy", {}) if isinstance(overlay, dict) else {}
snapshot_stubs = overlay.get("support_matrix_snapshot", {}).get("status_counts", {}).get("Stub") if isinstance(overlay, dict) else None
if (
    snapshot_stubs == support_stub_count
    and overlay_policy.get("is_exhaustive") is False
    and overlay_policy.get("inventory_complete") is True
    and overlay_policy.get("semantic_review_complete") is False
    and "not" in str(overlay_policy.get("release_blocker", "")).lower()
    and "semantic" in str(overlay_policy.get("release_blocker", "")).lower()
):
    checks["support_taxonomy_claim_blocker"] = "pass"
    event(
        "support_taxonomy_claim_blocker",
        expected_contract="support taxonomy counts are not semantic parity",
        actual_contract=f"explicit semantic blocker present; actual Stub={support_stub_count}",
    )
else:
    checks["support_taxonomy_claim_blocker"] = "fail"
    fail(
        "support_taxonomy_claim_blocker",
        "support taxonomy claim blocker or actual Stub count is missing or stale",
        expected_contract="actual taxonomy count and incomplete semantic review remain explicit",
        actual_contract=f"support_stub_count={support_stub_count}, overlay_policy={overlay_policy}",
        failure_signature="missing_support_taxonomy_claim_blocker",
    )

inventory_ids = {row.get("id") for row in inventory_entries}
join_ids = {row.get("inventory_id") for row in join_entries}
semantic_class_counts = Counter(str(row.get("semantic_class", "")) for row in inventory_entries)
expected_summary = artifact.get("expected_current_summary", {})
summary_ok = True
if inventory_ids != join_ids:
    summary_ok = False
    fail(
        "semantic_join_freshness",
        f"semantic join inventory coverage mismatch missing={sorted(inventory_ids - join_ids)} extra={sorted(join_ids - inventory_ids)}",
        expected_contract="join rows cover all inventory rows",
        actual_contract="join coverage mismatch",
        failure_signature="stale_semantic_join_inventory_coverage",
    )
if join_summary.get("inventory_entry_count") != len(inventory_entries):
    summary_ok = False
    fail(
        "semantic_join_freshness",
        "semantic join inventory_entry_count is stale",
        expected_contract=str(len(inventory_entries)),
        actual_contract=str(join_summary.get("inventory_entry_count")),
        failure_signature="stale_semantic_join_summary",
    )
if join_summary.get("semantic_parity_blocker_count") != len(inventory_entries):
    summary_ok = False
    fail(
        "semantic_join_freshness",
        "semantic join semantic_parity_blocker_count is stale",
        expected_contract=str(len(inventory_entries)),
        actual_contract=str(join_summary.get("semantic_parity_blocker_count")),
        failure_signature="stale_semantic_join_blocker_count",
    )
if join_summary.get("source_missing_exact_symbol_count") != 0:
    summary_ok = False
    fail(
        "semantic_join_freshness",
        "semantic join reports missing ABI source symbols",
        expected_contract="source_missing_exact_symbol_count=0",
        actual_contract=str(join_summary.get("source_missing_exact_symbol_count")),
        failure_signature="missing_abi_source_symbol",
    )
if join_summary.get("by_semantic_class") != dict(sorted(semantic_class_counts.items())):
    summary_ok = False
    fail(
        "semantic_join_freshness",
        "semantic join class counts do not match inventory",
        expected_contract=str(dict(sorted(semantic_class_counts.items()))),
        actual_contract=str(join_summary.get("by_semantic_class")),
        failure_signature="stale_semantic_join_class_counts",
    )

if expected_summary.get("tracked_inventory_entries") not in (None, len(inventory_entries)):
    summary_ok = False
    fail(
        "semantic_join_freshness",
        "drift scan expected inventory count is stale",
        expected_contract=str(len(inventory_entries)),
        actual_contract=str(expected_summary.get("tracked_inventory_entries")),
        failure_signature="stale_drift_scan_expected_summary",
    )

checks["semantic_join_freshness"] = "pass" if summary_ok else "fail"
if summary_ok:
    event(
        "semantic_join_freshness",
        expected_contract="all inventory rows remain semantic blockers",
        actual_contract=f"{len(inventory_entries)} rows covered",
    )

readme_text = read_text(readme_path, "README")
feature_text = read_text(feature_parity_path, "FEATURE_PARITY")
docs_ok = True
for label, path, text in [
    ("README", readme_path, readme_text),
    ("FEATURE_PARITY", feature_parity_path, feature_text),
]:
    has_overlay_ref = "support_semantic_overlay.v1.json" in text
    forbidden = []
    for line in text.splitlines():
        lowered = line.lower()
        if "stub: 0" in lowered:
            makes_claim = any(word in lowered for word in ["proves", "proof", "confirms", "establishes", "means"])
            full_claim = any(word in lowered for word in ["full", "complete", "replacement", "parity"])
            blocks_claim = "not " in lowered or "block" in lowered
            if makes_claim and full_claim and not blocks_claim:
                forbidden.append(line.strip())
        if re.search(r"zero\s+(semantic\s+)?(fallback|no-op|bootstrap)\s+contracts", line, flags=re.IGNORECASE):
            if "not zero" not in lowered:
                forbidden.append(line.strip())
    if not has_overlay_ref or forbidden:
        docs_ok = False
        fail(
            "docs_claim_surface",
            f"{label} semantic-overlay claim surface is stale",
            file_path=rel(path),
            expected_contract="document references semantic overlay and avoids full-parity Stub=0 claim",
            actual_contract=f"has_overlay_ref={has_overlay_ref}, forbidden={forbidden}",
            failure_signature="stale_docs_claim_surface",
        )
    else:
        event(
            "docs_claim_surface",
            file_path=rel(path),
            expected_contract="semantic overlay referenced",
            actual_contract="claim surface blocks Stub=0 promotion",
        )

checks["docs_claim_surface"] = "pass" if docs_ok else "fail"

summary = {
    "tracked_inventory_entries": len(inventory_entries),
    "semantic_parity_blocker_count": join_summary.get("semantic_parity_blocker_count"),
    "semantic_class_counts": dict(sorted(semantic_class_counts.items())),
    "untracked_contract_annotation_count": len(newly_found_drift),
    "allowed_false_positive_count": len(allowed_drift),
    "support_matrix_stub_count": support_stub_count,
    "hidden_ast_macro_stub_count": hidden_stub_detected_total,
    "undocumented_hidden_stub_violations": hidden_stub_violations,
    "export_surface_summary": surface.get("summary", {}) if "surface" in globals() else {},
    "docs_with_semantic_overlay_reference": sum(
        1 for text in [readme_text, feature_text] if "support_semantic_overlay.v1.json" in text
    ),
}

if all(status == "pass" for status in checks.values()) and not errors:
    status = "pass"
else:
    status = "fail"

report = {
    "schema_version": "v1",
    "bead": artifact.get("bead", "bd-bp8fl.1.3"),
    "status": status,
    "checks": checks,
    "summary": summary,
    "newly_found_drift": newly_found_drift,
    "allowed_drift": allowed_drift,
    "claim_surfaces_blocked_by_findings": artifact.get("claim_blocking_policy", {}).get(
        "claim_surfaces_blocked_by_findings", []
    ),
    "artifact_refs": artifact_refs,
    "source_commit": source_commit,
    "target_dir": rel(report_path.parent),
    "report_path": rel(report_path),
    "log_path": rel(log_path),
    "errors": errors,
}

report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with log_path.open("w", encoding="utf-8") as fh:
    for row in events:
        fh.write(json.dumps(row, sort_keys=True) + "\n")

print(json.dumps(report, indent=2, sort_keys=True))
if status != "pass":
    sys.exit(1)
PY
