#!/usr/bin/env bash
# check_semantic_parity_burndown.sh — Strict+hardened differential & metamorphic
# semantic parity burndown gate (>=85% full_semantics) with anti-hidden-stub AST/macro
# checks and exact-boundary / anti-tautology negative controls.
#
# Covers bd-reality-202609-lx578q.42 & bd-reality-202609-lx578q.43.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${FLC_SEMANTIC_BURNDOWN_OUT_DIR:-${ROOT}/target/conformance}"
LOG_PATH="${OUT_DIR}/semantic_parity_burndown_verification.log.jsonl"
REPORT_PATH="${OUT_DIR}/semantic_parity_burndown_verification.report.json"
WORK_DIR="${OUT_DIR}/semantic_burndown_gate_work"
mkdir -p "${OUT_DIR}" "${WORK_DIR}"

# A missing or quarantined build cannot supply live threshold or boundary rows.
python3 "$ROOT/scripts/check_provenance_dag.py"

exec python3 - "${ROOT}" "${OUT_DIR}" "${LOG_PATH}" "${REPORT_PATH}" "${WORK_DIR}" <<'PY'
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

root = Path(sys.argv[1]).resolve()
out_dir = Path(sys.argv[2]).resolve()
log_path = Path(sys.argv[3]).resolve()
report_path = Path(sys.argv[4]).resolve()
work_dir = Path(sys.argv[5]).resolve()

now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
source_commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
lib_so = root / "target/release/libfrankenlibc_abi.so"
if not lib_so.is_file():
    raise SystemExit(f"FAIL: missing candidate library {lib_so}")

inv = json.loads((root / "tests/conformance/semantic_contract_inventory.v1.json").read_text(encoding="utf-8"))
sm = json.loads((root / "support_matrix.json").read_text(encoding="utf-8"))
rec_doc = json.loads((root / "tests/conformance/semantic_promotion_receipts.v1.json").read_text(encoding="utf-8"))
census = json.loads((root / "tests/conformance/host_delegation_census.v1.json").read_text(encoding="utf-8"))
hp_doc = json.loads((root / "tests/conformance/hard_parts_truth_table.v1.json").read_text(encoding="utf-8"))
debt_doc = json.loads((root / "tests/conformance/stub_todo_debt_census.v1.json").read_text(encoding="utf-8"))

sm_by_sym = {row["symbol"]: row for row in sm["symbols"]}
required_sm = len(sm_by_sym)
declared_total = int(inv["export_surface"]["summary"]["declared_symbol_count"])
direct_host = {row["symbol"] for row in census.get("symbol_census", []) if isinstance(row, dict)}
hard_parts_wraps = {
    req["symbol"]
    for sub in hp_doc.get("subsystems", [])
    for req in sub.get("support_expectations", {}).get("required_symbols", [])
    if req.get("status") == "WrapsHostLibc" and isinstance(req.get("symbol"), str)
}
blocker_patterns = [
    re.compile(re.escape(pat).replace(r"\*", ".*"))
    for row in inv.get("entries", [])
    if isinstance(row, dict)
    for pat in (row.get("symbols", []) if isinstance(row.get("symbols"), list) else [])
    if isinstance(pat, str)
]
hidden_stubs_detected = len(debt_doc.get("hidden_ast_macro_stubs", []))

def is_hex40(val):
    return isinstance(val, str) and len(val) == 40 and all(c in "0123456789abcdef" for c in val)

def has_active_blocker(sym):
    return any(rx.fullmatch(sym) for rx in blocker_patterns)

def evaluate_milestone(
    receipt_rows: list[tuple[str, dict]],
    in_scope_map: dict[str, dict],
    expected_denominator: int,
    *,
    live_provider_overrides: dict[str, str] | None = None,
    case_outputs: dict[str, tuple[str, str, str]] | None = None,
) -> tuple[bool, int, str]:
    """Fail-closed milestone evaluator: enforces 100 * verified >= 85 * required
    on unique, in-scope, observed identities with exact mode/provider/value/errno parity."""
    if len(in_scope_map) < expected_denominator:
        return False, 0, "denominator_erasure_detected"

    seen_identities: set[str] = set()
    verified_unique: set[str] = set()
    duplicate_count = 0

    for sym, rec in receipt_rows:
        if sym in seen_identities:
            duplicate_count += 1
            continue
        seen_identities.add(sym)

        if sym not in in_scope_map:
            continue
        if in_scope_map[sym].get("status") not in ("Implemented", "RawSyscall"):
            continue
        if sym in direct_host or sym in hard_parts_wraps or has_active_blocker(sym):
            continue
        if not isinstance(rec, dict):
            return False, len(verified_unique), "malformed_receipt"
        sf = rec.get("strict_failed")
        hf = rec.get("hardened_failed")
        if type(sf) is not int or type(hf) is not int or sf != 0 or hf != 0:
            return False, len(verified_unique), "nonzero_failure_receipt_rejected"
        sp = rec.get("strict_passed")
        hp = rec.get("hardened_passed")
        if type(sp) is not int or type(hp) is not int or sp <= 0 or hp <= 0:
            return False, len(verified_unique), "missing_required_mode_receipt"
        fid = rec.get("fixture_id")
        sc = rec.get("source_commit")
        if not isinstance(fid, str) or not fid.strip() or not is_hex40(sc):
            return False, len(verified_unique), "invalid_provenance_receipt"
        if live_provider_overrides and sym in live_provider_overrides:
            if "libfrankenlibc_abi.so" not in live_provider_overrides[sym]:
                return False, len(verified_unique), "copied_host_provider_rejected"
        if case_outputs and sym in case_outputs:
            g_val, s_val, h_val = case_outputs[sym]
            if s_val != g_val or h_val != g_val:
                # Distinguish errno-only mutation vs value/case swap
                g_no_e = re.sub(r",?e=-?\d+", "", g_val)
                s_no_e = re.sub(r",?e=-?\d+", "", s_val)
                h_no_e = re.sub(r",?e=-?\d+", "", h_val)
                if g_no_e == s_no_e and g_no_e == h_no_e:
                    return False, len(verified_unique), "errno_only_mutant_rejected"
                return False, len(verified_unique), "case_swap_mismatch"
        verified_unique.add(sym)

    if duplicate_count > 0:
        return False, len(verified_unique), "duplicate_identity_inflation"

    v = len(verified_unique)
    if 100 * v < 85 * expected_denominator:
        return False, v, f"threshold_{v}_below_85pct"
    return True, v, f"threshold_{v}_verified_pass"

events = []
failures = []

def emit(family, symbols_promoted, full_tot, unk_rem, neg_ctrl, status, detail=None):
    ev = {
        "trace_id": f"bd-reality-202609-lx578q.43-{family}-{neg_ctrl or 'pos'}",
        "bead_id": "bd-reality-202609-lx578q.43",
        "timestamp": now_utc,
        "source_commit": source_commit,
        "family": family,
        "symbols_promoted": int(symbols_promoted),
        "full_semantics_total": int(full_tot),
        "unknown_remaining": int(unk_rem),
        "hidden_stubs_detected": int(hidden_stubs_detected),
        "negative_control": neg_ctrl,
        "status": status,
    }
    if detail is not None:
        ev["detail"] = detail
    events.append(ev)
    if status != "pass":
        failures.append(ev)

# 1. Verify live full_semantics count from export_surface & receipts
receipts_map = rec_doc.get("receipts", {})
fn_syms = {
    sym
    for grp in inv["export_surface"]["groups"]
    if grp.get("function_profiles")
    for sym in grp.get("symbols", [])
}
full_syms = {
    sym
    for grp in inv["export_surface"]["groups"]
    if grp.get("semantic_status") == "full_semantics"
    for sym in grp.get("symbols", [])
}
unknown_remaining = int(inv["export_surface"]["summary"]["unknown_semantics_count"])
live_rows = [(s, receipts_map[s]) for s in sorted(full_syms) if s in receipts_map]
ok_sm, v_sm, reason_sm = evaluate_milestone(live_rows, sm_by_sym, required_sm)
ok_decl = (100 * v_sm >= 85 * declared_total)
live_threshold_ok = ok_sm and ok_decl and (v_sm == len(full_syms)) and (len(full_syms - fn_syms) == 0)
emit(
    "milestone_threshold_85pct",
    v_sm,
    len(full_syms),
    unknown_remaining,
    "none",
    "pass" if live_threshold_ok else "fail",
    {
        "verified_unique": v_sm,
        "required_support_matrix": required_sm,
        "declared_symbol_count": declared_total,
        "pct_of_4744": round(100.0 * v_sm / required_sm, 2),
        "pct_of_declared": round(100.0 * v_sm / declared_total, 2),
        "reason": reason_sm,
    },
)

# Emit per-family promotion rows
by_fam = Counter(sm_by_sym[s]["module"] for s in full_syms if s in sm_by_sym)
for fam, cnt in sorted(by_fam.items()):
    emit(fam, cnt, len(full_syms), unknown_remaining, "none", "pass")

# 2. Execute all 6 repository consistency & anti-hidden-stub gates
gate_cmds = [
    ("gate_stub_todo_debt_census", ["bash", "scripts/check_stub_todo_debt_census.sh"]),
    ("gate_semantic_contract_inventory", ["bash", "scripts/check_semantic_contract_inventory.sh"]),
    ("gate_semantic_contract_symbol_join", ["bash", "scripts/check_semantic_contract_symbol_join.sh"]),
    ("gate_semantic_contract_drift", ["bash", "scripts/check_semantic_contract_drift.sh"]),
    ("gate_support_matrix_maintenance", ["bash", "scripts/check_support_matrix_maintenance.sh", "--strict"]),
    ("gate_derive_host_dependency", ["python3", "scripts/derive_host_dependency.py", "--check"]),
]
for gname, cmd in gate_cmds:
    r = subprocess.run(cmd, cwd=root, capture_output=True, text=True, timeout=180)
    emit(
        gname,
        len(full_syms),
        len(full_syms),
        unknown_remaining,
        "none",
        "pass" if r.returncode == 0 else "fail",
        {"rc": r.returncode, "tail": (r.stdout + "\n" + r.stderr).strip()[-300:]},
    )

# 3. Live execution of blockers + metamorphic suite + argp + libio
blocker_bin = work_dir / "diff_burndown_blockers_and_metamorphic"
subprocess.run(
    [
        "cc", "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=0", "-fno-builtin",
        "-Wl,--no-as-needed", "-o", str(blocker_bin),
        str(root / "tests/integration/diff_burndown_blockers_and_metamorphic.c"),
        "-lm", "-ldl", "-lpthread", "-lrt", "-lresolv", "-lcrypt",
    ],
    check=True,
)
b_runs = {}
b_metas = {}
for lbl, extra in [
    ("glibc", {}),
    ("strict", {"LD_PRELOAD": str(lib_so), "FRANKENLIBC_MODE": "strict"}),
    ("hardened", {"LD_PRELOAD": str(lib_so), "FRANKENLIBC_MODE": "hardened"}),
]:
    env = os.environ.copy()
    env.pop("LD_PRELOAD", None)
    env.pop("FRANKENLIBC_MODE", None)
    env["FLC_WAVE_TMP"] = str(work_dir)
    env.update(extra)
    r = subprocess.run([str(blocker_bin)], env=env, capture_output=True, text=True, timeout=60, check=True)
    syms_d, meta_d = {}, {}
    for ln in r.stdout.splitlines():
        if ln.startswith("META "):
            p = ln.split()
            if len(p) >= 3:
                meta_d[p[1]] = p[2]
        elif ln.startswith("SYM "):
            rest = ln[4:]
            head, _, val = rest.partition(" | ")
            hp = head.split(" ", 1)
            if len(hp) == 2:
                syms_d[hp[0]] = (hp[1], val.strip())
    b_runs[lbl] = syms_d
    b_metas[lbl] = meta_d

b_passed = [
    s for s, (gp, gv) in b_runs["glibc"].items()
    if gp != "MISSING"
    and s in b_runs["strict"] and s in b_runs["hardened"]
    and "libfrankenlibc_abi.so" in b_runs["strict"][s][0]
    and "libfrankenlibc_abi.so" in b_runs["hardened"][s][0]
    and b_runs["strict"][s][1] == gv == b_runs["hardened"][s][1]
]
required_blockers = {
    "_nss_files_getpwnam_r", "_nss_files_getgrnam_r", "_nss_files_gethostbyname_r",
    "_nss_files_parse_pwent", "__nss_configure_lookup", "__printf_fp", "dlinfo",
    "encrypt", "encrypt_r", "setkey", "setkey_r", "getaddrinfo_a",
    "pthread_mutex_getprioceiling", "pthread_mutex_setprioceiling",
}
meta_ok = (
    len(b_metas["glibc"]) >= 5
    and all(b_metas["glibc"][k] == "PASS" and b_metas["strict"].get(k) == "PASS" and b_metas["hardened"].get(k) == "PASS"
            for k in b_metas["glibc"])
)
blockers_ok = required_blockers.issubset(set(b_passed)) and len(b_passed) >= 100 and meta_ok
emit(
    "live_blockers_and_metamorphic",
    len(b_passed),
    len(full_syms),
    unknown_remaining,
    "none",
    "pass" if blockers_ok else "fail",
    {
        "passed": len(b_passed),
        "metamorphic_invariants": b_metas["strict"],
        "missing_required_blockers": sorted(required_blockers - set(b_passed)),
    },
)

# 4. Exact Arithmetic Boundary Controls (3994, 4000, 4032 MUST FAIL; 4033 MUST PASS)
assert len(live_rows) >= 4033, f"Need >=4033 live rows for boundary controls, got {len(live_rows)}"
for n_bound, should_pass, tag in [
    (3994, False, "neg_boundary_3994"),
    (4000, False, "neg_boundary_4000"),
    (4032, False, "neg_boundary_4032"),
    (4033, True, "pos_boundary_4033"),
]:
    ok_b, v_b, rsn_b = evaluate_milestone(live_rows[:n_bound], sm_by_sym, 4744)
    passed_ctrl = (ok_b is should_pass) and (v_b == n_bound)
    emit(
        "arithmetic_boundary_control",
        v_b,
        len(full_syms),
        unknown_remaining,
        tag,
        "pass" if passed_ctrl else "fail",
        {"expected_pass": should_pass, "actual_pass": ok_b, "reason": rsn_b},
    )

# 5. All 8 Oracle / Trace / Stub Integrity Negative Controls (MUST EACH FAIL CLOSED FOR ITS OWN REASON!)
base_4033 = live_rows[:4033]
sym0 = base_4033[0][0]
sym1 = base_4033[1][0]

# 5a. Swap one case (VR.85)
ok_sw, _, rsn_sw = evaluate_milestone(
    base_4033,
    sm_by_sym,
    4744,
    case_outputs={sym0: ("r=1,v=10", "r=1,v=20", "r=1,v=20"), sym1: ("r=1,v=20", "r=1,v=10", "r=1,v=10")},
)
emit(
    "negative_control_oracle",
    0,
    len(full_syms),
    unknown_remaining,
    "neg_swap_one_case",
    "pass" if (not ok_sw and rsn_sw == "case_swap_mismatch") else "fail",
    {"reason": rsn_sw},
)

# 5b. Duplicate a result (4032 unique + 1 dup = 4033 raw -> MUST FAIL CLOSED)
dup_rows = list(live_rows[:4032]) + [live_rows[0]]
ok_dup, v_dup, rsn_dup = evaluate_milestone(dup_rows, sm_by_sym, 4744)
emit(
    "negative_control_oracle",
    v_dup,
    len(full_syms),
    unknown_remaining,
    "neg_duplicate_result",
    "pass" if (not ok_dup and rsn_dup == "duplicate_identity_inflation") else "fail",
    {"reason": rsn_dup, "unique_observed": v_dup},
)

# 5c. Erase a denominator entry
erased_sm = dict(sm_by_sym)
erased_sm.pop(next(iter(erased_sm)))
ok_er, _, rsn_er = evaluate_milestone(base_4033, erased_sm, 4744)
emit(
    "negative_control_oracle",
    0,
    len(full_syms),
    unknown_remaining,
    "neg_erase_denominator",
    "pass" if (not ok_er and rsn_er == "denominator_erasure_detected") else "fail",
    {"reason": rsn_er},
)

# 5d. Drop a mode (hardened_passed = 0)
drop_rows = list(base_4033)
drop_rec = dict(drop_rows[0][1])
drop_rec["hardened_passed"] = 0
drop_rows[0] = (drop_rows[0][0], drop_rec)
ok_dm, _, rsn_dm = evaluate_milestone(drop_rows, sm_by_sym, 4744)
emit(
    "negative_control_oracle",
    0,
    len(full_syms),
    unknown_remaining,
    "neg_drop_mode",
    "pass" if (not ok_dm and rsn_dm == "missing_required_mode_receipt") else "fail",
    {"reason": rsn_dm},
)

# 5e. Copy a host value (provider is libc.so.6 instead of libfrankenlibc_abi.so — VR.73)
ok_ch, _, rsn_ch = evaluate_milestone(
    base_4033,
    sm_by_sym,
    4744,
    live_provider_overrides={sym0: "libc.so.6"},
)
emit(
    "negative_control_oracle",
    0,
    len(full_syms),
    unknown_remaining,
    "neg_copy_host_value",
    "pass" if (not ok_ch and rsn_ch == "copied_host_provider_rejected") else "fail",
    {"reason": rsn_ch},
)

# 5f. Alter only errno (VR.75)
ok_eo, _, rsn_eo = evaluate_milestone(
    base_4033,
    sm_by_sym,
    4744,
    case_outputs={sym0: ("r=-1,e=22", "r=-1,e=14", "r=-1,e=14")},
)
emit(
    "negative_control_oracle",
    0,
    len(full_syms),
    unknown_remaining,
    "neg_errno_only_mutant",
    "pass" if (not ok_eo and rsn_eo == "errno_only_mutant_rejected") else "fail",
    {"reason": rsn_eo},
)

# 5g. Nonzero failure count (strict_failed = 1) + real generate_host_delegation_census check
fail_rows = list(base_4033)
fail_rec = dict(fail_rows[0][1])
fail_rec["strict_failed"] = 1
fail_rows[0] = (fail_rows[0][0], fail_rec)
ok_fn, _, rsn_fn = evaluate_milestone(fail_rows, sm_by_sym, 4744)
# Also verify check_semantic_contract_inventory.sh rejects a tampered receipt file with strict_failed=1
tampered_rec_path = work_dir / "tampered_receipts_failed.json"
tampered_rec = json.loads(json.dumps(rec_doc))
tampered_rec["receipts"][sym0]["strict_failed"] = 1
tampered_rec_path.write_text(json.dumps(tampered_rec), encoding="utf-8")
env_t = os.environ.copy()
env_t["FLC_SEMANTIC_PROMOTION_RECEIPTS"] = str(tampered_rec_path)
env_t["FLC_SEMANTIC_INVENTORY_REPORT_DIR"] = str(work_dir / "tamper_inv_out")
r_t = subprocess.run(["bash", "scripts/check_semantic_contract_inventory.sh"], cwd=root, env=env_t, capture_output=True, text=True, timeout=60)
emit(
    "negative_control_oracle",
    0,
    len(full_syms),
    unknown_remaining,
    "neg_failed_nonzero",
    "pass" if (not ok_fn and rsn_fn == "nonzero_failure_receipt_rejected" and r_t.returncode != 0) else "fail",
    {"evaluator_reason": rsn_fn, "inventory_gate_rc": r_t.returncode},
)

# 5h. Inject undocumented __fake_stub AND xdr_stub!(xdr_fake) into temp ABI dir -> drift gate MUST FAIL CLOSED
with tempfile.TemporaryDirectory(prefix="flc_hidden_stub_neg_", dir=work_dir) as tmp_s:
    tmp_p = Path(tmp_s)
    tmp_abi = tmp_p / "crates/frankenlibc-abi/src"
    shutil.copytree(root / "crates/frankenlibc-abi/src", tmp_abi)
    (tmp_abi / "synthetic_fake_stub.rs").write_text(
        'use std::ffi::c_int;\n'
        '#[unsafe(no_mangle)]\n'
        'pub unsafe extern "C" fn __fake_stub() -> c_int { -1 }\n'
        'xdr_stub!(xdr_fake);\n',
        encoding="utf-8",
    )
    tmp_sm_doc = json.loads(json.dumps(sm))
    tmp_sm_doc["symbols"].append({"symbol": "__fake_stub", "module": "synthetic_fake_stub", "status": "Implemented"})
    tmp_sm_doc["symbols"].append({"symbol": "xdr_fake", "module": "synthetic_fake_stub", "status": "Implemented"})
    tmp_sm_path = tmp_p / "support_matrix.json"
    tmp_sm_path.write_text(json.dumps(tmp_sm_doc), encoding="utf-8")

    # Run generate_stub_todo_debt_census.py against temp ABI + temp support_matrix
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("debt_gen", root / "scripts/generate_stub_todo_debt_census.py")
    debt_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(debt_mod)
    tmp_sm_map = {row["symbol"]: row for row in tmp_sm_doc["symbols"]}
    detected_res = debt_mod.scan_hidden_ast_macro_stubs(
        tmp_p, [tmp_abi], tmp_sm_map, root / "tests/conformance/semantic_contract_inventory.v1.json"
    )
    detected_names = {row["symbol"] for row in detected_res["entries"]}
    undoc_fake = [s for s in detected_res["undocumented_implemented_symbols"] if s in {"__fake_stub", "xdr_fake"}]
    fake_caught = {"__fake_stub", "xdr_fake"}.issubset(detected_names) and len(undoc_fake) == 2

    # Also assert real check_semantic_contract_drift.sh fails closed when pointed at temp ABI/SM
    env_d = os.environ.copy()
    env_d["FLC_SEMANTIC_DRIFT_ABI_SRC"] = str(tmp_abi)
    env_d["FLC_SEMANTIC_DRIFT_SUPPORT_MATRIX"] = str(tmp_sm_path)
    env_d["FLC_SEMANTIC_DRIFT_OUT_DIR"] = str(tmp_p / "drift_out")
    r_d = subprocess.run(["bash", "scripts/check_semantic_contract_drift.sh"], cwd=root, env=env_d, capture_output=True, text=True, timeout=60)
    emit(
        "negative_control_hidden_stub",
        0,
        len(full_syms),
        unknown_remaining,
        "neg_hidden_stub_injection",
        "pass" if (fake_caught and r_d.returncode != 0) else "fail",
        {"detected_injected": sorted(detected_names & {"__fake_stub", "xdr_fake"}), "undoc_injected": undoc_fake, "drift_gate_rc": r_d.returncode},
    )

# Write structured JSONL log & summary report
with log_path.open("w", encoding="utf-8") as fh:
    for ev in events:
        fh.write(json.dumps(ev, sort_keys=True) + "\n")

summary = {
    "schema_version": "v1",
    "bead_id": "bd-reality-202609-lx578q.43",
    "generated_at_utc": now_utc,
    "source_commit": source_commit,
    "status": "pass" if not failures else "fail",
    "full_semantics_total": len(full_syms),
    "required_support_matrix": required_sm,
    "declared_symbol_count": declared_total,
    "unknown_remaining": unknown_remaining,
    "pct_of_4744": round(100.0 * len(full_syms) / required_sm, 2),
    "hidden_stubs_detected": hidden_stubs_detected,
    "total_checks": len(events),
    "failed_checks": len(failures),
    "failures": failures,
    "log_path": str(log_path.relative_to(root)),
}
report_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
print(json.dumps(summary, indent=2, sort_keys=True))
raise SystemExit(0 if not failures else 1)
PY
