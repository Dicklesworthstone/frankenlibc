#!/usr/bin/env bash
# check_replacement_levels.sh — CI gate for bd-2bu
#
# Validates that:
#   1. Replacement levels JSON exists and is valid.
#   2. All four levels are defined with required fields.
#   3. Current assessment matches support_matrix.json counts.
#   4. Level status progression is consistent (achieved < in_progress < planned < roadmap).
#   5. Gate criteria thresholds are monotonically tightening.
#   6. README claim and release-tag policy do not drift above current_level.
#   7. README smoke-readiness prose does not overclaim beyond replacement-level blockers.
#   8. With --release-library PATH, L1 passes for the selected release bytes.
#
# Exit codes:
#   0 — all checks pass
#   1 — validation errors found
set -euo pipefail

release_library=""
if (( $# )); then
    if [[ $# != 2 || "$1" != --release-library || -z "${2:-}" ]]; then
        echo "usage: $0 [--release-library PATH]" >&2
        exit 2
    fi
    release_library="$2"
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LEVELS="${ROOT}/tests/conformance/replacement_levels.json"
MATRIX="${ROOT}/support_matrix.json"
README="${ROOT}/README.md"
SMOKE_SUMMARY="${ROOT}/tests/conformance/ld_preload_smoke_summary.v1.json"
L1_CRT_MATRIX="${FLC_L1_CRT_MATRIX_PATH:-${ROOT}/tests/conformance/l1_crt_startup_tls_proof_matrix.v1.json}"
DEFAULT_REPORT_PATH="${ROOT}/target/conformance/replacement_levels_l1_gate.report.json"
DEFAULT_LOG_PATH="${ROOT}/target/conformance/replacement_levels_l1_gate.log.jsonl"

failures=0

echo "=== Replacement Levels Gate (bd-2bu) ==="
echo ""

# ---------------------------------------------------------------------------
# Check 1: Levels file exists and is valid
# ---------------------------------------------------------------------------
echo "--- Check 1: Levels file exists and is valid ---"

if [[ ! -f "${LEVELS}" ]]; then
    echo "FAIL: tests/conformance/replacement_levels.json not found"
    echo ""
    echo "check_replacement_levels: FAILED"
    exit 1
fi

valid_check=$(python3 -c "
import json
try:
    with open('${LEVELS}') as f:
        lvl = json.load(f)
    v = lvl.get('schema_version', 0)
    levels = lvl.get('levels', [])
    assessment = lvl.get('current_assessment', {})
    if v < 1:
        print('INVALID: schema_version < 1')
    elif not levels:
        print('INVALID: empty levels')
    elif not assessment:
        print('INVALID: empty current_assessment')
    else:
        print(f'VALID version={v} levels={len(levels)} symbols={assessment.get(\"total_symbols\", 0)}')
except Exception as e:
    print(f'INVALID: {e}')
")

if [[ "${valid_check}" == INVALID* ]]; then
    echo "FAIL: ${valid_check}"
    failures=$((failures + 1))
else
    echo "PASS: ${valid_check}"
fi
echo ""

# ---------------------------------------------------------------------------
# Check 2: All four levels defined with required fields
# ---------------------------------------------------------------------------
echo "--- Check 2: Level definitions ---"

level_check=$(python3 -c "
import json

with open('${LEVELS}') as f:
    lvl = json.load(f)

levels = lvl.get('levels', [])
errors = []
required_fields = ['level', 'name', 'description', 'deployment', 'host_glibc_required', 'gate_criteria', 'status']
expected_ids = ['L0', 'L1', 'L2', 'L3']
found_ids = []

for entry in levels:
    lid = entry.get('level', '?')
    found_ids.append(lid)
    for field in required_fields:
        if field not in entry:
            errors.append(f'{lid}: missing field \"{field}\"')

    # Gate criteria required fields
    gc = entry.get('gate_criteria', {})
    for gf in ['max_callthrough_pct', 'max_stub_pct', 'min_implemented_pct', 'e2e_smoke_required']:
        if gf not in gc:
            errors.append(f'{lid}: gate_criteria missing \"{gf}\"')

missing = [x for x in expected_ids if x not in found_ids]
extra = [x for x in found_ids if x not in expected_ids]

if missing:
    errors.append(f'Missing levels: {missing}')
if extra:
    errors.append(f'Unexpected levels: {extra}')

print(f'LEVEL_ERRORS={len(errors)}')
for e in errors:
    print(f'  {e}')
print(f'FOUND_LEVELS={len(found_ids)}')
")

level_errs=$(echo "${level_check}" | grep '^LEVEL_ERRORS=' | cut -d= -f2)

if [[ "${level_errs}" -gt 0 ]]; then
    echo "FAIL: ${level_errs} level definition error(s):"
    echo "${level_check}" | grep '  '
    failures=$((failures + 1))
else
    found=$(echo "${level_check}" | grep '^FOUND_LEVELS=' | cut -d= -f2)
    echo "PASS: All ${found} levels defined with required fields"
fi
echo ""

# ---------------------------------------------------------------------------
# Check 3: Current assessment matches support_matrix.json
# ---------------------------------------------------------------------------
echo "--- Check 3: Assessment vs support matrix ---"

assessment_check=$(python3 -c "
import json

with open('${LEVELS}') as f:
    lvl = json.load(f)
with open('${MATRIX}') as f:
    matrix = json.load(f)

assessment = lvl.get('current_assessment', {})
symbols = matrix.get('symbols', [])
errors = []

# Count statuses from matrix
counts = {}
module_counts = {}
for sym in symbols:
    status = sym.get('status', 'Unknown')
    module = sym.get('module', 'unknown')
    counts[status] = counts.get(status, 0) + 1
    key = (status, module)
    module_counts[key] = module_counts.get(key, 0) + 1

matrix_total = len(symbols)
implemented_count = counts.get('Implemented', 0)
raw_syscall_count = counts.get('RawSyscall', 0)
wraps_host_count = counts.get('WrapsHostLibc', 0)
glibc_callthrough_count = counts.get('GlibcCallThrough', 0)
host_backed_count = wraps_host_count + glibc_callthrough_count
native_count = implemented_count + raw_syscall_count
claimed_total = assessment.get('total_symbols', 0)
if claimed_total != matrix_total:
    errors.append(f'total_symbols: claimed={claimed_total} matrix={matrix_total}')

for json_key, actual in [('implemented', implemented_count), ('raw_syscall', raw_syscall_count),
                         ('native', native_count), ('wraps_host_libc', wraps_host_count),
                         ('glibc_callthrough', glibc_callthrough_count),
                         ('callthrough', host_backed_count), ('stub', counts.get('Stub', 0))]:
    claimed = assessment.get(json_key, 0)
    if claimed != actual:
        errors.append(f'{json_key}: claimed={claimed} matrix={actual}')

# Check host-backed callthrough breakdowns
ct_breakdown = assessment.get('callthrough_breakdown', {})
expected_ct_breakdown = {}
for (status, module), count in module_counts.items():
    if status in {'WrapsHostLibc', 'GlibcCallThrough'} and count:
        expected_ct_breakdown[module] = expected_ct_breakdown.get(module, 0) + count
if ct_breakdown != expected_ct_breakdown:
    errors.append('callthrough_breakdown does not exactly match matrix module counts')
for module, claimed_count in ct_breakdown.items():
    actual_count = (
        module_counts.get(('WrapsHostLibc', module), 0)
        + module_counts.get(('GlibcCallThrough', module), 0)
    )
    if claimed_count != actual_count:
        errors.append(f'callthrough_breakdown.{module}: claimed={claimed_count} matrix={actual_count}')

wrap_breakdown = assessment.get('wraps_host_libc_breakdown', {})
expected_wrap_breakdown = {
    module: count
    for (status, module), count in module_counts.items()
    if status == 'WrapsHostLibc' and count
}
if wrap_breakdown != expected_wrap_breakdown:
    errors.append('wraps_host_libc_breakdown does not exactly match matrix module counts')
for module, claimed_count in wrap_breakdown.items():
    actual_count = module_counts.get(('WrapsHostLibc', module), 0)
    if claimed_count != actual_count:
        errors.append(f'wraps_host_libc_breakdown.{module}: claimed={claimed_count} matrix={actual_count}')

glibc_breakdown = assessment.get('glibc_callthrough_breakdown', {})
expected_glibc_breakdown = {
    module: count
    for (status, module), count in module_counts.items()
    if status == 'GlibcCallThrough' and count
}
if glibc_breakdown != expected_glibc_breakdown:
    errors.append('glibc_callthrough_breakdown does not exactly match matrix module counts')
for module, claimed_count in glibc_breakdown.items():
    actual_count = module_counts.get(('GlibcCallThrough', module), 0)
    if claimed_count != actual_count:
        errors.append(f'glibc_callthrough_breakdown.{module}: claimed={claimed_count} matrix={actual_count}')

# Check stub breakdown
stub_breakdown = assessment.get('stub_breakdown', {})
expected_stub_breakdown = {
    module: count
    for (status, module), count in module_counts.items()
    if status == 'Stub' and count
}
if stub_breakdown != expected_stub_breakdown:
    errors.append('stub_breakdown does not exactly match matrix module counts')
for module, claimed_count in stub_breakdown.items():
    actual_count = module_counts.get(('Stub', module), 0)
    if claimed_count != actual_count:
        errors.append(f'stub_breakdown.{module}: claimed={claimed_count} matrix={actual_count}')

print(f'ASSESSMENT_ERRORS={len(errors)}')
for e in errors:
    print(f'  {e}')

# Distribution report
print()
for status in ['Implemented', 'RawSyscall', 'WrapsHostLibc', 'GlibcCallThrough', 'Stub']:
    c = counts.get(status, 0)
    pct = round(c * 100 / matrix_total) if matrix_total > 0 else 0
    print(f'{status}: {c} ({pct}%)')
print(f'Native: {native_count} ({round(native_count * 100 / matrix_total) if matrix_total > 0 else 0}%)')
print(f'HostBacked: {host_backed_count} ({round(host_backed_count * 100 / matrix_total) if matrix_total > 0 else 0}%)')
")

assessment_errs=$(echo "${assessment_check}" | grep '^ASSESSMENT_ERRORS=' | cut -d= -f2)

if [[ "${assessment_errs}" -gt 0 ]]; then
    echo "FAIL: ${assessment_errs} assessment mismatch(es):"
    echo "${assessment_check}" | grep '  '
    failures=$((failures + 1))
else
    echo "PASS: Current assessment matches support_matrix.json"
fi
echo "${assessment_check}" | grep -E '^(Implemented|RawSyscall|WrapsHostLibc|GlibcCallThrough|Stub|Native|HostBacked):' || true
echo ""

# ---------------------------------------------------------------------------
# Check 4: Status progression consistency
# ---------------------------------------------------------------------------
echo "--- Check 4: Status progression ---"

status_check=$(python3 -c "
import json

with open('${LEVELS}') as f:
    lvl = json.load(f)

levels = lvl.get('levels', [])
errors = []

valid_statuses = ['achieved', 'in_progress', 'planned', 'roadmap']
status_order = {s: i for i, s in enumerate(valid_statuses)}

prev_order = -1
prev_level = None
for entry in levels:
    lid = entry.get('level', '?')
    status = entry.get('status', 'unknown')
    if status not in valid_statuses:
        errors.append(f'{lid}: invalid status \"{status}\" (expected one of {valid_statuses})')
        continue
    order = status_order[status]
    if order < prev_order:
        errors.append(f'{lid} ({status}) is less mature than {prev_level} — status should be monotonically non-decreasing')
    prev_order = order
    prev_level = lid

# Check current_level is consistent
current = lvl.get('current_level', '')
achieved = [e.get('level') for e in levels if e.get('status') == 'achieved']
if current and current not in achieved:
    errors.append(f'current_level={current} but its status is not \"achieved\"')

print(f'STATUS_ERRORS={len(errors)}')
for e in errors:
    print(f'  {e}')
")

status_errs=$(echo "${status_check}" | grep '^STATUS_ERRORS=' | cut -d= -f2)

if [[ "${status_errs}" -gt 0 ]]; then
    echo "FAIL: ${status_errs} status progression error(s):"
    echo "${status_check}" | grep '  '
    failures=$((failures + 1))
else
    echo "PASS: Status progression is consistent"
fi
echo ""

# ---------------------------------------------------------------------------
# Check 5: Gate criteria monotonically tightening
# ---------------------------------------------------------------------------
echo "--- Check 5: Gate criteria monotonicity ---"

mono_check=$(python3 -c "
import json

with open('${LEVELS}') as f:
    lvl = json.load(f)

levels = lvl.get('levels', [])
errors = []

# max_callthrough_pct should decrease (or stay same) as levels increase
# max_stub_pct should decrease (or stay same)
# min_implemented_pct should increase (or stay same)
prev = {}
for entry in levels:
    lid = entry.get('level', '?')
    gc = entry.get('gate_criteria', {})

    for field, direction in [('max_callthrough_pct', 'decreasing'),
                              ('max_stub_pct', 'decreasing'),
                              ('min_implemented_pct', 'increasing')]:
        val = gc.get(field)
        if val is None:
            continue
        if field in prev:
            if direction == 'decreasing' and val > prev[field][1]:
                errors.append(f'{field}: {lid}={val} > {prev[field][0]}={prev[field][1]} (should be non-increasing)')
            elif direction == 'increasing' and val < prev[field][1]:
                errors.append(f'{field}: {lid}={val} < {prev[field][0]}={prev[field][1]} (should be non-decreasing)')
        prev[field] = (lid, val)

print(f'MONO_ERRORS={len(errors)}')
for e in errors:
    print(f'  {e}')
")

mono_errs=$(echo "${mono_check}" | grep '^MONO_ERRORS=' | cut -d= -f2)

if [[ "${mono_errs}" -gt 0 ]]; then
    echo "FAIL: ${mono_errs} monotonicity violation(s):"
    echo "${mono_check}" | grep '  '
    failures=$((failures + 1))
else
    echo "PASS: Gate criteria monotonically tighten across levels"
fi
echo ""

# ---------------------------------------------------------------------------
# Check 6: README + release tag claim drift
# ---------------------------------------------------------------------------
echo "--- Check 6: Claim drift (README + release tags + smoke readiness) ---"

claim_check=$(python3 -c "
import json
import re

with open('${LEVELS}') as f:
    lvl = json.load(f)
with open('${README}', encoding='utf-8') as f:
    readme = f.read()
with open('${SMOKE_SUMMARY}', encoding='utf-8') as f:
    smoke = json.load(f)

errors = []
levels = lvl.get('levels', [])
level_map = {entry.get('level'): entry for entry in levels}
current = lvl.get('current_level', '')
if not current:
    errors.append('current_level is missing')
entry = level_map.get(current, {})
name = entry.get('name', '')
if not name:
    errors.append(f'current_level={current} not found in levels[]')

expected_claim = f'Declared replacement level claim: **{current} — {name}**.'
if expected_claim not in readme:
    errors.append('README replacement-level claim line is missing or stale')
claim_matches = re.findall(r'Declared replacement level claim: \\*\\*(L[0-3]) — ([^*]+)\\*\\*\\.', readme)
if len(claim_matches) != 1:
    errors.append(f'Expected exactly one replacement-level claim line in README, found {len(claim_matches)}')

policy = lvl.get('release_tag_policy')
if not isinstance(policy, dict):
    errors.append('release_tag_policy missing or invalid')
else:
    tag_format = policy.get('tag_format', '')
    if not tag_format:
        errors.append('release_tag_policy.tag_format missing')
    suffixes = policy.get('level_tag_suffix')
    if not isinstance(suffixes, dict):
        errors.append('release_tag_policy.level_tag_suffix missing or invalid')
    else:
        for lid in ['L0', 'L1', 'L2', 'L3']:
            expected_suffix = f'-{lid}'
            actual_suffix = suffixes.get(lid)
            if actual_suffix != expected_suffix:
                errors.append(
                    f'release_tag_policy.level_tag_suffix.{lid}={actual_suffix!r} expected {expected_suffix!r}'
                )

    claimed_release_level = policy.get('current_release_level', '')
    if claimed_release_level != current:
        errors.append(
            f'release_tag_policy.current_release_level={claimed_release_level!r} must match current_level={current!r}'
        )

    example = policy.get('current_release_tag_example', '')
    required_suffix = f'-{current}'
    if not example:
        errors.append('release_tag_policy.current_release_tag_example missing')
    elif not example.endswith(required_suffix):
        errors.append(
            f'current_release_tag_example={example!r} must end with {required_suffix!r}'
        )

l1_entry = level_map.get('L1', {})
l1_blockers = ' '.join(
    blocker
    for blocker in l1_entry.get('blockers', [])
    if isinstance(blocker, str)
).lower()
hardened_smoke_incomplete = (
    'hardened-mode e2e smoke' in l1_blockers and 'incomplete' in l1_blockers
)
smoke_summary = smoke.get('summary', {})
smoke_modes = smoke.get('modes', {})
smoke_red = (
    smoke_summary.get('overall_failed') is True
    or smoke_modes.get('strict', {}).get('status') != 'green'
    or smoke_modes.get('hardened', {}).get('status') != 'green'
)
if hardened_smoke_incomplete or smoke_red:
    overclaim_patterns = [
        (
            r'latest broad preload smoke run is \\*\\*fully green\\*\\*',
            'README must not claim broad preload smoke is fully green while L1 hardened smoke remains blocked'
        ),
        (
            r'both strict and hardened modes pass all workloads',
            'README must not claim paired strict+hardened smoke closure while L1 hardened smoke remains blocked'
        ),
        (
            r'green strict \\+ hardened smoke runs',
            'README must not claim strict+hardened smoke is green while the checked smoke artifact is red'
        ),
        (
            r'curated preload smoke battery is green in both strict and hardened modes',
            'README must not claim the curated preload smoke battery is green while the checked smoke artifact is red'
        ),
    ]
    for pattern, message in overclaim_patterns:
        if re.search(pattern, readme, re.IGNORECASE):
            errors.append(message)

print(f'CLAIM_ERRORS={len(errors)}')
for e in errors:
    print(f'  {e}')
")

claim_errs=$(echo "${claim_check}" | grep '^CLAIM_ERRORS=' | cut -d= -f2)

if [[ "${claim_errs}" -gt 0 ]]; then
    echo "FAIL: ${claim_errs} claim drift error(s):"
    echo "${claim_check}" | grep '  '
    failures=$((failures + 1))
else
    echo "PASS: README and release-tag policy are aligned to current_level"
fi
echo ""

# ---------------------------------------------------------------------------
# Check 7: L1 CRT/startup/TLS proof matrix
# ---------------------------------------------------------------------------
echo "--- Check 7: L1 CRT/startup/TLS proof matrix ---"

l1_crt_check=$(
ROOT="${ROOT}" \
L1_CRT_MATRIX="${L1_CRT_MATRIX}" \
python3 <<'PY'
import json
import os
import subprocess
from pathlib import Path

root = Path(os.environ["ROOT"])
matrix_path = Path(os.environ["L1_CRT_MATRIX"])
required_log_fields = [
    "trace_id",
    "bead_id",
    "proof_row_id",
    "runtime_mode",
    "replacement_level",
    "expected_order",
    "actual_order",
    "expected_status",
    "actual_status",
    "artifact_refs",
    "source_commit",
    "target_dir",
    "failure_signature",
]
required_rows = [
    "process_startup",
    "argc_argv_envp_handoff",
    "tls_initialization",
    "pthread_tls_keys",
    "constructors",
    "destructors",
    "atexit_on_exit",
    "init_fini_arrays",
    "errno_tls_isolation",
    "secure_mode",
    "failure_diagnostics",
]
expected_source_commit_policy = {
    "recorded_source_commit_field": "source_commit",
    "comparison_target": "current git HEAD",
    "stale_result": "block_l1_crt_startup_tls_proof_matrix_evidence",
    "startup_tls_matrix_evidence_allowed_when_stale": False,
    "rejected_evidence_kind": "stale_source_commit",
}


def full_git_commit(value):
    return isinstance(value, str) and len(value) == 40 and all(
        byte in "0123456789abcdefABCDEF" for byte in value
    )


def git_head():
    try:
        head = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if full_git_commit(head):
            return head
    except Exception:
        pass
    rch_source = os.environ.get("RCH_BUILD_SOURCE", "").strip().removesuffix("-dirty")
    if full_git_commit(rch_source):
        return rch_source
    return "unknown"


current_head = git_head()


def source_commit_is_current(value):
    return value == "current" or (current_head != "unknown" and value == current_head)


def ordinal(ts):
    try:
        date = ts.split("T", 1)[0]
        year_s, month_s, day_s = date.split("-")
        year = int(year_s)
        month = int(month_s)
        day = int(day_s)
    except Exception as exc:
        raise ValueError(f"invalid timestamp {ts!r}: {exc}") from exc
    if month < 1 or month > 12:
        raise ValueError(f"invalid timestamp month in {ts!r}")
    offsets = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    leap_days = year // 4 - year // 100 + year // 400
    return year * 365 + leap_days + offsets[month - 1] + day

errors = []
try:
    matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
except Exception as exc:
    print("L1_CRT_ERRORS=1")
    print(f"  failed to load {matrix_path}: {exc}")
    raise SystemExit(0)

if matrix.get("schema_version") != "v1":
    errors.append("schema_version must be v1")
if matrix.get("bead") != "bd-bp8fl.6.3":
    errors.append("bead must be bd-bp8fl.6.3")
claim_policy = matrix.get("claim_policy", {})
if claim_policy.get("replacement_level") != "L1":
    errors.append("claim_policy.replacement_level must be L1")
source_commit = matrix.get("source_commit")
if not (source_commit == "current" or full_git_commit(source_commit)):
    errors.append("source_commit must be 'current' or a 40-hex git commit")
elif not source_commit_is_current(source_commit):
    errors.append("source_commit must be 'current' or match current git HEAD")
if matrix.get("source_commit_freshness_policy") != expected_source_commit_policy:
    errors.append(
        "source_commit_freshness_policy must match stale L1 CRT/startup/TLS proof matrix contract"
    )
if matrix.get("required_log_fields") != required_log_fields:
    errors.append("required_log_fields mismatch")
if matrix.get("required_proof_row_ids") != required_rows:
    errors.append("required_proof_row_ids mismatch")

try:
    generated_at = ordinal(matrix.get("generated_at_utc", ""))
except Exception as exc:
    errors.append(str(exc))
    generated_at = 0
max_age_days = int(claim_policy.get("max_evidence_age_days", 0) or 0)
if max_age_days <= 0:
    errors.append("claim_policy.max_evidence_age_days must be positive")

seen = set()
for row in matrix.get("proof_rows", []):
    row_id = row.get("id", "<missing>")
    if row_id in seen:
        errors.append(f"duplicate proof row id {row_id}")
    seen.add(row_id)
    if row.get("replacement_level") != "L1":
        errors.append(f"{row_id}: replacement_level must be L1")
    modes = set(row.get("runtime_modes", []))
    if not {"strict", "hardened"}.issubset(modes):
        errors.append(f"{row_id}: runtime_modes must include strict and hardened")
    for field in ["expected_order", "actual_order", "artifact_refs", "check_commands", "symbols"]:
        if not isinstance(row.get(field), list):
            errors.append(f"{row_id}: {field} must be an array")
    if not row.get("artifact_refs"):
        errors.append(f"{row_id}: artifact_refs must not be empty")
    if not row.get("check_commands"):
        errors.append(f"{row_id}: check_commands must not be empty")
    if not row.get("failure_signature"):
        errors.append(f"{row_id}: failure_signature must be non-empty")
    actual_status = row.get("actual_status")
    decision = row.get("promotion_decision")
    if actual_status not in {"pass", "blocked", "required"}:
        errors.append(f"{row_id}: invalid actual_status {actual_status!r}")
    if decision not in {"satisfied", "claim_blocked"}:
        errors.append(f"{row_id}: invalid promotion_decision {decision!r}")
    if (actual_status == "pass") != (decision == "satisfied"):
        errors.append(f"{row_id}: actual_status contradicts promotion_decision")
    if decision == "satisfied":
        evidence_at = row.get("evidence_generated_at_utc")
        if not evidence_at:
            errors.append(f"{row_id}: satisfied row missing evidence_generated_at_utc")
        else:
            try:
                age_days = generated_at - ordinal(evidence_at)
            except Exception as exc:
                errors.append(f"{row_id}: {exc}")
            else:
                if age_days > max_age_days:
                    errors.append(f"{row_id}: evidence is stale by {age_days} days")

for row_id in required_rows:
    if row_id not in seen:
        errors.append(f"missing required proof row {row_id}")

negative_tests = matrix.get("negative_claim_tests", [])
if len(negative_tests) < 3:
    errors.append("negative_claim_tests must include at least three cases")
for test in negative_tests:
    test_id = test.get("id", "<missing>")
    if test.get("expected_result") != "claim_blocked":
        errors.append(f"{test_id}: expected_result must be claim_blocked")
    if not test.get("failure_signature"):
        errors.append(f"{test_id}: failure_signature must be non-empty")

print(f"L1_CRT_ERRORS={len(errors)}")
for error in errors:
    print(f"  {error}")
print(f"L1_CRT_ROWS={len(seen)}")
PY
)

l1_crt_errs=$(echo "${l1_crt_check}" | grep '^L1_CRT_ERRORS=' | cut -d= -f2)

if [[ "${l1_crt_errs}" -gt 0 ]]; then
    echo "FAIL: ${l1_crt_errs} L1 CRT/startup/TLS proof matrix error(s):"
    echo "${l1_crt_check}" | grep '  '
    failures=$((failures + 1))
else
    rows=$(echo "${l1_crt_check}" | grep '^L1_CRT_ROWS=' | cut -d= -f2)
    echo "PASS: L1 CRT/startup/TLS proof matrix is valid (${rows} rows)"
fi
echo ""

# ---------------------------------------------------------------------------
# Include the inventory verdict in the same report as every other check.
if ! python3 "$ROOT/scripts/check_provenance_dag.py" --inventory; then
    failures=$((failures + 1))
fi

# Check 8: Structured L1 objective gate artifacts
# ---------------------------------------------------------------------------
echo "--- Check 8: Structured L1 objective gate artifacts ---"

if artifact_output=$(
ROOT="${ROOT}" \
SHELL_FAILURES="${failures}" \
RELEASE_LIBRARY="${release_library}" \
LEVELS="${LEVELS}" \
MATRIX="${MATRIX}" \
README="${README}" \
SMOKE_SUMMARY="${SMOKE_SUMMARY}" \
L1_CRT_MATRIX="${L1_CRT_MATRIX}" \
DEFAULT_REPORT_PATH="${DEFAULT_REPORT_PATH}" \
DEFAULT_LOG_PATH="${DEFAULT_LOG_PATH}" \
python3 -B <<'PY'
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

root = Path(os.environ["ROOT"])
sys.path.insert(0, str(root / "scripts"))
from startup_workload import (
    startup_command_conflicts, startup_plan, startup_plan_conflicts, workload_digest,
)

levels_path = Path(os.environ["LEVELS"])
matrix_path = Path(os.environ["MATRIX"])
readme_path = Path(os.environ["README"])
smoke_summary_path = Path(os.environ["SMOKE_SUMMARY"])
l1_crt_matrix_path = Path(os.environ["L1_CRT_MATRIX"])
default_report_path = Path(os.environ["DEFAULT_REPORT_PATH"])
default_log_path = Path(os.environ["DEFAULT_LOG_PATH"])

generated_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

L1_CRT_REQUIRED_LOG_FIELDS = [
    "trace_id",
    "bead_id",
    "proof_row_id",
    "runtime_mode",
    "replacement_level",
    "expected_order",
    "actual_order",
    "expected_status",
    "actual_status",
    "artifact_refs",
    "source_commit",
    "target_dir",
    "failure_signature",
]

L1_CRT_REQUIRED_ROWS = [
    "process_startup",
    "argc_argv_envp_handoff",
    "tls_initialization",
    "pthread_tls_keys",
    "constructors",
    "destructors",
    "atexit_on_exit",
    "init_fini_arrays",
    "errno_tls_isolation",
    "secure_mode",
    "failure_diagnostics",
]
EXPECTED_SOURCE_COMMIT_FRESHNESS_POLICY = {
    "recorded_source_commit_field": "source_commit",
    "comparison_target": "current git HEAD",
    "stale_result": "block_l1_crt_startup_tls_proof_matrix_evidence",
    "startup_tls_matrix_evidence_allowed_when_stale": False,
    "rejected_evidence_kind": "stale_source_commit",
}


def full_git_commit(value):
    return isinstance(value, str) and len(value) == 40 and all(
        byte in "0123456789abcdefABCDEF" for byte in value
    )


def git_source_commit() -> str:
    try:
        head = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if full_git_commit(head):
            return head
    except Exception:
        pass
    rch_source = os.environ.get("RCH_BUILD_SOURCE", "").strip().removesuffix("-dirty")
    if full_git_commit(rch_source):
        return rch_source
    return "unknown"


current_git_head = git_source_commit()


def source_commit_marker_is_current(value):
    return value == "current" or (current_git_head != "unknown" and value == current_git_head)


def ordinal(timestamp: str) -> int:
    date = timestamp.split("T", 1)[0]
    year_s, month_s, day_s = date.split("-")
    year = int(year_s)
    month = int(month_s)
    day = int(day_s)
    if month < 1 or month > 12:
        raise ValueError(f"invalid timestamp month in {timestamp!r}")
    offsets = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334]
    leap_days = year // 4 - year // 100 + year // 400
    return year * 365 + leap_days + offsets[month - 1] + day


def validate_l1_crt_matrix(matrix: dict) -> list[str]:
    failures = []
    if matrix.get("schema_version") != "v1":
        failures.append("schema_version must be v1")
    if matrix.get("bead") != "bd-bp8fl.6.3":
        failures.append("bead must be bd-bp8fl.6.3")
    claim_policy = matrix.get("claim_policy", {})
    if claim_policy.get("replacement_level") != "L1":
        failures.append("claim_policy.replacement_level must be L1")
    matrix_source_commit = matrix.get("source_commit")
    if not (matrix_source_commit == "current" or full_git_commit(matrix_source_commit)):
        failures.append("source_commit must be 'current' or a 40-hex git commit")
    elif not source_commit_marker_is_current(matrix_source_commit):
        failures.append("source_commit must be 'current' or match current git HEAD")
    if matrix.get("source_commit_freshness_policy") != EXPECTED_SOURCE_COMMIT_FRESHNESS_POLICY:
        failures.append(
            "source_commit_freshness_policy must match stale L1 CRT/startup/TLS proof matrix contract"
        )
    if matrix.get("required_log_fields") != L1_CRT_REQUIRED_LOG_FIELDS:
        failures.append("required_log_fields mismatch")
    if matrix.get("required_proof_row_ids") != L1_CRT_REQUIRED_ROWS:
        failures.append("required_proof_row_ids mismatch")
    try:
        generated_ordinal = ordinal(matrix.get("generated_at_utc", ""))
    except Exception as exc:
        failures.append(f"generated_at_utc invalid: {exc}")
        generated_ordinal = 0
    max_age_days = int(claim_policy.get("max_evidence_age_days", 0) or 0)
    if max_age_days <= 0:
        failures.append("claim_policy.max_evidence_age_days must be positive")

    seen = set()
    for row in matrix.get("proof_rows", []):
        row_id = row.get("id", "<missing>")
        if row_id in seen:
            failures.append(f"duplicate proof row id {row_id}")
        seen.add(row_id)
        if row.get("replacement_level") != "L1":
            failures.append(f"{row_id}: replacement_level must be L1")
        modes = set(row.get("runtime_modes", []))
        if not {"strict", "hardened"}.issubset(modes):
            failures.append(f"{row_id}: runtime_modes must include strict and hardened")
        for field in ["expected_order", "actual_order", "artifact_refs", "check_commands", "symbols"]:
            if not isinstance(row.get(field), list):
                failures.append(f"{row_id}: {field} must be an array")
        if not row.get("artifact_refs"):
            failures.append(f"{row_id}: artifact_refs must not be empty")
        if not row.get("check_commands"):
            failures.append(f"{row_id}: check_commands must not be empty")
        if not row.get("failure_signature"):
            failures.append(f"{row_id}: failure_signature must be non-empty")
        actual_status = row.get("actual_status")
        decision = row.get("promotion_decision")
        if actual_status not in {"pass", "blocked", "required"}:
            failures.append(f"{row_id}: invalid actual_status {actual_status!r}")
        if decision not in {"satisfied", "claim_blocked"}:
            failures.append(f"{row_id}: invalid promotion_decision {decision!r}")
        if (actual_status == "pass") != (decision == "satisfied"):
            failures.append(f"{row_id}: actual_status contradicts promotion_decision")
        if decision == "satisfied":
            evidence_at = row.get("evidence_generated_at_utc")
            if not evidence_at:
                failures.append(f"{row_id}: satisfied row missing evidence_generated_at_utc")
            else:
                try:
                    age_days = generated_ordinal - ordinal(evidence_at)
                except Exception as exc:
                    failures.append(f"{row_id}: evidence timestamp invalid: {exc}")
                else:
                    if age_days > max_age_days:
                        failures.append(f"{row_id}: evidence is stale by {age_days} days")
    for row_id in L1_CRT_REQUIRED_ROWS:
        if row_id not in seen:
            failures.append(f"missing required proof row {row_id}")
    negative_tests = matrix.get("negative_claim_tests", [])
    if len(negative_tests) < 3:
        failures.append("negative_claim_tests must include at least three cases")
    for test in negative_tests:
        test_id = test.get("id", "<missing>")
        if test.get("expected_result") != "claim_blocked":
            failures.append(f"{test_id}: expected_result must be claim_blocked")
        if not test.get("failure_signature"):
            failures.append(f"{test_id}: failure_signature must be non-empty")
    return failures


def find_obligation(objective_gate: dict, obligation_id: str) -> dict:
    obligations = objective_gate.get("obligations", [])
    if not isinstance(obligations, list):
        return {}
    for obligation in obligations:
        if isinstance(obligation, dict) and obligation.get("id") == obligation_id:
            return obligation
    return {}


def startup_pair_error(case, report):
    """Replay the median from complete matching pairs, including the slowest."""
    samples = case.get("startup_samples")
    if not isinstance(samples, list) or len(samples) != 3:
        return "expected three startup pairs"
    try:
        expected = workload_digest(case.get("startup_command"))
    except ValueError as exc:
        return str(exc)
    ratios = []
    for index, pair in enumerate(samples, 1):
        if (not isinstance(pair, dict) or type(pair.get("sample")) is not int
                or pair["sample"] != index):
            return f"invalid sample number {index}"
        for field in ("run_id", "lib_sha256", "mode", "case"):
            source = report if field in ("run_id", "lib_sha256") else case
            if pair.get(field) != source[field]:
                return f"sample {index} {field} mismatch"
        if pair.get("workload_sha256") != expected:
            return f"sample {index} workload SHA-256 mismatch"
        for field in ("baseline_rc", "preload_rc"):
            if type(pair.get(field)) is not int or pair[field] != 0:
                return f"sample {index} invalid {field}"
        if pair.get("stdout_match") is not True or pair.get("stderr_match") is not True:
            return f"sample {index} stream mismatch"
        base, pre = pair.get("baseline_latency_ns"), pair.get("preload_latency_ns")
        if type(base) is not int or base <= 0 or type(pre) is not int or pre <= 0:
            return f"sample {index} invalid duration"
        ratio = pre * 1_000_000 // base
        if type(pair.get("latency_ratio_ppm")) is not int or pair["latency_ratio_ppm"] != ratio:
            return f"sample {index} ratio mismatch"
        ratios.append(ratio)
    low, median, high = sorted(ratios)
    if case.get("latency_ratio_range_ppm") != [low, high]:
        return "startup ratio range mismatch"
    if case["latency_ratio_ppm"] != median or not any(
            pair["latency_ratio_ppm"] == median
            and pair["baseline_latency_ns"] == case["baseline_latency_ns"]
            and pair["preload_latency_ns"] == case["preload_latency_ns"]
            for pair in samples):
        return "selected startup pair is not the measured median"
    return None


def validate_paired_smoke(smoke: dict, required_cases: dict) -> list[str]:
    """A promotion needs measured startup results in each mode."""
    failures = []
    try:
        raw_path = (root / smoke["source_report_path"]).resolve()
        lib_path = (root / smoke["lib_path"]).resolve()
        if not all(path.is_relative_to(root) and path.is_file() for path in (raw_path, lib_path)):
            return ["missing local smoke source report or release library"]
        raw = raw_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != smoke.get("source_report_sha256"):
            return ["smoke source report SHA-256 mismatch"]
        report = json.loads(raw)
        if (root / report["lib_path"]).resolve() != lib_path:
            return ["smoke library path mismatch"]
        if hashlib.sha256(lib_path.read_bytes()).hexdigest() != smoke.get("lib_sha256"):
            return ["smoke library SHA-256 mismatch"]
        if (report.get("lib_sha256") != smoke["lib_sha256"]
                or report.get("lib_sha256_after") != smoke["lib_sha256"]):
            return ["smoke measured library SHA-256 mismatch"]
    except (OSError, KeyError, TypeError, ValueError) as exc:
        return [f"invalid smoke source evidence: {exc}"]
    if not smoke.get("run_id") or report.get("run_id") != smoke["run_id"]:
        failures.append("smoke source report run_id mismatch")
    for key in ("stress_iters", "timeout_seconds"):
        if report.get(key) != smoke.get(key):
            failures.append(f"smoke source report {key} mismatch")
    for key in ("total_cases", "passes", "skips", "fails", "xfails", "signature_guard_failures",
                "perf_failures", "valgrind_failures", "overall_failed"):
        expected = smoke["summary"][key]
        if report["summary"].get(key) != expected:
            failures.append(f"smoke source report summary.{key} mismatch")
    for key in ("enforce_perf_modes", "enforce_parity_modes"):
        if sorted(report.get(key, [])) != ["hardened", "strict"]:
            failures.append(f"smoke {key} must cover strict and hardened")
    limit = report.get("perf_ratio_max_ppm")
    if type(limit) is not int or not 0 < limit <= 2_000_000:
        return failures + ["smoke startup latency limit missing or above 2x"]
    try:
        run_dir = report.get("startup_run_dir")
        plan = startup_plan(run_dir, report.get("startup_hostname"))
        if Path(run_dir).name != report["run_id"]:
            return failures + ["smoke startup directory does not match run_id"]
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return failures + [f"invalid smoke startup plan: {exc}"]

    # These are the preload-only probes in ld_preload_smoke.sh. They have
    # no baseline. Deployed overhead is a separate measurement as well.
    probes = {"canary_case_intact", "errno_fenv_transparency"}
    hardened_probes = {
        "canary_case_corrupt_legacy_fold", "canary_case_corrupt_symmetric_pair",
        "canary_case_corrupt_header", "canary_case_corrupt_after_warm_tls_write",
        "canary_case_corrupt_header_after_warm_tls",
        "canary_case_fork_preserves_canary_exec_reseeds",
    }
    counts = Counter()
    invalid = set()
    timed = {"strict": set(), "hardened": set()}
    commands = {}
    seen = set()
    for case in report["cases"]:
        mode, name, status = case["mode"], case["case"], case["status"]
        if mode not in ("strict", "hardened") or not name or (mode, name) in seen:
            return failures + [f"unexpected or duplicate smoke case {mode}/{name}"]
        seen.add((mode, name))
        counts[mode, status] += 1
        if status == "skip" and name in {"nginx_version", "redis_cli_version"}:
            continue
        if (status != "pass" or case.get("signature_guard_triggered") is not False
                or case.get("preload_rc") != 0 or case.get("valgrind_pass") is not True):
            failures.append(f"smoke {mode}/{name} did not pass cleanly")
            continue
        if name in probes or (mode == "hardened" and name in hardened_probes):
            continue
        baseline = case.get("baseline_latency_ns")
        preload = case.get("preload_latency_ns")
        if (not all(case.get(k) is True for k in (
                "parity_required", "parity_pass", "stdout_match", "stderr_match",
                "perf_required", "perf_pass"))
                or type(case.get("baseline_rc")) is not int or case["baseline_rc"] != 0
                or type(case.get("preload_rc")) is not int
                or type(baseline) is not int or baseline <= 0
                or type(preload) is not int or preload <= 0
                or type(case.get("latency_ratio_ppm")) is not int
                or case.get("latency_ratio_ppm") != preload * 1_000_000 // baseline
                or case["latency_ratio_ppm"] > limit):
            if mode not in invalid:
                failures.append(f"missing or contradictory paired smoke measurements at {mode}/{name}")
            invalid.add(mode)
        elif error := startup_pair_error(case, report):
            failures.append(f"smoke {mode}/{name}: {error}")
        elif commands.setdefault(name, case["startup_command"]) != case["startup_command"]:
            failures.append(f"startup command differs between modes for {name}")
        else:
            timed[mode].add(name)
    # Additional workloads may run, but cannot take the place of missing ones.
    covered = {}
    for mode, measured in timed.items():
        expected = smoke["modes"][mode]
        required = set(required_cases["both"]) | set(required_cases[mode])
        missing = sorted(required - measured)
        covered[mode] = required & measured
        for conflict in startup_command_conflicts(commands, covered[mode]):
            failures.append(f"smoke {mode}: {conflict}")
        # A longer campaign is allowed. Check its declared count against
        # every series without allocating a range from an untrusted count.
        iterations = report.get("stress_iters")
        for series in ("link", "echo", "sort", "python"):
            prefix = f"stress_{series}_"
            count = sum(name.startswith(prefix) for name in measured)
            if (type(iterations) is not int or count != iterations
                    or any(f"{prefix}{i}" not in measured for i in range(1, count + 1))):
                failures.append(f"smoke {mode}/stress_{series}: workload rows disagree with stress_iters")
        if not measured:
            failures.append(f"zero measured startup comparisons for {mode}")
        elif missing:
            failures.append(f"incomplete startup coverage for {mode}: missing {len(missing)}, first {missing[0]}")
        for probe in probes | (hardened_probes if mode == "hardened" else set()):
            if (mode, probe) not in seen:
                failures.append(f"missing preload probe {mode}/{probe}")
        if (counts[mode, "pass"] != expected.get("passes")
                or counts[mode, "skip"] != expected.get("skips")
                or counts[mode, "pass"] + counts[mode, "skip"] != expected.get("total_cases")):
            failures.append(f"smoke source case totals disagree for {mode}")
    failures.extend(startup_plan_conflicts(plan, commands, covered))
    for field, value in [("total_cases", len(seen)), ("passes", sum(
            counts[m, "pass"] for m in ("strict", "hardened"))),
            ("skips", sum(counts[m, "skip"] for m in ("strict", "hardened"))),
            ("fails", 0), ("xfails", 0), ("valgrind_failures", 0)]:
        if smoke["summary"][field] != value:
            failures.append(f"smoke case totals disagree for {field}")
    return failures


def validate_l1_objective_gate_consistency(
    levels: dict,
    objective_gate: dict,
    l1_crt_matrix: dict,
    smoke_summary: dict,
) -> list[str]:
    failures = []
    if not isinstance(objective_gate, dict):
        return ["L1 objective_gate must be an object"]

    required = {
        "stub_free_taxonomy", "callthrough_pct_within_l1_bound",
        "implemented_pct_meets_l1_floor", "hardened_smoke_battery",
        "claim_reconciliation_clean", "perf_budget_alignment",
        "promotion_claim_control", "crt_startup_tls_proof_matrix",
    }
    obligations = objective_gate.get("obligations", [])
    ids = [row["id"] for row in obligations]
    if len(ids) != len(set(ids)) or not required.issubset(ids):
        failures.append("L1 objective obligations must be unique and complete")
    for row in obligations:
        if row.get("outcome") not in ("pass", "blocked"):
            failures.append(f"{row['id']}: missing or invalid objective outcome")

    summary = l1_crt_matrix.get("summary", {}) if isinstance(l1_crt_matrix, dict) else {}
    expected_gate_status = summary.get("current_gate_status")
    expected_blocked_rows = int(summary.get("blocked_row_count", -1) or 0)
    expected_outcome = "pass" if expected_gate_status == "pass" and expected_blocked_rows == 0 else "blocked"

    crt_obligation = find_obligation(objective_gate, "crt_startup_tls_proof_matrix")
    if not crt_obligation:
        failures.append("objective_gate missing crt_startup_tls_proof_matrix obligation")
    else:
        actual = crt_obligation.get("actual", {})
        expected = crt_obligation.get("expected", {})
        if expected.get("current_gate_status") != "pass":
            failures.append("crt_startup_tls_proof_matrix.expected.current_gate_status must be pass")
        if int(expected.get("blocked_row_count", -1) or 0) != 0:
            failures.append("crt_startup_tls_proof_matrix.expected.blocked_row_count must be 0")
        if actual.get("current_gate_status") != expected_gate_status:
            failures.append(
                "crt_startup_tls_proof_matrix.actual.current_gate_status must match proof matrix summary"
            )
        if int(actual.get("blocked_row_count", -1) or 0) != expected_blocked_rows:
            failures.append(
                "crt_startup_tls_proof_matrix.actual.blocked_row_count must match proof matrix summary"
            )
        if crt_obligation.get("outcome") != expected_outcome:
            failures.append(
                "crt_startup_tls_proof_matrix.outcome must pass exactly when the proof matrix has pass/0 blocked rows"
            )

    smoke_obligation = find_obligation(objective_gate, "hardened_smoke_battery")
    summary = smoke_summary.get("summary", {}) if isinstance(smoke_summary, dict) else {}
    modes = smoke_summary.get("modes", {}) if isinstance(smoke_summary, dict) else {}
    smoke_actual = {
        "run_id": smoke_summary.get("run_id") if isinstance(smoke_summary, dict) else None,
        "enforce_perf_modes": smoke_summary.get("enforce_perf_modes"),
        "source_report_sha256": smoke_summary.get("source_report_sha256"),
        "lib_sha256": smoke_summary.get("lib_sha256"),
        "overall_failed": summary.get("overall_failed"),
        "strict_status": modes.get("strict", {}).get("status"),
        "hardened_status": modes.get("hardened", {}).get("status"),
        "perf_failures": summary.get("perf_failures"),
        "signature_guard_failures": summary.get("signature_guard_failures"),
        # A tracked known failure is not a pass: it blocks L1 even though the
        # smoke counters account for it separately from failures.
        "xfails": summary.get("xfails", 0),
    }
    smoke_expected_outcome = "pass"
    if not smoke_obligation:
        failures.append("objective_gate missing hardened_smoke_battery obligation")
    else:
        expected = smoke_obligation.get("expected", {})
        actual = smoke_obligation.get("actual", {})
        required_smoke = {
            "enforce_perf_modes": ["strict", "hardened"],
            "overall_failed": False, "strict_status": "green", "hardened_status": "green",
            "perf_failures": 0, "signature_guard_failures": 0, "xfails": 0,
        }
        if expected != required_smoke:
            failures.append("hardened_smoke_battery.expected must retain all green L1 criteria")
        # Both December 11 and 13 raw reports have these same 174 shared
        # comparisons plus three strict-only and one hardened-only case.
        # Changing the obligation alongside a partial report must not pass.
        required_cases = smoke_obligation.get("required_startup_cases")
        encoded = json.dumps(required_cases, sort_keys=True, separators=(",", ":")).encode()
        scope_verified = hashlib.sha256(encoded).hexdigest() == (
            "066cff61debb95cfd238592a62c615c743fa904176b23c525351a7beea1ba845"
        )
        if not scope_verified:
            failures.append("hardened_smoke_battery.required_startup_cases changed")
        for field in ("source_report_sha256", "lib_sha256"):
            if not re.fullmatch(r"[a-f0-9]{64}", smoke_actual[field] or ""):
                failures.append(f"invalid smoke {field}")
        if not smoke_actual["run_id"] or smoke_actual["enforce_perf_modes"] not in (
                [], ["strict"], ["hardened"], ["strict", "hardened"], ["hardened", "strict"]):
            failures.append("invalid smoke run_id or enforce_perf_modes")
        for field, expected_value in smoke_actual.items():
            if actual.get(field) != expected_value:
                failures.append(
                    f"hardened_smoke_battery.actual.{field} must match ld_preload_smoke_summary"
                )
        for field, expected_value in required_smoke.items():
            if field == "enforce_perf_modes" and smoke_actual[field] == ["hardened", "strict"]:
                continue
            if smoke_actual.get(field) != expected_value:
                smoke_expected_outcome = "blocked"
                break
        if smoke_expected_outcome == "pass" and scope_verified:
            failures.extend(validate_paired_smoke(smoke_summary, required_cases))
        if smoke_obligation.get("outcome") != smoke_expected_outcome:
            failures.append(
                "hardened_smoke_battery.outcome must be blocked exactly when the current smoke artifact misses the green L1 criteria"
            )

    stub_obligation = find_obligation(objective_gate, "stub_free_taxonomy")
    stub_count = int(levels.get("current_assessment", {}).get("stub", -1))
    stub_expected_outcome = "pass" if stub_count == 0 else "blocked"
    if not stub_obligation:
        failures.append("objective_gate missing stub_free_taxonomy obligation")
    else:
        expected = stub_obligation.get("expected", {})
        actual = stub_obligation.get("actual", {})
        if int(expected.get("stub", -1)) != 0:
            failures.append("stub_free_taxonomy.expected.stub must be 0")
        if int(actual.get("stub", -1)) != stub_count:
            failures.append(
                "stub_free_taxonomy.actual.stub must match current_assessment.stub"
            )
        if stub_obligation.get("outcome") != stub_expected_outcome:
            failures.append(
                "stub_free_taxonomy.outcome must be blocked exactly when stubs remain"
            )

    promotion = find_obligation(objective_gate, "promotion_claim_control")
    release_policy = levels.get("release_tag_policy", {})
    current_level = levels.get("current_level")
    release_level = release_policy.get("current_release_level")
    promotion_is_complete = current_level == "L1" and release_level == "L1"
    if not promotion:
        failures.append("objective_gate missing promotion_claim_control obligation")
    else:
        actual = promotion.get("actual", {})
        if actual.get("current_level") != current_level:
            failures.append("promotion_claim_control.actual.current_level must match current_level")
        if actual.get("release_tag_policy.current_release_level") != release_level:
            failures.append(
                "promotion_claim_control.actual.release_tag_policy.current_release_level must match release_tag_policy.current_release_level"
            )
        expected_promotion_outcome = "pass" if promotion_is_complete else "blocked"
        if promotion.get("outcome") != expected_promotion_outcome:
            failures.append(
                "promotion_claim_control outcome must pass only when current_level and release tag policy are promoted together to L1"
            )

    blocked_obligations = [
        obligation.get("id", "<missing>")
        for obligation in objective_gate.get("obligations", [])
        if isinstance(obligation, dict) and obligation.get("outcome") == "blocked"
    ]
    expected_blocked = []
    if stub_expected_outcome == "blocked":
        expected_blocked.append("stub_free_taxonomy")
    if expected_outcome == "blocked":
        expected_blocked.append("crt_startup_tls_proof_matrix")
    if smoke_expected_outcome == "blocked":
        expected_blocked.append("hardened_smoke_battery")
    if not promotion_is_complete:
        expected_blocked.append("promotion_claim_control")
    if blocked_obligations != expected_blocked:
        failures.append(
            f"objective gate blocked obligations mismatch: expected {expected_blocked}, got {blocked_obligations}"
        )
    expected_objective_status = "blocked" if expected_blocked else "pass"
    if objective_gate.get("status") != expected_objective_status:
        failures.append(
            f"objective_gate.status must be {expected_objective_status} for the current objective obligations"
        )
    return failures


def rel(path: Path) -> str:
    return os.path.relpath(path, root)


def level_for_outcome(outcome: str) -> str:
    return {
        "pass": "info",
        "blocked": "warning",
        "warn": "warning",
        "warning": "warning",
        "fail": "error",
        "error": "error",
        "satisfied": "info",
        "claim_blocked": "warning",
    }.get(outcome, "info")


def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


report_env = os.environ.get("FLC_REPLACEMENT_LEVELS_REPORT_PATH")
log_env = os.environ.get("FLC_REPLACEMENT_LEVELS_LOG_PATH")
report_path = root / report_env if report_env else default_report_path
log_path = root / log_env if log_env else default_log_path
levels = None
l1_entry = {}
objective_gate = {}
l1_crt_matrix = {}

script_checks = []
required_checks = (
    "levels_file_valid", "level_definitions", "assessment_matches_support_matrix",
    "status_progression", "gate_criteria_monotonicity", "claim_drift",
    "l1_crt_startup_tls_proof_matrix", "l1_objective_gate_consistency",
)
release_library = os.environ["RELEASE_LIBRARY"]
if release_library:
    required_checks += ("l1_release_candidate",)


def add_check(check_id: str, name: str, artifact_ref: str, failures: list[str]) -> None:
    script_checks.append(
        {
            "id": check_id,
            "name": name,
            "artifact_ref": artifact_ref,
            "outcome": "pass" if not failures else "fail",
            "failure_count": len(failures),
            "details": failures,
        }
    )


try:
    if not levels_path.exists():
        raise FileNotFoundError(f"{rel(levels_path)} not found")

    levels = load_json(levels_path)
    smoke_summary = load_json(smoke_summary_path)
    schema_version = levels.get("schema_version", 0)
    level_entries = levels.get("levels", [])
    assessment = levels.get("current_assessment", {})
    initial_failures = []
    if schema_version < 1:
        initial_failures.append("schema_version < 1")
    if not level_entries:
        initial_failures.append("levels array is empty")
    if not assessment:
        initial_failures.append("current_assessment is empty")
    add_check(
        "levels_file_valid",
        "Levels file exists and is valid",
        rel(levels_path),
        initial_failures,
    )

    level_map = {
        entry.get("level"): entry
        for entry in level_entries
        if isinstance(entry, dict) and entry.get("level")
    }
    l1_entry = level_map.get("L1", {})
    objective_gate = l1_entry.get("objective_gate", {}) if isinstance(l1_entry, dict) else {}
    generated_report = objective_gate.get("generated_report", {})

    if not report_env:
        report_path = root / generated_report.get("report_path", rel(default_report_path))
    if not log_env:
        log_path = root / generated_report.get("log_path", rel(default_log_path))

    required_fields = [
        "level",
        "name",
        "description",
        "deployment",
        "host_glibc_required",
        "gate_criteria",
        "status",
    ]
    expected_ids = ["L0", "L1", "L2", "L3"]
    found_ids = []
    definition_failures = []
    for entry in level_entries:
        lid = entry.get("level", "?")
        found_ids.append(lid)
        for field in required_fields:
            if field not in entry:
                definition_failures.append(f'{lid}: missing field "{field}"')
        gc = entry.get("gate_criteria", {})
        for field in [
            "max_callthrough_pct",
            "max_stub_pct",
            "min_implemented_pct",
            "e2e_smoke_required",
        ]:
            if field not in gc:
                definition_failures.append(f'{lid}: gate_criteria missing "{field}"')
    missing = [lid for lid in expected_ids if lid not in found_ids]
    extra = [lid for lid in found_ids if lid not in expected_ids]
    if missing:
        definition_failures.append(f"Missing levels: {missing}")
    if extra:
        definition_failures.append(f"Unexpected levels: {extra}")
    add_check(
        "level_definitions",
        "All four levels are defined with required fields",
        rel(levels_path),
        definition_failures,
    )

    assessment_failures = []
    matrix = load_json(matrix_path)
    symbols = matrix.get("symbols", [])
    counts = Counter()
    module_counts = Counter()
    for sym in symbols:
        status = sym.get("status", "Unknown")
        module = sym.get("module", "unknown")
        counts[status] += 1
        module_counts[(status, module)] += 1

    matrix_total = len(symbols)
    implemented_count = counts.get("Implemented", 0)
    raw_syscall_count = counts.get("RawSyscall", 0)
    wraps_host_count = counts.get("WrapsHostLibc", 0)
    glibc_callthrough_count = counts.get("GlibcCallThrough", 0)
    host_backed_count = wraps_host_count + glibc_callthrough_count
    native_count = implemented_count + raw_syscall_count
    claimed_total = assessment.get("total_symbols", 0)
    if claimed_total != matrix_total:
        assessment_failures.append(
            f"total_symbols: claimed={claimed_total} matrix={matrix_total}"
        )
    for json_key, actual in [
        ("implemented", implemented_count),
        ("raw_syscall", raw_syscall_count),
        ("native", native_count),
        ("wraps_host_libc", wraps_host_count),
        ("glibc_callthrough", glibc_callthrough_count),
        ("callthrough", host_backed_count),
        ("stub", counts.get("Stub", 0)),
    ]:
        claimed = assessment.get(json_key, 0)
        if claimed != actual:
            assessment_failures.append(f"{json_key}: claimed={claimed} matrix={actual}")
    for module, claimed_count in assessment.get("callthrough_breakdown", {}).items():
        actual = (
            module_counts.get(("WrapsHostLibc", module), 0)
            + module_counts.get(("GlibcCallThrough", module), 0)
        )
        if claimed_count != actual:
            assessment_failures.append(
                f"callthrough_breakdown.{module}: claimed={claimed_count} matrix={actual}"
            )
    for module, claimed_count in assessment.get("wraps_host_libc_breakdown", {}).items():
        actual = module_counts.get(("WrapsHostLibc", module), 0)
        if claimed_count != actual:
            assessment_failures.append(
                f"wraps_host_libc_breakdown.{module}: claimed={claimed_count} matrix={actual}"
            )
    for module, claimed_count in assessment.get("glibc_callthrough_breakdown", {}).items():
        actual = module_counts.get(("GlibcCallThrough", module), 0)
        if claimed_count != actual:
            assessment_failures.append(
                f"glibc_callthrough_breakdown.{module}: claimed={claimed_count} matrix={actual}"
            )
    for module, claimed_count in assessment.get("stub_breakdown", {}).items():
        actual = module_counts.get(("Stub", module), 0)
        if claimed_count != actual:
            assessment_failures.append(
                f"stub_breakdown.{module}: claimed={claimed_count} matrix={actual}"
            )
    add_check(
        "assessment_matches_support_matrix",
        "Current assessment matches support_matrix.json",
        rel(matrix_path),
        assessment_failures,
    )

    status_failures = []
    valid_statuses = ["achieved", "in_progress", "planned", "roadmap"]
    status_order = {status: idx for idx, status in enumerate(valid_statuses)}
    prev_order = -1
    prev_level = None
    for entry in level_entries:
        lid = entry.get("level", "?")
        status = entry.get("status", "unknown")
        if status not in status_order:
            status_failures.append(
                f'{lid}: invalid status "{status}" (expected one of {valid_statuses})'
            )
            continue
        order = status_order[status]
        if order < prev_order:
            status_failures.append(
                f"{lid} ({status}) is less mature than {prev_level}"
            )
        prev_order = order
        prev_level = lid
    current = levels.get("current_level", "")
    if current and level_map.get(current, {}).get("status") != "achieved":
        status_failures.append(f'current_level={current} but its status is not "achieved"')
    add_check(
        "status_progression",
        "Status progression is monotonically non-decreasing",
        rel(levels_path),
        status_failures,
    )

    monotonicity_failures = []
    previous = {}
    for entry in level_entries:
        lid = entry.get("level", "?")
        gate_criteria = entry.get("gate_criteria", {})
        for field, direction in [
            ("max_callthrough_pct", "decreasing"),
            ("max_stub_pct", "decreasing"),
            ("min_implemented_pct", "increasing"),
        ]:
            value = gate_criteria.get(field)
            if value is None:
                continue
            if field in previous:
                prev_lid, prev_value = previous[field]
                if direction == "decreasing" and value > prev_value:
                    monotonicity_failures.append(
                        f"{field}: {lid}={value} > {prev_lid}={prev_value}"
                    )
                if direction == "increasing" and value < prev_value:
                    monotonicity_failures.append(
                        f"{field}: {lid}={value} < {prev_lid}={prev_value}"
                    )
            previous[field] = (lid, value)
    add_check(
        "gate_criteria_monotonicity",
        "Gate criteria tighten across levels",
        rel(levels_path),
        monotonicity_failures,
    )

    claim_failures = []
    readme = readme_path.read_text(encoding="utf-8")
    current_entry = level_map.get(current, {})
    current_name = current_entry.get("name", "")
    expected_claim = f"Declared replacement level claim: **{current} — {current_name}**."
    if expected_claim not in readme:
        claim_failures.append("README replacement-level claim line is missing or stale")
    claim_matches = re.findall(
        r"Declared replacement level claim: \*\*(L[0-3]) — ([^*]+)\*\*\.", readme
    )
    if len(claim_matches) != 1:
        claim_failures.append(
            f"Expected exactly one replacement-level claim line in README, found {len(claim_matches)}"
        )

    policy = levels.get("release_tag_policy")
    if not isinstance(policy, dict):
        claim_failures.append("release_tag_policy missing or invalid")
    else:
        if not policy.get("tag_format"):
            claim_failures.append("release_tag_policy.tag_format missing")
        suffixes = policy.get("level_tag_suffix")
        if not isinstance(suffixes, dict):
            claim_failures.append("release_tag_policy.level_tag_suffix missing or invalid")
        else:
            for lid in ["L0", "L1", "L2", "L3"]:
                expected_suffix = f"-{lid}"
                actual_suffix = suffixes.get(lid)
                if actual_suffix != expected_suffix:
                    claim_failures.append(
                        f"release_tag_policy.level_tag_suffix.{lid}={actual_suffix!r} expected {expected_suffix!r}"
                    )
        claimed_release_level = policy.get("current_release_level", "")
        if claimed_release_level != current:
            claim_failures.append(
                f"release_tag_policy.current_release_level={claimed_release_level!r} must match current_level={current!r}"
            )
        example = policy.get("current_release_tag_example", "")
        required_suffix = f"-{current}"
        if not example:
            claim_failures.append("release_tag_policy.current_release_tag_example missing")
        elif not example.endswith(required_suffix):
            claim_failures.append(
                f"current_release_tag_example={example!r} must end with {required_suffix!r}"
            )

    blockers = " ".join(
        blocker for blocker in l1_entry.get("blockers", []) if isinstance(blocker, str)
    ).lower()
    if "hardened-mode e2e smoke" in blockers and "incomplete" in blockers:
        if re.search(r"latest broad preload smoke run is \*\*fully green\*\*", readme, re.IGNORECASE):
            claim_failures.append(
                "README must not claim broad preload smoke is fully green while L1 hardened smoke remains blocked"
            )
        if re.search(r"both strict and hardened modes pass all workloads", readme, re.IGNORECASE):
            claim_failures.append(
                "README must not claim paired strict+hardened smoke closure while L1 hardened smoke remains blocked"
            )
    add_check(
        "claim_drift",
        "README and release-tag policy are aligned to current_level",
        rel(readme_path),
        claim_failures,
    )

    l1_crt_matrix = load_json(l1_crt_matrix_path)
    add_check(
        "l1_crt_startup_tls_proof_matrix",
        "L1 CRT/startup/TLS proof matrix is complete and fail-closed",
        rel(l1_crt_matrix_path),
        validate_l1_crt_matrix(l1_crt_matrix),
    )
    add_check(
        "l1_objective_gate_consistency",
        "L1 objective gate consumes current proof and smoke evidence without overclaiming readiness",
        rel(levels_path),
        validate_l1_objective_gate_consistency(levels, objective_gate, l1_crt_matrix, smoke_summary),
    )
    if release_library:
        # A consistent historical blocker is valid documentation. Only a
        # passing objective backed by this candidate can authorize release.
        candidate = Path(release_library)
        release_failures = []
        if objective_gate.get("status") != "pass":
            blocked = [row["id"] for row in objective_gate["obligations"]
                       if row.get("outcome") != "pass"]
            release_failures.append(f"L1 release blocked by {', '.join(blocked)}")
        if not candidate.is_file():
            release_failures.append(f"missing release library: {candidate}")
        elif hashlib.sha256(candidate.read_bytes()).hexdigest() != smoke_summary.get("lib_sha256"):
            release_failures.append("release library SHA-256 differs from paired startup evidence")
        add_check("l1_release_candidate", "L1 qualified the selected release library",
                  rel(candidate), release_failures)
except Exception as exc:
    # Keep completed checks, but never let a partial report certify the run.
    add_check("validation_error", "Failed while validating replacement levels",
              rel(levels_path), [f"{type(exc).__name__}: {exc}"])
    # Malformed objects must not crash the diagnostic writer a second time.
    levels = levels if isinstance(levels, dict) else {}
    objective_gate = {}
    l1_crt_matrix = {}

observed = [check["id"] for check in script_checks]
if observed != list(required_checks):
    add_check("check_coverage", "All required checks ran once in order", rel(levels_path),
              [f"expected {list(required_checks)}, observed {observed}"])
if int(os.environ["SHELL_FAILURES"]) and all(c["outcome"] == "pass" for c in script_checks):
    add_check("shell_validation", "Earlier shell checks failed", rel(levels_path),
              [f"{os.environ['SHELL_FAILURES']} earlier check(s) failed"])

objective_obligations = objective_gate.get("obligations", []) if isinstance(objective_gate, dict) else []
required_log_fields = (
    objective_gate.get("required_log_fields", [])
    if isinstance(objective_gate, dict)
    else []
)
evidence_bundle = (
    objective_gate.get("evidence_bundle", {})
    if isinstance(objective_gate, dict)
    else {}
)

report_path.parent.mkdir(parents=True, exist_ok=True)
log_path.parent.mkdir(parents=True, exist_ok=True)

objective_outcomes = Counter(
    obligation.get("outcome", "unknown") for obligation in objective_obligations
)
l1_crt_rows = l1_crt_matrix.get("proof_rows", []) if isinstance(l1_crt_matrix, dict) else []
l1_crt_outcomes = Counter(row.get("promotion_decision", "unknown") for row in l1_crt_rows)
script_failure_count = sum(1 for check in script_checks if check["outcome"] != "pass")

artifact_refs = [
    rel(levels_path),
    rel(matrix_path),
    rel(readme_path),
    rel(smoke_summary_path),
    rel(l1_crt_matrix_path),
    rel(root / "scripts/check_replacement_levels.sh"),
]
for artifact in evidence_bundle.get("artifact_refs", []):
    if artifact not in artifact_refs:
        artifact_refs.append(artifact)

report = {
    "schema_version": 1,
    "bead_id": "bd-gtf.4",
    "gate_id": "replacement_levels_l1_gate",
    "generated_at": generated_at,
    "status": "pass" if script_failure_count == 0 else "fail",
    "current_level": (levels or {}).get("current_level"),
    "declared_objective_gate_status": objective_gate.get("status"),
    "objective_gate_status": "fail" if script_failure_count else objective_gate.get("status"),
    "objective_gate_status_reason": (
        "Replacement level validation failed. See script_checks."
        if script_failure_count else objective_gate.get("status_reason")
    ),
    "required_log_fields": required_log_fields,
    "report_artifact_path": rel(report_path),
    "log_artifact_path": rel(log_path),
    "script_checks": script_checks,
    "objective_gate": objective_gate,
    "l1_crt_startup_tls_proof_matrix": {
        "artifact_ref": rel(l1_crt_matrix_path),
        "bead_id": l1_crt_matrix.get("bead"),
        "current_gate_status": l1_crt_matrix.get("summary", {}).get("current_gate_status"),
        "blocker_reason": l1_crt_matrix.get("summary", {}).get("blocker_reason"),
        "required_log_fields": l1_crt_matrix.get("required_log_fields", []),
        "required_proof_row_ids": l1_crt_matrix.get("required_proof_row_ids", []),
        "summary": l1_crt_matrix.get("summary", {}),
    },
    "summary": {
        "script_check_count": len(script_checks),
        "script_failure_count": script_failure_count,
        "objective_obligation_count": len(objective_obligations),
        "objective_outcomes": dict(objective_outcomes),
        "l1_crt_proof_row_count": len(l1_crt_rows),
        "l1_crt_promotion_decisions": dict(l1_crt_outcomes),
    },
    "artifact_refs": artifact_refs,
}

source_commit = os.environ.get("SOURCE_COMMIT", current_git_head)
target_dir = os.environ.get("CARGO_TARGET_DIR", "target")

log_rows = []
for check in script_checks:
    log_rows.append(
        {
            "timestamp": generated_at,
            "trace_id": f"bd-gtf.4::replacement_levels::{check['id']}",
            "level": level_for_outcome(check["outcome"]),
            "obligation_id": check["id"],
            "outcome": check["outcome"],
            "artifact_ref": check["artifact_ref"],
            "source": "script_check",
            "bead_id": "bd-gtf.4",
            "description": check["name"],
            "details": check["details"],
        }
    )

for obligation in objective_obligations:
    outcome = obligation.get("outcome", "unknown")
    log_rows.append(
        {
            "timestamp": generated_at,
            "trace_id": f"bd-gtf.4::replacement_levels::{obligation.get('id', 'unknown')}",
            "level": level_for_outcome(outcome),
            "obligation_id": obligation.get("id"),
            "outcome": outcome,
            "artifact_ref": obligation.get("artifact_ref"),
            "source": "objective_gate",
            "bead_id": "bd-gtf.4",
            "description": obligation.get("description"),
            "expected": obligation.get("expected"),
            "actual": obligation.get("actual"),
        }
    )

for proof_row in l1_crt_rows:
    outcome = proof_row.get("promotion_decision", "unknown")
    runtime_modes = proof_row.get("runtime_modes", []) or ["unknown"]
    for runtime_mode in runtime_modes:
        log_rows.append(
            {
                "timestamp": generated_at,
                "trace_id": f"bd-bp8fl.6.3::l1_crt_startup_tls::{proof_row.get('id', 'unknown')}::{runtime_mode}",
                "level": level_for_outcome(outcome),
                "outcome": outcome,
                "artifact_ref": rel(l1_crt_matrix_path),
                "source": "l1_crt_startup_tls_proof_matrix",
                "bead_id": "bd-bp8fl.6.3",
                "proof_row_id": proof_row.get("id"),
                "runtime_mode": runtime_mode,
                "replacement_level": proof_row.get("replacement_level"),
                "expected_order": proof_row.get("expected_order", []),
                "actual_order": proof_row.get("actual_order", []),
                "expected_status": proof_row.get("expected_status"),
                "actual_status": proof_row.get("actual_status"),
                "artifact_refs": proof_row.get("artifact_refs", []),
                "source_commit": source_commit,
                "target_dir": target_dir,
                "failure_signature": proof_row.get("failure_signature"),
                "description": proof_row.get("title"),
            }
        )

report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
with log_path.open("w", encoding="utf-8") as handle:
    for row in log_rows:
        handle.write(json.dumps(row, sort_keys=True) + "\n")

print(f"REPORT_PATH={rel(report_path)}")
print(f"LOG_PATH={rel(log_path)}")
if script_failure_count:
    for check in script_checks:
        for detail in check["details"]:
            print(f"FAIL: {check['id']}: {detail}")
    raise SystemExit(1)
PY
)
then
    echo "${artifact_output}"
    echo "PASS: Structured L1 objective gate artifacts refreshed"
else
    echo "${artifact_output}"
    echo "FAIL: Structured L1 objective gate validation or artifact write failed"
    failures=$((failures + 1))
fi
echo ""

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo "=== Summary ==="
echo "Failures: ${failures}"

if [[ "${failures}" -gt 0 ]]; then
    echo ""
    echo "check_replacement_levels: FAILED"
    exit 1
fi

echo ""
echo "check_replacement_levels: PASS"
