#!/usr/bin/env bash
# CI gate: Release qualification gate integrity (bd-2icq.17).
#
# Checks:
# 1. release_gate.py exists with valid Python syntax
# 2. Gate config exists and is valid JSON
# 3. Dry-run produces valid JSON with correct schema
# 4. All three gate levels checked in dry-run
# 5. Python unit tests pass
# 6. FEATURE_PARITY claims are backed by execution or an open bug
# 7. Both ABI profiles and the L1 startup measurements qualify the release
# 8. The selected Gentoo campaign qualifies against the actual candidate
#
# Exit 0 on PASS, 1 on FAIL.

# Run all checks so one failure cannot hide independent release blockers.
# Use a subshell to keep the two replacement reports separate and avoid
# leaking their paths into any subsequent invocation.
check_repository_release() (
  local root="$1" candidate="$2" gate option detail rc runner
  local -a failures=()
  cd "$root" || return 1
  while read -r gate option detail; do
    if [[ "$gate" == check_replacement_levels.sh ]]; then
      detail="$candidate"
    fi
    echo "=== $gate ${option}${detail:+ $detail} ==="
    if [[ "$gate" == check_replacement_guard.sh ]]; then
      export FRANKENLIBC_REPLACEMENT_GUARD_REPORT="$PWD/target/conformance/replacement_guard.$option.report.json"
      export FRANKENLIBC_REPLACEMENT_GUARD_LOG="$PWD/target/conformance/replacement_guard.$option.log.jsonl"
    fi
    if [[ "$gate" == check_claim_reconciliation.sh ]]; then
      export FLC_CLAIM_RECON_FEATURE_PARITY="${FLC_RELEASE_GATE_FEATURE_PARITY:-$PWD/FEATURE_PARITY.md}"
    fi
    runner=bash
    if [[ "$gate" == *.py ]]; then runner=python3; fi
    if "$runner" "scripts/$gate" ${option:+"$option"} ${detail:+"$detail"} </dev/null; then
      echo "PASS: $gate ${option}${detail:+ $detail}"
    else
      rc=$?
      failures+=("$gate${option:+ $option}${detail:+ $detail} (exit $rc)")
    fi
  done <<'GATES'
check_closure_gate.sh
check_evidence_ledger.sh
check_provenance_dag.py
check_claim_reconciliation.sh target/conformance/release_claims.json --advancement
check_packaging.sh
check_docs_semantic_claims.sh
check_host_delegation_census.sh
check_support_matrix_maintenance.sh --strict
check_stub_todo_debt_census.sh
check_runtime_env_inventory.sh
check_semantic_contract_drift.sh
check_replacement_levels.sh --release-library
check_replacement_guard.sh interpose
check_replacement_guard.sh replacement
GATES
  if (( ${#failures[@]} )); then
    printf 'FAIL: required release check %s\n' "${failures[@]}" >&2
    return 1
  fi
)

# Allow the orchestration tests to exercise the same function in isolation.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then return 0; fi
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SCRIPT="${ROOT}/scripts/gentoo/release_gate.py"
CONFIG="${ROOT}/configs/gentoo/release-gates.json"
TEST_FILE="${ROOT}/tests/gentoo/test_release_gate.py"

echo "=== Release Qualification Gate (bd-2icq.17) ==="

fail() { echo "FAIL: $1"; exit 1; }

# 1. Script exists with valid syntax
[[ -f "${SCRIPT}" ]] || fail "release_gate.py not found"
python3 -c "import py_compile; py_compile.compile('${SCRIPT}', doraise=True)" \
  || fail "release_gate.py has syntax errors"
echo "PASS: script syntax valid"

# 2. Gate config exists and is valid
[[ -f "${CONFIG}" ]] || fail "release-gates.json not found"
python3 -c "
import json, sys
data = json.load(open('${CONFIG}'))
if data.get('schema_version') != 'v1':
    sys.exit(1)
gates = data.get('gates', {})
if 'tier1' not in gates or 'top20' not in gates or 'top100' not in gates:
    sys.exit(1)
for level, cfg in gates.items():
    t = cfg.get('thresholds', {})
    if 'build_success_rate_pct' not in t:
        sys.exit(1)
" || fail "release-gates.json schema invalid"
echo "PASS: gate config valid"

# 3. Dry-run produces valid JSON
TMPDIR=$(mktemp -d)
cleanup_tmpdir() {
  echo "INFO: leaving temp dir for inspection: ${TMPDIR}" >&2
}
trap cleanup_tmpdir EXIT

python3 "${SCRIPT}" --dry-run --format json \
  --output "${TMPDIR}/report.json" > /dev/null 2>&1 \
  || fail "dry-run JSON mode failed"

python3 -c "
import json, sys
data = json.load(open('${TMPDIR}/report.json'))
if data.get('schema_version') != 'v1':
    print('bad schema_version'); sys.exit(1)
if data.get('bead') != 'bd-2icq.17':
    print('bad bead'); sys.exit(1)
if not isinstance(data.get('gates'), list):
    print('missing gates'); sys.exit(1)
if 'release_blocked' not in data:
    print('missing release_blocked'); sys.exit(1)
if data['release_blocked'] is not True or data.get('qualification') != 'SIMULATED':
    print('dry run cannot authorize release'); sys.exit(1)
" || fail "JSON schema validation failed"
echo "PASS: JSON output schema valid"

# 4. All three gate levels checked
python3 -c "
import json, sys
data = json.load(open('${TMPDIR}/report.json'))
levels = [g['gate_level'] for g in data['gates']]
if 'tier1' not in levels: sys.exit(1)
if 'top20' not in levels: sys.exit(1)
if 'top100' not in levels: sys.exit(1)
" || fail "not all gate levels present"
echo "PASS: all three gate levels checked"

# 5. Python tests pass
[[ -f "${TEST_FILE}" ]] || fail "test_release_gate.py not found"
python3 -m pytest "${TEST_FILE}" -q --tb=short 2>&1 | tail -5
echo "PASS: test_release_gate.py tests passed"

# 6. Fail-closed FEATURE_PARITY.md execution-receipt check (bd-reality-202609-lx578q.22)
FEATURE_PARITY_PATH="${FLC_RELEASE_GATE_FEATURE_PARITY:-${ROOT}/FEATURE_PARITY.md}"
BEADS_JSONL_PATH="${FLC_RELEASE_GATE_BEADS_JSONL:-${ROOT}/.beads/issues.jsonl}"
python3 - "${FEATURE_PARITY_PATH}" "${BEADS_JSONL_PATH}" <<'PY' || fail "FEATURE_PARITY.md contains unexecuted candidate disclaimers without open blocking bug ID"
import json
import re
import sys
from pathlib import Path

fp_path = Path(sys.argv[1])
beads_path = Path(sys.argv[2])

if not fp_path.exists():
    print(f"FAIL: FEATURE_PARITY.md missing at {fp_path}", file=sys.stderr)
    sys.exit(1)

open_bug_beads = set()
if beads_path.exists():
    for raw in beads_path.read_text(encoding="utf-8").splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            row = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if row.get("status") in {"open", "in_progress"} and row.get("issue_type") == "bug":
            bid = row.get("id")
            if isinstance(bid, str):
                open_bug_beads.add(bid)

forbidden_patterns = [
    ("pending_candidate_execution", re.compile(r"\b(?:remain|remains)\s+pending\b", re.IGNORECASE)),
    ("execution_is_pending", re.compile(r"\bexecution\s+is\s+pending\b", re.IGNORECASE)),
    ("uncompiled_candidate_claim", re.compile(r"\buncompiled\b", re.IGNORECASE)),
    ("unexecuted_candidate_claim", re.compile(r"\bunexecuted\b", re.IGNORECASE)),
    ("not_compiled_or_executed", re.compile(r"\bnot\s+been\s+compiled\s+or\s+executed\b", re.IGNORECASE)),
    ("blocked_by_sigkill", re.compile(r"\bblocked\s+by\s+core\s+compiler\s+SIGKILL\b", re.IGNORECASE)),
    ("no_candidate_result_claimed", re.compile(r"\bno\s+candidate\s+ABI\s+process\s+result\s+is\s+claimed\b", re.IGNORECASE)),
    ("unresolved_crash_attribution", re.compile(r"\battribution\s+remains\s+unresolved\b", re.IGNORECASE)),
    ("awaiting_candidate_execution", re.compile(r"\b(?:await|awaits)\s+(?:compiler|execution)\b", re.IGNORECASE)),
    ("pending_ci_qualification", re.compile(r"\b(?:remains\s+unqualified|pending\s+(?:execution|CI))\b", re.IGNORECASE)),
]
blocker_tag_re = re.compile(r"\bBLOCKED\((bd-[a-z0-9.-]+)\)")

violations = []
for lineno, line in enumerate(fp_path.read_text(encoding="utf-8").splitlines(), start=1):
    matched = [name for name, pat in forbidden_patterns if pat.search(line)]
    if not matched:
        continue
    blockers = blocker_tag_re.findall(line)
    if any(b in open_bug_beads for b in blockers):
        continue
    violations.append((lineno, matched, line[:160]))

if violations:
    for lineno, names, excerpt in violations:
        print(
            f"FAIL: {fp_path.name}:{lineno} [{','.join(names)}] lacks open BLOCKED(bug-id): {excerpt}",
            file=sys.stderr,
        )
    print(f"TOTAL unexecuted FEATURE_PARITY violations: {len(violations)}", file=sys.stderr)
    sys.exit(1)

print("PASS: FEATURE_PARITY.md execution-receipt check (0 unexecuted candidate disclaimers)")
PY

failed=0
release_library="${FLC_GENTOO_RELEASE_LIBRARY:-$ROOT/target/release/libfrankenlibc_abi.so}"
# Resolve relative paths before the repository checks change directories.
[[ "$release_library" == /* ]] || release_library="$PWD/$release_library"
check_repository_release "$ROOT" "$release_library" || failed=1
python3 "$SCRIPT" --level all \
  --data-dir "${FLC_GENTOO_RELEASE_DATA:-$ROOT/artifacts/gentoo-tests}" \
  --library "$release_library" \
  --output "${FLC_GENTOO_RELEASE_REPORT:-$TMPDIR/qualification.json}" || failed=1
(( failed == 0 )) || fail "repository or Gentoo release requirements did not pass"

echo ""
echo "PASS: Release Qualification gate (bd-2icq.17 + bd-reality-202609-lx578q.22) all checks passed"
