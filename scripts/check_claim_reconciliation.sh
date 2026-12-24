#!/usr/bin/env bash
# check_claim_reconciliation.sh — CI gate for bd-w2c3.10.1
# Cross-checks FEATURE_PARITY/support/reality/replacement/docs for contradictions.
# Usage: check_claim_reconciliation.sh [REPORT] [--scope bounded|full [--markdown PATH]] [--advancement]
# Exit 0 = clean, 1 = claim blocked, 2 = missing snapshot inputs or runner error.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
CANONICAL_REPORT="${FLC_CLAIM_RECON_CANONICAL_REPORT:-$REPO_ROOT/tests/conformance/claim_reconciliation_report.v1.json}"
REPORT_OUT="$CANONICAL_REPORT"
if (( $# )) && [[ "$1" != --* ]]; then
    REPORT_OUT="$1"
    shift
elif (( $# )); then
    REPORT_OUT="$REPO_ROOT/target/conformance/claim_reconciliation.report.json"
fi

echo "=== Claim Reconciliation Gate (bd-w2c3.10.1) ==="
echo "Repo root: $REPO_ROOT"
echo "Report output: $REPORT_OUT"
echo ""

cd "$REPO_ROOT" || exit 2
report_dir="$(dirname -- "$REPORT_OUT")"
if [[ -z "$REPORT_OUT" || -d "$REPORT_OUT" ]] || ! mkdir -p -- "$report_dir" ||
   ! TMP_REPORT="$(mktemp "$report_dir/.claim_reconciliation.XXXXXXXX.json")"; then
    echo "ERROR: Cannot prepare claim report $REPORT_OUT" >&2
    exit 2
fi

rc=0
export FLC_CLAIM_RECON_OUTPUT="$REPORT_OUT"
python3 scripts/claim_reconciliation.py "$@" > "$TMP_REPORT" || rc=$?
if ! python3 -c 'import json, sys
with open(sys.argv[1]) as stream:
    report = json.load(stream)
sys.exit(report.get("status") not in {"pass", "fail", "error"})' "$TMP_REPORT" ||
   ! mv "$TMP_REPORT" "$REPORT_OUT"; then
    echo "ERROR: Cannot publish claim report $REPORT_OUT" >&2
    exit 2
fi

if [ "$rc" -eq 0 ]; then
    echo "PASS: No contradictions detected across canonical artifacts."
    echo ""
    python3 -c "
import json, sys
with open(sys.argv[1]) as f:
    r = json.load(f)
if r.get('excluded'):
    print('Outside bounded scope: ' + ', '.join(r['excluded']))
gt = r.get('ground_truth', {})
print(f'Ground truth (support_matrix.json):')
print(f'  Total: {gt.get(\"total\", \"?\")}')
print(f'  Implemented: {gt.get(\"Implemented\", \"?\")}')
print(f'  RawSyscall: {gt.get(\"RawSyscall\", \"?\")}')
print(f'  WrapsHostLibc: {gt.get(\"WrapsHostLibc\", \"?\")}')
print(f'  GlibcCallThrough: {gt.get(\"GlibcCallThrough\", \"?\")}')
print(f'  Stub: {gt.get(\"Stub\", \"?\")}')
s = r.get('summary', {})
print(f'Findings: {s.get(\"total_findings\", 0)} (errors={s.get(\"errors\", 0)}, warnings={s.get(\"warnings\", 0)})')
phase = r.get('subsystem_advancement')
if phase:
    rows = phase['records']
    eligible = sum(row['status'] == 'eligible' for row in rows)
    print(f'Phase 4 eligibility: {eligible}/{len(rows)} family and profile combinations')
    print(f'Quarantined receipts: {phase[\"quarantined\"]}')
    for reason in sorted({issue for row in rows for issue in row['inventory_errors']}):
        print(f'  Blocker: {reason}')
" "$REPORT_OUT"
elif [ "$rc" -eq 1 ]; then
    python3 -c "
import json, sys
with open(sys.argv[1]) as f:
    r = json.load(f)
print('FAIL: Full replacement claim blocked.' if r.get('scope') == 'full' else 'FAIL: Contradictions detected.')
s = r.get('summary', {})
print(f'Summary: {s.get(\"errors\", 0)} errors, {s.get(\"warnings\", 0)} warnings')
owners = r.get('owner_summary', [])
if owners:
    print('Remediation owners:')
    for row in owners:
        print(
            f'  - {row.get(\"owner_bead\", \"unknown\")}: '
            f'{row.get(\"finding_count\", 0)} finding(s)'
        )
print()
for f in r.get('findings', []):
    sev = f['severity'].upper()
    owner = f.get('owner_bead', 'unknown')
    print(f'[{sev}] {f[\"source\"]} ({owner}): {f[\"message\"]}')
    if f.get('category') == 'full_claim':
        print('  Replay: ' + f['remediation'])
" "$REPORT_OUT"
    echo ""
    echo "Full report: $REPORT_OUT"
elif [ "$rc" -eq 2 ]; then
    echo "ERROR: Missing critical artifacts."
    python3 -c "
import json, sys
with open(sys.argv[1]) as f:
    r = json.load(f)
for f in r.get('findings', []):
    print(f'  MISSING: {f[\"source\"]}')
" "$REPORT_OUT"
fi

exit "$rc"
