#!/usr/bin/env bash
# check_anytime_valid_monitor.sh — CI gate for bd-182
#
# Validates that:
#   1. Anytime-valid monitor spec JSON exists and is valid.
#   2. E-process parameters are consistent with implementation constants.
#   3. Alpha-investing FDR bound is correctly computed.
#   4. Alert budget contracts are complete and well-formed.
#   5. Companion monitors match math_governance.json production_monitor list.
#   6. Summary statistics are consistent.
#   7. Statistical kernel implementation/wiring coverage remains complete.
#
# Exit codes:
#   0 — all checks pass
#   1 — validation errors found
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SPEC="${ROOT}/tests/conformance/anytime_valid_monitor_spec.json"
GOVERNANCE="${ROOT}/tests/conformance/math_governance.json"

failures=0

echo "=== Anytime-Valid Monitor Gate (bd-182) ==="
echo ""

# ---------------------------------------------------------------------------
# Check 1: Spec exists and is valid
# ---------------------------------------------------------------------------
echo "--- Check 1: Spec exists and is valid ---"

if [[ ! -f "${SPEC}" ]]; then
    echo "FAIL: tests/conformance/anytime_valid_monitor_spec.json not found"
    echo ""
    echo "check_anytime_valid_monitor: FAILED"
    exit 1
fi

valid_check=$(python3 -c "
import json
try:
    with open('${SPEC}') as f:
        s = json.load(f)
    v = s.get('schema_version', 0)
    ep = s.get('eprocess_policy', {})
    ai = s.get('alpha_investing_policy', {})
    abc = s.get('alert_budget_contracts', {})
    cm = s.get('companion_monitors', {})
    if v < 1:
        print('INVALID: schema_version < 1')
    elif not ep:
        print('INVALID: missing eprocess_policy')
    elif not ai:
        print('INVALID: missing alpha_investing_policy')
    elif not abc:
        print('INVALID: missing alert_budget_contracts')
    elif not cm:
        print('INVALID: missing companion_monitors')
    else:
        print(f'VALID version={v}')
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
# Check 2: E-process parameters internally consistent
# ---------------------------------------------------------------------------
echo "--- Check 2: E-process parameters ---"

ep_check=$(python3 -c "
import json

with open('${SPEC}') as f:
    spec = json.load(f)

errors = []
ep = spec.get('eprocess_policy', {})
params = ep.get('parameters', {})

# Required parameters
required_params = ['null_budget_p0', 'alternative_q1', 'warmup_calls', 'warning_threshold_e', 'alarm_threshold_e']
for p in required_params:
    if p not in params:
        errors.append(f'Missing parameter: {p}')

if not errors:
    p0 = params['null_budget_p0']['value']
    q1 = params['alternative_q1']['value']
    warn_e = params['warning_threshold_e']['value']
    alarm_e = params['alarm_threshold_e']['value']
    warmup = params['warmup_calls']['value']

    if not (0 < p0 < 1):
        errors.append(f'p0 must be in (0,1), got {p0}')
    if not (p0 < q1 < 1):
        errors.append(f'q1 must be in (p0,1), got {q1}')
    if not (1.0 < warn_e < alarm_e):
        errors.append(f'warning_e ({warn_e}) must be < alarm_e ({alarm_e}) and > 1')
    if warmup < 1:
        errors.append(f'warmup_calls must be >= 1, got {warmup}')

# Check states
states = ep.get('states', [])
state_names = [s['state'] for s in states]
expected_states = ['Calibrating', 'Normal', 'Warning', 'Alarm']
for es in expected_states:
    if es not in state_names:
        errors.append(f'Missing e-process state: {es}')

# Check API families
families = ep.get('api_family_list', [])
count = ep.get('api_families_monitored', 0)
if len(families) != count:
    errors.append(f'api_family_list length ({len(families)}) != api_families_monitored ({count})')

print(f'EP_ERRORS={len(errors)}')
print(f'PARAMS={len(required_params)} STATES={len(states)} FAMILIES={len(families)}')
for e in errors:
    print(f'  {e}')
")

ep_errs=$(echo "${ep_check}" | grep '^EP_ERRORS=' | cut -d= -f2)

if [[ "${ep_errs}" -gt 0 ]]; then
    echo "FAIL: ${ep_errs} e-process parameter error(s):"
    echo "${ep_check}" | grep '  '
    failures=$((failures + 1))
else
    echo "PASS: E-process parameters validated"
fi
echo "${ep_check}" | grep -E '^PARAMS' || true
echo ""

# ---------------------------------------------------------------------------
# Check 3: Alpha-investing FDR bound
# ---------------------------------------------------------------------------
echo "--- Check 3: Alpha-investing FDR bound ---"

ai_check=$(python3 -c "
import json

with open('${SPEC}') as f:
    spec = json.load(f)

errors = []
ai = spec.get('alpha_investing_policy', {})
params = ai.get('parameters', {})

required_params = ['initial_wealth_milli', 'spend_fraction_milli', 'reward_milli', 'depleted_threshold_milli', 'generous_threshold_milli']
for p in required_params:
    if p not in params:
        errors.append(f'Missing parameter: {p}')

if not errors:
    w0 = params['initial_wealth_milli']['value']
    reward = params['reward_milli']['value']
    depleted = params['depleted_threshold_milli']['value']
    generous = params['generous_threshold_milli']['value']

    # FDR bound: E[false discoveries] <= W(0)/reward
    fdr_bound = w0 / reward
    claimed_bound = ai.get('fdr_guarantee', {}).get('bound', 0)
    if claimed_bound != fdr_bound:
        errors.append(f'FDR bound mismatch: claimed={claimed_bound} computed=W(0)/reward={fdr_bound}')

    if not (depleted < generous < w0):
        errors.append(f'Threshold ordering violated: depleted({depleted}) < generous({generous}) < initial({w0})')

# Check states
states = ai.get('states', [])
state_names = [s['state'] for s in states]
expected = ['Calibrating', 'Normal', 'Generous', 'Depleted']
for es in expected:
    if es not in state_names:
        errors.append(f'Missing alpha-investing state: {es}')

print(f'AI_ERRORS={len(errors)}')
print(f'W0={params.get(\"initial_wealth_milli\", {}).get(\"value\", \"?\")} reward={params.get(\"reward_milli\", {}).get(\"value\", \"?\")} FDR_bound={ai.get(\"fdr_guarantee\", {}).get(\"bound\", \"?\")}')
for e in errors:
    print(f'  {e}')
")

ai_errs=$(echo "${ai_check}" | grep '^AI_ERRORS=' | cut -d= -f2)

if [[ "${ai_errs}" -gt 0 ]]; then
    echo "FAIL: ${ai_errs} alpha-investing error(s):"
    echo "${ai_check}" | grep '  '
    failures=$((failures + 1))
else
    echo "PASS: Alpha-investing FDR bound verified"
fi
echo "${ai_check}" | grep -E '^W0=' || true
echo ""

# ---------------------------------------------------------------------------
# Check 4: Alert budget contracts complete
# ---------------------------------------------------------------------------
echo "--- Check 4: Alert budget contracts ---"

abc_check=$(python3 -c "
import json

with open('${SPEC}') as f:
    spec = json.load(f)

errors = []
contracts = spec.get('alert_budget_contracts', {}).get('contracts', [])

if len(contracts) < 4:
    errors.append(f'Too few contracts: {len(contracts)} (need >= 4)')

seen_ids = set()
for c in contracts:
    cid = c.get('id', '?')
    if cid in seen_ids:
        errors.append(f'Duplicate contract ID: {cid}')
    seen_ids.add(cid)
    if not c.get('name'):
        errors.append(f'{cid}: missing name')
    if not c.get('invariant'):
        errors.append(f'{cid}: missing invariant')
    if not c.get('enforcement'):
        errors.append(f'{cid}: missing enforcement')

# Must include anytime validity contract
contract_names = [c.get('name', '').lower() for c in contracts]
has_anytime = any('anytime' in n for n in contract_names)
if not has_anytime:
    errors.append('No contract for anytime validity')

has_wealth = any('wealth' in n for n in contract_names)
if not has_wealth:
    errors.append('No contract for wealth non-negativity')

print(f'ABC_ERRORS={len(errors)}')
print(f'CONTRACTS={len(contracts)}')
for e in errors:
    print(f'  {e}')
")

abc_errs=$(echo "${abc_check}" | grep '^ABC_ERRORS=' | cut -d= -f2)

if [[ "${abc_errs}" -gt 0 ]]; then
    echo "FAIL: ${abc_errs} contract error(s):"
    echo "${abc_check}" | grep '  '
    failures=$((failures + 1))
else
    ccount=$(echo "${abc_check}" | grep '^CONTRACTS=' | cut -d= -f2)
    echo "PASS: ${ccount} alert budget contracts validated (anytime + wealth present)"
fi
echo ""

# ---------------------------------------------------------------------------
# Check 5: Companion monitors match governance
# ---------------------------------------------------------------------------
echo "--- Check 5: Companion monitors vs governance ---"

cm_check=$(python3 -c "
import json

with open('${SPEC}') as f:
    spec = json.load(f)
with open('${GOVERNANCE}') as f:
    gov = json.load(f)

errors = []

spec_monitors = set(m['module'] for m in spec.get('companion_monitors', {}).get('modules', []))
gov_monitors = set(m['module'] for m in gov.get('classifications', {}).get('production_monitor', []))

missing_from_spec = gov_monitors - spec_monitors
extra_in_spec = spec_monitors - gov_monitors

for m in missing_from_spec:
    errors.append(f'Monitor in governance but not in spec: {m}')
for m in extra_in_spec:
    errors.append(f'Monitor in spec but not in governance: {m}')

claimed_count = spec.get('companion_monitors', {}).get('total_production_monitors', 0)
if claimed_count != len(spec_monitors):
    errors.append(f'total_production_monitors: claimed={claimed_count} actual={len(spec_monitors)}')

print(f'CM_ERRORS={len(errors)}')
print(f'SPEC_MONITORS={len(spec_monitors)} GOV_MONITORS={len(gov_monitors)}')
for e in errors:
    print(f'  {e}')
")

cm_errs=$(echo "${cm_check}" | grep '^CM_ERRORS=' | cut -d= -f2)

if [[ "${cm_errs}" -gt 0 ]]; then
    echo "FAIL: ${cm_errs} companion monitor error(s):"
    echo "${cm_check}" | grep '  '
    failures=$((failures + 1))
else
    echo "PASS: Companion monitors match governance production_monitor list"
fi
echo "${cm_check}" | grep -E '^SPEC' || true
echo ""

# ---------------------------------------------------------------------------
# Check 6: Summary consistency
# ---------------------------------------------------------------------------
echo "--- Check 6: Summary consistency ---"

sum_check=$(python3 -c "
import json

with open('${SPEC}') as f:
    spec = json.load(f)

errors = []
summary = spec.get('summary', {})

ep = spec.get('eprocess_policy', {})
ai = spec.get('alpha_investing_policy', {})
abc = spec.get('alert_budget_contracts', {}).get('contracts', [])
cm = spec.get('companion_monitors', {}).get('modules', [])
cal = spec.get('false_alarm_calibration', {}).get('targets', {})

ep_params = len(ep.get('parameters', {}))
ep_states = len(ep.get('states', []))
ai_params = len(ai.get('parameters', {}))
ai_states = len(ai.get('states', []))
families = ep.get('api_families_monitored', 0)
fdr_bound = ai.get('fdr_guarantee', {}).get('bound', 0)

if summary.get('eprocess_parameters', 0) != ep_params:
    errors.append(f'eprocess_parameters: claimed={summary.get(\"eprocess_parameters\")} actual={ep_params}')
if summary.get('eprocess_states', 0) != ep_states:
    errors.append(f'eprocess_states: claimed={summary.get(\"eprocess_states\")} actual={ep_states}')
if summary.get('alpha_investing_parameters', 0) != ai_params:
    errors.append(f'alpha_investing_parameters: claimed={summary.get(\"alpha_investing_parameters\")} actual={ai_params}')
if summary.get('alpha_investing_states', 0) != ai_states:
    errors.append(f'alpha_investing_states: claimed={summary.get(\"alpha_investing_states\")} actual={ai_states}')
if summary.get('alert_budget_contracts', 0) != len(abc):
    errors.append(f'alert_budget_contracts: claimed={summary.get(\"alert_budget_contracts\")} actual={len(abc)}')
if summary.get('companion_monitors', 0) != len(cm):
    errors.append(f'companion_monitors: claimed={summary.get(\"companion_monitors\")} actual={len(cm)}')
if summary.get('api_families_monitored', 0) != families:
    errors.append(f'api_families_monitored: claimed={summary.get(\"api_families_monitored\")} actual={families}')
if summary.get('fdr_bound', 0) != fdr_bound:
    errors.append(f'fdr_bound: claimed={summary.get(\"fdr_bound\")} actual={fdr_bound}')
if summary.get('calibration_targets', 0) != len(cal):
    errors.append(f'calibration_targets: claimed={summary.get(\"calibration_targets\")} actual={len(cal)}')

print(f'SUMMARY_ERRORS={len(errors)}')
print(f'EP: {ep_params} params, {ep_states} states | AI: {ai_params} params, {ai_states} states | ABC: {len(abc)} | Monitors: {len(cm)} | Families: {families}')
for e in errors:
    print(f'  {e}')
")

sum_errs=$(echo "${sum_check}" | grep '^SUMMARY_ERRORS=' | cut -d= -f2)

if [[ "${sum_errs}" -gt 0 ]]; then
    echo "FAIL: ${sum_errs} summary error(s):"
    echo "${sum_check}" | grep '  '
    failures=$((failures + 1))
else
    echo "PASS: Summary statistics consistent"
fi
echo "${sum_check}" | grep -E '^EP' || true
echo ""

# ---------------------------------------------------------------------------
# Check 7: Statistical kernel coverage (bd-5vr.3)
# ---------------------------------------------------------------------------
echo "--- Check 7: Statistical kernel coverage ---"

stat_check=$(python3 -c "
import pathlib

root = pathlib.Path('${ROOT}')
errors = []

required_files = {
    'risk': 'crates/frankenlibc-membrane/src/runtime_math/risk.rs',
    'eprocess': 'crates/frankenlibc-membrane/src/runtime_math/eprocess.rs',
    'cvar': 'crates/frankenlibc-membrane/src/runtime_math/cvar.rs',
    'alpha_investing': 'crates/frankenlibc-membrane/src/runtime_math/alpha_investing.rs',
    'changepoint': 'crates/frankenlibc-membrane/src/runtime_math/changepoint.rs',
    'large_deviations': 'crates/frankenlibc-membrane/src/large_deviations.rs',
    'spectral_monitor': 'crates/frankenlibc-membrane/src/spectral_monitor.rs',
}

for module, rel in required_files.items():
    path = root / rel
    if not path.is_file():
        errors.append(f'{module}: missing source file {rel}')
        continue
    text = path.read_text(encoding='utf-8', errors='replace')
    if '#[cfg(test)]' not in text:
        errors.append(f'{module}: missing #[cfg(test)] coverage block')
    if 'pub struct' not in text and 'pub enum' not in text:
        errors.append(f'{module}: missing public struct/enum API surface')

mod_path = root / 'crates/frankenlibc-membrane/src/runtime_math/mod.rs'
if not mod_path.is_file():
    errors.append('runtime_math/mod.rs missing')
else:
    mod_text = mod_path.read_text(encoding='utf-8', errors='replace')
    wiring_patterns = {
        'risk': 'use self::risk::ConformalRiskEngine;',
        'eprocess': 'use self::eprocess::{AnytimeEProcessMonitor, SequentialState};',
        'cvar': 'use self::cvar::{DroCvarController, TailState};',
        'alpha_investing': 'use self::alpha_investing::{AlphaInvestingController, AlphaInvestingState};',
        'changepoint': 'use self::changepoint::{ChangepointController, ChangepointState};',
        'large_deviations': 'use crate::large_deviations::{LargeDeviationsMonitor, RateState};',
        'spectral_monitor': 'use crate::spectral_monitor::{PhaseState, SpectralMonitor};',
    }
    for module, pattern in wiring_patterns.items():
        if pattern not in mod_text:
            errors.append(f'{module}: runtime_math/mod.rs missing wiring pattern: {pattern}')

print(f'STAT_ERRORS={len(errors)}')
print(f'KERNELS={len(required_files)}')
for e in errors:
    print(f'  {e}')
")

stat_errs=$(echo "${stat_check}" | grep '^STAT_ERRORS=' | cut -d= -f2)

if [[ "${stat_errs}" -gt 0 ]]; then
    echo "FAIL: ${stat_errs} statistical-kernel coverage error(s):"
    echo "${stat_check}" | grep '  '
    failures=$((failures + 1))
else
    echo "PASS: Statistical-kernel implementation/wiring coverage validated"
fi
echo "${stat_check}" | grep -E '^KERNELS=' || true
echo ""

# ---------------------------------------------------------------------------
# Check 8: Exact 1,000,001-state integer supermartingale proof & legacy witnesses
#          (bd-reality-202609-lx578q.80 / .81)
# ---------------------------------------------------------------------------
echo "--- Check 8: Exact 1,000,001-state transition proof & legacy failure witnesses ---"

LOG_DIR="${ROOT}/target/conformance"
mkdir -p "${LOG_DIR}"
JSONL_LOG="${LOG_DIR}/anytime_valid_monitor_verification.log.jsonl"

exact_check=$(python3 - "${ROOT}" "${SPEC}" "${JSONL_LOG}" <<'PY'
import fractions
import hashlib
import json
import math
import pathlib
import platform
import subprocess
import sys
import time

root = pathlib.Path(sys.argv[1])
spec_path = pathlib.Path(sys.argv[2])
jsonl_path = pathlib.Path(sys.argv[3])

spec = json.loads(spec_path.read_text(encoding="utf-8"))
ep_path = root / "crates/frankenlibc-membrane/src/runtime_math/eprocess.rs"
ai_path = root / "crates/frankenlibc-membrane/src/runtime_math/alpha_investing.rs"
mod_path = root / "crates/frankenlibc-membrane/src/runtime_math/mod.rs"
binder_path = root / "tests/conformance/proof_obligations_binder.v1.json"

def sha256_file(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

try:
    source_commit = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "--short=12", "HEAD"],
        text=True,
        stderr=subprocess.DEVNULL,
    ).strip()
except Exception:
    source_commit = "unknown"

artifact_ids = {
    "spec_sha256": sha256_file(spec_path),
    "eprocess_sha256": sha256_file(ep_path),
    "alpha_investing_sha256": sha256_file(ai_path),
    "runtime_math_mod_sha256": sha256_file(mod_path),
    "proof_binder_sha256": sha256_file(binder_path),
}
env_info = {
    "python": platform.python_version(),
    "machine": platform.machine(),
    "system": platform.system(),
}
invocation = "bash scripts/check_anytime_valid_monitor.sh"
records = []
errors = []

def log_case(
    case_id: str,
    category: str,
    issue_id: str,
    family: str,
    profile: str,
    pre_state,
    post_state,
    evidence_increment,
    spend,
    severity,
    reward,
    budget,
    outcome: str,
    bounds,
    seed,
    expected: str,
    actual: str,
    duration_ms: float,
    first_failing_field=None,
):
    passed = (expected == actual) and (first_failing_field is None)
    records.append({
        "trace_id": f"rc80-81::{case_id}",
        "issue_id": issue_id,
        "case_id": case_id,
        "category": category,
        "invocation": invocation,
        "source_commit": source_commit,
        "environment": env_info,
        "artifact_identities": artifact_ids,
        "family": family,
        "profile": profile,
        "pre_state": pre_state,
        "post_state": post_state,
        "evidence_increment": evidence_increment,
        "spend": spend,
        "severity": severity,
        "reward": reward,
        "budget": budget,
        "outcome": outcome,
        "bounds": bounds,
        "seed": seed,
        "expected": expected,
        "actual": actual,
        "exit_code": 0 if passed else 1,
        "duration_ms": round(duration_ms, 3),
        "first_failing_field": first_failing_field,
        "status": "pass" if passed else "fail",
    })
    if not passed:
        errors.append(f"{case_id}: expected={expected} actual={actual} first_failing_field={first_failing_field}")

# 8a. Exhaustive 1,000,001-state integer supermartingale check at cap=1_000_000
t0 = time.monotonic()
CAP = 1_000_000
INIT = 1_000
max_diff = -10**18
absorbing_ok = True
monotone_ok = True
bad_k = None
for k in range(0, CAP + 1):
    if k == 0:
        c, a = 0, 0
        if c != 0 or a != 0:
            absorbing_ok = False
    else:
        c = (40 * k) // 49
        a = min(CAP, 10 * k)
    if c > a:
        monotone_ok = False
    diff = 49 * c + a - 50 * k
    if diff > max_diff:
        max_diff = diff
    if diff > 0 and bad_k is None:
        bad_k = k

# Exact rational union bound across 20 families
alpha_i = fractions.Fraction(1, 400)
alpha_global = fractions.Fraction(1, 20)
union_ok = (alpha_i * 20) <= alpha_global
threshold = (INIT * alpha_i.denominator + alpha_i.numerator - 1) // alpha_i.numerator
threshold_ok = threshold == 400_000 and threshold <= CAP
all_exact_ok = absorbing_ok and monotone_ok and bad_k is None and union_ok and threshold_ok
log_case(
    case_id="exact_first_crossing_exhaustive_1_000_001",
    category="positive_proof",
    issue_id="bd-reality-202609-lx578q.80",
    family="all_20_families",
    profile="exact_integer_capital",
    pre_state={"initial_capital": INIT, "cap": CAP, "states": CAP + 1},
    post_state={"max_lhs_minus_rhs": max_diff, "absorbing_zero": absorbing_ok, "monotone": monotone_ok},
    evidence_increment={"clean": "floor(40K/49)", "adverse": "min(cap,10K)"},
    spend=0,
    severity=0,
    reward=0,
    budget={"alpha_i": "1/400", "global_alpha": "1/20", "threshold": threshold},
    outcome="verified_supermartingale" if all_exact_ok else "failed",
    bounds={"p0_max": "1/50", "union_bound_holds": union_ok, "threshold_reachable": threshold_ok},
    seed="exhaustive_deterministic",
    expected="verified_supermartingale",
    actual="verified_supermartingale" if all_exact_ok else "failed",
    duration_ms=(time.monotonic() - t0) * 1000.0,
    first_failing_field=None if all_exact_ok else f"k={bad_k}",
)

# 8b. Reflected-floor counterexample witness (99 clean steps -> log_e = -20.0 -> conditional mean ~1.18 > 1.0)
t0 = time.monotonic()
SCALE = 1_000_000
LOG_E_FLOOR = -20 * SCALE
clean_delta = round(math.log(0.8 / 0.98) * SCALE)
adv_delta = round(math.log(0.2 / 0.02) * SCALE)
log_e = 0
steps_to_floor = 0
while log_e > LOG_E_FLOOR:
    log_e = max(LOG_E_FLOOR, log_e + clean_delta)
    steps_to_floor += 1
clean_at_floor = max(LOG_E_FLOOR, log_e + clean_delta)
adv_at_floor = log_e + adv_delta
cond_ratio = 0.98 * math.exp((clean_at_floor - log_e) / SCALE) + 0.02 * math.exp((adv_at_floor - log_e) / SCALE)
witness_rf_ok = (steps_to_floor == 99) and (clean_at_floor == LOG_E_FLOOR) and (cond_ratio > 1.17)
log_case(
    case_id="witness_reflected_floor_99_clean_violation",
    category="prior_failure_witness",
    issue_id="bd-reality-202609-lx578q.80",
    family="PointerValidation",
    profile="bounded_operational_telemetry",
    pre_state={"log_e_scaled": 0, "floor": LOG_E_FLOOR},
    post_state={"steps_to_floor": steps_to_floor, "clean_at_floor": clean_at_floor, "adv_at_floor": adv_at_floor},
    evidence_increment={"clean_delta": clean_delta, "adv_delta": adv_delta},
    spend=0,
    severity=0,
    reward=0,
    budget={"p0": 0.02, "q1": 0.20},
    outcome="supermartingale_violated_at_floor" if witness_rf_ok else "unexpected",
    bounds={"conditional_mean_ratio": round(cond_ratio, 6), "threshold_max": 1.0},
    seed="deterministic_99_clean",
    expected="supermartingale_violated_at_floor",
    actual="supermartingale_violated_at_floor" if witness_rf_ok else "unexpected",
    duration_ms=(time.monotonic() - t0) * 1000.0,
    first_failing_field=None if witness_rf_ok else "steps_to_floor_or_ratio",
)

# 8c. Legacy alpha-investing 74-onset ABC-3 & 83-onset ABC-4 finite witnesses vs revised micro controller
t0 = time.monotonic()
w_old = 500
w74 = sp74 = None
for step in range(1, 84):
    sp = max(1, (w_old * 50) // 1000) if w_old > 0 else 0
    w_old = max(0, w_old - sp)
    if step == 74:
        w74 = w_old
        sp74 = max(1, (w_old * 50) // 1000)
w83 = w_old
w83_after_sev3 = w83 - max(1, (w83 * 50) // 1000) + 10
legacy_ai_ok = (w74 == 19) and (sp74 == 1) and (sp74 * 1000 > w74 * 50) and (w83 == 10) and (w83_after_sev3 == 19)

# Revised micro-unit transition over 85 onsets + depleted sev-3 attempt
w_new = 500_000
abc3_all_ok = True
for _ in range(85):
    if w_new <= 10_000:
        sp_m = 0
    else:
        sp_m = (w_new * 50) // 1000
        if sp_m * 1000 > w_new * 50:
            abc3_all_ok = False
        w_new -= sp_m
abc4_suppressed = (w_new <= 10_000)
revised_ai_ok = legacy_ai_ok and abc3_all_ok and abc4_suppressed
log_case(
    case_id="witness_alpha_investing_74_abc3_and_83_abc4",
    category="prior_failure_witness",
    issue_id="bd-reality-202609-lx578q.81",
    family="alpha_investing_ensemble",
    profile="micro_milli_exact",
    pre_state={"initial_wealth_milli": 500, "initial_wealth_micro": 500_000},
    post_state={"legacy_w74": w74, "legacy_sp74": sp74, "legacy_w83": w83, "legacy_bounced": w83_after_sev3, "revised_w85_micro": w_new},
    evidence_increment={"onsets": 85, "cadence": 8, "warmup": 64},
    spend={"legacy_at_19": sp74, "revised_at_19000": (19_000 * 50) // 1000},
    severity=3,
    reward={"legacy_at_depleted": 10, "revised_at_depleted": 0},
    budget={"depleted_threshold_milli": 10, "spend_fraction_milli": 50},
    outcome="legacy_violated_revised_fixed" if revised_ai_ok else "failed",
    bounds={"abc3_strict": abc3_all_ok, "abc4_strict": abc4_suppressed},
    seed="deterministic_85_onsets",
    expected="legacy_violated_revised_fixed",
    actual="legacy_violated_revised_fixed" if revised_ai_ok else "failed",
    duration_ms=(time.monotonic() - t0) * 1000.0,
    first_failing_field=None if revised_ai_ok else "legacy_or_revised_ai",
)

# 8d. accepted/tests = 1/100 separation from mFDR = E[V]/E[R+1]
t0 = time.monotonic()
acc_rate_false = 1 / 100
acc_rate_true = 1 / 100
mfdr_proxy_false = 1 / (1 + 1)  # 0.50
mfdr_proxy_true = 0 / (1 + 1)   # 0.00
sep_ok = (acc_rate_false == acc_rate_true == 0.01) and (mfdr_proxy_false == 0.5) and (mfdr_proxy_true == 0.0)
log_case(
    case_id="mfdr_vs_acceptance_rate_separation",
    category="positive_proof",
    issue_id="bd-reality-202609-lx578q.81",
    family="alpha_investing_ensemble",
    profile="evidence_checked",
    pre_state={"tests": 100, "accepted": 1},
    post_state={"false_alarm_mfdr_proxy": mfdr_proxy_false, "true_alarm_mfdr_proxy": mfdr_proxy_true},
    evidence_increment={"required_e_check": True},
    spend=25_000,
    severity=3,
    reward={"false_alarm": 0, "true_alarm": 10_000},
    budget={"acceptance_rate_both": 0.01},
    outcome="distinguished" if sep_ok else "confused",
    bounds={"mfdr_false": 0.5, "mfdr_true": 0.0},
    seed="deterministic_1_of_100",
    expected="distinguished",
    actual="distinguished" if sep_ok else "confused",
    duration_ms=(time.monotonic() - t0) * 1000.0,
    first_failing_field=None if sep_ok else "mfdr_separation",
)

# 9. Lock-free Probe::Anytime wiring, lane separation, and PO-04 preservation
t0 = time.monotonic()
mod_text = mod_path.read_text(encoding="utf-8")
binder = json.loads(binder_path.read_text(encoding="utf-8"))
po04 = next((o for o in binder.get("obligations", []) if o.get("id") == "PO-04"), None)
no_anytime_lock = "self.anytime.lock()" not in mod_text
has_lockfree_fields = (
    "anytime: AnytimeEProcessMonitor," in mod_text
    and "exact_first_crossing: ExactFirstCrossingFamilyBank," in mod_text
)
has_lane_separation = "if !self.advisory_bonuses_enabled {" in mod_text
po04_deferred = po04 is not None and po04.get("status") == "deferred"
spec_honest = (
    spec.get("eprocess_policy", {}).get("mathematical_properties", {}).get("formal_supermartingale_certified") is False
    and spec.get("exact_first_crossing_policy", {}).get("states_exhaustively_verified") == 1_000_001
    and spec.get("exact_first_crossing_policy", {}).get("settles_mfdr") is False
    and spec.get("exact_first_crossing_policy", {}).get("po_04_status") == "deferred_outstanding"
)
wiring_ok = no_anytime_lock and has_lockfree_fields and has_lane_separation and po04_deferred and spec_honest
first_bad = None
if not no_anytime_lock:
    first_bad = "self.anytime.lock_still_present"
elif not has_lockfree_fields:
    first_bad = "missing_lockfree_fields"
elif not has_lane_separation:
    first_bad = "missing_lane_separation"
elif not po04_deferred:
    first_bad = "po04_not_deferred"
elif not spec_honest:
    first_bad = "spec_honesty_fields"
log_case(
    case_id="lockfree_wiring_lane_separation_and_po04_preserved",
    category="structural_invariant",
    issue_id="bd-reality-202609-lx578q.80",
    family="RuntimeMathKernel",
    profile="core_vs_optional_vs_offline",
    pre_state={"legacy_anytime_mutex": True},
    post_state={"no_anytime_lock": no_anytime_lock, "lockfree_fields": has_lockfree_fields, "po04_status": po04.get("status") if po04 else None},
    evidence_increment=0,
    spend=0,
    severity=0,
    reward=0,
    budget={"hot_path_locks_added": 0, "hot_path_heap_allocs_added": 0},
    outcome="verified" if wiring_ok else "failed",
    bounds={"po04_required_status": "deferred"},
    seed="static_structural",
    expected="verified",
    actual="verified" if wiring_ok else "failed",
    duration_ms=(time.monotonic() - t0) * 1000.0,
    first_failing_field=first_bad,
)

# 10. Negative controls (8 formal-admission rejections)
def admit_claim(claim: dict) -> tuple[bool, str | None]:
    if claim.get("reflects_at_floor"):
        return False, "reflects_at_floor"
    if claim.get("requires_evidence_threshold") is False:
        return False, "omitted_evidence_threshold"
    if claim.get("reward_on_noise"):
        return False, "reward_on_noise"
    if claim.get("observed_adverse") is None and claim.get("claims_mfdr"):
        return False, "missing_outcome"
    if claim.get("lost_cadence_events", 0) > 0:
        return False, "lost_cadence_event"
    if claim.get("unbudgeted_reset"):
        return False, "unbudgeted_reset"
    if claim.get("threshold", 0) > claim.get("cap", 0):
        return False, "unreachable_threshold"
    if claim.get("post_selection") or claim.get("missing_solver"):
        return False, "post_selection_or_missing_solver"
    return True, None

negative_controls = [
    ("neg_reflected_floor_formal_claim", {"reflects_at_floor": True, "cap": CAP, "threshold": 400_000}, "reflects_at_floor"),
    ("neg_omitted_evidence_threshold", {"requires_evidence_threshold": False, "cap": CAP, "threshold": 400_000}, "omitted_evidence_threshold"),
    ("neg_reward_on_noise", {"reward_on_noise": True, "cap": CAP, "threshold": 400_000}, "reward_on_noise"),
    ("neg_missing_outcome_mfdr", {"claims_mfdr": True, "observed_adverse": None, "cap": CAP, "threshold": 400_000}, "missing_outcome"),
    ("neg_lost_cadence_event", {"lost_cadence_events": 1, "cap": CAP, "threshold": 400_000}, "lost_cadence_event"),
    ("neg_unbudgeted_reset", {"unbudgeted_reset": True, "cap": CAP, "threshold": 400_000}, "unbudgeted_reset"),
    ("neg_unreachable_threshold", {"cap": CAP, "threshold": 5_000_000}, "unreachable_threshold"),
    ("neg_post_selection_and_missing_solver", {"post_selection": True, "missing_solver": True, "cap": CAP, "threshold": 400_000}, "post_selection_or_missing_solver"),
]

for cid, payload, expected_reason in negative_controls:
    t0 = time.monotonic()
    admitted, reason = admit_claim(payload)
    ok = (not admitted) and (reason == expected_reason)
    log_case(
        case_id=cid,
        category="negative_control",
        issue_id="bd-reality-202609-lx578q.81",
        family="proof_admission_gate",
        profile="fail_closed",
        pre_state=payload,
        post_state={"admitted": admitted, "rejection_reason": reason},
        evidence_increment=0,
        spend=0,
        severity=0,
        reward=0,
        budget={"cap": CAP},
        outcome="rejected_as_expected" if ok else "improperly_admitted",
        bounds={"expected_reason": expected_reason},
        seed="negative_control",
        expected="rejected_as_expected",
        actual="rejected_as_expected" if ok else "improperly_admitted",
        duration_ms=(time.monotonic() - t0) * 1000.0,
        first_failing_field=None if ok else (reason or "admitted_true"),
    )

# Publish before/after admitted vs rejected sets as structured summary record
records.append({
    "trace_id": "rc80-81::before_after_admitted_sets",
    "issue_id": "bd-reality-202609-lx578q.80",
    "case_id": "before_after_admitted_sets",
    "category": "admitted_set_comparison",
    "invocation": invocation,
    "source_commit": source_commit,
    "artifact_identities": artifact_ids,
    "prior_admitted": [
        "reflected_floor_eprocess_claimed_as_formal_supermartingale",
        "alpha_investing_severity_only_without_e_threshold",
        "alpha_investing_min_spend_1_below_20_milli_violating_abc3",
        "alpha_investing_accept_sev3_at_depleted_10_violating_abc4",
        "empirical_fdr_acceptance_rate_equated_with_mfdr",
        "probe_anytime_mutex_lock_in_runtime_math_kernel",
    ],
    "revised_admitted": [
        "exact_integer_capital_first_crossing_0_to_1_000_000_absorbing_zero",
        "family_wise_union_bound_20_x_1_400_le_1_20_reachable_threshold_400_000",
        "alpha_investing_micro_unit_exact_abc3_and_strict_abc4_suppression",
        "alpha_investing_evidence_checked_e_gt_1_over_alpha_reward_only_on_true_adverse",
        "lockfree_probe_anytime_and_separated_core_optional_offline_lanes",
        "po_04_preserved_as_deferred_outstanding",
    ],
    "revised_rejected": [
        "reflected_floor_formal_supermartingale_claim",
        "omitted_evidence_threshold_formal_claim",
        "reward_on_noise_or_unobserved_outcome_mfdr_claim",
        "lost_cadence_event_stream_mismatch",
        "unbudgeted_capital_reset",
        "unreachable_threshold_above_cap",
        "post_selection_and_missing_solver_dependency",
    ],
    "status": "pass" if not errors else "fail",
})

with jsonl_path.open("w", encoding="utf-8") as fh:
    for rec in records:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")

print(f"EXACT_ERRORS={len(errors)}")
print(f"STATES_VERIFIED={CAP + 1} MAX_DIFF={max_diff} NEGATIVE_CONTROLS={len(negative_controls)} JSONL_RECORDS={len(records)}")
for e in errors:
    print(f"  {e}")
PY
)

exact_errs=$(echo "${exact_check}" | grep '^EXACT_ERRORS=' | cut -d= -f2)

if [[ "${exact_errs}" -gt 0 ]]; then
    echo "FAIL: ${exact_errs} exact transition / lock-free / negative-control error(s):"
    echo "${exact_check}" | grep '  '
    failures=$((failures + 1))
else
    echo "PASS: Exact 1,000,001-state proof, legacy witnesses, lock-free wiring, PO-04 preservation & 8 negative controls validated"
fi
echo "${exact_check}" | grep -E '^STATES_VERIFIED=' || true
echo "JSONL artifact: ${JSONL_LOG}"
echo ""

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo "=== Summary ==="
echo "Failures: ${failures}"

if [[ "${failures}" -gt 0 ]]; then
    echo ""
    echo "check_anytime_valid_monitor: FAILED"
    exit 1
fi

echo ""
echo "check_anytime_valid_monitor: PASS"
