#!/usr/bin/env bash
# check_replacement_guard.sh — CI gate for bd-130
#
# Check the direct-call allowlist and independently trace reachable host
# dependencies through helpers under each applicable release configuration.
# The direct-call fixture counts have a narrower scope than the profile graph.
#
# Modes:
#   interpose  — allowlisted modules may call through (default)
#   replacement — zero call-through permitted anywhere
#
# Usage:
#   bash scripts/check_replacement_guard.sh [interpose|replacement]
#
# Exit codes:
#   0 — guard passes
#   1 — forbidden call-through detected
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ABI_SRC="${FRANKENLIBC_REPLACEMENT_GUARD_ABI_SRC:-${ROOT}/crates/frankenlibc-abi/src}"
PROFILE_DEF="${ROOT}/tests/conformance/replacement_profile.json"
SUPPORT_MATRIX="${ROOT}/support_matrix.json"
MODE="${1:-interpose}"
OUT_DIR="${ROOT}/target/conformance"
LOG_PATH="${FRANKENLIBC_REPLACEMENT_GUARD_LOG:-${OUT_DIR}/replacement_guard.log.jsonl}"
REPORT_PATH="${FRANKENLIBC_REPLACEMENT_GUARD_REPORT:-${OUT_DIR}/replacement_guard.report.json}"
FIXTURE_PACK="${ROOT}/tests/conformance/replacement_zero_unapproved_fixtures.v1.json"

failures=0

case "$MODE" in
    interpose|replacement) ;;
    *) echo "Invalid replacement guard mode: $MODE" >&2; exit 2 ;;
esac

echo "=== Replacement Profile Guard (bd-130) ==="
echo "mode=${MODE}"
echo ""
mkdir -p "${OUT_DIR}" "$(dirname "${LOG_PATH}")" "$(dirname "${REPORT_PATH}")"

# ---------------------------------------------------------------------------
# Check 1: Profile definition exists
# ---------------------------------------------------------------------------
echo "--- Check 1: Profile definition ---"

if [[ ! -f "${PROFILE_DEF}" ]]; then
    echo "FAIL: tests/conformance/replacement_profile.json not found"
    failures=$((failures + 1))
else
    echo "PASS: Profile definition exists"
fi

if [[ ! -f "${SUPPORT_MATRIX}" ]]; then
    echo "FAIL: support_matrix.json not found"
    failures=$((failures + 1))
else
    echo "PASS: support_matrix.json exists"
fi

if [[ ! -f "${FIXTURE_PACK}" ]]; then
    echo "FAIL: tests/conformance/replacement_zero_unapproved_fixtures.v1.json not found"
    failures=$((failures + 1))
else
    echo "PASS: replacement zero-unapproved fixture pack exists"
fi
echo ""

# ---------------------------------------------------------------------------
# Check 2: Scan ABI source for call-through patterns
# ---------------------------------------------------------------------------
echo "--- Check 2: Call-through scan (mode=${MODE}) ---"

scan_result=$(python3 -B -c "
import json, re, os, sys
from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime, timezone

abi_src = sys.argv[1]
profile_path = '${PROFILE_DEF}'
support_path = '${SUPPORT_MATRIX}'
mode = '${MODE}'
root = '${ROOT}'
log_path = '${LOG_PATH}'
report_path = '${REPORT_PATH}'

with open(profile_path) as f:
    profile = json.load(f)
with open(support_path) as f:
    support_matrix = json.load(f)

allowlist = set(profile['interpose_allowlist']['modules'])
mutex_symbols = set(profile.get('replacement_forbidden', {}).get('mutex_symbols', []))
source_scan_exceptions = profile.get('detection_rules', {}).get('source_scan_exceptions', [])
support_rows = support_matrix.get('symbols', [])
support_by_symbol = {}
for row in support_rows:
    symbol = str(row.get('symbol', ''))
    module = str(row.get('module', ''))
    if symbol:
        support_by_symbol[(module, symbol)] = row

call_through_re = re.compile(r'libc::([a-z_][a-z0-9_]*)\s*\(')
host_pthread_re = re.compile(r'host_pthread_([a-z_][a-z0-9_]*)\s*\(')
host_resolve_raw_re = re.compile(
    r'(?:host_resolve::)?resolve_host_symbol_(?:raw|cached)\s*\(([^)]*)\)'
)
function_re = re.compile(r'\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(')

exception_lookup = defaultdict(lambda: defaultdict(set))
for row in source_scan_exceptions:
    module = str(row.get('module', ''))
    function = str(row.get('function', ''))
    symbols = {
        str(symbol)
        for symbol in row.get('symbols', [])
        if isinstance(symbol, str) and symbol
    }
    if module and function and symbols:
        exception_lookup[module][function].update(symbols)

def count_braces(line):
    return line.count('{') - line.count('}')

def is_source_scan_exception(module, current_fn, symbol):
    if not current_fn:
        return False
    return symbol in exception_lookup.get(module, {}).get(current_fn, set())

violations = []
mutex_violations = []
module_counts = {}
symbol_counts = Counter()
events = []
timestamp = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')

for fname in sorted(os.listdir(abi_src)):
    if not fname.endswith('_abi.rs'):
        continue
    module = fname.replace('.rs', '')
    filepath = os.path.join(abi_src, fname)

    with open(filepath) as f:
        lines = f.readlines()

    module_calls = []
    brace_depth = 0
    pending_fn = None
    current_fn = None
    current_fn_base_depth = 0
    in_cfg_attr = False
    cfg_attr_buf = []
    pending_non_standalone_cfg = False
    non_standalone_depths = []
    for lineno, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped.startswith('//'):
            if not in_cfg_attr and stripped.startswith('#[cfg('):
                in_cfg_attr = True
                cfg_attr_buf = [stripped]
            elif in_cfg_attr:
                cfg_attr_buf.append(stripped)
            if in_cfg_attr and stripped.endswith(']'):
                full_cfg = ' '.join(cfg_attr_buf)
                if (
                    'not(feature = ' + chr(34) + 'standalone' + chr(34) + ')' in full_cfg
                    or 'feature = ' + chr(34) + 'conformance-testing' + chr(34) in full_cfg
                    or full_cfg == '#[cfg(test)]'
                ):
                    pending_non_standalone_cfg = True
                in_cfg_attr = False
                cfg_attr_buf = []
            fn_match = function_re.search(line)
            if fn_match:
                pending_fn = fn_match.group(1)
        new_brace_depth = brace_depth if stripped.startswith('//') else brace_depth + count_braces(line)
        if not stripped.startswith('//') and pending_non_standalone_cfg:
            if '{' in line:
                non_standalone_depths.append(brace_depth)
                pending_non_standalone_cfg = False
            elif stripped.endswith(';') and not stripped.startswith('#['):
                pending_non_standalone_cfg = False
        in_non_standalone_cfg = bool(non_standalone_depths) or pending_non_standalone_cfg
        if current_fn is None and pending_fn is not None and new_brace_depth > brace_depth:
            current_fn = pending_fn
            current_fn_base_depth = brace_depth
            pending_fn = None
        if stripped.startswith('//'):
            brace_depth = new_brace_depth
            continue
        for m in call_through_re.finditer(line):
            func_name = m.group(1)
            if func_name == 'syscall':
                continue
            if is_source_scan_exception(module, current_fn, func_name):
                continue
            module_calls.append({
                'line': lineno,
                'function': func_name,
                'source': 'libc',
                'context': stripped[:120],
            })
        if 'fn host_pthread_' in stripped:
            if current_fn is not None and new_brace_depth <= current_fn_base_depth:
                current_fn = None
            brace_depth = new_brace_depth
            while non_standalone_depths and brace_depth <= non_standalone_depths[-1]:
                non_standalone_depths.pop()
            continue
        for m in host_pthread_re.finditer(line):
            wrapped = m.group(1)
            if wrapped.endswith('_sym'):
                continue
            module_calls.append({
                'line': lineno,
                'function': f'pthread_{wrapped}',
                'source': 'host_pthread',
                'context': stripped[:120],
            })
        # An unconditional lookup can run in either mode. The profile graph
        # below also sees the conditional lookups and calls through helpers.
        if not in_non_standalone_cfg and 'fn resolve_host_symbol_' not in stripped:
            for m in host_resolve_raw_re.finditer(line):
                arg_text = m.group(1)
                sym_match = re.search(r'\"([A-Za-z0-9_]+)\"', arg_text)
                sym_name = sym_match.group(1) if sym_match else 'resolve_host_symbol_raw'
                module_calls.append({
                    'line': lineno,
                    'function': sym_name,
                    'source': 'host_resolve_raw',
                    'context': stripped[:120],
                })
        if current_fn is not None and new_brace_depth <= current_fn_base_depth:
            current_fn = None
        brace_depth = new_brace_depth
        while non_standalone_depths and brace_depth <= non_standalone_depths[-1]:
            non_standalone_depths.pop()

    if module_calls:
        module_counts[module] = len(module_calls)
        is_forbidden = False
        if mode == 'replacement':
            is_forbidden = True
        elif mode == 'interpose' and module not in allowlist:
            is_forbidden = True
        if is_forbidden:
            for call in module_calls:
                violations.append({
                    'module': module,
                    'line': call['line'],
                    'function': call['function'],
                    'source': call['source'],
                    'context': call['context']
                })
        for call in module_calls:
            if call['function'] in mutex_symbols:
                mutex_violations.append({
                    'module': module,
                    'line': call['line'],
                    'function': call['function'],
                    'source': call['source'],
                    'context': call['context'],
                })
        for call in module_calls:
            symbol_counts[(module, call['function'], call['source'])] += 1
            allowed = (mode == 'interpose' and module in allowlist)
            policy_rule = (
                'interpose_allowlist'
                if allowed
                else 'replacement_zero_callthrough'
                if mode == 'replacement'
                else 'interpose_non_allowlisted_module'
            )
            status = 'allowed' if allowed else 'forbidden'
            verdict = 'allow' if allowed else 'fail'
            symbol_meta = support_by_symbol.get((module, call['function']), {})
            category = 'threading' if module == 'pthread_abi' else 'non_threading'
            events.append({
                'timestamp': timestamp,
                'trace_id': f'replacement-guard:{mode}:{module}:{call[\"line\"]}:{call[\"function\"]}',
                'bead_id': 'bd-h5x.3',
                'scenario_id': f'{module}:{call[\"function\"]}:{call[\"line\"]}',
                'mode': mode,
                'gate_name': 'replacement_guard',
                'decision_path': 'source_scan>profile_policy>verdict',
                'module': module,
                'line': call['line'],
                'symbol': call['function'],
                'source_pattern': call['source'],
                'status': status,
                'verdict': verdict,
                'callthrough_detected': True,
                'policy_rule': policy_rule,
                'reason': (
                    'module is allowlisted in interpose mode'
                    if allowed
                    else 'replacement forbids all host call-through'
                    if mode == 'replacement'
                    else 'module not in interpose allowlist'
                ),
                'artifact_ref': os.path.relpath(filepath, root),
                'artifact_refs': [
                    os.path.relpath(filepath, root),
                    os.path.relpath(report_path, root),
                ],
                'classification': category,
                'support_matrix_status': symbol_meta.get('status'),
                'perf_class': symbol_meta.get('perf_class', 'coldpath'),
                'context': call['context'],
            })

total_ct = sum(module_counts.values())
module_symbol_counts = defaultdict(Counter)
for (module, symbol, _source), count in symbol_counts.items():
    module_symbol_counts[module][symbol] += count

module_rankings = []
for rank, (module, count) in enumerate(
    sorted(module_counts.items(), key=lambda item: (-item[1], item[0])),
    start=1,
):
    top_symbols = [
        {
            'symbol': symbol,
            'callthrough_count': symbol_count,
        }
        for symbol, symbol_count in sorted(
            module_symbol_counts[module].items(),
            key=lambda item: (-item[1], item[0]),
        )
    ]
    module_rankings.append(
        {
            'rank': rank,
            'module': module,
            'classification': 'threading' if module == 'pthread_abi' else 'non_threading',
            'callthrough_count': count,
            'top_symbols': top_symbols[:10],
        }
    )

symbol_rankings = []
for rank, ((module, symbol, source), count) in enumerate(
    sorted(symbol_counts.items(), key=lambda item: (-item[1], item[0][0], item[0][1], item[0][2])),
    start=1,
):
    symbol_rankings.append(
        {
            'rank': rank,
            'module': module,
            'symbol': symbol,
            'source_pattern': source,
            'classification': 'threading' if module == 'pthread_abi' else 'non_threading',
            'callthrough_count': count,
        }
    )

non_threading_modules = [row for row in module_rankings if row['classification'] == 'non_threading']
non_threading_symbols = [row for row in symbol_rankings if row['classification'] == 'non_threading']
policy_rule_counts = Counter(event['policy_rule'] for event in events)
verdict_counts = Counter(event['verdict'] for event in events)

with open(log_path, 'w', encoding='utf-8') as f:
    for event in sorted(events, key=lambda e: (e['module'], e['line'], e['symbol'])):
        f.write(json.dumps(event, separators=(',', ':')))
        f.write('\n')

# Keep the direct scan above, including the independent source-fixture checks.
# Recompute the graph instead of trusting a count in a checked-in file. A
# source fixture lacks a crate root and cannot certify a release profile.
root_path = Path(root)
src = Path(abi_src).resolve()
profile_results = {}
profile_errors = []
if src != root_path / 'crates/frankenlibc-abi/src':
    print('PROFILE Source fixture only. No release profiles checked.')
    if not any(src.glob('*_abi.rs')):
        profile_errors.append('source fixture has no ABI modules')
else:
    sys.path.insert(0, str(root_path / 'scripts'))
    import generate_host_delegation_census as census

    reference = json.loads(
        (root_path / 'tests/conformance/host_delegation_census.v1.json').read_text()
    )['profile_census']
    targets = [census.PROFILE_INTERPOSE] if mode == 'interpose' else [
        census.PROFILE_STANDALONE_REPLACE, census.PROFILE_STANDALONE_REPLACE_AARCH64,
    ]
    configs = {cfg.name: cfg for cfg in census.CFG_PROFILES}
    sources = sorted(src.rglob('*.rs'))
    for name in targets:
        graph = census.build_profile_census(root_path, src, sources, configs[name])
        sites = graph['terminal_host_callsites']
        summary = graph['summary']
        if graph != reference.get(name):
            profile_errors.append(f'{name}: host dependency census differs from live source')
        for blocker in graph['admission_blockers']:
            if mode == 'interpose' and blocker['code'] == 'reachable_host_dependencies':
                continue
            profile_errors.append(f'{name}: {blocker}')
        # A lookup is evidence of a host dependency even when the invoked
        # symbol differs from the exported symbol. Do not treat these as
        # direct libc:: calls or silently add their modules to the allowlist.
        outside = [
            site['evidence'] for site in sites
            if Path(site['path']).stem.endswith('_abi')
            and Path(site['path']).stem not in allowlist
        ]
        raw = sum(s['delegation_kind'].startswith('resolve_host_symbol_raw_') for s in sites)
        profile_results[name] = {
            'summary': summary,
            'raw_resolver_sites': raw,
            'terminal_host_callsites': sites,
            'abi_sites_outside_direct_allowlist': outside,
        }
        exports = summary['exported_symbol_with_host_dependency_count']
        print(f'PROFILE {name}: host-dependent exports={exports}, terminal host sites={len(sites)}, raw resolver sites={raw}')
        for evidence in outside:
            print(f'PROFILE Review host dependency outside direct-call allowlist: {evidence}')
for reason in profile_errors:
    print(f'PROFILE FAIL: {reason}')
print(f'PROFILE_ERRORS={len(profile_errors)}')

report = {
    'schema_version': 'v1',
    'bead': 'bd-h5x.3',
    'ok': not (violations or mutex_violations or profile_errors),
    'mode': mode,
    'scope': 'release_profiles' if profile_results else 'source_fixture',
    'profile_dependencies': profile_results,
    'profile_errors': profile_errors,
    'total_call_throughs': total_ct,
    'modules_with_call_throughs': len(module_counts),
    'violations': len(violations),
    'module_counts': dict(sorted(module_counts.items())),
    'log_jsonl': os.path.relpath(log_path, root),
    'policy_summary': {
        'policy_rule_counts': dict(sorted(policy_rule_counts.items())),
        'verdict_counts': dict(sorted(verdict_counts.items())),
        'non_threading_callthroughs': int(
            sum(row['callthrough_count'] for row in non_threading_modules)
        ),
        'threading_callthroughs': int(
            sum(row['callthrough_count'] for row in module_rankings if row['classification'] == 'threading')
        ),
    },
    'module_rankings': module_rankings,
    'symbol_rankings': symbol_rankings,
    'non_threading_backlog': {
        'module_count': len(non_threading_modules),
        'callthrough_count': int(sum(row['callthrough_count'] for row in non_threading_modules)),
        'top_modules': non_threading_modules[:10],
        'top_symbols': non_threading_symbols[:20],
    },
    'violations_detail': violations,
    'mutex_forbidden_symbols': sorted(mutex_symbols),
    'mutex_forbidden_count': len(mutex_violations),
    'mutex_violations_detail': mutex_violations,
}
with open(report_path, 'w', encoding='utf-8') as f:
    json.dump(report, f, indent=2)
    f.write('\n')

print(f'TOTAL_CALL_THROUGHS={total_ct}')
print(f'MODULES_WITH_CT={len(module_counts)}')
print(f'VIOLATIONS={len(violations)}')
print(f'MUTEX_FORBIDDEN={len(mutex_violations)}')
print(
    'NON_THREADING_TOP='
    + ','.join(
        f'{row[\"module\"]}:{row[\"callthrough_count\"]}'
        for row in non_threading_modules[:5]
    )
)
print(f'LOG_PATH={os.path.relpath(log_path, root)}')
print(f'REPORT_PATH={os.path.relpath(report_path, root)}')

for mod, count in sorted(module_counts.items()):
    allowed = 'ALLOWED' if (mode == 'interpose' and mod in allowlist) else 'FORBIDDEN'
    print(f'  MODULE: {mod} calls={count} [{allowed}]')

def source_prefix(call):
    return {'libc': 'libc::', 'host_pthread': 'host_pthread::',
            'host_resolve_raw': 'host_resolve::'}[call['source']]

if violations:
    print('')
    print('VIOLATION DETAILS:')
    for v in violations:
        print(f\"  {v['module']}.rs:{v['line']} {source_prefix(v)}{v['function']}() -- {v['context']}\")
if mutex_violations:
    print('')
    print('MUTEX VIOLATION DETAILS:')
    for v in mutex_violations:
        print(f\"  {v['module']}.rs:{v['line']} {source_prefix(v)}{v['function']}() -- {v['context']}\")
" "${ABI_SRC}")

total_ct=$(echo "${scan_result}" | grep '^TOTAL_CALL_THROUGHS=' | cut -d= -f2)
violation_count=$(echo "${scan_result}" | grep '^VIOLATIONS=' | cut -d= -f2)
mutex_forbidden_count=$(echo "${scan_result}" | grep '^MUTEX_FORBIDDEN=' | cut -d= -f2)
modules_ct=$(echo "${scan_result}" | grep '^MODULES_WITH_CT=' | cut -d= -f2)
log_path_rel=$(echo "${scan_result}" | grep '^LOG_PATH=' | cut -d= -f2)
report_path_rel=$(echo "${scan_result}" | grep '^REPORT_PATH=' | cut -d= -f2)
non_threading_top=$(echo "${scan_result}" | grep '^NON_THREADING_TOP=' | cut -d= -f2)

echo "Direct scan: ${total_ct} call-throughs across ${modules_ct} modules"
echo "${scan_result}" | grep '^PROFILE '
profile_error_count=$(echo "${scan_result}" | grep '^PROFILE_ERRORS=' | cut -d= -f2)
if [[ "${profile_error_count}" -gt 0 ]]; then
    failures=$((failures + 1))
fi
module_lines=$(echo "${scan_result}" | grep '  MODULE:' || true)
if [[ -n "${module_lines}" ]]; then
    echo "${module_lines}"
else
    echo "  MODULE: none"
fi
if [[ -n "${non_threading_top}" ]]; then
    echo "Top non-threading backlog: ${non_threading_top}"
fi
echo ""

if [[ "${violation_count}" -gt 0 ]]; then
    echo "FAIL: ${violation_count} forbidden call-through(s) in ${MODE} mode:"
    echo "${scan_result}" | grep -A1000 'VIOLATION DETAILS:' | tail -n +2
    failures=$((failures + 1))
else
    echo "PASS: No forbidden call-throughs in ${MODE} mode"
fi
if [[ "${mutex_forbidden_count}" -gt 0 ]]; then
    echo "FAIL: ${mutex_forbidden_count} forbidden pthread_mutex_* call-through(s) detected:"
    echo "${scan_result}" | grep -A1000 'MUTEX VIOLATION DETAILS:' | tail -n +2
    failures=$((failures + 1))
else
    echo "PASS: No forbidden pthread_mutex_* call-throughs detected"
fi
echo "Structured logs: ${log_path_rel}"
echo "Report: ${report_path_rel}"
echo ""

# ---------------------------------------------------------------------------
# Check 2b: All callthrough families are covered by profile + fixtures
# ---------------------------------------------------------------------------
echo "--- Check 2b: Callthrough family coverage + fixture alignment ---"

coverage_check=$(python3 -c "
import json
import pathlib

profile_path = pathlib.Path('${PROFILE_DEF}')
fixture_path = pathlib.Path('${FIXTURE_PACK}')
report_path = pathlib.Path('${REPORT_PATH}')
log_path = pathlib.Path('${LOG_PATH}')

profile = json.loads(profile_path.read_text(encoding='utf-8'))
fixtures = json.loads(fixture_path.read_text(encoding='utf-8'))
report = json.loads(report_path.read_text(encoding='utf-8'))
log_rows = [
    json.loads(line)
    for line in log_path.read_text(encoding='utf-8').splitlines()
    if line.strip()
]

profile_modules = set(profile.get('callthrough_families', {}).get('modules', []))
allowlist = set(profile.get('interpose_allowlist', {}).get('modules', []))
source_modules = set(report.get('module_counts', {}).keys())
source_symbol_map = {}
for row in log_rows:
    module = str(row.get('module'))
    symbol = str(row.get('symbol'))
    source_symbol_map.setdefault(module, set()).add(symbol)

errors = []
if source_modules != profile_modules:
    errors.append(
        f'callthrough module mismatch: source_scan={sorted(source_modules)} profile.callthrough_families={sorted(profile_modules)}'
    )
if not profile_modules.issubset(allowlist):
    missing = sorted(profile_modules - allowlist)
    errors.append(f'profile.callthrough_families not fully in interpose_allowlist: {missing}')

fixture_rows = fixtures.get('fixtures', [])
if fixtures.get('schema_version') != 'v1':
    errors.append('fixture pack schema_version must be v1')
if fixtures.get('bead') != 'bd-27kh':
    errors.append('fixture pack bead must be bd-27kh')
if not isinstance(fixture_rows, list):
    errors.append('fixture pack fixtures must be an array')
elif profile_modules and not fixture_rows:
    errors.append('fixture pack fixtures must be non-empty when callthrough families exist')
elif not profile_modules and fixture_rows:
    errors.append('fixture pack fixtures must be empty when no callthrough families are tracked')

mode_counts = {'interpose': 0, 'replacement': 0}
module_mode_coverage = {}
for row in fixture_rows:
    row_id = row.get('id')
    mode = row.get('mode')
    module = row.get('module')
    symbol = row.get('symbol')
    expected = row.get('expected_outcome')
    if mode not in ('interpose', 'replacement'):
        errors.append(f'{row_id}: invalid mode {mode!r}')
        continue
    mode_counts[mode] += 1
    if mode == 'interpose' and expected != 'allowed':
        errors.append(f'{row_id}: interpose fixture expected_outcome must be allowed')
    if mode == 'replacement' and expected != 'forbidden':
        errors.append(f'{row_id}: replacement fixture expected_outcome must be forbidden')
    if module not in profile_modules:
        errors.append(f'{row_id}: module {module!r} not tracked in profile.callthrough_families')
    if module not in source_modules:
        errors.append(f'{row_id}: module {module!r} not present in replacement guard source scan')
    elif symbol not in source_symbol_map.get(module, set()):
        errors.append(
            f'{row_id}: symbol {symbol!r} not found in replacement guard source scan for module {module!r}'
        )
    module_mode_coverage.setdefault(module, set()).add(mode)

for module in profile_modules:
    modes = module_mode_coverage.get(module, set())
    if 'interpose' not in modes or 'replacement' not in modes:
        errors.append(
            f'module {module} missing fixture coverage for both modes: has={sorted(modes)}'
        )

summary = fixtures.get('summary', {})
if summary.get('fixture_count') != len(fixture_rows):
    errors.append('fixture summary.fixture_count mismatch')
if summary.get('interpose_allowed_count') != mode_counts['interpose']:
    errors.append('fixture summary.interpose_allowed_count mismatch')
if summary.get('replacement_forbidden_count') != mode_counts['replacement']:
    errors.append('fixture summary.replacement_forbidden_count mismatch')
covered_modules = set(summary.get('covered_callthrough_modules', []))
if covered_modules != profile_modules:
    errors.append(
        f'fixture summary.covered_callthrough_modules mismatch: summary={sorted(covered_modules)} profile={sorted(profile_modules)}'
    )

required_log_fields = set(fixtures.get('required_log_fields', []))
if required_log_fields:
    first_row = None
    for line in log_path.read_text(encoding='utf-8').splitlines():
        if line.strip():
            first_row = json.loads(line)
            break
    if first_row is None:
        if profile_modules:
            errors.append('replacement_guard.log.jsonl is empty')
    else:
        missing = sorted(required_log_fields - set(first_row.keys()))
        if missing:
            errors.append(f'replacement_guard.log.jsonl missing required fields from fixture pack: {missing}')

print(f'FAMILY_ERRORS={len(errors)}')
print(f'CALLTHROUGH_MODULES={len(profile_modules)}')
print(f'FIXTURE_CASES={len(fixture_rows)}')
print(f'INTERPOSE_FIXTURES={mode_counts[\"interpose\"]}')
print(f'REPLACEMENT_FIXTURES={mode_counts[\"replacement\"]}')
for err in errors:
    print(f'  {err}')
")

family_errors=$(echo "${coverage_check}" | grep '^FAMILY_ERRORS=' | cut -d= -f2)
callthrough_modules=$(echo "${coverage_check}" | grep '^CALLTHROUGH_MODULES=' | cut -d= -f2)
fixture_cases=$(echo "${coverage_check}" | grep '^FIXTURE_CASES=' | cut -d= -f2)
interpose_fixtures=$(echo "${coverage_check}" | grep '^INTERPOSE_FIXTURES=' | cut -d= -f2)
replacement_fixtures=$(echo "${coverage_check}" | grep '^REPLACEMENT_FIXTURES=' | cut -d= -f2)

echo "Callthrough families tracked: ${callthrough_modules}"
echo "Fixture cases: ${fixture_cases} (interpose=${interpose_fixtures}, replacement=${replacement_fixtures})"

if [[ "${family_errors}" -gt 0 ]]; then
    echo "FAIL: ${family_errors} callthrough-family/fixture issue(s):"
    echo "${coverage_check}" | grep '^  '
    failures=$((failures + 1))
else
    echo "PASS: Callthrough family coverage and fixtures align with profile + source scan"
fi
echo ""

# ---------------------------------------------------------------------------
# Check 3: Verify no pthread/syscall call-through outside allowlist
# ---------------------------------------------------------------------------
echo "--- Check 3: Pthread/syscall isolation ---"

pthread_check=$(python3 -c "
import os, re

abi_src = '${ABI_SRC}'
libc_call_re = re.compile(r'libc::pthread_[a-z_]+\s*\(')
host_call_re = re.compile(r'host_pthread_[a-z_][a-z0-9_]*\s*\(')
violations = []

for fname in sorted(os.listdir(abi_src)):
    if not fname.endswith('.rs') or fname == 'pthread_abi.rs':
        continue
    filepath = os.path.join(abi_src, fname)
    with open(filepath) as f:
        for lineno, line in enumerate(f, 1):
            if line.strip().startswith('//'):
                continue
            for m in libc_call_re.finditer(line):
                violations.append(f'{fname}:{lineno} {m.group(0).strip()}')
            if 'fn host_pthread_' in line:
                continue
            for m in host_call_re.finditer(line):
                token = m.group(0).strip()
                if '_sym' in token:
                    continue
                violations.append(f'{fname}:{lineno} {token}')

print(f'PTHREAD_VIOLATIONS={len(violations)}')
for v in violations:
    print(f'  {v}')
")

pthread_violations=$(echo "${pthread_check}" | grep '^PTHREAD_VIOLATIONS=' | cut -d= -f2)

if [[ "${pthread_violations}" -gt 0 ]]; then
    echo "FAIL: pthread call-through found outside pthread_abi.rs:"
    echo "${pthread_check}" | grep -v 'PTHREAD_VIOLATIONS='
    failures=$((failures + 1))
else
    echo "PASS: All pthread calls confined to pthread_abi.rs"
fi
echo ""

# ---------------------------------------------------------------------------
# Check 4: Raw syscall audit — verify syscall usage is correct
# ---------------------------------------------------------------------------
echo "--- Check 4: Raw syscall audit ---"

syscall_check=$(python3 -c "
import os, re

abi_src = '${ABI_SRC}'
syscall_re = re.compile(r'libc::syscall\s*\(\s*libc::SYS_([a-z_0-9]+)')
syscalls_by_module = {}

for fname in sorted(os.listdir(abi_src)):
    if not fname.endswith('.rs'):
        continue
    module = fname.replace('.rs', '')
    filepath = os.path.join(abi_src, fname)
    with open(filepath) as f:
        for lineno, line in enumerate(f, 1):
            if line.strip().startswith('//'):
                continue
            for m in syscall_re.finditer(line):
                syscalls_by_module.setdefault(module, []).append(m.group(1))

total = sum(len(v) for v in syscalls_by_module.values())
print(f'RAW_SYSCALLS={total}')
for mod, calls in sorted(syscalls_by_module.items()):
    unique = sorted(set(calls))
    print(f'  {mod}: {\", \".join(unique)}')
")

raw_syscalls=$(echo "${syscall_check}" | grep '^RAW_SYSCALLS=' | cut -d= -f2)
echo "Raw syscalls found: ${raw_syscalls} (these are safe)"
raw_syscall_lines=$(echo "${syscall_check}" | grep '  ' || true)
if [[ -n "${raw_syscall_lines}" ]]; then
    echo "${raw_syscall_lines}"
fi
echo ""

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
echo "=== Summary ==="
echo "Mode: ${MODE}"
echo "Direct scan call-throughs: ${total_ct}"
echo "Profile errors: ${profile_error_count}"
echo "Violations: ${violation_count}"
echo "Failures: ${failures}"
echo "Structured logs: ${log_path_rel}"
echo "Report: ${report_path_rel}"

if [[ "${MODE}" == "interpose" ]]; then
    echo ""
    echo "Note: In interpose mode, allowlisted modules may call through to host glibc."
    echo "Run with 'replacement' argument to enforce zero call-through."
fi

if [[ "${failures}" -gt 0 ]]; then
    echo ""
    echo "check_replacement_guard: FAILED"
    exit 1
fi

echo ""
echo "check_replacement_guard: PASS"
