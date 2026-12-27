#!/usr/bin/env bash
# profile_python3_preload.sh — bd-35hjg.1
# Capture perf profile of python3 under LD_PRELOAD in strict/hardened modes
# and compare against no-preload baseline.
#
# Outputs deterministic top-N hot-symbol list to target/perf/python3_preload_profile/
set -euo pipefail
unset LD_PRELOAD LD_AUDIT LD_DEBUG LD_DEBUG_OUTPUT FRANKENLIBC_MODE

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TRACE_ID="bd-35hjg.1-$(date -u +%Y%m%dT%H%M%SZ)-$$"
OUT_ROOT="$REPO_ROOT/target/perf/python3_preload_profile"
OUT_DIR="$OUT_ROOT/$TRACE_ID"
TOP_N="${PROFILE_TOP_N:-50}"
TIMEOUT_SEC="${PROFILE_TIMEOUT_SEC:-10}"

PYTHON_CMD="${PYTHON_CMD:-python3 -c 'print(1)'}"

require_positive_integer() {
    local name="$1" value="$2"
    if [[ ! "$value" =~ ^[0-9]+$ || "$value" =~ ^0+$ ]]; then
        echo "FAIL: ${name} must be a positive integer, got '${value}'" >&2
        exit 2
    fi
}

require_positive_integer "PROFILE_TOP_N" "$TOP_N"
require_positive_integer "PROFILE_TIMEOUT_SEC" "$TIMEOUT_SEC"

read_python_argv() {
    python3 - "$PYTHON_CMD" <<'PY'
import shlex
import sys

try:
    argv = shlex.split(sys.argv[1])
except ValueError as exc:
    print(f"invalid PYTHON_CMD: {exc}", file=sys.stderr)
    raise SystemExit(2)

if not argv:
    print("PYTHON_CMD parsed to an empty argv", file=sys.stderr)
    raise SystemExit(2)

for arg in argv:
    sys.stdout.buffer.write(arg.encode() + b"\0")
PY
}

mapfile -d '' -t PYTHON_ARGV < <(read_python_argv)
(( ${#PYTHON_ARGV[@]} > 0 )) || exit 2
PRELOAD_LIB="$("$SCRIPT_DIR/rch_build_preflight.sh" --smoke-library --fixtures)"
command -v perf >/dev/null || { echo "FAIL: perf not found" >&2; exit 1; }
mkdir -p "$OUT_ROOT"
mkdir "$OUT_DIR"

echo "=== Python3 Preload Profiling Harness (bd-35hjg.1) ==="
echo "Trace ID: $TRACE_ID"
echo "Output: $OUT_DIR"
echo "Top N symbols: $TOP_N"
echo "Timeout: ${TIMEOUT_SEC}s"
printf 'Command:'
printf ' %q' "${PYTHON_ARGV[@]}"
printf '\n'
echo ""

profile_run() {
    local label="$1" profile_rc="$2" median_ns="$3"
    local perf_data="$OUT_DIR/${label}.perf.data"
    local report_txt="$OUT_DIR/${label}.report.txt"
    local hot_symbols="$OUT_DIR/${label}.hot_symbols.json"
    local timing_json="$OUT_DIR/${label}.timing.json"

    echo "--- Profiling: $label ---"

    if (( median_ns > 0 )); then echo "  Workload median: ${median_ns}ns"; fi
    if [[ "$profile_rc" -ne 0 ]]; then
        echo "  Profile exit: ${profile_rc}"
    fi

    # Generate report
    local perf_data_bytes=0
    if [[ -f "$perf_data" ]]; then
        perf_data_bytes="$(wc -c < "$perf_data" | tr -d '[:space:]')"
    fi

    write_hot_symbol_error() {
        local error_message="$1"
        local perf_report_rc="$2"
        python3 - "$hot_symbols" "$TOP_N" "$label" "$median_ns" "$TRACE_ID" "$profile_rc" "$perf_data_bytes" "$error_message" "$perf_report_rc" <<'PY'
import json
import sys

output_path = sys.argv[1]
top_n = int(sys.argv[2])
label = sys.argv[3]
duration_ms = int(sys.argv[4]) / 1e6 or None
trace_id = sys.argv[5]
profile_rc = int(sys.argv[6])
perf_data_bytes = int(sys.argv[7])
error_message = sys.argv[8]
perf_report_rc = int(sys.argv[9])

row = {
    "error": error_message,
    "profile_exit": profile_rc,
    "perf_data_bytes": perf_data_bytes,
}
if perf_report_rc:
    row["perf_report_exit"] = perf_report_rc

result = {
    "trace_id": trace_id,
    "label": label,
    "duration_ms": duration_ms,
    "top_n": top_n,
    "profile_exit": profile_rc,
    "perf_report_exit": perf_report_rc,
    "perf_data_bytes": perf_data_bytes,
    "symbol_count": 0,
    "symbols": [row],
}

with open(output_path, "w") as f:
    json.dump(result, f, indent=2)
PY
    }

    if [[ -s "$perf_data" ]]; then
        local perf_report_rc=0
        if perf report -i "$perf_data" --stdio --no-children --percent-limit 0.1 > "$report_txt" 2>"${report_txt}.stderr"; then
            # Extract hot symbols as JSON
            python3 - "$report_txt" "$hot_symbols" "$TOP_N" "$label" "$median_ns" "$TRACE_ID" "$profile_rc" "$perf_data_bytes" <<'PY'
import json
import re
import sys

report_path = sys.argv[1]
output_path = sys.argv[2]
top_n = int(sys.argv[3])
label = sys.argv[4]
duration_ms = int(sys.argv[5]) / 1e6 or None
trace_id = sys.argv[6]
profile_rc = int(sys.argv[7])
perf_data_bytes = int(sys.argv[8])

symbols = []
# Parse perf report output
# Format: "  XX.XX%  command  shared_object  [.] symbol_name"
pattern = re.compile(r'^\s*(\d+\.\d+)%\s+\S+\s+(\S+)\s+\[.\]\s+(.+)$')

try:
    with open(report_path, 'r') as f:
        for line in f:
            match = pattern.match(line)
            if match:
                pct = float(match.group(1))
                obj = match.group(2)
                sym = match.group(3).strip()
                symbols.append({
                    "rank": len(symbols) + 1,
                    "percent": pct,
                    "object": obj,
                    "symbol": sym,
                })
                if len(symbols) >= top_n:
                    break
except Exception as e:
    symbols = [{"error": str(e)}]

symbol_count = sum(
    1
    for row in symbols
    if isinstance(row, dict) and isinstance(row.get("symbol"), str) and row["symbol"]
)

result = {
    "trace_id": trace_id,
    "label": label,
    "duration_ms": duration_ms,
    "top_n": top_n,
    "profile_exit": profile_rc,
    "perf_report_exit": 0,
    "perf_data_bytes": perf_data_bytes,
    "symbol_count": symbol_count,
    "symbols": symbols,
}

with open(output_path, 'w') as f:
    json.dump(result, f, indent=2)
PY
            echo "  Hot symbols: $hot_symbols"
        else
            perf_report_rc=$?
            echo "  Warning: perf report failed (${perf_report_rc})"
            write_hot_symbol_error "perf report failed" "$perf_report_rc"
        fi
    else
        echo "  Warning: perf data not captured or empty"
        write_hot_symbol_error "perf data not captured or empty" 0
    fi

    # Write timing JSON
    python3 - "$TRACE_ID" "$label" "$median_ns" > "$timing_json" <<'PY'
import json
import sys

ns = int(sys.argv[3])
print(json.dumps(dict(trace_id=sys.argv[1], label=sys.argv[2], duration_ms=ns / 1e6 if ns else None)))
PY
}

python3 -B "$SCRIPT_DIR/startup_workload.py" python-profile "$OUT_DIR" "$PRELOAD_LIB" \
    "$TIMEOUT_SEC" 0 "${PYTHON_ARGV[@]}" > "$OUT_DIR/workload.tsv"
while read -r mode status median_ns; do
    profile_run "$mode" "$status" "$median_ns"
done < "$OUT_DIR/workload.tsv"

# Generate comparison summary
echo ""
echo "=== Generating comparison summary ==="

python3 - "$OUT_DIR" "$TRACE_ID" <<'SUMMARY'
import json
import sys
from pathlib import Path

out_dir = Path(sys.argv[1])
trace_id = sys.argv[2]

baseline = json.loads((out_dir / "baseline.hot_symbols.json").read_text())
strict = json.loads((out_dir / "strict.hot_symbols.json").read_text())
hardened = json.loads((out_dir / "hardened.hot_symbols.json").read_text())

workload = json.loads((out_dir / "workload.json").read_text())

def symbol_rows(profile):
    rows = []
    for row in profile.get("symbols", []):
        if not isinstance(row, dict):
            continue
        symbol = row.get("symbol")
        if isinstance(symbol, str) and symbol:
            rows.append(row)
    return rows


def int_field(row, name, default=0):
    value = row.get(name, default)
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return default


def profile_error_rows(profile):
    rows = []
    for row in profile.get("symbols", []):
        if not isinstance(row, dict) or "error" not in row:
            continue
        error = row.get("error")
        rows.append({
            "error": str(error) if error is not None else "unknown error",
            "profile_exit": int_field(row, "profile_exit"),
            "perf_report_exit": int_field(row, "perf_report_exit"),
            "perf_data_bytes": int_field(row, "perf_data_bytes"),
        })
    return rows


def profile_health(profile):
    profile_exit = int_field(profile, "profile_exit")
    perf_report_exit = int_field(profile, "perf_report_exit")
    errors = profile_error_rows(profile)
    evidence = workload["modes"][profile["label"]]
    return {
        "ok": (profile_exit == 0 and perf_report_exit == 0 and not errors
               and not evidence["errors"] and bool(symbol_rows(profile))),
        "workload_errors": evidence["errors"],
        "profile_exit": profile_exit,
        "perf_report_exit": perf_report_exit,
        "perf_data_bytes": int_field(profile, "perf_data_bytes"),
        "error_count": len(errors),
        "errors": errors,
    }


# Find symbols unique to preload modes (potential hot spots). A failed perf
# capture emits an error row without a symbol; keep those per-mode files intact
# but do not let them abort summary generation.
baseline_rows = symbol_rows(baseline)
strict_rows = symbol_rows(strict)
hardened_rows = symbol_rows(hardened)

def symbol_identity(row):
    return (row.get("object", ""), row["symbol"])


baseline_syms = {symbol_identity(s) for s in baseline_rows}
strict_syms = {symbol_identity(s): s for s in strict_rows}
hardened_syms = {symbol_identity(s): s for s in hardened_rows}

# Symbols in strict but not baseline (membrane overhead)
strict_only = []
for sym, data in strict_syms.items():
    if sym not in baseline_syms:
        strict_only.append(data)

# Symbols in hardened but not baseline
hardened_only = []
for sym, data in hardened_syms.items():
    if sym not in baseline_syms:
        hardened_only.append(data)

health = {p["label"]: profile_health(p) for p in (baseline, strict, hardened)}
ok = workload["ok"] and all(item["ok"] for item in health.values())
timing = {}
if ok:
    timing = {mode + "_ms": row["median_ns"] / 1e6 for mode, row in workload["modes"].items()}
    for mode in ("strict", "hardened"):
        timing[mode + "_ratio"] = round(timing[mode + "_ms"] / timing["baseline_ms"], 2)

summary = {
    "trace_id": trace_id,
    "schema_version": "v1",
    "bead": "bd-35hjg.1",
    "ok": ok,
    "workload": workload,
    "timing": timing,
    "hot_symbol_counts": {
        "baseline": len(baseline_rows),
        "strict": len(strict_rows),
        "hardened": len(hardened_rows),
    },
    "profile_health": health,
    "strict_only_hot_symbols": strict_only[:10] if ok else [],
    "hardened_only_hot_symbols": hardened_only[:10] if ok else [],
    "baseline_top5": baseline.get("symbols", [])[:5],
    "strict_top5": strict.get("symbols", [])[:5],
    "hardened_top5": hardened.get("symbols", [])[:5],
}

summary_path = out_dir / "python3_preload_profile_summary.json"
summary_path.write_text(json.dumps(summary, indent=2))
print(f"Summary written to: {summary_path}")
if not ok:
    raise SystemExit("Incomplete Python profile. See workload and profile_health in the summary.")
print(f"\nMedian startup times (ms): {timing['baseline_ms']:.3f} baseline, "
      f"{timing['strict_ms']:.3f} strict, {timing['hardened_ms']:.3f} hardened")
print(f"\nStrict-only hot symbols (membrane overhead candidates):")
for s in strict_only[:5]:
    print(f"  {s.get('percent', 0):.1f}%  {s.get('symbol', 'unknown')}")
SUMMARY

echo ""
echo "=== Profiling complete ==="
echo "Results in: $OUT_DIR"
exit 0
