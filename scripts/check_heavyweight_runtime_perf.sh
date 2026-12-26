#!/usr/bin/env bash
# check_heavyweight_runtime_perf.sh — CI gate for bd-35hjg.4
#
# Perf-blocking regression gate for heavyweight runtimes under LD_PRELOAD.
# Verifies that python3, perl and (when installed) node meet latency budgets
# in strict mode to prevent silently regressing the preload experience.
#
# Budget: Each runtime must run within 3x of baseline (3,000,000 ppm).
# The gate reports p50/p95/p99.9 latencies for detailed regression analysis.
#
# Usage: ./scripts/check_heavyweight_runtime_perf.sh [--verbose] [--out-dir DIR]
set -euo pipefail
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_DEBUG LD_DEBUG_OUTPUT FRANKENLIBC_MODE
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
exec python3 -IB "$SCRIPT_DIR/startup_workload.py" latency heavyweight_runtime_perf "$@"
