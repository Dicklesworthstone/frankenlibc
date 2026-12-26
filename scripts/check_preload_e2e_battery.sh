#!/usr/bin/env bash
# check_preload_e2e_battery.sh — E2E preload workload battery (bd-35hjg.7)
#
# Comprehensive end-to-end test battery running real binaries under LD_PRELOAD
# in strict and hardened modes. Records p99 per case, or the failed command's
# status when the sample set is incomplete.
#
# Workloads: coreutils (ls, cat, echo), busybox, python3, perl, node
# Modes: strict, hardened
# Edge cases: large argument, pipe
# Error cases: missing binary
#
# Usage: ./scripts/check_preload_e2e_battery.sh [--verbose] [--out-dir DIR]
set -euo pipefail
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_DEBUG LD_DEBUG_OUTPUT FRANKENLIBC_MODE
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
exec python3 -IB "$SCRIPT_DIR/startup_workload.py" latency preload_e2e_battery "$@"
