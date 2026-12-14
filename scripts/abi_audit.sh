#!/usr/bin/env bash
# Audit an explicit release artifact against the reviewed support matrix.
# --json-only prints the separate report path and preserves the drift exit code.
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
library="${CARGO_TARGET_DIR:-$root/target}/release/libfrankenlibc_abi.so"
exec python3 -B "$root/scripts/audit_abi_exports.py" --library "$library" "$@"
