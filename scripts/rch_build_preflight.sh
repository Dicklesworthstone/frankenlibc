#!/usr/bin/env bash
# Check release capacity. Only --build-interpose dispatches a measured build.
set -euo pipefail
# Cargo on the worker invokes this script as its rustc wrapper. Keep cargo
# visible to RCH's toolchain selector and time just the ABI compiler process.
if [[ "${FLC_RELEASE_TRACE:-}" =~ ^[0-9a-f]{32}$ && "${1##*/}" == rustc ]]; then
    if [[ "${CARGO_CRATE_NAME:-}" == frankenlibc_abi ]]; then
        sbh check --need 20G >&2 || exit 2
        exec /usr/bin/time "--format=FLC_RELEASE:${FLC_RELEASE_TRACE}:%M:%e:%x" "$@"
    fi
    exec "$@"
fi
if [[ "${1:-}" == --build-interpose ]]; then
    [[ $# -ge 2 && $# -le 3 && -n "$2" ]] || {
        echo "usage: $0 --build-interpose NEW_RUN_DIR [1|4|8|16]" >&2
        exit 2
    }
    python3 -B - "$(dirname "${BASH_SOURCE[0]}")" "$2" "${3:-1}" <<'PY'
import json
import pathlib
import sys

sys.path.insert(0, sys.argv[1])
from ws8_build import build_interpose

try:
    result = build_interpose(pathlib.Path(sys.argv[2]), int(sys.argv[3]))
except (OSError, ValueError) as exc:
    result = {"status": "blocked", "reason": str(exc)}
print(json.dumps(result, sort_keys=True))
sys.exit(0 if result["status"] == "pass" else 2)
PY
    exit 0
fi
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
case "${1:-x86_64}" in
    x86_64|aarch64) ;;
    *) echo "usage: $0 [x86_64|aarch64]" >&2; exit 2 ;;
esac
commit="$(git rev-parse HEAD)"
python3 -B - "${1:-x86_64}" "$commit" <<'PY'
import json
import secrets
import sys

sys.path.insert(0, "scripts")
from ws8_build import release_preflight

result = release_preflight(sys.argv[1], secrets.token_hex(16), sys.argv[2])
print(json.dumps(result, sort_keys=True))
sys.exit(0 if result["status"] == "pass" else 2)
PY
