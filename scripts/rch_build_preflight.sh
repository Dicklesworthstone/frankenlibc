#!/usr/bin/env bash
# Check capacity for a standalone release without dispatching a build.
set -euo pipefail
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
