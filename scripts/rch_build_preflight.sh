#!/usr/bin/env bash
# Check release capacity. --build-* and an unpinned --smoke-library dispatch measured builds.
set -euo pipefail
# Cargo on the worker invokes this script as its rustc wrapper. Keep cargo
# visible to RCH's toolchain selector and time just the ABI compiler process.
if [[ $# -gt 0 && "${1##*/}" == rustc ]]; then
    if [[ "${CARGO_CRATE_NAME:-}" == frankenlibc_abi ]]; then
        [[ "${FLC_RELEASE_TRACE:-}" =~ ^[0-9a-f]{32}$ ]] || exit 2
        [[ "${FLC_RELEASE_UNITS:-}" =~ ^(1|4|8|16)$ ]] || exit 2
        out_dir=""
        previous=""
        for arg in "$@"; do
            if [[ "$previous" == --out-dir ]]; then out_dir="$arg"; fi
            previous="$arg"
        done
        [[ -d "$out_dir" ]] || exit 2
        sbh check --need 20G >/dev/null || exit 2
        # Admission can precede a long transfer and dependency compilation.
        exec env LC_ALL=C python3 -B -c '
import pathlib
import sys

sys.path.insert(0, sys.argv[1])
from ws8_build import INTERPOSE_LIB, run_abi_compiler, worker_available_kib, worker_capacity_ok

out = pathlib.Path(sys.argv[2])
if not worker_capacity_ok(out, worker_available_kib()):
    sys.exit("worker_capacity_changed")
sys.exit(run_abi_compiler(sys.argv[5:], sys.argv[3], out / INTERPOSE_LIB, int(sys.argv[4])))
' "$(dirname "${BASH_SOURCE[0]}")" "$out_dir" "$FLC_RELEASE_TRACE" "$FLC_RELEASE_UNITS" "$@"
    fi
    exec "$@"
fi
if [[ "${1:-}" == --smoke-library ]]; then
    if [[ $# != 1 && ( $# != 2 || ( "$2" != --existing-only && "$2" != --e2e ) ) ]]; then
        echo "usage: $0 --smoke-library [--existing-only|--e2e]" >&2
        exit 2
    fi
    # stdout is captured as LD_PRELOAD by callers. Keep diagnostics on stderr.
    exec python3 -B - "$(dirname "${BASH_SOURCE[0]}")" "${2:-}" <<'PY'
import subprocess
import sys

sys.path.insert(0, sys.argv[1])
from ws8_build import smoke_library

try:
    print(smoke_library(existing_only=sys.argv[2] == "--existing-only", e2e=sys.argv[2] == "--e2e"))
except (KeyError, OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError) as exc:
    print(f"Cannot select smoke library: {exc}", file=sys.stderr)
    sys.exit(2)
PY
fi
if [[ "${1:-}" == --build-interpose || "${1:-}" == --build-standalone || "${1:-}" == --verify-interpose ]]; then
    script_dir="$(dirname "${BASH_SOURCE[0]}")"
    arch=""
    operation="$1"
    if [[ "$operation" == --verify-interpose && $# != 2 ]]; then
        echo "usage: $0 --verify-interpose RUN_DIR" >&2
        exit 2
    fi
    if [[ "$1" == --build-standalone ]]; then
        [[ "${2:-}" == x86_64 || "${2:-}" == aarch64 ]] || {
            echo "usage: $0 --build-standalone x86_64|aarch64 NEW_RUN_DIR [1|4|8|16]" >&2
            exit 2
        }
        arch="$2"
        shift
    fi
    [[ $# -ge 2 && $# -le 3 && -n "$2" ]] || {
        echo "usage: $0 (--build-interpose | --build-standalone ARCH) NEW_RUN_DIR [1|4|8|16]" >&2
        exit 2
    }
    python3 -B - "$script_dir" "$2" "${3-1}" "$arch" "$operation" <<'PY'
import json
import pathlib
import subprocess
import sys

sys.path.insert(0, sys.argv[1])
from ws8_build import build_interpose, measure_standalone, verify_interpose_build

try:
    directory, units, arch = pathlib.Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
    if sys.argv[5] == "--verify-interpose":
        result = verify_interpose_build(directory)
    elif arch:
        result = measure_standalone(directory, arch, units)
    else:
        result = build_interpose(directory, units)
except (KeyError, OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError) as exc:
    result = {"status": "blocked", "reason": str(exc)}
print(json.dumps(result, sort_keys=True))
sys.exit(0 if result["status"] == "pass" else 2)
PY
    exit 0
fi
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 2
if [[ $# == 1 && "$1" == --self-test ]]; then
    cd scripts || exit 2
    exec python3 -B -m unittest -v test_ws8_build.ReleasePreflight
fi
arch="${1-x86_64}"
if [[ $# -gt 1 || ( "$arch" != x86_64 && "$arch" != aarch64 ) ]]; then
    echo "usage: $0 [x86_64|aarch64|--self-test]" >&2
    exit 2
fi
commit="$(git rev-parse HEAD)"
python3 -B - "$arch" "$commit" <<'PY'
import json
import secrets
import sys

sys.path.insert(0, "scripts")
from ws8_build import release_preflight

result = release_preflight(sys.argv[1], secrets.token_hex(16), sys.argv[2])
print(json.dumps(result, sort_keys=True))
sys.exit(0 if result["status"] == "pass" else 2)
PY
