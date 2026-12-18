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
if [[ "${1:-}" == --contract-fixture ]]; then
    [[ $# == 3 ]] || exit 2
    unset LD_PRELOAD LD_AUDIT
    exec python3 -B - "$(dirname "${BASH_SOURCE[0]}")" "$2" "$3" <<'PY'
import subprocess
import sys

sys.path.insert(0, sys.argv[1])
from ws8_build import run_contract_fixture

try:
    run_contract_fixture(sys.argv[2], sys.argv[3])
except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as exc:
    print(f"Cannot run contract fixture: {exc}", file=sys.stderr)
    sys.exit(2)
PY
fi
if [[ "${1:-}" == --mutex-probe ]]; then
    [[ $# == 2 && "$2" =~ ^fixture_pthread(_robust|_mutex_adversarial)?$ ]] || exit 2
    root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
    driver="$root/scripts/rch_build_preflight.sh"
    library="$("$driver" --smoke-library --fixtures)"
    checksum="$(sha256sum -- "$library")"
    mkdir -p "$root/target"
    run="$(mktemp -d "$root/target/mutex-probe-XXXXXXXX")"
    binary="$("$driver" --fixture-binary "$2" "$run")"
    args=()
    if [[ "$2" == fixture_pthread_robust ]]; then
        timeout 60 env -u LD_PRELOAD -u LD_AUDIT -u FRANKENLIBC_MODE -u FRANKENLIBC_TEST_LIBRARY \
            "$binary" > "$run/host.txt"
        args=(--verify-provider)
    fi
    timeout 60 env -u LD_AUDIT LD_PRELOAD="$library" FRANKENLIBC_TEST_LIBRARY="$library" \
        FRANKENLIBC_MODE=strict "$binary" "${args[@]}" > "$run/strict.txt"
    if [[ "$2" == fixture_pthread_robust ]]; then
        grep -q '^PI counter=' "$run/host.txt"
        diff -u "$run/host.txt" "$run/strict.txt"
    elif [[ "$2" == fixture_pthread ]]; then
        grep -Fxq 'fixture_pthread: PASS (7 tests)' "$run/strict.txt"
    else
        grep -Fxq 'fixture_pthread_mutex_adversarial: PASS (4 tests)' "$run/strict.txt"
    fi
    sha256sum --check --strict <<< "$checksum"
    echo "$2 passed ($run)"
    exit 0
fi
if [[ "${1:-}" == --fixture-test-binary ]]; then
    [[ $# == 2 && "$2" =~ ^pthread_(thread_lifecycle|mutex_core)_test$ ]] || exit 2
    exec python3 -B - "$(dirname "${BASH_SOURCE[0]}")" "$2" <<'PY'
import subprocess
import sys

sys.path.insert(0, sys.argv[1])
from ws8_build import build_fixture_test

try:
    print(build_fixture_test("frankenlibc-abi", sys.argv[2]))
except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as exc:
    sys.exit(f"Cannot prepare {sys.argv[2]}: {exc}")
PY
fi
if [[ "${1:-}" == --fixture-test ]]; then
    [[ ( $# == 5 || $# == 6 ) && "$2" =~ ^(strict|hardened)$ && "$3" =~ ^pthread_(thread_lifecycle|mutex_core)_test$ &&
       "$4" =~ ^[a-z0-9_]+$ && "$5" =~ ^[1-9][0-9]*$ && "$5" == "$((10#$5))" ]] || exit 2
    # Standalone replay builds once. An explicit empty path means preparation
    # failed in the suite, so report that failure without dispatching again.
    binary="${6:-}"
    if [[ $# == 5 ]]; then binary="$("${BASH_SOURCE[0]}" --fixture-test-binary "$3")"; fi
    if [[ ! -x "$binary" || ! -f "$binary" || ! "${binary##*/}" =~ ^${3}-[0-9a-f]{16}$ ]]; then
        echo "Missing libtest executable for $3" >&2
        exit 2
    fi
    cd "$(dirname "${BASH_SOURCE[0]}")/../crates/frankenlibc-abi" || exit 2
    export FRANKENLIBC_MODE="$2"
    # Match the caps in pthread_thread_lifecycle_test::env_usize. Split
    # larger requests so the recorded operation count is never clamped.
    remaining="$5"
    while ((remaining > 0)); do
        batch=1
        flags=()
        case "$4" in
            pthread_create_join_roundtrip_stress)
                batch=$((remaining < 128 ? remaining : 128))
                export FRANKENLIBC_THREAD_ROUNDTRIP_STRESS_ITERS="$batch"
                flags=(--ignored) ;;
            pthread_detach_join_esrch_stress)
                batch=$((remaining < 128 ? remaining : 128))
                export FRANKENLIBC_THREAD_DETACH_STRESS_ITERS="$batch"
                flags=(--ignored) ;;
            pthread_create_join_parallel_batch_stress)
                batch=$((remaining < 32 ? remaining : 32))
                export FRANKENLIBC_THREAD_PARALLEL_BATCH="$batch"
                flags=(--ignored) ;;
        esac
        "$binary" "$4" --exact "${flags[@]}" --test-threads=1 --color never |
            awk -v name="$4" '$0 == "test " name " ... ok" {passed++}
                 /^test result: ok\. 1 passed; 0 failed; 0 ignored;/ {n++} {print}
                 END {if (passed != 1 || n != 1) {print "Missing exact libtest pass for " name > "/dev/stderr"; exit 1}}'
        remaining=$((remaining - batch))
    done
    exit 0
fi
if [[ "${1:-}" == --fixture-binary ]]; then
    [[ $# == 3 && -d "$3" ]] || exit 2
    exec python3 -B - "$(dirname "${BASH_SOURCE[0]}")" "$2" "$3" <<'PY'
import pathlib
import subprocess
import sys

sys.path.insert(0, sys.argv[1])
from ws8_build import stage_fixture

try:
    print(stage_fixture(sys.argv[2], pathlib.Path(sys.argv[3]).resolve(strict=True)))
except (KeyError, OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError) as exc:
    sys.exit(f"Cannot prepare {sys.argv[2]}: {exc}")
PY
fi
if [[ "${1:-}" == --smoke-library || "${1:-}" == --allocator-candidate ]]; then
    if [[ "$1" == --allocator-candidate && $# != 1 ]]; then exit 2; fi
    if [[ $# != 1 && ( $# != 2 || ! "$2" =~ ^--(existing-only|e2e|fixtures|reuse-fixtures)$ ) ]]; then
        echo "usage: $0 --smoke-library [--existing-only|--e2e|--fixtures|--reuse-fixtures]" >&2
        exit 2
    fi
    # stdout is captured as LD_PRELOAD by callers. Keep diagnostics on stderr.
    exec python3 -B - "$(dirname "${BASH_SOURCE[0]}")" "${2:-$1}" <<'PY'
import os
import subprocess
import sys

sys.path.insert(0, sys.argv[1])
from ws8_build import select_library_path, smoke_library

try:
    mode = sys.argv[2]
    if mode == "--allocator-candidate":
        # These fixtures diagnose wrong providers inside every process. Their
        # runners also require the ELF export check before awarding a pass.
        print(select_library_path(fixtures=True, existing_only=bool(os.environ.get("FLC_FIXTURE_REUSE_DIR"))))
    else:
        print(smoke_library(existing_only=mode in ("--existing-only", "--reuse-fixtures"),
                            e2e=mode == "--e2e", fixtures=mode in ("--fixtures", "--reuse-fixtures")))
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
