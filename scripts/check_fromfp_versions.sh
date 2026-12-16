#!/usr/bin/env bash
# bd-dzsk9d: test the deployed ELF, not the rlib's Rust signatures.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="${1:-${FRANKENLIBC_SMOKE_LIB_PATH:-$ROOT/target/release/libfrankenlibc_abi.so}}"
LIB="$(realpath -- "$LIB")"
[[ -f "$LIB" ]] || { echo "Missing release library: $LIB" >&2; exit 2; }
cd "$ROOT" || exit 2
mkdir -p target/conformance
OUT="$(mktemp -d target/conformance/fromfp-XXXXXXXX)"
echo "fromfp results: $OUT"
src=tests/integration/fixture_fromfp_versions.c
sha256sum -- "$LIB" "$src" > "$OUT/inputs.sha256"
readelf --dyn-syms --wide "$LIB" > "$OUT/symbols"
python3 - "$OUT/symbols" <<'PY'
import pathlib
import sys
names = {line.split()[-1] for line in pathlib.Path(sys.argv[1]).read_text().splitlines() if line.split()}
errors = []
for suffix, old in [("", "2.25"), ("f", "2.25"), ("l", "2.25"),
                    ("f32", "2.27"), ("f64", "2.27"), ("f32x", "2.27"),
                    ("f64x", "2.27"), ("f128", "2.26")]:
    for family in ["fromfp", "ufromfp", "fromfpx", "ufromfpx"]:
        name = family + suffix
        for required in [f"{name}@GLIBC_{old}", f"{name}@@GLIBC_2.43"]:
            if required not in names:
                errors.append("missing " + required)
        if name in names:
            errors.append("unsafe unversioned export " + name)
if errors:
    raise SystemExit("\n".join(errors))
print("fromfp ELF versions: 64 exports checked")
PY
build="$OUT/build"
# Keep the large release ELF on the caller. Only the small C consumer
# travels back from RCH, together with the hashes observed by its compiler job.
# shellcheck disable=SC2016
rch exec --require-remote --job --result-dir "$build" -- bash -c '
    set -euo pipefail
    mkdir -p "$(dirname "$1")"
    mkdir "$1"
    sha256sum -- "$2"
    gcc -std=gnu11 -O2 -Wall -Wextra -Werror "$2" -ldl -o "$1/probe"
    sha256sum -- "$1/probe"
' fromfp "$build" "$src" 2>&1 | tee "$OUT/rch.log"
[[ ! -L "$build" && -f "$build/probe" && -x "$build/probe" && ! -L "$build/probe" ]]
sha256sum --check --strict "$OUT/inputs.sha256"
for path in "$src" "$build/probe"; do
    hash="$(sha256sum -- "$path")"
    grep -Fx -- "$hash" "$OUT/rch.log" >/dev/null || {
        echo "fromfp: worker digest mismatch for $path" >&2
        exit 1
    }
done
echo "fromfp oracle=host libm"
timeout 30s env -i PATH=/usr/bin:/bin LC_ALL=C "$build/probe" "$LIB" "$OUT/host.bin" --host \
    | tee "$OUT/host.log"
# 16 inputs, 8 directions, 7 widths, 4 families. Only x87 has padding.
expected=$((16 * 8 * 7 * 4 * (8 + 4 + 10 + 4 + 8 + 8 + 10 + 16)))
[[ "$(stat -c %s "$OUT/host.bin")" == "$expected" ]] || {
    echo "fromfp: incomplete host results" >&2
    exit 1
}
for mode in strict hardened; do
    echo "fromfp mode=$mode"
    timeout 30s env -i PATH=/usr/bin:/bin LC_ALL=C FRANKENLIBC_MODE="$mode" LD_PRELOAD="$LIB" \
        "$build/probe" "$LIB" "$OUT/$mode.bin" | tee "$OUT/$mode.log"
    grep -Eq '^fromfp ABI versions: [1-9][0-9]* checks passed$' "$OUT/$mode.log"
    cmp -- "$OUT/host.bin" "$OUT/$mode.bin"
    echo "fromfp $mode: $expected result bytes match host libm"
done
sha256sum --check --strict "$OUT/inputs.sha256"
