#!/usr/bin/env bash
# Compare the initial thread's relocated TLS images under GNU and owned PT_INTERP.
set -euo pipefail
if [[ $# != 1 || ! -f $1 ]]; then
    echo "Usage: $0 /path/to/ld-frankenlibc.so" >&2
    exit 2
fi
candidate=$(realpath "$1")
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -r "$work"' EXIT
cc=${CC:-cc}
src=$root/tests/integration/fixture_interp_tls_init.c
host=$(readelf -lW /bin/sh | sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p')
case $(uname -m) in
    x86_64) desc=-mtls-dialect=gnu2 ;;
    aarch64) desc=-mtls-dialect=desc ;;
    *) echo "Unsupported native architecture" >&2; exit 2 ;;
esac

for model in initial-exec global-dynamic; do
    "$cc" -std=gnu11 -Wall -Wextra -Werror -O2 -nostdlib -fPIC -shared \
        -DTLS_PROVIDER -ftls-model="$model" "$desc" -Wl,-soname,libtlsfixture.so \
        "$src" -o "$work/libtlsfixture.so"
    for interp in "$host" "$candidate"; do
        "$cc" -std=gnu11 -Wall -Wextra -Werror -O2 -nostdlib -fPIC -pie \
            -ftls-model=local-exec -Wl,-E,-rpath,"$work",--dynamic-linker,"$interp" \
            "$src" -L"$work" -ltlsfixture -o "$work/fixture"
        env -u LD_PRELOAD -u LD_LIBRARY_PATH "$work/fixture"
        echo "PASS $model $interp"
    done
done
