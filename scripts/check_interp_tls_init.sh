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
    x86_64) desc=-mtls-dialect=gnu2; traditional=-mtls-dialect=gnu ;;
    aarch64) desc=-mtls-dialect=desc; traditional=-mtls-dialect=trad ;;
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

# Traditional GD/LD calls the linker through the PLT. Link to each interpreter
# as a DSO so its ELF identity appears in DT_NEEDED just as in deployed binaries.
for interp in "$host" "$candidate"; do
    for model in global-dynamic local-dynamic; do
        "$cc" -std=gnu11 -Wall -Wextra -Werror -O2 -nostdlib -fPIC -shared \
            -DTLS_PROVIDER -DTLS_TRADITIONAL -ftls-model="$model" "$traditional" -Wl,-soname,libtlsfixture.so \
            "$src" "$interp" -o "$work/libtlsfixture.so"
        "$cc" -std=gnu11 -Wall -Wextra -Werror -O2 -nostdlib -fPIC -pie \
            -DTLS_TRADITIONAL -ftls-model=local-exec -Wl,-E,-rpath,"$work",--dynamic-linker,"$interp" \
            "$src" -L"$work" -ltlsfixture "$interp" -o "$work/fixture"
        env -u LD_PRELOAD -u LD_LIBRARY_PATH "$work/fixture"
        echo "PASS traditional $model $interp"
    done
done
