#!/usr/bin/env bash
# Exercise pthread_create with two TLS-bearing startup DSOs under a supplied
# ELF interpreter and libc. Pass the standalone replacement to test FrankenLibC.
set -euo pipefail
interp=$(realpath "${1:?usage: ld_child_tls.sh /path/to/interpreter /path/to/libc.so}")
runtime=$(realpath "${2:?missing libc shared object}")
cc=${CC:-cc}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

cat > provider.c <<'C'
#define JOIN_(a, b) a ## b
#define JOIN(a, b) JOIN_(a, b)
_Alignas(64) static __thread volatile int values[16] = {MARKER};
int JOIN(NAME, _get)(void) { return values[0]; }
void JOIN(NAME, _set)(int value) { values[0] = value; }
C
cat > child.c <<'C'
#include <pthread.h>
#include <stdint.h>
extern int first_get(void), second_get(void);
extern void first_set(int x), second_set(int x);
static __thread volatile int main_value = 119;

static void *child(void *unused) {
    (void)unused;
    if (first_get() != 47 || second_get() != 93 || main_value != 119)
        return (void *)(uintptr_t)1;
    first_set(201);
    second_set(202);
    main_value = 203;
    return (void *)(uintptr_t)(first_get() != 201 || second_get() != 202);
}

int main(void) {
    if (first_get() != 47 || second_get() != 93 || main_value != 119) return 31;
    first_set(101);
    second_set(102);
    main_value = 103;
    for (int i = 0; i < 2; ++i) {
        pthread_t thread;
        void *result;
        if (pthread_create(&thread, 0, child, 0)) return 32;
        if (pthread_join(thread, &result) || result) return 33;
        if (first_get() != 101 || second_get() != 102 || main_value != 103) return 34;
    }
    return 0;
}
C
soname=$(readelf -dW "$runtime" | sed -n 's/.*(SONAME).*\[\(.*\)\]/\1/p')
if [[ -n $soname ]]; then ln -s "$runtime" "$soname"; fi
for name in first second; do
    marker=47
    if [[ $name == second ]]; then marker=93; fi
    "$cc" -std=gnu11 -Wall -Wextra -Werror -O2 -fPIC -nostdlib -shared -ftls-model=initial-exec \
        -DNAME="$name" -DMARKER="$marker" -Wl,-soname,"lib$name.so" provider.c -o "lib$name.so"
done
# The compiler's PIE startup object invokes the selected __libc_start_main.
# Keep libc after both TLS DSOs so address-order and libc-first guesses differ.
"$cc" -std=gnu11 -Wall -Wextra -Werror -O2 -fPIE -pie -nostdlib \
    "$("$cc" -print-file-name=Scrt1.o)" child.c -L. -lfirst -lsecond "$runtime" \
    -Wl,-rpath,"$work",--dynamic-linker,"$interp" -o child
env -u LD_PRELOAD -u LD_LIBRARY_PATH ./child
echo "PASS compiled pthread child TLS with $interp"
