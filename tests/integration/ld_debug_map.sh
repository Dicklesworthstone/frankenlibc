#!/usr/bin/env bash
# Exercise the debugger's public ABI through kernel-interpreted ELF files.
set -euo pipefail
loader=$(realpath "${1:?usage: ld_debug_map.sh /path/to/interpreter}")
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cc=${CC:-cc}
host=$(readelf -lW /bin/sh | sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p')
cat > start.S <<'ASM'
.globl _start
_start:
#if defined(__x86_64__)
    mov %rsp,%rdi
    call run
    mov %eax,%edi
    mov $60,%eax
    syscall
#elif defined(__aarch64__)
    mov x0,sp
    bl run
    mov x8,#93
    svc #0
#endif
.section .note.GNU-stack,"",%progbits
ASM
cat > leaf.c <<'C'
#include <link.h>
static int ready;
__attribute__((constructor)) static void init(void) { ready = 1; }
int initialized(void) { return ready; }
ElfW(Dyn) *leaf_dynamic(void) { return _DYNAMIC; }
C
cat > middle.c <<'C'
#include <link.h>
ElfW(Dyn) *middle_dynamic(void) { return _DYNAMIC; }
C
"$cc" -nostdlib -fPIC -shared leaf.c -Wl,-soname,libleaf.so -o libleaf.so
"$cc" -nostdlib -fPIC -shared middle.c -Wl,-soname,libmiddle.so,-rpath,'$ORIGIN',--no-as-needed \
    -L. -lleaf -o libmiddle.so
for ld in "$host" "$loader"; do
    for type in -pie -no-pie; do
        # Include PT_INTERP as a DT_NEEDED in half the cases. Its kernel image
        # must appear exactly once, whether or not a dependency requests it.
        for explicit in no yes; do
            inputs=()
            if [[ $explicit == yes ]]; then inputs+=("$ld"); fi
            "$cc" -nostdlib -fPIE "$type" -Wl,-z,relro,-z,now -Wl,--dynamic-linker,"$ld" \
                -Wl,-rpath,'$ORIGIN' start.S "$root/tools/ld_frankenlibc/tests/debug_map.c" \
                -Wl,--no-as-needed -L. -lmiddle -lleaf "${inputs[@]}" -o probe
            ./probe || { rc=$?; echo "DT_DEBUG failed for $ld $type (explicit $explicit, exit $rc)" >&2; exit "$rc"; }
        done
    done
done
echo "PASS: GNU and owned DT_DEBUG lists in preinit and at entry for PIE, ET_EXEC and explicit PT_INTERP dependencies"
