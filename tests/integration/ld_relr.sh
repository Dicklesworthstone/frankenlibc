#!/usr/bin/env bash
# Exercise packed and ordinary relocations through a real kernel PT_INTERP.
# Pass the absolute path of the freshly linked ELF interpreter.
set -euo pipefail
loader=$(realpath "${1:?usage: ld_relr.sh /path/to/interpreter}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cc=${CC:-cc}
cat > table.c <<'C'
/* Leave holes between relocated words, cross two 63-word bitmap boundaries,
   and force a second address entry after a large unoccupied span. */
static int values[5];
static int *volatile slots[513] = {
    [0] = &values[0], [1] = &values[1], [63] = &values[2],
    [65] = &values[3], [125] = &values[4], [512] = &values[1]
};

#ifdef PROVIDER
int provider_value;
int provider(void)
#else
extern int provider(void);
extern int provider_value;
static int *volatile external_pointer = &provider_value;
int probe(void)
#endif
{
    if (slots[0] != values || slots[1] != values + 1 || slots[63] != values + 2 ||
        slots[65] != values + 3 || slots[125] != values + 4 || slots[512] != values + 1 ||
        slots[2] || slots[64] || slots[126] || slots[511])
#ifdef PROVIDER
        return 7;
    return 0;
#else
        return 9;
    if (external_pointer != &provider_value)
        return 11;
    return provider();
#endif
}
C
cat > start.S <<'ASM'
.globl _start
_start:
#if defined(__x86_64__)
    call probe
    mov %eax,%edi
    mov $60,%eax
    syscall
#elif defined(__aarch64__)
    bl probe
    mov x8, #93
    svc #0
#else
#error unsupported loader architecture
#endif
.section .note.GNU-stack,"",%progbits
ASM
"$cc" -ffreestanding -fno-stack-protector -fPIC -O2 -DPROVIDER -c table.c -o provider.o
"$cc" -ffreestanding -fno-stack-protector -fPIC -O2 -c table.c -o main.o
"$cc" -c start.S -o start.o
for library in pack nopack; do
    "$cc" -shared -nostdlib -Wl,-soname,libtable.so -Wl,-z,"${library}-relative-relocs" \
        provider.o -o libtable.so
    if [[ $library == pack ]]; then
        readelf -dW libtable.so > dso.tags
        grep -q '(RELR)' dso.tags
    fi
    for program in pack nopack; do
        "$cc" -pie -nostdlib -Wl,--dynamic-linker,"$loader" -Wl,-z,"${program}-relative-relocs" \
            -Wl,-rpath,'$ORIGIN' start.o main.o -L. -ltable -o probe
        if [[ $program == pack ]]; then
            readelf -dW probe > main.tags
            grep -q '(RELR)' main.tags
        fi
        ./probe || { rc=$?; echo "PIE=$program DSO=$library: exit $rc" >&2; exit "$rc"; }
    done
done
