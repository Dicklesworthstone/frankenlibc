#!/usr/bin/env bash
# Test named dynamic IFUNC relocations and a local IRELATIVE in a freestanding PIE.
set -euo pipefail
loader=$(realpath "${1:?usage: ld_ifunc.sh /path/to/interpreter}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cc=${CC:-cc}
cat > provider.c <<'C'
typedef int (*function)(void);
static int good(void) { return 37; }
static int bad(void) { return 12; }
static int selection = 37;
static int *volatile selected = &selection;
#if defined(__aarch64__)
static function choose(unsigned long hwcap, const unsigned long *info)
{
    if (!(hwcap & (1ul << 62)) || info[0] < 3 * sizeof(*info) ||
        info[1] != (hwcap & ~(1ul << 62))) return bad;
#else
static function choose(void)
{
#endif
    return *selected == 37 ? good : bad;
}
static function choose_null(void) { return (function)0; }
int unavailable(void) __attribute__((ifunc("choose_null")));
int via_plt(void) __attribute__((ifunc("choose")));
int via_got(void) __attribute__((ifunc("choose")));
int via_data(void) __attribute__((ifunc("choose")));
int overridden(void) __attribute__((ifunc("choose")));
static int local(void) __attribute__((ifunc("choose")));
int (*volatile local_entry)(void) = local;
int (*volatile overridden_entry)(void) = overridden;
int (*volatile copied)(void) = via_data;
int run_local(void) { return local_entry(); }
int run_override(void) { return overridden_entry(); }
C
cat > main.c <<'C'
extern int via_plt(void), via_got(void), via_data(void), run_local(void), run_override(void);
extern int got_call(void);
extern int (*volatile copied)(void);
int overridden(void) { return 5; }
extern int unavailable(void);
static int (*volatile null_pointer)(void) = unavailable;
static int (*volatile data_pointer)(void) = via_data;
static char *volatile offset_pointer = (char *)via_data + 3;
int probe(void)
{
    if (via_plt() != 37) return 1;
    if (got_call() != 37) return 2;
    if (data_pointer() != 37 || (char *)data_pointer + 3 != offset_pointer) return 3;
    if (run_local() != 37) return 4;
    if (run_override() != 5) return 5;
    if (copied == 0 || copied() != 37) return 6;
    if (null_pointer) return 7;
    return 0;
}
C
cat > got.c <<'C'
extern int via_got(void);
int got_call(void) { return via_got(); }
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
flags=(-ffreestanding -fno-stack-protector -O2 -fPIC)
"$cc" "${flags[@]}" -shared -nostdlib -Wl,--hash-style=gnu,-z,now,-soname,libchoices.so provider.c -o libchoices.so
"$cc" "${flags[@]}" -fno-plt -c got.c -o got.o
"$cc" "${flags[@]}" -pie -nostdlib -Wl,-z,now,--export-dynamic -Wl,--dynamic-linker,"$loader" \
    -Wl,-rpath,'$ORIGIN' start.S main.c got.o -L. -lchoices -o program
readelf -rW program > program.relocs
grep -E 'JUMP_SLOT.*via_plt' program.relocs > /dev/null
grep -E 'GLOB_DAT.*via_got' program.relocs > /dev/null
grep -E '(ABS64|X86_64_64).*via_data' program.relocs > /dev/null
readelf -rW libchoices.so > provider.relocs
grep -q 'IRELATIVE' provider.relocs
./program
# A position-dependent program copies this exported data pointer out of the
# provider. The provider's own indirect relocation must already be complete.
"$cc" "${flags[@]}" -shared -nostdlib -Wl,--hash-style=sysv,-z,now,-soname,libchoices.so provider.c -o libchoices.so
"$cc" "${flags[@]}" -fno-pic -no-pie -nostdlib -Wl,-z,now,--export-dynamic -Wl,--dynamic-linker,"$loader" \
    -Wl,-rpath,'$ORIGIN' start.S main.c got.o -L. -lchoices -o copied-program
readelf -rW copied-program > copied.relocs
grep -E 'COPY.*copied' copied.relocs > /dev/null
./copied-program
