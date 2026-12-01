#!/usr/bin/env bash
# Exercise the product CRT with real GNU libc, and its seven-argument ABI
# under both interpreters with a small freestanding provider.
set -euo pipefail
owned=$(realpath "${1:?usage: ld_c_start.sh /path/to/ld-frankenlibc.so}")
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cc=${CC:-cc}
host=$(readelf -lW /bin/sh | sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p')
driver="$root/scripts/link_standalone.py"

# GNU's actual __libc_start_main owns executable initialization and exit.
cat > gnu.c <<'C'
#include <string.h>
#include <unistd.h>
static void pre(int n, char **v, char **e) {
    if (n == 2 && v[n] == 0 && e == v + n + 1) write(1, "P", 1);
}
__attribute__((section(".preinit_array"), used)) static void (*p)(int, char **, char **) = pre;
__attribute__((constructor)) static void init(void) { write(1, "C", 1); }
__attribute__((destructor)) static void fini(void) { write(1, "F", 1); }
int main(int argc, char **argv, char **envp) {
    if (argc != 2 || strcmp(argv[1], "arg") || !envp[0]) return 1;
    write(1, "M", 1);
    return 47;
}
C
python3 "$driver" --interpreter "$host" --libc "$("$cc" -print-file-name=libc.so.6)" \
    -o gnu -- gnu.c
rc=0
trace=$(./gnu arg) || rc=$?
[[ $rc == 47 && $trace == PCMF ]]

# This DSO supplies only the startup call and a trace. It checks argument
# placement, stack alignment and the loader's actual finalizer callback.
cat > entry.S <<'ASM'
.text
.globl __libc_start_main
.type __libc_start_main,%function
__libc_start_main:
#if defined(__x86_64__)
    mov %rsp,%rax
    and $15,%eax
    cmp $8,%eax
    jne 1f
    jmp probe
1:  ud2
#elif defined(__aarch64__)
    mov x9,sp
    tst x9,#15
    b.ne 1f
    b probe
1:  brk #0
#endif
.hidden probe
.section .note.GNU-stack,"",%progbits
ASM
cat > provider.c <<'C'
static int trace;
void event(int expected) { trace = trace == expected - 1 ? expected : -100; }
__attribute__((constructor)) static void init(void) { event(2); }
__attribute__((destructor)) static void fini(void) { event(5); }

__attribute__((noreturn)) static void finish(int status) {
#if defined(__x86_64__)
    __asm__ volatile("syscall" :: "a"(231L), "D"((long)status) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long n __asm__("x8") = 94;
    register long arg __asm__("x0") = status;
    __asm__ volatile("svc 0" :: "r"(n), "r"(arg) : "memory");
#endif
    __builtin_unreachable();
}
void probe(int (*app)(int, char **, char **), int n, char **v, void *initfn,
           void *finifn, void (*loader_fini)(void), unsigned long *stack_end) {
    if (!app || n != 2 || !v || v[n] || initfn || finifn || !loader_fini || trace != 2)
        finish(61);
#if defined(__x86_64__)
    if ((void *)(stack_end + 2) != (void *)v) finish(65);
#elif defined(__aarch64__)
    if ((void *)(stack_end + 1) != (void *)v || *stack_end != 2) finish(65);
#endif
    int rc = app(n, v, v + n + 1);
    loader_fini();
    finish(trace == 5 ? rc : 62);
}
C
cat > app.c <<'C'
extern void event(int);
static void preinit(void) { event(1); }
__attribute__((section(".preinit_array"), used)) static void (*p)(void) = preinit;
__attribute__((destructor)) static void fini(void) { event(4); }
static int same(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}
int main(int n, char **v, char **e) {
    event(3);
    if (n != 2 || !same(v[1], "arg")) return 63;
    for (; *e; ++e)
        if (same(*e, "FL_CRT_CHECK=present")) return 47;
    return 64;
}
C
"$cc" -ffreestanding -fno-stack-protector -fPIC -shared -nostdlib \
    -Wl,-soname,libprobe.so entry.S provider.c -o libprobe.so
for interp in "$host" "$owned"; do
    python3 "$driver" --interpreter "$interp" --libc "$work/libprobe.so" -o app -- app.c
    rc=0
    env -u LD_LIBRARY_PATH -u LD_PRELOAD FL_CRT_CHECK=present ./app arg || rc=$?
    [[ $rc == 47 ]] || { echo "CRT under $interp exited $rc" >&2; exit 1; }
done

# A compiler argument which introduces an undeclared DSO must fail before
# replacing the previous good output.
echo 'int extra(void) { return 1; }' > extra.c
"$cc" -fPIC -shared -nostdlib -Wl,-soname,libextra.so extra.c -o libextra.so
cp app before
if python3 "$driver" --interpreter "$owned" --libc "$work/libprobe.so" -o app \
        -- app.c -Wl,--no-as-needed "$work/libextra.so" 2>reject.log; then
    echo "undeclared DSO was accepted" >&2
    exit 1
fi
grep -q 'unexpected executable dependencies' reject.log
cmp before app

# The linker embeds an interpreter pathname without checking its machine.
cp "$host" wrong-machine.so
python3 - <<'PY'
import struct
with open("wrong-machine.so", "r+b") as elf:
    elf.seek(18)
    machine = struct.unpack("<H", elf.read(2))[0]
    elf.seek(18)
    elf.write(struct.pack("<H", 183 if machine == 62 else 62))
PY
if python3 "$driver" --interpreter "$work/wrong-machine.so" --libc "$work/libprobe.so" \
        -o app -- app.c 2>reject.log; then
    echo "wrong-machine interpreter was accepted" >&2
    exit 1
fi
grep -q 'interpreter architecture' reject.log
cmp before app
echo "PASS: ordinary PIE startup, GNU constructors, owned loader finalization, and explicit DSO closure"
