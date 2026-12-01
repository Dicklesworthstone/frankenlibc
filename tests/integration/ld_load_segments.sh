#!/usr/bin/env bash
# Exercise real linker-produced shared objects through a kernel-launched PIE.
set -eu
loader=$(realpath "${1:?usage: ld_load_segments.sh /path/to/interpreter}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cc=${CC:-cc}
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
#endif
.section .note.GNU-stack,"",%progbits
ASM
cat > aligned.c <<'C'
/* Compile the check in the caller so the compiler cannot fold alignment. */
__attribute__((aligned(2097152))) unsigned char arena[8193];
unsigned char *address(void) { return arena; }
C
cat > probe.c <<'C'
extern unsigned char *address(void);
int probe(void) {
    unsigned char *p = address();
    if ((unsigned long)p % 2097152) return 41;
    if (p[0] || p[4096] || p[8192]) return 42;
    p[8192] = 13;
    return address()[8192] != 13;
}
C
"$cc" -nostdlib -shared -fPIC aligned.c -Wl,-soname,libprobe.so -o libprobe.so
build() {
    "$cc" -nostdlib -fPIE -pie -Wl,-rpath,'$ORIGIN' -Wl,--dynamic-linker,"$loader" \
        start.S probe.c -L. -lprobe -o probe
}
build
./probe

# A file-backed page may end in zero-fill even on a read-only PT_LOAD.
# Make the final file page contain real, nonzero bytes after p_filesz.
cat > readonly.S <<'ASM'
.section .rodata,"a",%progbits
.globl initialized
.type initialized,%object
initialized: .byte 93
.section .zerotail,"a",%nobits
.globl zeroes
.type zeroes,%object
zeroes: .skip 8193
.section .note.GNU-stack,"",%progbits
ASM
cat > readonly.ld <<'LD'
PHDRS {
    headers PT_LOAD FILEHDR PHDRS FLAGS(4);
    constants PT_LOAD FLAGS(4);
    data PT_LOAD FLAGS(6);
    dynamic PT_DYNAMIC FLAGS(6);
}
SECTIONS {
    . = SIZEOF_HEADERS;
    .hash : { *(.hash) } :headers
    .gnu.hash : { *(.gnu.hash) } :headers
    .dynsym : { *(.dynsym) } :headers
    .dynstr : { *(.dynstr) } :headers
    . = ALIGN(CONSTANT (MAXPAGESIZE));
    .rodata : { *(.rodata) } :constants
    .zerotail (NOLOAD) : { *(.zerotail) } :constants
    . = ALIGN(CONSTANT (MAXPAGESIZE));
    .dynamic : { *(.dynamic) } :data :dynamic
    /DISCARD/ : { *(.note*) }
}
LD
"$cc" -nostdlib -shared -fPIC readonly.S -Wl,--build-id=none,-T,readonly.ld,-soname,libprobe.so -o libprobe.so
python3 - <<'PY'
import struct
from pathlib import Path
p = Path("libprobe.so")
buf = bytearray(p.read_bytes())
phoff, = struct.unpack_from("<Q", buf, 32)
entsize, count = struct.unpack_from("<HH", buf, 54)
for i in range(count):
    kind, flags, off, _, _, fsize, msize, _ = struct.unpack_from("<IIQQQQQQ", buf, phoff+i*entsize)
    if kind == 1 and flags == 4 and fsize == 1 and msize > 8192:
        buf[off+1:off+33] = bytes([0xab])*32
        break
else:
    raise RuntimeError("read-only segment lacks the required file and zero-fill geometry")
p.write_bytes(buf)
PY
cat > probe.c <<'C'
extern const volatile unsigned char initialized, zeroes[];
int probe(void) {
    return initialized != 93 || zeroes[0] || zeroes[31] || zeroes[4095] || zeroes[8192];
}
C
# PIC keeps the data in the provider and avoids an executable COPY relocation.
"$cc" -nostdlib -pie -fPIC -Wl,-rpath,'$ORIGIN' -Wl,--dynamic-linker,"$loader" \
    start.S probe.c -L. -lprobe -o probe
./probe
