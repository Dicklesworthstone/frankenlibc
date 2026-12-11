#!/usr/bin/env bash
# Verify the owned startup-map v1 handoff against the real GNU negative control.
set -euo pipefail
loader=$(realpath "${1:?usage: ld_startup_map.sh /path/to/interpreter}")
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
    call run
    mov %eax,%edi
    mov $60,%eax
    syscall
#elif defined(__aarch64__)
    bl run
    mov x8,#93
    svc #0
#endif
.section .note.GNU-stack,"",%progbits
ASM
cat > note.S <<'ASM'
.section .note.frankenlibc.startup_map,"a",%note
.balign 4
.long 12,16,3
.asciz "FrankenLibC"
.balign 4
.long 1,8
.quad map_getter_slot - .
.balign 4

.bss
.balign 8
.globl map_getter_slot
.hidden map_getter_slot
.type map_getter_slot,%object
map_getter_slot:
.zero 8
.size map_getter_slot,8
.section .note.GNU-stack,"",%progbits
ASM
cat > provider.c <<'C'
struct object;
extern const struct object *(*volatile map_getter_slot)(void) __attribute__((visibility("hidden")));
extern int verify_map(void);
const struct object *snapshot(void) {
    return map_getter_slot ? map_getter_slot() : 0;
}
static __thread int marker = 37;
int *provider_tls(void) { return &marker; }
static int result = 98;
__attribute__((constructor)) static void init(void) { result = verify_map(); }
int constructor_result(void) { return result; }
C
# Exclude FILEHDR and PHDRS from every PT_LOAD. Both interpreters can execute
# this DSO; an enumerator must retain its original file headers separately.
cat > bare.ld <<'LD'
PHDRS {
    code PT_LOAD FLAGS(5);
    data PT_LOAD FLAGS(6);
    dynamic PT_DYNAMIC FLAGS(6);
}
SECTIONS {
    . = 0x10000;
    .text : { *(.text*) } :code
    .gnu.hash : { *(.gnu.hash) } :code
    .hash : { *(.hash) } :code
    .dynsym : { *(.dynsym) } :code
    .dynstr : { *(.dynstr) } :code
    . = ALIGN(CONSTANT(MAXPAGESIZE));
    .dynamic : { *(.dynamic) } :data :dynamic
    /DISCARD/ : { *(.eh_frame*) *(.note*) }
}
LD
echo 'int bare_value(void) { return 31; }' > bare.c
"$cc" -nostdlib -shared -fPIC -fno-stack-protector -Wl,--build-id=none,-T,bare.ld,-soname,libbare.so bare.c -o libbare.so
"$cc" -nostdlib -shared -fPIC -ftls-model=initial-exec -fno-stack-protector \
    -Wl,-soname,libnote.so provider.c note.S -o libnote.so
python3 - <<'PY'
import struct
from pathlib import Path
data = Path("libbare.so").read_bytes()
off, = struct.unpack_from("<Q", data, 32)
entsz, count = struct.unpack_from("<HH", data, 54)
for idx in range(count):
    kind, _, file_off, _, _, file_sz, _, _ = struct.unpack_from("<IIQQQQQQ", data, off + idx * entsz)
    if kind == 1 and file_off <= off and off + count * entsz <= file_off + file_sz:
        raise RuntimeError("expected a DSO with program headers outside its load segments")
PY
for variant in gnu owned; do
    ld=$host
    if [[ $variant == owned ]]; then ld=$loader; fi
    "$cc" -nostdlib -fPIE -pie -fno-stack-protector -Wl,-z,relro,-z,now,--export-dynamic,-rpath,'$ORIGIN' \
        -Wl,--dynamic-linker,"$ld" start.S "$root/tools/ld_frankenlibc/tests/startup_map.c" \
        -L. -lnote -lbare -o probe
    ./probe "$variant" || { rc=$?; echo "startup-map v1 failed for $variant (exit $rc)" >&2; exit "$rc"; }
done
echo "PASS: GNU leaves the slot empty; owned preinit, constructor, entry and a second TP share the startup map"
