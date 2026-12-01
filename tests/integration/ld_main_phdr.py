"""Kernel-launch fixed and position-independent ELF images with optional PT_PHDR."""
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys
import tempfile


def omit_phdr(source, dest, move_table):
    data = bytearray(source.read_bytes())
    phoff, shoff = struct.unpack_from("<QQ", data, 32)
    phstride, phnum, shstride, shnum, shstr = struct.unpack_from("<HHHHH", data, 54)
    table = bytearray(data[phoff:phoff + phnum * phstride])
    slots = [i * phstride for i in range(phnum)]
    pointer, = [off for off in slots if struct.unpack_from("<I", table, off)[0] == 6]
    struct.pack_into("<I", table, pointer, 0)
    if move_table:
        strings, = struct.unpack_from("<Q", data, shoff + shstr * shstride + 24)
        sections = [shoff + i * shstride for i in range(shnum)]
        section, = [s for s in sections if data.startswith(
            b".phdr_space\0", strings + struct.unpack_from("<I", data, s)[0])]
        offset, size = struct.unpack_from("<QQ", data, section + 24)
        assert offset >= 4096 and size >= len(table)
        phoff = offset
        struct.pack_into("<Q", data, 32, phoff)
    data[phoff:phoff + len(table)] = table
    dest.write_bytes(data)
    dest.chmod(0o755)


def main():
    candidate = Path(sys.argv[1]).resolve(strict=True)
    headers = subprocess.check_output(["readelf", "-lW", sys.executable], text=True)
    oracle = re.search(r"Requesting program interpreter: ([^\]]+)", headers).group(1)
    cc = shlex.split(os.environ.get("CC", "cc"))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "provider.c").write_text("""
static int state;
__attribute__((constructor)) static void initialize(void) { state = 317; }
int result(void) { return state; }
""")
        (root / "main.c").write_text("""
extern int result(void);
static int (*volatile link_time_pointer)(void) = result;
__attribute__((section(".phdr_space"), aligned(4096), used))
static const unsigned char space[8192] = {1};
int check(void) { return link_time_pointer() != 317; }
""")
        (root / "start.S").write_text("""
.globl _start
_start:
#if defined(__x86_64__)
    call check
    mov %eax, %edi
    mov $60, %eax
    syscall
#elif defined(__aarch64__)
    bl check
    mov x8, #93
    svc #0
#endif
.section .note.GNU-stack,"",%progbits
""")

        def build(*args):
            subprocess.run([*cc, "-nostdlib", *args], cwd=root, check=True)

        def exercise(path):
            subprocess.run([str(path)], cwd=root, check=True, timeout=5)

        build("-fPIC", "-shared", "provider.c", "-Wl,-soname,libprobe.so", "-o", "libprobe.so")
        for flags in ("-pie", "-no-pie"):
            for loader in (oracle, candidate):
                build("-fPIE", flags, "start.S", "main.c", "-L.", "-lprobe", "-Wl,-rpath,$ORIGIN",
                      "-Wl,--dynamic-linker," + str(loader), "-o", "program")
                exercise(root / "program")
            for move in (False, True):
                omit_phdr(root / "program", root / "without-phdr", move)
                exercise(root / "without-phdr")
                print(f"PASS {flags}, PT_PHDR omitted, moved table={move}")


if __name__ == "__main__":
    main()
