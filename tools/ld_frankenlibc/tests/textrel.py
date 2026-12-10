"""Exercise read-only RELA and packed RELR writes under both ELF interpreters."""
import os
from pathlib import Path
import re
import select
import shlex
import struct
import subprocess
import sys
import tempfile


def keep_marker(path, keep):
    """GNU ld emits both indications; test that each is sufficient on its own."""
    image = bytearray(path.read_bytes())
    phoff, = struct.unpack_from("<Q", image, 32)
    stride, count = struct.unpack_from("<HH", image, 54)
    for ph in range(phoff, phoff + stride * count, stride):
        if struct.unpack_from("<I", image, ph)[0] != 2:
            continue
        start, = struct.unpack_from("<Q", image, ph + 8)
        size, = struct.unpack_from("<Q", image, ph + 32)
        seen = set()
        for pos in range(start, start + size, 16):
            tag, value = struct.unpack_from("<QQ", image, pos)
            if tag == 0:
                break
            if tag == 22:
                seen.add("tag")
                if keep == "flags":
                    struct.pack_into("<Q", image, pos, 24)  # DT_BIND_NOW
            if tag == 30 and value & 4:
                seen.add("flags")
                if keep == "tag":
                    struct.pack_into("<Q", image, pos + 8, value & ~4)
        assert seen == {"tag", "flags"}, (path, seen)
    path.write_bytes(image)


def run(program):
    with subprocess.Popen([program], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env={}) as child:
        try:
            assert select.select([child.stdout], [], [], 5)[0], "startup timed out"
            slots = struct.unpack("=4Q", child.stdout.read(32))
            ranges = []
            for line in Path(f"/proc/{child.pid}/maps").read_text().splitlines():
                addresses, protection = line.split()[:2]
                start, end = (int(x, 16) for x in addresses.split("-"))
                ranges.append((start, end, protection))
            with open(f"/proc/{child.pid}/mem", "rb", buffering=0) as memory:
                for i, address in enumerate(slots):
                    perms = next(p for start, end, p in ranges if start <= address < end)
                    assert perms == ("r-xp" if i % 2 else "r--p"), (i, perms)
                    for slot in range(1 if i % 2 else 9):
                        memory.seek(address + 8 * slot)
                        target, = struct.unpack("=Q", memory.read(8))
                        memory.seek(target)
                        value, = struct.unpack("=Q", memory.read(8))
                        assert value == (42 if i % 2 else 39), (i, slot, value)
            child.communicate(b"x", timeout=5)
            assert child.returncode == 0
        finally:
            if child.poll() is None:
                child.kill()


def test_shared_page_textrel(cc, candidate, root):
    """Verify overlapping PF_R|PF_X and PF_R|PF_W PT_LOAD segments sharing a
    single 4 KiB page preserve write permissions after DT_TEXTREL restore."""
    ld_script = root / "shared_page.ld"
    ld_script.write_text(
        "PHDRS {\n"
        "  text PT_LOAD FILEHDR PHDRS FLAGS(5);\n"
        "  data PT_LOAD FLAGS(6);\n"
        "  dynamic PT_DYNAMIC FLAGS(6);\n"
        "}\n"
        "SECTIONS {\n"
        "  . = SIZEOF_HEADERS;\n"
        "  .hash : { *(.hash) } :text\n"
        "  .gnu.hash : { *(.gnu.hash) } :text\n"
        "  .dynsym : { *(.dynsym) } :text\n"
        "  .dynstr : { *(.dynstr) } :text\n"
        "  .rela.dyn : { *(.rela.dyn) } :text\n"
        "  .text : { *(.text*) } :text\n"
        "  .data ALIGN(16) : { *(.data*) } :data\n"
        "  .dynamic ALIGN(16) : { *(.dynamic) } :data :dynamic\n"
        "  .got ALIGN(16) : { *(.got*) } :data\n"
        "  .bss ALIGN(16) : { *(.bss*) } :data\n"
        "}\n"
    )
    dso_src = root / "shared_dso.S"
    dso_src.write_text(
        ".data\n"
        ".balign 8\n"
        "rw_cell: .quad 11\n"
        ".text\n"
        ".balign 8\n"
        "text_ptr: .quad rw_cell\n"
        ".balign 4\n"
        ".global shared_bump\n"
        "shared_bump:\n"
        "#if defined(__x86_64__)\n"
        "    mov text_ptr(%rip), %rax\n"
        "    addq $31, (%rax)\n"
        "    mov (%rax), %rax\n"
        "    ret\n"
        "#elif defined(__aarch64__)\n"
        "    adr x1, text_ptr\n"
        "    ldr x1, [x1]\n"
        "    ldr x0, [x1]\n"
        "    add x0, x0, #31\n"
        "    str x0, [x1]\n"
        "    ret\n"
        "#endif\n"
        ".section .note.GNU-stack,\"\"\n"
    )
    prog_src = root / "shared_prog.S"
    prog_src.write_text(
        ".text\n"
        ".global _start\n"
        "_start:\n"
        "#if defined(__x86_64__)\n"
        "    call shared_bump@PLT\n"
        "    cmp $42, %rax\n"
        "    sete %dil\n"
        "    xor $1, %edi\n"
        "    mov $60, %eax\n"
        "    syscall\n"
        "#elif defined(__aarch64__)\n"
        "    bl shared_bump\n"
        "    sub x0, x0, #42\n"
        "    mov x8, #93\n"
        "    svc 0\n"
        "#endif\n"
        ".section .note.GNU-stack,\"\"\n"
    )
    dso = root / "libsharedpage.so"
    subprocess.run(
        [*cc, "-nostdlib", "-shared", "-Wl,-z,notext,-z,max-page-size=4096",
         f"-Wl,-T,{ld_script}", dso_src, "-o", dso],
        check=True,
    )
    # Confirm the DSO genuinely has DT_TEXTREL and overlapping R E + RW PT_LOAD on one page.
    ph = subprocess.check_output(["readelf", "-lW", dso], text=True)
    loads = []
    for line in ph.splitlines():
        parts = line.split()
        if parts and parts[0] == "LOAD":
            vaddr = int(parts[2], 16)
            memsz = int(parts[5], 16)
            loads.append((vaddr >> 12, (vaddr + memsz - 1) >> 12))
    assert len(loads) == 2 and loads[0][1] >= loads[1][0], (loads, ph)
    # Modern glibc ld-linux rejects two PT_LOAD segments sharing a virtual page at
    # map time, whereas ld-frankenlibc admits them (and on 64 KiB-page kernels
    # 4 KiB-aligned segments legitimately share a page): verify ld-frankenlibc
    # restores the OR'd PF_R|PF_W|PF_X permissions across DT_TEXTREL rather than
    # downgrading the shared page to PF_R|PF_X and crashing on the data write.
    prog = root / "shared_prog"
    subprocess.run(
        [*cc, "-nostdlib", "-pie", prog_src, "-L" + str(root), "-lsharedpage",
         "-Wl,-rpath,$ORIGIN", "-Wl,--dynamic-linker," + str(candidate), "-o", prog],
        check=True,
    )
    res = subprocess.run([prog], env={}, timeout=5)
    assert res.returncode == 0, f"{candidate}: shared-page textrel failed rc={res.returncode}"
    print(f"{candidate}: shared-page textrel: passed")


def main():
    candidate = Path(sys.argv[1]).resolve(strict=True)
    header = subprocess.check_output(["readelf", "-lW", sys.executable], text=True)
    oracle = re.search(r"Requesting program interpreter: ([^\]]+)", header).group(1)
    source = Path(__file__).resolve().with_suffix(".S")
    cc = shlex.split(os.environ.get("CC", "cc"))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        dso, program = root / "libtables.so", root / "program"
        for packed in (False, True):
            flags = ["-Wl,-z,pack-relative-relocs"] if packed else []
            for marker in ("tag", "flags"):
                subprocess.run([*cc, "-nostdlib", "-shared", "-DPROVIDER", source,
                                "-Wl,-z,notext", *flags, "-o", dso], check=True)
                keep_marker(dso, marker)
                for loader in (oracle, candidate):
                    subprocess.run([*cc, "-nostdlib", "-pie", source, "-L" + tmp, "-ltables",
                                    "-Wl,-E,-rpath,$ORIGIN,-z,notext", *flags,
                                    "-Wl,--dynamic-linker," + str(loader), "-o", program], check=True)
                    keep_marker(program, marker)
                    for image in (dso, program):
                        tags = subprocess.check_output(["readelf", "-Wd", image], text=True)
                        assert ("(RELR)" in tags) == packed
                    run(program)
                    print(f"{loader}: packed={packed}, marker={marker}: passed")
        test_shared_page_textrel(cc, candidate, root)


if __name__ == "__main__":
    main()
