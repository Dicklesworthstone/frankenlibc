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


if __name__ == "__main__":
    main()
