"""Compare kernel-launched, libc-free PIE initialization under GNU and the candidate loader."""
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path


def main():
    candidate = Path(sys.argv[1]).resolve(strict=True)
    headers = subprocess.check_output(["readelf", "-lW", sys.executable], text=True)
    system = re.search(r"Requesting program interpreter: ([^\]]+)", headers).group(1)
    source = Path(__file__).with_suffix(".c").resolve()
    cc = shlex.split(os.environ.get("CC", "cc"))
    with tempfile.TemporaryDirectory() as tmp:
        def build(*flags):
            subprocess.run([*cc, "-nostdlib", "-fno-stack-protector", *flags],
                           cwd=tmp, check=True)

        build("-shared", "-fPIC", "-DBASE", str(source), "-Wl,-init,legacy_init,-fini,legacy_fini",
              "-Wl,-soname,libbase.so", "-o", "libbase.so")
        build("-shared", "-fPIC", "-DPARENT", str(source), "-L.", "-lbase",
              "-Wl,-rpath,$ORIGIN", "-Wl,-soname,libparent.so", "-o", "libparent.so")
        # The dependency is also requested directly, before its dependent. Reverse
        # breadth-first load order would initialize libparent before libbase.
        for loader in (system, candidate):
            build("-fPIE", "-pie", str(source), "-L.", "-Wl,--no-as-needed",
                  "-lbase", "-lparent", "-Wl,-rpath,$ORIGIN", "-Wl,-E",
                  "-Wl,--dynamic-linker," + str(loader), "-o", "program")
            for arg, expected in [("x", b"PBCDM"), ("xf", b"PBCDMmdcbf"),
                                  ("xf2", b"PBCDMmdcbf")]:
                result = subprocess.run(["./program", arg], cwd=tmp, env={"MARKER": "yes"},
                                        capture_output=True, timeout=5, check=True)
                assert result.stdout == expected, (str(loader), result.stdout, result.stderr)
                print(f"{loader}: {result.stdout.decode()}")


if __name__ == "__main__":
    main()
