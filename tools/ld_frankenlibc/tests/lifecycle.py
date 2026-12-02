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

        # INITFIRST runs before even the executable's preinit array. Only the
        # last newly mapped marked object receives priority; finalization still
        # follows dependency lifetime, independently of constructor priority.
        cases = [
            ("unmarked", False, False, ("-lbase", "-lparent"), b"PBCDM"),
            ("provider-first", True, False, ("-lbase", "-lparent"), b"BCPDM"),
            ("consumer-first", False, True, ("-lbase", "-lparent"), b"DPBCM"),
            ("both-base-parent", True, True, ("-lbase", "-lparent"), b"DPBCM"),
            ("both-parent-base", True, True, ("-lparent", "-lbase"), b"BCPDM"),
        ]
        for label, base_first, parent_first, needed, initialized in cases:
            build("-shared", "-fPIC", "-DBASE", str(source),
                  "-Wl,-init,legacy_init,-fini,legacy_fini", "-Wl,-soname,libbase.so",
                  *(["-Wl,-z,initfirst"] if base_first else []), "-o", "libbase.so")
            build("-shared", "-fPIC", "-DPARENT", str(source), "-L.", "-lbase",
                  "-Wl,-rpath,$ORIGIN", "-Wl,-soname,libparent.so",
                  *(["-Wl,-z,initfirst"] if parent_first else []), "-o", "libparent.so")
            for library, marked in [("libbase.so", base_first), ("libparent.so", parent_first)]:
                dynamic = subprocess.check_output(["readelf", "-dW", library], cwd=tmp, text=True)
                assert ("INITFIRST" in dynamic) == marked, (label, library, dynamic)
            # The provider is also requested directly, before its dependent in
            # most cases. Reversing mapping order is not dependency traversal.
            for loader in (system, candidate):
                build("-fPIE", "-pie", str(source), "-L.", "-Wl,--no-as-needed",
                      *needed, "-Wl,-rpath,$ORIGIN", "-Wl,-E",
                      "-Wl,--dynamic-linker," + str(loader), "-o", "program")
                for arg, finalized in [("x", b""), ("xf", b"mdcbf"), ("xf2", b"mdcbf")]:
                    expected = initialized + finalized
                    result = subprocess.run(["./program", arg], cwd=tmp, env={"MARKER": "yes"},
                                            capture_output=True, timeout=5, check=True)
                    assert result.stdout == expected, (
                        str(loader), label, arg, result.stdout, expected, result.stderr)
                    print(f"{loader}: {label}: {result.stdout.decode()}")


if __name__ == "__main__":
    main()
