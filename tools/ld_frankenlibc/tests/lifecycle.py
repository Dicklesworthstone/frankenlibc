"""Compare libc-free PIE initialization under GNU and the candidate loader.

The capacity case loads 520 real DSOs, including a few static TLS modules, in a
dependency chain. It verifies every constructor, function call, destructor and
debugger-list entry in kernel and direct invocation, with duplicate preloads.
An optional --baseline loader must reject the old fixed object capacity.
"""
import argparse
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path


def capacity(build, root, source, system, candidate, baseline):
    count = 520
    print(f"Building {count} distinct dependency-chain DSOs", flush=True)
    for index in reversed(range(count)):
        needed = [f"-lcapacity-{index + 1}"] if index + 1 < count else []
        build("-shared", "-fPIC", "-ffreestanding", "-O1", "-ftls-model=initial-exec",
              f"-DGRAPH_COUNT={count}", f"-DGRAPH_INDEX={index}",
              f"-DGRAPH_NEXT={index + 1}", str(source), "-L.", *needed,
              "-Wl,-rpath,$ORIGIN", f"-Wl,-soname,libcapacity-{index}.so",
              "-o", f"libcapacity-{index}.so")

    # A repeated name and another path to the same inode must share the loaded
    # object even after either discovery vector has grown several times.
    aliases = root / "aliases"
    aliases.mkdir()
    alias = aliases / "libcapacity-300.so"
    os.link(root / alias.name, alias)
    preload = f"{alias}:{root / alias.name}:{root / 'libcapacity-0.so'}"
    cases = 0
    for label, loader in [("GNU", system), ("candidate", candidate)]:
        build("-fPIE", "-pie", "-ffreestanding", "-O1", f"-DGRAPH_COUNT={count}",
              str(source), "-L.", "-lcapacity-0", "-Wl,-rpath,$ORIGIN",
              "-Wl,-rpath-link,.", "-Wl,-E", "-Wl,--dynamic-linker," + str(loader),
              "-o", "capacity-program")
        program = root / "capacity-program"
        dynamic = subprocess.check_output(["readelf", "-dW", program], text=True)
        assert re.findall(r"\(NEEDED\).*?\[([^]]+)\]", dynamic) == ["libcapacity-0.so"], dynamic
        for direct in (False, True):
            command = [str(loader), str(program), "x"] if direct else [str(program), "x"]
            for duplicate in (False, True):
                env = {"MARKER": "yes", "LD_LIBRARY_PATH": str(root)}
                if duplicate:
                    env["LD_PRELOAD"] = preload
                result = subprocess.run(command, cwd=root, env=env, capture_output=True,
                                        timeout=20, check=False)
                context = (label, "direct" if direct else "kernel", duplicate)
                assert result.returncode == 0 and result.stdout == b"capacity:PASS\n" and not result.stderr, (
                    context, result.returncode, result.stdout, result.stderr)
                cases += 1
                print(f"{label}: capacity {count}: {context[1]} duplicate_preload={duplicate}: PASS",
                      flush=True)
    if baseline:
        result = subprocess.run([str(baseline), str(program), "x"], cwd=root,
                                env={"MARKER": "yes", "LD_LIBRARY_PATH": str(root)},
                                capture_output=True, timeout=20, check=False)
        assert result.returncode > 0 and not result.stdout and (
            b"too many startup shared objects" in result.stderr), (
                "baseline capacity rejection", result.returncode, result.stdout, result.stderr)
        print(f"baseline: capacity {count}: clean rejection observed", flush=True)
    print(f"capacity: {cases} passed (GNU 4, candidate 4)", flush=True)


def kernel_refusals(build, root, source, candidate):
    # The unmodified program just ran under the candidate via PT_INTERP.
    # Exercise GNU linker output independently of the direct-invocation
    # mutations. No host interpreter or shell should handle these requests.
    build("-shared", "-fPIC", "-DBASE", str(source), "-Wl,--filter,libbase.so",
          "-o", "libfilter.so")
    build("-fPIE", "-pie", str(source), "-L.", "-lparent", "-lbase",
          "-Wl,-rpath,$ORIGIN", "-Wl,-E", "-Wl,--dynamic-linker," + str(candidate),
          "-Wl,--audit,libtrace.so", "-o", "audited")
    for path, tag in [("libfilter.so", "FILTER"), ("audited", "AUDIT")]:
        table = subprocess.check_output(["readelf", "-dW", path], cwd=root, text=True)
        assert f"({tag})" in table, (path, table)
    def refused(result, reason):
        assert result.returncode == 127 and not result.stdout, (reason, result)
        assert result.stderr == b"ld-frankenlibc: " + reason + b"\n", (reason, result)
        print(f"candidate: kernel: {reason.decode()}: PASS")

    options = dict(cwd=root, capture_output=True, timeout=5, check=False)
    refused(subprocess.run(["./audited", "x"], env={"MARKER": "yes"}, **options),
            b"unsupported ELF requirement DT_AUDIT")
    for env, reason in [
        ({"LD_PRELOAD": str(root / "libfilter.so")}, b"unsupported ELF requirement DT_FILTER"),
        ({"LD_AUDIT": "libtrace.so"}, b"unsupported loader request LD_AUDIT"),
    ]:
        refused(subprocess.run(["./program", "x"], env={"MARKER": "yes", **env}, **options), reason)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--baseline", type=Path)
    args = parser.parse_args()
    candidate = args.candidate.resolve(strict=True)
    baseline = args.baseline.resolve(strict=True) if args.baseline else None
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
        kernel_refusals(build, Path(tmp), source, candidate)
        capacity(build, Path(tmp), source, system, candidate, baseline)


if __name__ == "__main__":
    main()
