"""Compare libc-free PIE initialization under GNU and the candidate loader.

The capacity case loads 520 real DSOs, including a few static TLS modules, in a
dependency chain. It verifies every constructor, function call, destructor and
debugger-list entry in kernel and direct invocation, with duplicate preloads.
An optional --baseline loader must reject the old fixed object capacity.
Supply --runtime to compare dl_iterate_phdr, startup TLS and reopening the
last DSO with GNU libc using the same dependency chain.
"""
import argparse
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path


def capacity(build, root, source, system, candidate, baseline, runtime):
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
    if runtime:
        # Use the same CRT and executable source for the two libc implementations.
        # Require a basename DT_NEEDED so a missing candidate cannot use host libc.
        crt = source.parents[2] / "crt" / "start.S"
        program = root / "capacity-runtime"
        for label, loader, name, flags in (
            ("GNU", system, "libc.so.6", []),
            ("candidate", candidate, runtime.name,
             [f"-L{runtime.parent}", f"-Wl,-rpath,{runtime.parent}"]),
        ):
            build("-fPIE", "-pie", "-ffreestanding", "-O1", "-DGRAPH_RUNTIME",
                  f"-DGRAPH_COUNT={count}", f"-DGRAPH_LAST={count - 1}", str(crt),
                  str(source), "-L.", "-lcapacity-0", *flags, f"-l:{name}",
                  "-Wl,-rpath,$ORIGIN", "-Wl,-rpath-link,.", "-Wl,-E",
                  "-Wl,--dynamic-linker," + str(loader), "-o", str(program))
            dynamic = subprocess.check_output(["readelf", "-dW", program], text=True)
            assert re.findall(r"\(NEEDED\).*?\[([^]]+)\]", dynamic) == [
                "libcapacity-0.so", name], dynamic
            for direct in (False, True):
                command = [str(loader), str(program), "x"] if direct else [str(program), "x"]
                result = subprocess.run(command, cwd=root, env={"MARKER": "yes"},
                                        capture_output=True, timeout=20, check=False)
                assert result.returncode == 0 and result.stdout == b"capacity-abi:PASS\n" and not result.stderr, (
                    label, direct, result.returncode, result.stdout, result.stderr)
                print(f"{label}: ABI capacity {count} direct={direct}: PASS", flush=True)


def companion_versions(build, root, source, system, candidate):
    # Link against separate objects, then expose one inode at all three names.
    # The versioned import must come from a secondary name. --list checks
    # VERNEED before relocation could independently detect a missing symbol.
    names = ("libutil.so.1", "libanl.so.1", "libresolv.so.2")
    for role in ("base", "parent"):
        build("-c", "-fPIC", "-D" + role.upper(), str(source), "-o", role + ".o")
    for name in names[:-1]:
        build("-shared", "base.o", "-Wl,-soname," + name, "-o", name)
    for version in ("V1", "V2"):
        (root / f"{version}.map").write_text(f"COMPANION_{version} {{ global: parent; }};\n")
    build("-shared", "parent.o", "-Wl,-soname," + names[-1],
          "-Wl,--version-script=V2.map", "-o", names[-1])
    build("-fPIE", "-pie", str(source), "-L.", "-Wl,--no-as-needed",
          *("-l:" + name for name in names), "-Wl,-E", "-Wl,--dynamic-linker," + str(candidate),
          "-o", "companions")
    table = subprocess.check_output(["readelf", "-dVW", "companions"], cwd=root, text=True)
    assert re.findall(r"\(NEEDED\).*?\[(.*?)\]", table) == list(names), table
    assert re.search(r"File: libresolv\.so\.2\s+Cnt: 1\s+0x\w+:\s+Name: COMPANION_V2\b", table), table
    for version in ("V2", "V1"):
        directory = root / version
        directory.mkdir()
        build("-shared", "base.o", "parent.o", "-Wl,-soname,libcombined.so",
              "-Wl,-init,legacy_init,-fini,legacy_fini", f"-Wl,--version-script={version}.map",
              "-o", str(directory / "libcombined.so"))
        for name in names:
            (directory / name).symlink_to("libcombined.so")
        for label, command in [("GNU", [system]), ("kernel", []), ("direct", [candidate]),
                               ("list", [candidate, "--list"])]:
            result = subprocess.run([*command, "./companions", "x"], cwd=root,
                                    env={"MARKER": "yes", "LD_LIBRARY_PATH": str(directory)},
                                    capture_output=True, timeout=5, check=False)
            context = (version, label, result)
            if version == "V2":
                assert result.returncode == 0 and not result.stderr, context
                if label == "list":
                    assert result.stdout.count(b" => ") == 1, context
                else:
                    assert result.stdout == b"PBCDM", context
            elif label == "GNU":
                assert result.returncode > 0 and not result.stdout and b"COMPANION_V2" in result.stderr, context
            else:
                assert result.returncode == 127 and not result.stdout, context
                assert result.stderr == b"ld-frankenlibc: missing version COMPANION_V2 in libresolv.so.2\n", context
            print(f"{label}: companion {version}: PASS")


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
    parser.add_argument("--runtime", type=Path, help="standalone libfrankenlibc_replace.so")
    args = parser.parse_args()
    candidate = args.candidate.resolve(strict=True)
    baseline = args.baseline.resolve(strict=True) if args.baseline else None
    runtime = args.runtime.resolve(strict=True) if args.runtime else None
    if runtime and runtime.name == "libc.so.6":
        parser.error("--runtime requires a distinct replacement filename")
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
        companion_versions(build, Path(tmp), source, system, candidate)
        kernel_refusals(build, Path(tmp), source, candidate)
        capacity(build, Path(tmp), source, system, candidate, baseline, runtime)


if __name__ == "__main__":
    main()
