"""Exercise direct ELF-loader invocation against a libc-free GNU control.

Usage: python3 direct_invocation.py /absolute/path/to/libld_frankenlibc.so
       python3 direct_invocation.py --oracle-only

The target deliberately names a nonexistent PT_INTERP. It can succeed only if
the supplied loader maps and starts it itself. The oracle-only option validates
the fixture on the installed GNU loader; it never reports a candidate pass.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import struct
import subprocess
import sys
import tempfile


EXPECTED = (
    b"direct-invocation:IFUNC\n"
    b"direct-invocation:PREINIT\n"
    b"direct-invocation:DSO-INIT\n"
    b"direct-invocation:MAIN-INIT\n"
    b"direct-invocation:PASS\n"
)
ARGUMENTS = ["alpha beta", "", "--version", "--library-path"]
PROVIDER = "libfl-direct-provider.so"


def invoke(arguments, cwd, env):
    return subprocess.run(
        [str(arg) for arg in arguments], cwd=cwd, env=env,
        capture_output=True, timeout=10, check=False,
    )


def completed(result, context):
    assert result.returncode == 0, (
        context, result.returncode, result.stdout, result.stderr,
    )
    assert result.stderr == b"", (context, result.stderr)


def rejected(result, context):
    # A signal is never an acceptable CLI diagnostic for malformed inputs.
    assert result.returncode > 0, (
        context, result.returncode, result.stdout, result.stderr,
    )
    assert result.stderr, (context, "missing diagnostic")
    assert b"direct-invocation:" not in result.stdout, (
        context, "target code executed before rejection", result.stdout,
    )


def environment(program, arguments, answer, library_path="", *, owned=False):
    return {
        "DIRECT_ARGC": str(1 + len(arguments)),
        "DIRECT_ARGV0": str(program),
        "DIRECT_ANSWER": str(answer),
        "DIRECT_MARKER": "spaces = and $ORIGIN survive",
        "DIRECT_EMPTY": "",
        "LD_LIBRARY_PATH": str(library_path),
        "DIRECT_ENV_PATH": str(library_path),
        "DIRECT_OWNED_AUXV": str(int(owned)),
        "DIRECT_LAST": "tail",
    }


def remove_phdr_header(program, output):
    image = bytearray(program.read_bytes())
    offset, = struct.unpack_from("<Q", image, 32)
    stride, count = struct.unpack_from("<HH", image, 54)
    found = False
    for position in range(offset, offset + stride * count, stride):
        kind, = struct.unpack_from("<I", image, position)
        if kind == 6:  # PT_PHDR is optional; the table still lies in PT_LOAD.
            struct.pack_into("<I", image, position, 0)
            found = True
    assert found, (program, "compiler did not emit a PT_PHDR control")
    output.write_bytes(image)


def malformed_programs(program, root):
    original = program.read_bytes()
    mutations = [
        ("elf-class", 4, "B", 1),
        ("elf-endian", 5, "B", 2),
        ("elf-version", 20, "I", 0),
        ("elf-relocatable", 16, "H", 1),
        ("elf-architecture", 18, "H", 183 if os.uname().machine == "x86_64" else 62),
        ("elf-phentsize", 54, "H", 55),
        ("elf-no-entry", 24, "Q", 0),
        ("elf-unmapped-entry", 24, "Q", 0x7FFFFFFFF000),
    ]
    for label, offset, encoding, value in mutations:
        image = bytearray(original)
        struct.pack_into("<" + encoding, image, offset, value)
        path = root / label
        path.write_bytes(image)
        yield label, path
    path = root / "short-header"
    path.write_bytes(b"\x7fELF\x02")
    yield "short-header", path


def with_requirement(path, tag, flag):
    """Keep the original dependency graph and initializer/IFUNC markers."""
    image = bytearray(path.read_bytes())
    offset, = struct.unpack_from("<Q", image, 32)
    stride, count = struct.unpack_from("<HH", image, 54)
    for pos in range(offset, offset + stride * count, stride):
        if struct.unpack_from("<I", image, pos)[0] != 2:  # PT_DYNAMIC
            continue
        start, _, _, size = struct.unpack_from("<QQQQ", image, pos + 8)
        name = None
        for entry in range(start, start + size, 16):
            kind, value = struct.unpack_from("<QQ", image, entry)
            if kind in (1, 14):  # valid DT_NEEDED or DT_SONAME string offset
                name = value
            if kind == tag and flag:
                struct.pack_into("<Q", image, entry + 8, value | flag)
                return image
            if kind == 0:
                assert entry + 32 <= start + size and not any(image[entry + 16:entry + 32])
                assert flag or name is not None
                struct.pack_into("<QQ", image, entry, tag, flag or name)
                return image
    raise AssertionError(f"missing dynamic table terminator in {path}")


def unsupported_requirements(loader, program, provider, root):
    # Use the same executable and dependent DSO that already produced the
    # expected IFUNC, PREINIT and DSO-INIT events in the positive controls.
    cases = [
        ("DT_DEPAUDIT", 0x6ffffefb, 0),
        ("DT_AUDIT", 0x6ffffefc, 0),
        ("DT_AUXILIARY", 0x7ffffffd, 0),
        ("DT_FILTER", 0x7fffffff, 0),
        ("DF_1_LOADFLTR", 0x6ffffffb, 0x10),
        ("DF_1_GLOBAUDIT", 0x6ffffffb, 0x01000000),
        ("DF_1_WEAKFILTER", 0x6ffffffb, 0x20000000),
    ]
    count = 0
    for name, tag, flag in cases:
        directory = root / name
        directory.mkdir()
        target = directory / program.name
        target.write_bytes(with_requirement(program, tag, flag))
        (directory / PROVIDER).write_bytes(with_requirement(provider, tag, flag))
        for role, path, search, extra in [
            ("main", target, provider.parent, {}),
            ("dependency", program, directory, {}),
            ("preload", program, provider.parent, {"LD_PRELOAD": str(directory / PROVIDER)}),
        ]:
            for options in [[], ["--list"]]:
                result = invoke([loader, "--library-path", search, *options, path], root,
                                {**environment(path, [], 42, owned=True), **extra})
                context = (role, name, options)
                rejected(result, context)
                assert result.returncode == 127 and not result.stdout, (context, result)
                expected = f"ld-frankenlibc: unsupported ELF requirement {name}\n".encode()
                assert result.stderr == expected, (context, result.stderr)
                count += 1
    env = environment(program, [], 42, owned=True)
    result = invoke([loader, program], root, {**env, "LD_AUDIT": "audit.so"})
    rejected(result, "LD_AUDIT")
    assert result.returncode == 127 and not result.stdout
    assert result.stderr == b"ld-frankenlibc: unsupported loader request LD_AUDIT\n"
    for empty in ["", "::"]:
        result = invoke([loader, "--list", program], root, {**env, "LD_AUDIT": empty})
        completed(result, ("empty LD_AUDIT", empty))
        assert PROVIDER.encode() in result.stdout
    return count + 3


def build_targets(cc, source, root):
    programs = root / "programs"
    programs.mkdir()
    locations = {
        "runpath": programs / "libraries",
        "option": root / "override",
        "environment": root / "envchoice",
    }
    common = [
        *cc, "-nostdlib", "-fno-builtin", "-fno-stack-protector", "-O2",
        "-Wall", "-Wextra", "-Werror",
    ]
    for name, value in [("runpath", 42), ("option", 67), ("environment", 93)]:
        directory = locations[name]
        directory.mkdir()
        subprocess.run([
            *common, "-shared", "-fPIC", "-ftls-model=initial-exec", "-DPROVIDER",
            f"-DPROVIDER_VALUE={value}", source, f"-Wl,-soname,{PROVIDER}",
            "-Wl,-z,now", "-o", directory / PROVIDER,
        ], check=True)
        dynamic = subprocess.check_output(
            ["readelf", "-dW", directory / PROVIDER], text=True,
        )
        assert "(NEEDED)" not in dynamic, (directory, dynamic)

    targets = []
    for label, flags, kind in [
        ("pie", ["-fPIE", "-pie"], "DYN"),
        ("fixed", ["-fno-pie", "-no-pie"], "EXEC"),
    ]:
        program = programs / f"program-{label}"
        subprocess.run([
            *common, *flags, source, f"-L{locations['runpath']}",
            "-Wl,--no-as-needed", "-lfl-direct-provider", "-Wl,-E,-z,now",
            "-Wl,-rpath,$ORIGIN/libraries",
            "-Wl,--dynamic-linker,/nonexistent/frankenlibc-direct-test-interpreter",
            "-o", program,
        ], check=True)
        header = subprocess.check_output(["readelf", "-hW", program], text=True)
        assert re.search(r"Type:\s+" + kind + r"\b", header), header
        dynamic = subprocess.check_output(["readelf", "-dW", program], text=True)
        needed = re.findall(r"\(NEEDED\).*?\[([^]]+)\]", dynamic)
        assert needed == [PROVIDER], (program, needed)
        phdrs = subprocess.check_output(["readelf", "-lW", program], text=True)
        assert " TLS " in phdrs and "/nonexistent/" in phdrs, phdrs
        targets.append((label, program))
        optional = program.with_name(program.name + "-no-phdr")
        remove_phdr_header(program, optional)
        targets.append((label + "-no-phdr", optional))
    return targets, locations


def exercise(loader, targets, locations, root, candidate):
    label = "candidate" if candidate else "GNU"
    working = root / "unrelated"
    working.mkdir(exist_ok=True)
    count = 0
    for option in ["--help", "--version"]:
        result = invoke([loader, option], working, {})
        completed(result, (label, option))
        assert result.stdout, (label, option, "empty output")
        if option == "--help":
            assert b"--library-path" in result.stdout and b"--list" in result.stdout
        count += 1
    for arguments in [[], ["--library-path"], ["--list"], ["--unknown-loader-option"]]:
        result = invoke([loader, *arguments], working, {})
        rejected(result, (label, "invalid invocation", arguments))
        count += 1

    for target_label, program in targets:
        relative = "../programs/" + program.name
        cases = [
            ("absolute-no-args", [], str(program), [], "", 42),
            ("relative-args", [], relative, ARGUMENTS, "", 42),
            ("long-argv", [], relative, ARGUMENTS + ["padding-value"] * 513, "", 42),
            ("environment-path", [], relative, ARGUMENTS, locations["environment"], 93),
            ("explicit-path", ["--library-path", locations["option"]], relative,
             ARGUMENTS, locations["environment"], 67),
            ("empty-explicit-path", ["--library-path", ""], relative,
             ARGUMENTS, locations["environment"], 42),
            ("origin-explicit-path", ["--library-path", "$ORIGIN/../override"], relative,
             ARGUMENTS, locations["environment"], 67),
        ]
        for case, options, argument0, arguments, env_path, answer in cases:
            result = invoke(
                [loader, *options, argument0, *arguments], working,
                environment(argument0, arguments, answer, env_path, owned=candidate),
            )
            context = (label, target_label, case)
            completed(result, context)
            assert result.stdout == EXPECTED, (context, result.stdout, EXPECTED)
            count += 1

        for case, options, env_path, selected in [
            ("list-runpath", [], "", locations["runpath"]),
            ("list-option", ["--library-path", locations["option"]],
             locations["environment"], locations["option"]),
        ]:
            result = invoke(
                [loader, *options, "--list", relative], working,
                environment(relative, [], 42, env_path, owned=candidate),
            )
            context = (label, target_label, case)
            completed(result, context)
            assert PROVIDER.encode() in result.stdout, (context, result.stdout)
            resolved = re.search(
                rb"(?m)^[ \t]*" + re.escape(PROVIDER.encode()) +
                rb"[ \t]+=>[ \t]+(.+?)(?:[ \t]+\(0x[0-9a-fA-F]+\))?[ \t]*$",
                result.stdout,
            )
            assert resolved, (context, "missing dependency mapping", result.stdout)
            assert Path(os.fsdecode(resolved.group(1))).samefile(selected / PROVIDER), (
                context, "wrong dependency mapping", result.stdout,
            )
            assert b"direct-invocation:" not in result.stdout, (
                context, "--list ran target code", result.stdout,
            )
            count += 1

    # The end-of-options marker admits a relative program path beginning with
    # a hyphen. Its spelling must reach argv[0] and AT_EXECFN unchanged.
    program = targets[0][1]
    alias = root / "-programs"
    if not alias.exists():
        alias.symlink_to(program.parent.name, target_is_directory=True)
    argument0 = str(Path(alias.name) / program.name)
    result = invoke(
        [loader, "--", argument0, *ARGUMENTS], root,
        environment(argument0, ARGUMENTS, 42, owned=candidate),
    )
    completed(result, (label, "hyphen-program"))
    assert result.stdout == EXPECTED, (label, "hyphen-program", result.stdout)
    count += 1

    # These are the candidate's explicit safe-rejection contract. GNU treats
    # some malformed ELF metadata as trusted input, so it is not an oracle for
    # requiring a clean diagnostic on every corrupted entry address.
    if candidate:
        count += unsupported_requirements(loader, program, locations["runpath"] / PROVIDER, root)
        bad = root / "malformed"
        bad.mkdir()
        for case, path in malformed_programs(program, bad):
            result = invoke(
                [loader, path], working, environment(path, [], 42, owned=candidate),
            )
            rejected(result, (label, case))
            count += 1
        for options in [[], ["--list"]]:
            result = invoke([loader, *options, root / "absent-program"], working, {})
            rejected(result, (label, "missing program", options))
            count += 1
    print(f"{label}: direct invocation: PASS ({count} cases)")


def main():
    if not __debug__:
        raise RuntimeError("this regression runner requires Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", nargs="?", type=Path)
    parser.add_argument("--oracle-only", action="store_true")
    args = parser.parse_args()
    if args.oracle_only == (args.candidate is not None):
        parser.error("supply a candidate loader or --oracle-only, exclusively")
    if os.uname().machine not in ("x86_64", "aarch64"):
        parser.error("the freestanding fixture requires x86_64 or aarch64")
    header = subprocess.check_output(["readelf", "-lW", sys.executable], text=True)
    match = re.search(r"Requesting program interpreter: ([^\]]+)", header)
    if not match:
        raise RuntimeError("cannot locate the system ELF interpreter")
    oracle = Path(match.group(1)).resolve(strict=True)
    candidate = args.candidate.resolve(strict=True) if args.candidate else None
    if candidate and candidate.samefile(oracle):
        parser.error("the candidate must differ from the GNU oracle; use --oracle-only")
    source = Path(__file__).resolve().with_suffix(".c")
    cc = shlex.split(os.environ.get("CC", "cc"))
    with tempfile.TemporaryDirectory(prefix="fl-direct-invocation-") as temporary:
        root = Path(temporary)
        targets, locations = build_targets(cc, source, root)
        exercise(oracle, targets, locations, root, candidate=False)
        if candidate:
            exercise(candidate, targets, locations, root, candidate=True)
        else:
            print("Candidate not run (--oracle-only).")


if __name__ == "__main__":
    main()
