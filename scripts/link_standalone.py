#!/usr/bin/env python3
"""Link a PIE with FrankenLibC's CRT, a chosen ELF interpreter, and explicit DSOs.

    python3 scripts/link_standalone.py --interpreter /opt/fl/ld-frankenlibc.so \
        --libc /opt/fl/libfrankenlibc_replace.so -o hello -- hello.c -O2

Add each application DSO with --library. CC and READELF are trusted build
commands, like the compiler flags after --. The executable records absolute
runtime search directories, so invoke the driver with the provider files in
their intended install location.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile


def build_tool(name, default):
    """Resolve the configured compiler or inspector once, preserving wrapper arguments."""
    words = shlex.split(os.environ.get(name, default))
    if not words or not words[0] or words[0].startswith("-"):
        raise ValueError(f"{name} must start with an executable")
    program = shutil.which(words[0])
    if not program or not Path(program).is_file():
        raise ValueError(f"{name} executable not found: {words[0]}")
    # Keep symlink names such as clang++ that affect the driver's behavior.
    return [str(Path(program).absolute()), *words[1:]]


def inspect(readelf, *args):
    return subprocess.check_output(
        [*readelf, *args], text=True, env={**os.environ, "LC_ALL": "C"}, timeout=30
    )


def identity(headers):
    fields = dict(re.findall(r"^\s*(Class|Data|Machine):\s*(.+)$", headers, re.M))
    if len(fields) != 3:
        raise ValueError("incomplete ELF header")
    return tuple(fields[name].strip() for name in ("Class", "Data", "Machine"))


def dynamic(readelf, path):
    text = inspect(readelf, "-dW", path)
    return (re.findall(r"\(NEEDED\).*?\[(.*?)\]", text),
            re.findall(r"\(SONAME\).*?\[(.*?)\]", text))


def executable_entry(headers):
    entry = re.search(r"^\s*Entry point address:\s+(0x[0-9a-fA-F]+)\s*$", headers, re.M)
    addr = int(entry[1], 16) if entry else 0
    width = 4 if re.search(r"^\s*Machine:\s+AArch64\s*$", headers, re.M) else 1
    if not addr or addr % width:
        return False
    # readelf -W prints each LOAD on one line. Only file-backed executable
    # bytes can supply the entry instruction, even if p_memsz is larger.
    for line in headers.splitlines():
        row = line.split()
        if len(row) >= 8 and row[0] == "LOAD" and "E" in "".join(row[6:-1]):
            length = min(int(row[4], 16), int(row[5], 16))
            if 0 <= addr - int(row[2], 16) <= length - width:
                return True
    return False


def inspect_interpreter(readelf, path, *, machine=None):
    """A zero-dependency DSO alone cannot serve as a program interpreter."""
    headers = inspect(readelf, "-hlW", path)
    if not re.search(r"^\s*Type:\s+DYN\b", headers, re.M) or re.search(r"^\s*INTERP\s", headers, re.M):
        raise ValueError(f"{path}: expected an ET_DYN interpreter without PT_INTERP")
    arch = identity(headers)
    if machine and arch != ("ELF64", "2's complement, little endian", machine):
        raise ValueError(f"{path}: expected little-endian ELF64 {machine}, got {arch}")
    if not executable_entry(headers):
        raise ValueError(f"{path}: interpreter entry is outside executable code")
    needed, soname = dynamic(readelf, path)
    if needed:
        raise ValueError(f"interpreter has dynamic dependencies: {needed}")
    return arch, soname


def check_arm_loader(readelf, path):
    _, soname = inspect_interpreter(readelf, path, machine="AArch64")
    if soname != ["ld-frankenlibc.so"]:
        raise ValueError(f"{path}: expected the FrankenLibC loader, got SONAME {soname}")


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--interpreter", type=Path, required=True)
    parser.add_argument("--libc", type=Path, required=True)
    parser.add_argument("--library", type=Path, action="append", default=[])
    parser.add_argument("-o", type=Path, required=True, metavar="OUTPUT")
    parser.add_argument("inputs", nargs=argparse.REMAINDER, help="-- sources, objects and compiler flags")
    args = parser.parse_args()
    inputs = args.inputs[1:] if args.inputs[:1] == ["--"] else args.inputs
    if not inputs:
        parser.error("provide at least one source or object after --")

    cc = build_tool("CC", "cc")
    readelf = build_tool("READELF", "readelf")
    crt = Path(__file__).resolve().parents[1] / "tools" / "crt" / "start.S"
    interp = args.interpreter.absolute()
    for path in (interp, args.libc, *args.library, crt, *(Path(arg) for arg in inputs if not arg.startswith("-"))):
        if args.o.exists() and path.is_file() and args.o.samefile(path):
            parser.error(f"output aliases a link input: {path}")
    interp_identity, interp_soname = inspect_interpreter(readelf, interp)

    # Keep the path's supplied basename (it may itself be a SONAME symlink).
    # A -l:filename argument gives even SONAME-less libraries a basename NEEDED.
    providers = {}
    names = set(interp_soname or [interp.name])
    dependencies = {}
    for provider in [*args.library, args.libc]:
        path = provider.absolute()
        needed, sonames = dynamic(readelf, path)
        name = sonames[0] if sonames else path.name
        if name in names:
            parser.error(f"duplicate runtime name {name!r} for {path}")
        location = path.parent / name
        if not location.is_file() or not location.samefile(path):
            parser.error(f"{path}: install a matching SONAME link at {location}")
        if path.samefile(interp):
            parser.error(f"provider aliases the interpreter: {path}")
        names.add(name)
        providers[name] = path
        dependencies[name] = set(needed)
    for name, needed in dependencies.items():
        missing = needed - names
        if missing:
            parser.error(f"{name} requires undeclared DSOs: {', '.join(sorted(missing))}")

    paths = list(providers.values())
    dirs = list(dict.fromkeys(path.parent for path in paths))
    # -L applies to every -l. Verify that the first hit names the requested
    # file both at link time (filename) and at runtime (SONAME).
    for name, path in providers.items():
        for alias in {name, path.name}:
            first = next(directory / alias for directory in dirs if (directory / alias).is_file())
            if not first.samefile(path):
                parser.error(f"{first} shadows {path}")

    with tempfile.TemporaryDirectory(dir=args.o.absolute().parent) as work:
        binary = Path(work) / "application"
        crt_obj = Path(work) / "crt1.o"
        subprocess.run([*cc, "-fPIE", "-c", crt, "-o", crt_obj], check=True, timeout=60)
        link = [*cc, "-fPIE"]
        for directory in dirs:
            link.extend(["-L", directory, "-Xlinker", "-rpath", "-Xlinker", directory])
        link.extend([crt_obj, *inputs, "-nostdlib", "-pie", "-Wl,-e,_start,-z,now,--no-as-needed",
                     "-Xlinker", "--dynamic-linker", "-Xlinker", interp])
        link.extend(f"-l:{path.name}" for path in paths)
        subprocess.run([*link, "-o", binary], check=True, timeout=600)
        headers = inspect(readelf, "-hlW", binary)
        if not executable_entry(headers) or not re.search(r"Type:\s+DYN\b", headers) or (
                f"[Requesting program interpreter: {interp}]" not in headers):
            parser.error("linked executable does not have the requested PIE/interpreter")
        if identity(headers) != interp_identity:
            parser.error(f"interpreter architecture {interp_identity} differs from executable {identity(headers)}")
        needed, _ = dynamic(readelf, binary)
        if needed != list(providers):
            parser.error(f"unexpected executable dependencies: {needed}; expected {list(providers)}")
        os.replace(binary, args.o)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error))
