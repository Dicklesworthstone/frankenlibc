#!/usr/bin/env python3
"""Link a PIE with FrankenLibC's CRT, a chosen ELF interpreter, and explicit DSOs.

    python3 scripts/link_standalone.py --interpreter /opt/fl/ld-frankenlibc.so \
        --libc /opt/fl/libfrankenlibc_replace.so -o hello -- hello.c -O2

Add each application DSO with --library. CC and READELF select the native or
cross tools. The executable records absolute runtime search directories, so
invoke the driver with the provider files in their intended install location.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile


def inspect(readelf, *args):
    return subprocess.check_output(
        [*readelf, *args], text=True, env={**os.environ, "LC_ALL": "C"}
    )


def identity(headers):
    return tuple(re.search(rf"^\s*{field}:\s*(.+)$", headers, re.MULTILINE)[1].strip()
                 for field in ("Class", "Data", "Machine"))


def dynamic(readelf, path):
    text = inspect(readelf, "-dW", path)
    return (re.findall(r"\(NEEDED\).*?\[(.*?)\]", text),
            re.findall(r"\(SONAME\).*?\[(.*?)\]", text))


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

    cc = shlex.split(os.environ.get("CC", "cc"))
    readelf = shlex.split(os.environ.get("READELF", "readelf"))
    crt = Path(__file__).resolve().parents[1] / "tools" / "crt" / "start.S"
    interp = args.interpreter.absolute()
    interp_identity = identity(inspect(readelf, "-hW", interp))
    interp_needed, interp_soname = dynamic(readelf, interp)
    if interp_needed:
        parser.error(f"interpreter has dynamic dependencies: {interp_needed}")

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
        subprocess.run([*cc, "-fPIE", "-c", crt, "-o", crt_obj], check=True)
        link = [*cc, "-fPIE"]
        for directory in dirs:
            link.extend(["-L", directory, "-Xlinker", "-rpath", "-Xlinker", directory])
        link.extend([crt_obj, *inputs, "-nostdlib", "-pie", "-Wl,-e,_start,-z,now,--no-as-needed",
                     "-Xlinker", "--dynamic-linker", "-Xlinker", interp])
        link.extend(f"-l:{path.name}" for path in paths)
        subprocess.run([*link, "-o", binary], check=True)
        headers = inspect(readelf, "-hlW", binary)
        if not re.search(r"Type:\s+DYN\b", headers) or (
                f"[Requesting program interpreter: {interp}]" not in headers):
            parser.error("linked executable does not have the requested PIE/interpreter")
        if identity(headers) != interp_identity:
            parser.error(f"interpreter architecture {interp_identity} differs from executable {identity(headers)}")
        needed, _ = dynamic(readelf, binary)
        if set(needed) != providers.keys():
            parser.error(f"unexpected executable dependencies: {needed}; expected {list(providers)}")
        os.replace(binary, args.o)


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error))
