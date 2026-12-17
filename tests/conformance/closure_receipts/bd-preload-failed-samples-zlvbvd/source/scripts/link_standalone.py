#!/usr/bin/env python3
r"""Link a PIE with FrankenLibC's CRT, a chosen ELF interpreter, and explicit DSOs.

    python3 scripts/link_standalone.py --interpreter /opt/fl/ld-frankenlibc.so \
        --libc /opt/fl/libfrankenlibc_replace.so -o hello -- hello.c -O2

    python3 scripts/link_standalone.py --runtime-dir /opt/fl/usr/lib/frankenlibc \
        --library /opt/app/lib/libsqlite3.so.0 -o query -- query.c -O2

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

PACKAGED_SONAMES = ("libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1",
                    "libgcc_s.so.1", "libcrypt.so.1", "libmvec.so.1")
# The loader resolves the native interpreter name in memory (matches_name
# in tools/ld_frankenlibc). No host ld-linux file belongs in the search path.
INTERPRETER_ALIASES = {
    "Advanced Micro Devices X86-64": "ld-linux-x86-64.so.2",
    "AArch64": "ld-linux-aarch64.so.1",
}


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


def dynamic(text):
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
    needed, soname = dynamic(inspect(readelf, "-dW", path))
    if needed:
        raise ValueError(f"interpreter has dynamic dependencies: {needed}")
    return arch, soname


def check_arm_loader(readelf, path):
    _, soname = inspect_interpreter(readelf, path, machine="AArch64")
    if soname != ["ld-frankenlibc.so"]:
        raise ValueError(f"{path}: expected the FrankenLibC loader, got SONAME {soname}")


def installed_runtime(directory, sonames=PACKAGED_SONAMES):
    """Resolve a single installed payload. Never follow a provider out of the installation."""
    directory = directory.resolve(strict=True)
    library = directory / "libfrankenlibc_replace.so"
    loader = directory / "ld-frankenlibc.so"
    for path in (library, loader):
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"missing or indirect installed runtime file: {path}")
    wrong = [name for name in sonames
             if not (directory / name).is_file() or (directory / name).resolve() != library]
    if wrong:
        raise ValueError(f"missing or incorrect packaged SONAME links: {wrong}")
    return library, loader


def link_providers(readelf, interp, libc, libraries, *, packaged=False):
    """Validate the transitive requirements without adding extra direct DT_NEEDED entries."""
    interp_identity, interp_soname = inspect_interpreter(readelf, interp)
    names = set(interp_soname or [interp.name])
    if packaged:
        machine = interp_identity[2]
        if (interp_soname != ["ld-frankenlibc.so"] or not os.access(interp, os.X_OK)
                or interp_identity[:2] != ("ELF64", "2's complement, little endian")
                or machine not in INTERPRETER_ALIASES):
            raise ValueError(f"{interp}: expected an executable FrankenLibC interpreter")
        names.add(INTERPRETER_ALIASES[machine])
        # libc.so.6 is declared explicitly as the final direct dependency.
        names.update(name for name in PACKAGED_SONAMES if name != "libc.so.6")
    # Keep the path's supplied basename (it may itself be a SONAME symlink).
    # A -l:filename argument gives even SONAME-less libraries a basename NEEDED.
    providers = {}
    dependencies = {}
    for provider in [*libraries, libc]:
        path = provider.absolute()
        table = inspect(readelf, "-dW", path)
        needed, sonames = dynamic(table)
        name = sonames[0] if sonames else path.name
        if packaged:
            if identity(inspect(readelf, "-hW", path)) != interp_identity:
                raise ValueError(f"{path}: wrong architecture for {interp}")
            if provider == libc and (name != "libc.so.6" or needed):
                raise ValueError(f"{path}: expected a freestanding replacement library")
            # A requester's own RUNPATH skips the parent's inherited RPATH.
            if re.search(r"\((?:RUNPATH|RPATH)\)", table):
                raise ValueError(f"{path}: DSO search path overrides the installed runtime")
        if name in names:
            raise ValueError(f"duplicate runtime name {name!r} for {path}")
        location = path.parent / name
        if not location.is_file() or not location.samefile(path):
            raise ValueError(f"{path}: install a matching SONAME link at {location}")
        if path.samefile(interp):
            raise ValueError(f"provider aliases the interpreter: {path}")
        names.add(name)
        providers[name] = path
        dependencies[name] = set(needed)
    for name, needed in dependencies.items():
        missing = needed - names
        if missing:
            raise ValueError(f"{name} requires undeclared DSOs: {', '.join(sorted(missing))}")

    paths = list(providers.values())
    search = [libc.absolute().parent] if packaged else []
    dirs = list(dict.fromkeys(search + [path.parent for path in paths]))
    if packaged and any(any(char in str(directory) for char in ":;$") for directory in dirs):
        raise ValueError("ambiguous installed runtime search path")
    # -L applies to every -l. Verify that the first hit names the requested
    # file both at link time (filename) and at runtime (SONAME).
    for name, path in providers.items():
        for alias in {name, path.name}:
            first = next(directory / alias for directory in dirs if (directory / alias).is_file())
            if not first.samefile(path):
                raise ValueError(f"{first} shadows {path}")
    return interp_identity, providers, dirs


def pie_command(cc, crt, inputs, interp, providers, dirs, output, *, packaged=False, link_dirs=None):
    """Keep installed ELF paths separate from the build machine's library search path."""
    link = [*cc, "-fPIE"]
    for directory, runtime in zip(dirs if link_dirs is None else link_dirs, dirs, strict=True):
        link.extend(["-L", directory, "-Xlinker", "-rpath", "-Xlinker", runtime])
    link.extend([crt, *inputs, "-nostdlib", "-pie", "-Wl,-e,_start,-z,now,--no-as-needed",
                 "-Xlinker", "--dynamic-linker", "-Xlinker", interp])
    if packaged:
        # SQLite and libstdc++ need the same replacement for their own
        # dependencies. DT_RUNPATH alone only covers the PIE's direct DSOs.
        link.append("-Wl,--disable-new-dtags,--no-allow-shlib-undefined")
    link.extend(f"-l:{path.name}" for path in providers)
    return [*map(str, link), "-o", str(output)]


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--runtime-dir", type=Path, help="installed directory containing the loader and SONAME links")
    source.add_argument("--interpreter", type=Path)
    parser.add_argument("--libc", type=Path)
    parser.add_argument("--library", type=Path, action="append", default=[])
    parser.add_argument("-o", type=Path, required=True, metavar="OUTPUT")
    parser.add_argument("inputs", nargs=argparse.REMAINDER, help="-- sources, objects and compiler flags")
    args = parser.parse_args()
    inputs = args.inputs[1:] if args.inputs[:1] == ["--"] else args.inputs
    if not inputs:
        parser.error("provide at least one source or object after --")
    if bool(args.libc) != bool(args.interpreter):
        parser.error("use --interpreter and --libc together, or --runtime-dir alone")

    cc = build_tool("CC", "cc")
    readelf = build_tool("READELF", "readelf")
    crt = Path(__file__).resolve().parents[1] / "tools" / "crt" / "start.S"
    if args.runtime_dir:
        library, interp = installed_runtime(args.runtime_dir)
        libc = library.parent / "libc.so.6"
    else:
        interp, libc = args.interpreter.absolute(), args.libc
    for path in (interp, libc, *args.library, crt, *(Path(arg) for arg in inputs if not arg.startswith("-"))):
        if args.o.exists() and path.is_file() and args.o.samefile(path):
            parser.error(f"output aliases a link input: {path}")
    interp_identity, providers, dirs = link_providers(readelf, interp, libc, args.library,
                                                      packaged=bool(args.runtime_dir))

    with tempfile.TemporaryDirectory(dir=args.o.absolute().parent) as work:
        binary = Path(work) / "application"
        # A compiler wrapper may dispatch to a separate worker on every call.
        # Assemble start.S in the same invocation as the PIE so no intermediate
        # object needs to cross workers. Only PT_INTERP and RPATH need absolute paths.
        cwd = Path.cwd()
        if binary.is_relative_to(cwd):
            binary = binary.relative_to(cwd)
        if crt.is_relative_to(cwd):
            crt = crt.relative_to(cwd)
        link = pie_command(cc, crt, inputs, interp, providers.values(), dirs, binary, packaged=bool(args.runtime_dir))
        subprocess.run(link, check=True, timeout=600)
        headers = inspect(readelf, "-hlW", binary)
        if not executable_entry(headers) or not re.search(r"Type:\s+DYN\b", headers) or (
                f"[Requesting program interpreter: {interp}]" not in headers):
            parser.error("linked executable does not have the requested PIE/interpreter")
        if identity(headers) != interp_identity:
            parser.error(f"interpreter architecture {interp_identity} differs from executable {identity(headers)}")
        table = inspect(readelf, "-dW", binary)
        needed, _ = dynamic(table)
        if needed != list(providers):
            parser.error(f"unexpected executable dependencies: {needed}; expected {list(providers)}")
        if args.runtime_dir:
            search = re.findall(r"\((RUNPATH|RPATH)\).*?\[(.*)\]$", table, re.M)
            if search != [("RPATH", ":".join(map(str, dirs)))]:
                parser.error(f"unexpected installed runtime search path: {search}")
        os.replace(binary, args.o)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error))
