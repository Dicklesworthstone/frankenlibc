#!/usr/bin/env python3
"""cc driver for the Linux x86-64 and AArch64 standalone replacements.

rustc gives LLD an anonymous export list. A literal name in that list wins
over libc.map in either argument order. Partition the two sets before the
original link so each symbol gets exactly one assignment. On AArch64, also
isolate hidden weak compiler fallbacks and the loader's read-only stack guard.
"""

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

MAP = Path(__file__).resolve().parents[1] / "crates/frankenlibc-abi/version_scripts/libc.map"
SCRIPT = "-Wl,--version-script="
ARM_TARGET = "--frankenlibc-aarch64"


def capture(directory, target="x86_64"):
    """Extract public ABI metadata only. Never inspect host libraries during a build."""
    from audit_abi_exports import parse_elf, x86_versions
    from generate_host_delegation_census import parse_version_script

    text = MAP.read_text()
    base = parse_version_script(text)
    explicit = x86_versions() if target == "x86_64" else {}
    baseline = "GLIBC_2.17" if target == "aarch64" else "GLIBC_2.2.5"
    defaults, aliases, version_only, hashes = {}, {}, {}, {}
    for lib in ("libc.so.6", "libm.so.6"):
        path = directory / lib
        hashes[lib] = hashlib.sha256(path.read_bytes()).hexdigest()
        table = subprocess.check_output(
            ["readelf", "-Wh", "--dyn-syms", "--version-info", str(path)],
            text=True, env={**os.environ, "LC_ALL": "C"}, timeout=30,
        )
        addresses = {}
        arch, symbols, _ = parse_elf(table, addresses=addresses)
        if arch != target or hashlib.sha256(path.read_bytes()).hexdigest() != hashes[lib]:
            raise ValueError(f"wrong target or unstable ABI reference: {path}")
        current = {s.name: s for s in symbols if s.default and s.version.startswith("GLIBC_2.")}
        occurrences = Counter(s.name for s in symbols)
        for name, symbol in current.items():
            if name in explicit or base.get(name) != ["GLIBC_2.2.5"]:
                continue
            if symbol.version != baseline:
                if defaults.setdefault(name, symbol.version) != symbol.version:
                    raise ValueError(f"conflicting default for {name}")
        for s in symbols:
            primary = current.get(s.name)
            if (s.default or s.name in explicit or base.get(s.name) != ["GLIBC_2.2.5"]
                    or not s.version.startswith("GLIBC_2.")):
                continue
            # A single historical entry (e.g. __log_finite) has no default.
            # Its own Rust function supplies the ABI even if glibc dispatches
            # via IFUNC. No address equivalence with a second entry is inferred.
            if occurrences[s.name] == 1 and s.kind in {"FUNC", "IFUNC"}:
                if version_only.setdefault(s.name, s.version) != s.version:
                    raise ValueError(f"conflicting compatibility version for {s.name}")
                continue
            if not primary or s.kind != "FUNC" or primary.kind != "FUNC":
                continue
            # A different entry point can have a different calling convention
            # or layout. Never infer an alias for one, or for data/TLS/IFUNCs.
            if addresses[s] == addresses[primary]:
                aliases.setdefault(s.name, set()).add(s.version)

    def grouped(bindings):
        return {v: sorted(n for n, versions in bindings.items() if v in versions)
                for v in sorted(set().union(*bindings.values()))}

    return {"reference_sha256": hashes, "defaults": grouped({n: {v} for n, v in defaults.items()}),
            "version_only_functions": grouped({n: {v} for n, v in version_only.items()}),
            "same_address_functions": grouped(aliases)}


def read_reference(target="x86_64"):
    reference = MAP.with_name(f"{target}.json")
    try:
        return json.loads(reference.read_text())
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid version metadata in {reference}: {exc}") from exc


def assignments(base, reference, target="x86_64"):
    """Apply target deltas to the shared baseline without touching .symver names."""
    primary = {name: v for name, (v,) in base.items()}
    baseline = "GLIBC_2.2.5"
    if target == "aarch64":
        # AArch64 starts at glibc 2.17, including the early fortified and
        # resolver entries that have separate nodes on x86-64.
        baseline = "GLIBC_2.17"
        for name, version in primary.items():
            if version.startswith("GLIBC_2.") and int(version.split(".")[1]) < 17:
                primary[name] = baseline
        # AArch64 libc.so.6 exposes these four TLS slots only at GLIBC_PRIVATE.
        for name in ("errno", "__h_errno", "__resp", "__libc_dlerror_result"):
            primary[name] = "GLIBC_PRIVATE"
    extra = {}
    for version, names in reference["defaults"].items():
        for name in names:
            if primary.get(name) != baseline or version == baseline:
                raise ValueError(f"stale or duplicate version override for {name}")
            primary[name] = version
    for version, names in reference["same_address_functions"].items():
        for name in names:
            if name not in primary or primary[name] == version or version in extra.get(name, []):
                raise ValueError(f"invalid compatibility alias for {name}")
            extra.setdefault(name, []).append(version)
    for version, names in reference["version_only_functions"].items():
        for name in names:
            if primary.get(name) != baseline or name in extra:
                raise ValueError(f"conflicting version-only definition for {name}")
            del primary[name]
            extra[name] = [version]
    return primary, extra


def partition(anonymous, named, reference, target="x86_64"):
    from generate_host_delegation_census import parse_version_script

    base = parse_version_script(named)
    primary, extra = assignments(base, reference, target)
    layout = re.findall(r"^([\w.]+)\s*\{[^{}]*\}\s*([\w.]*)\s*;",
                        re.sub(r"/\*.*?\*/", "", named, flags=re.S), re.M)
    nodes = {node for node, _ in layout}
    if (len(nodes) != len(layout) or "GLIBC_2.2.5" not in nodes or set(primary.values()) - nodes
            or any(v not in nodes for versions in extra.values() for v in versions)):
        raise ValueError(f"unrecognized version nodes in {target} replacement")
    rust = re.fullmatch(r"\s*\{\s*global:\s*(.*?)\s*local:\s*\*;\s*\};?\s*", anonymous, re.S)
    if not rust:
        raise ValueError("unrecognized rustc export list")
    exports = {item.strip() for item in rust[1].split(";") if item.strip()}
    if not all(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", s) for s in exports):
        raise ValueError("unexpected rustc export syntax")
    if not {"malloc", "free", "printf"} <= exports:
        raise ValueError("rustc export list is not for the replacement")
    # A version-only function must stay local under its plain name. LLD
    # exports its single-@ definition through --defsym below.
    residual = sorted(exports - primary.keys() - extra.keys())
    keep = "global: " + "; ".join(residual) + ";" if residual else ""
    visibility = f"{{ {keep} local: *; }};\n"
    sections = []
    for node, parent in layout:
        names = sorted(n for n, ver in primary.items() if ver == node)
        declarations = "global: " + "; ".join(names) + ";" if names else ""
        sections.append(f"{node} {{ {declarations} }} {parent};\n")
    aliases = [f'-Wl,--defsym="{name}@{v}"={name}' for name, versions in extra.items()
               if name in exports for v in versions]
    return visibility, "".join(sections), aliases


def definitions(path):
    table = subprocess.check_output(
        ["readelf", "-Ws", str(path)], text=True, env={**os.environ, "LC_ALL": "C"}, timeout=60,
    )
    for line in table.splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[6].isdecimal() and fields[4] in ("GLOBAL", "WEAK"):
            yield fields[7], fields[3], fields[4], fields[5]


def arm_objcopy():
    # Rust ships LLVM's objcopy even on workers without system LLVM. Locate
    # the active toolchain independently of the linker's -B search paths.
    tool = shutil.which("rust-objcopy")
    if not tool and shutil.which("rustup"):
        compiler = subprocess.run(["rustup", "which", "rustc"], text=True, capture_output=True, timeout=15)
        if compiler.returncode == 0 and Path(compiler.stdout.strip()).is_absolute():
            sysroot = Path(compiler.stdout.strip()).parent.parent
            tools = list(sysroot.glob("lib/rustlib/*/bin/rust-objcopy"))
            if len(tools) == 1 and os.access(tools[0], os.X_OK):
                tool = str(tools[0])
    tool = tool or shutil.which("llvm-objcopy")
    if not tool:
        raise ValueError("AArch64 requires rust-objcopy or llvm-objcopy with --set-symbol-visibility")
    return tool


def arm_startfiles(driver, args):
    """Keep GCC's DSO lifetime and unwind objects without glibc's startup code."""
    if "-nostdlib" in args or "-nostartfiles" in args:
        return args
    # rustc passes -nodefaultlibs, which still lets GCC insert the target
    # glibc's crti.o and crtn.o. A compiler-only cross sysroot lacks both.
    # crtbeginS supplies __dso_handle and the finalizer used by thread exit
    # registration. crtendS terminates its tables and must follow our objects.
    def compiler_object(name):
        path = Path(subprocess.check_output([driver, f"-print-file-name={name}"],
                                            text=True, timeout=15).strip())
        if not path.is_absolute() or not path.is_file():
            raise ValueError(f"{driver} did not locate {name}")
        return str(path)

    return ["-nostartfiles", compiler_object("crtbeginS.o"), *args, compiler_object("crtendS.o")]


def prepare_arm_inputs(args, directory, named):
    """Keep AArch64 compiler fallbacks and loader data from capturing ABI definitions."""
    from generate_host_delegation_census import parse_version_script

    # With rustc -o NAME.so the object stem is NAME.frankenlibc_abi.<hash>.
    objects = [Path(arg) for arg in args if arg.endswith(".rcgu.o")
               and re.search(r"(?:^|\.)frankenlibc_abi[.-]", Path(arg).name)]
    archives = [(i, Path(arg)) for i, arg in enumerate(args)
                if re.fullmatch(r"libcompiler_builtins(?:-[\da-f]+)?\.rlib", Path(arg).name)]
    if not objects or len(archives) != 1:
        raise ValueError("expected AArch64 ABI codegen objects and one compiler_builtins rlib")
    index, archive = archives[0]
    # LLD merges a hidden weak definition's visibility into the strong winner.
    # Only relax fallbacks for which this link already has a public strong ABI
    # function. Never edit the compiler's cached archive in place.
    functions, data = set(), set()
    for obj in objects:
        for name, kind, binding, visibility in definitions(obj):
            if visibility != "DEFAULT":
                continue
            if kind == "FUNC" and binding == "GLOBAL":
                functions.add(name)
            elif kind in ("OBJECT", "TLS"):
                data.add(name)
    hidden = {name for name, kind, binding, visibility in definitions(archive)
              if (kind, binding, visibility) == ("FUNC", "WEAK", "HIDDEN")}
    collisions = functions & hidden & parse_version_script(named).keys()
    if collisions:
        output = directory / archive.name
        subprocess.run([arm_objcopy(), *(f"--set-symbol-visibility={name}=default"
                                         for name in sorted(collisions)), archive, output],
                       check=True, timeout=60)
        args[index] = str(output)

    # ld-linux-aarch64 has a read-only __stack_chk_guard at the same version.
    # Our constructor must initialize our own word. Extend build.rs's symbolic
    # function binding to that word alone, leaving copy-relocated data and
    # the existing --export-dynamic-symbol allocator exceptions preemptible.
    if "__stack_chk_guard" in data:
        # An explicit -Bsymbolic sets DF_SYMBOLIC and makes even the listed
        # exceptions bind locally at run time. LLD's --dynamic-list avoids it.
        data.remove("__stack_chk_guard")
        if not data or not all(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", name) for name in data):
            raise ValueError("unrecognized AArch64 data export list")
        dynamic = directory / "preemptible.list"
        dynamic.write_text("{ " + "; ".join(sorted(data)) + "; };\n")
        args.append(f"-Wl,--dynamic-list={dynamic}")


def main(args):
    if args and args[0] in ("--capture", "--capture-aarch64"):
        directory, output = map(Path, args[1:])
        data = capture(directory, "aarch64" if args[0] == "--capture-aarch64" else "x86_64")
        with output.open("x", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
        return
    arm = ARM_TARGET in args
    if arm:
        args.remove(ARM_TARGET)
    target = "aarch64" if arm else "x86_64"
    driver = "aarch64-linux-gnu-gcc" if arm else "cc"
    scripts = {i: Path(arg[len(SCRIPT):]) for i, arg in enumerate(args) if arg.startswith(SCRIPT)}
    maps = [i for i, path in scripts.items() if path.resolve() == MAP or path.name == "libc_aarch64.map"]
    if maps:
        if len(maps) != 1 or len(scripts) != 2 or "-shared" not in args:
            raise ValueError("expected the replacement map and rustc cdylib export list")
        index = maps[0]
        if arm != (scripts[index].name == "libc_aarch64.map"):
            raise ValueError("replacement map does not match the linker target")
        other = next(i for i in scripts if i != index)
        named = scripts[index].read_text()
        visibility, bindings, aliases = partition(scripts[other].read_text(), named, read_reference(target), target)
        # Keep intermediates under rustc's own per-link temporary directory.
        work = Path(tempfile.mkdtemp(prefix="versions-", dir=scripts[other].parent))
        (work / "exports.map").write_text(visibility)
        (work / "bindings.map").write_text(bindings)
        args[other] = SCRIPT + str(work / "exports.map")
        args[index] = SCRIPT + str(work / "bindings.map")
        if arm:
            prepare_arm_inputs(args, work, named)
            args = arm_startfiles(driver, args)
        args.extend(["-fuse-ld=lld", *aliases])
    os.execvp(driver, [driver, *args])


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"link_replacement: {exc}")
