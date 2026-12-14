#!/usr/bin/env python3
"""cc driver for the Linux x86-64 standalone replacement.

rustc gives LLD an anonymous export list. A literal name in that list wins
over libc.map in either argument order. Partition the two sets before the
original link so each symbol gets exactly one assignment. Leave rustc's
objects, CRT, TLS, allocator preemption options and argument order intact.
"""

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

MAP = Path(__file__).resolve().parents[1] / "crates/frankenlibc-abi/version_scripts/libc.map"
REFERENCE = MAP.with_name("x86_64.json")
SCRIPT = "-Wl,--version-script="


def capture(directory):
    """Extract public ABI metadata only. Never inspect host libraries during a build."""
    from audit_abi_exports import parse_elf, x86_versions
    from generate_host_delegation_census import parse_version_script

    text = MAP.read_text()
    base = parse_version_script(text)
    explicit = x86_versions()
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
        if arch != "x86_64" or hashlib.sha256(path.read_bytes()).hexdigest() != hashes[lib]:
            raise ValueError(f"wrong target or unstable ABI reference: {path}")
        current = {s.name: s for s in symbols if s.default and s.version.startswith("GLIBC_2.")}
        occurrences = Counter(s.name for s in symbols)
        for name, symbol in current.items():
            if name in explicit or base.get(name) != ["GLIBC_2.2.5"]:
                continue
            if symbol.version != "GLIBC_2.2.5":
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


def read_reference():
    try:
        return json.loads(REFERENCE.read_text())
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid version metadata in {REFERENCE}: {exc}") from exc


def assignments(base, reference):
    """Apply the x86-64 deltas to the shared baseline without touching .symver names."""
    primary = {name: v for name, (v,) in base.items()}
    extra = {}
    for version, names in reference["defaults"].items():
        for name in names:
            if primary.get(name) != "GLIBC_2.2.5" or version == "GLIBC_2.2.5":
                raise ValueError(f"stale or duplicate version override for {name}")
            primary[name] = version
    for version, names in reference["same_address_functions"].items():
        for name in names:
            if name not in primary or primary[name] == version or version in extra.get(name, []):
                raise ValueError(f"invalid compatibility alias for {name}")
            extra.setdefault(name, []).append(version)
    for version, names in reference["version_only_functions"].items():
        for name in names:
            if primary.get(name) != "GLIBC_2.2.5" or name in extra:
                raise ValueError(f"conflicting version-only definition for {name}")
            del primary[name]
            extra[name] = [version]
    return primary, extra


def partition(anonymous, named, reference):
    from generate_host_delegation_census import parse_version_script

    base = parse_version_script(named)
    primary, extra = assignments(base, reference)
    layout = re.findall(r"^([\w.]+)\s*\{[^{}]*\}\s*([\w.]*)\s*;",
                        re.sub(r"/\*.*?\*/", "", named, flags=re.S), re.M)
    nodes = {node for node, _ in layout}
    if (len(nodes) != len(layout) or "GLIBC_2.2.5" not in nodes or set(primary.values()) - nodes
            or any(v not in nodes for versions in extra.values() for v in versions)):
        raise ValueError("unrecognized version nodes in x86-64 replacement")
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
    residual = sorted(exports - base.keys())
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


def main(args):
    if args[:1] == ["--capture"]:
        directory, output = map(Path, args[1:])
        data = capture(directory)
        with output.open("x", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
        return
    scripts = {i: Path(arg[len(SCRIPT):]) for i, arg in enumerate(args) if arg.startswith(SCRIPT)}
    target = [i for i, path in scripts.items() if path.resolve() == MAP]
    if target:
        if len(target) != 1 or len(scripts) != 2 or "-shared" not in args:
            raise ValueError("expected the replacement map and rustc cdylib export list")
        index = target[0]
        other = next(i for i in scripts if i != index)
        visibility, bindings, aliases = partition(scripts[other].read_text(), MAP.read_text(), read_reference())
        # Keep intermediates under rustc's own per-link temporary directory.
        work = Path(tempfile.mkdtemp(prefix="versions-", dir=scripts[other].parent))
        (work / "exports.map").write_text(visibility)
        (work / "bindings.map").write_text(bindings)
        args[other] = SCRIPT + str(work / "exports.map")
        args[index] = SCRIPT + str(work / "bindings.map")
        args.extend(["-fuse-ld=lld", *aliases])
    os.execvp("cc", ["cc", *args])


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"link_replacement: {exc}")
