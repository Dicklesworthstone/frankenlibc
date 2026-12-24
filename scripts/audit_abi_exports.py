#!/usr/bin/env python3
"""Audit source export attributes or, with --library, a release ELF.

The ELF audit reads the reviewed support matrix. It never regenerates it.
Reports distinguish declared names, actual dynamic bindings, and semantic
review status. A successful export check alone says nothing about behavior.

WHY THIS EXISTS. Thirteen libc functions were implemented in frankenlibc-abi and
never exported from the cdylib, because the definition lacked
`#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]`. A program loading
FrankenLibC silently got glibc's version of each. `strchr` was among them, and it
has a shipped SIMD campaign whose wins could not reach a program through the
deployed object. Nothing in the suite asserted the export, which is why it
survived (bd-6xstqa).

WHAT IT CHECKS, and why it is per-NAME. A C symbol is exported if ANY definition
of that name exports it. Two shapes in this tree make the per-definition question
misleading:

  * `glibc_internal_abi::cfgetibaud` and friends are Rust-visible forwarders
    whose own comment says the public C symbol is exported once by `termios_abi`;
  * the `setjmp` family has one definition per `cfg(target_arch)` /
    `cfg(debug_assertions)` arm, and only some arms carry the attribute.

Flagging a definition that a sibling already exports is noise: it was 13 of the
first scan's 34 hits. Aggregating per name removes all 13.

VALIDATED AGAINST THE OBJECT, not against itself. On 2026-08-18 the built
`libfrankenlibc_abi.so` (sha256 05f8316f..., every row carrying `in_dynsym` as a
positive control, via `cargo run --example abi_disasm_probe`) was compared with
this scan's output: zero false positives and zero misses. Re-validate the same
way after changing the parser -- an earlier attempt to handle multi-line
attributes by bracket balance over-reached into the PREVIOUS function's
attributes and silently dropped `nexttoward{,f,l}` and the two `_Unwind_`
entries. For a gate, a false negative is worse than a false positive, so the
attribute walk below stays deliberately conservative.
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import struct
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from dataclasses import replace
from functools import cache

from link_standalone import (
    IMAGE_SONAMES, INTERPRETER_ALIASES, LIBC_SONAMES, MAX_STATIC_TLS_MODULES,
    NIS_REQUIREMENT, NIS_STATUS, RESTRICTED_NIS, inspect_startup,
    Export, companion_errors, dynamic_exports, dynamic_import_error, dynamic_imports, dynamic_names,
    StartupScope, identity, interpreter_metadata, nis_imports, provider_abi, startup_scopes, unsupported_loader_requirements,
    version_graph, version_needs,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "crates" / "frankenlibc-abi" / "src"
DEFINITION = re.compile(r'\s*pub (?:unsafe )?extern "C(?:-unwind)?" fn (\w+)\s*[(<]')
RUST_FN = re.compile(
    r'\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:unsafe\s+)?(?:extern "Rust" )?fn (\w+)\s*[(<]'
)
EXPORT_ATTR = re.compile(r'[\[(,]\s*(?:no_mangle\b|export_name\s*=)')

# Report local diagnostics alongside the service surface, but never include
# them in the linker's set of imports that require a live provider.
NIS_EXPORT_GROUPS = {**RESTRICTED_NIS, "yp_diagnostics": {"yperr_string", "ypbinderr_string", "ypprot_err"}}
NIS_EXPORT_STATUS = {**NIS_STATUS, "yp_diagnostics": "local_only"}
NIS_EXPORT_CAPABILITY = dict.fromkeys(NIS_EXPORT_GROUPS["yp_diagnostics"], "yp_diagnostics") | NIS_REQUIREMENT

# Deliberately internal: bench drivers, test hooks, x87 asm-shim helpers, and
# native-loader internal entrypoints that are `extern "C"` for call-shape
# reasons and must NOT appear in the deployed public C ABI surface.
INTERNAL = {
    "bench_malloc_orig_strict_path",
    "bench_free_orig_strict_path",
    "bsearch_strict_slice_for_bench",
    "__frankenlibc_set_startup_host_delegate_for_tests",
    # Conformance-testing-only hook (`#[cfg(feature = "conformance-testing")]`).
    "tls_get_addr_owned_for_conformance",
    # Internal `extern "C"` helpers called by x87 `naked_asm!` shims exporting
    # `strtold`/`strtold_l`/`wcstold`/`wcstold_l`/`qecvt*`/`qfcvt*`/`qgcvt`.
    "strtold_into",
    "strtold_l_into",
    "wcstold_into",
    "wcstold_l_into",
    "qecvt_x87",
    "qecvt_r_x87",
    "qfcvt_x87",
    "qfcvt_r_x87",
    "qgcvt_x87",
    # Internal module functions bound by function pointer from the native
    # dynamic loader / semaphore dispatch tables; public C exports (`dlinfo`,
    # `dladdr1`, `sem_open`, `sem_close`, `sem_post`) live in `*_abi.rs`.
    "query",
    "address_query",
    "open",
    "close",
    "post",
}

# Defined by a global_asm! trampoline AND compiled only under
# `standalone,owned-unwind-stub` (lib.rs gates the whole owned_unwind_abi
# module). Their absence from a default-feature object is the module not being
# compiled, NOT a missing export -- the module doc says they are "intentionally
# gated". I first recorded these as debt with the reasoning "exporting them
# hijacks unwinding", which was wrong: nothing is being withheld, the code is
# simply not in the build.
FEATURE_GATED = {
    "_Unwind_RaiseException",
    "_Unwind_Resume",
}

# Known unexported implementations, tracked by bd-6xstqa. The gate fails on
# anything NEW; these are debt, not permission.
KNOWN_UNEXPORTED: set[str] = set()


def exports(lines: list[str], index: int) -> bool:
    """Whether the definition at `index` carries an export attribute.

    Walks back over contiguous attribute (including multi-line rustfmt
    `#[cfg_attr(...)]` blocks), comment, and blank lines only. Never crosses
    `;`, `{`, or `}`, so it cannot over-reach into a previous function.
    """
    j = index - 1
    in_attr = False
    attr_buf: list[str] = []
    while j >= 0:
        line = lines[j].split("//", 1)[0].strip()
        if not in_attr:
            if not line or line.startswith("//"):
                j -= 1
                continue
            if line.startswith("#["):
                if EXPORT_ATTR.search(line):
                    return True
                j -= 1
                continue
            if line.endswith("]") and not any(tok in line for tok in (";", "{", "}")):
                in_attr = True
                attr_buf = [line]
                j -= 1
                continue
            break
        else:
            if any(tok in line for tok in (";", "{", "}")):
                break
            attr_buf.append(line)
            if line.startswith("#["):
                full_attr = " ".join(reversed(attr_buf))
                if EXPORT_ATTR.search(full_attr):
                    return True
                in_attr = False
                attr_buf = []
            j -= 1
    return False


# A `.global NAME` inside a global_asm! block does NOT export NAME from a
# cdylib. Established by controlled experiment: build a cdylib whose only
# definitions are a #[no_mangle] Rust fn and a global_asm! block declaring
# `.global`, and the asm symbol lands in .symtab as lowercase `t` -- local --
# and never in .dynsym, whether or not anything references it. Referencing only
# decides survival; an unreferenced block is dropped entirely (--gc-sections at
# section granularity).
#
# The working pattern for an asm-implemented C entry point is the one x86_64
# setjmp uses (setjmp_abi.rs:260): a #[unsafe(naked)] #[unsafe(no_mangle)]
# extern "C" fn whose body is naked_asm!. That exports by attribute.
#
# Blocks gated to another target_arch are skipped -- they are not compiled here,
# so their symbols are not expected in this object.
ASM_GLOBAL = re.compile(r'"\.global\s+([A-Za-z_][A-Za-z0-9_]*)"')
OTHER_ARCH = re.compile(r'target_arch\s*=\s*"(?!x86_64)')


def asm_declared_globals(path: pathlib.Path) -> list[tuple[str, int]]:
    """Names declared `.global` in a global_asm! block compiled for x86_64."""
    lines = path.read_text().splitlines()
    found: list[tuple[str, int]] = []
    inside = False
    gated_elsewhere = False
    for index, line in enumerate(lines):
        if "global_asm!(" in line:
            inside = True
            # Look back over the attribute block for a foreign target_arch gate.
            gated_elsewhere = any(
                OTHER_ARCH.search(lines[back])
                for back in range(max(0, index - 4), index)
                if lines[back].strip().startswith("#[")
            )
            continue
        if inside:
            if line.strip() == ");":
                inside = False
                continue
            if not gated_elsewhere:
                match = ASM_GLOBAL.search(line)
                if match:
                    found.append((match.group(1), index + 1))
    return found


def scan() -> tuple[dict[str, list[tuple[str, int]]], list[str]]:
    definitions: dict[str, list[tuple[str, int, bool]]] = defaultdict(list)
    rust_exports = []
    for path in sorted(SRC.rglob("*.rs")):
        lines = path.read_text().splitlines()
        for index, line in enumerate(lines):
            match = DEFINITION.match(line)
            if match:
                # Dispatch helpers for the public sem_timedwait / sem_clockwait.
                if path == SRC / "semaphore_wait.rs" and match[1] in {"timedwait", "clockwait"}:
                    continue
                definitions[match.group(1)].append(
                    (str(path), index + 1, exports(lines, index))
                )
            elif (rust_fn := RUST_FN.match(line)) and exports(lines, index):
                rust_exports.append(f"{rust_fn[1]} at {path.relative_to(SRC)}:{index + 1}")
    return {
        name: [(path, line) for path, line, _ in sites]
        for name, sites in definitions.items()
        if not any(exported for _, _, exported in sites)
    }, rust_exports


def check_source() -> int:
    at_risk, rust_exports = scan()

    # Names that exist ONLY as an asm `.global` are unexported for a different
    # reason and need a different fix, so they are reported separately rather
    # than folded into the same list.
    asm_only: dict[str, tuple[str, int]] = {}
    for path in sorted(SRC.rglob("*.rs")):
        for name, line in asm_declared_globals(path):
            if name not in FEATURE_GATED:
                asm_only.setdefault(name, (str(path), line))
    unexpected = {n: s for n, s in at_risk.items() if n not in INTERNAL | KNOWN_UNEXPORTED | FEATURE_GATED}
    healed = sorted(KNOWN_UNEXPORTED - at_risk.keys())

    print(
        f"ABI_EXPORT_AUDIT names_at_risk={len(at_risk)} unexpected={len(unexpected)} "
        f"asm_only={len(asm_only)} rust_exports={len(rust_exports)}"
    )
    for site in rust_exports:
        print(f"  RUST_ABI_EXPORT {site}")

    for name in sorted(unexpected):
        for path, line in unexpected[name]:
            rel = path.split("frankenlibc/")[-1]
            print(f"  UNEXPORTED {name} at {rel}:{line}")

    # Only a name with NO exporting definition anywhere is a problem. A symbol
    # declared `.global` in a test-only asm block while a naked #[no_mangle] fn
    # exports it in release is correct, not asm-only -- that is exactly the shape
    # the nexttoward* fix produced, and flagging it would make the gate red on
    # the very change that fixed it.
    unexpected_asm = {
        n: w for n, w in asm_only.items() if n in at_risk and n not in KNOWN_UNEXPORTED
    }
    for name in sorted(unexpected_asm):
        path, line = unexpected_asm[name]
        rel = path.split("frankenlibc/")[-1]
        print(
            f"  ASM_ONLY {name} at {rel}:{line} -- a global_asm! `.global` is "
            f"LOCAL in a cdylib; use #[unsafe(naked)] #[unsafe(no_mangle)] instead"
        )

    if healed:
        # Not a failure, but it must be said: a name that left the debt set
        # should leave the list too, or the set rots into a lie.
        print(f"  FIXED (drop from KNOWN_UNEXPORTED): {', '.join(healed)}")

    if rust_exports:
        print("FAIL: Rust-ABI helpers carry export attributes. Check the adjacent C entrypoint.")
    if unexpected or unexpected_asm:
        print(
            "FAIL: implemented C-ABI functions with no exporting definition. "
            "Add #[cfg_attr(not(debug_assertions), unsafe(no_mangle))], or add "
            "the name to INTERNAL with a reason. See bd-6xstqa."
        )
        return 1
    if rust_exports:
        return 1

    print("OK: every implemented C-ABI name has an exporting definition "
          "(or is tracked debt).")
    return 0


def parse_elf(text: str, *, addresses=None) -> tuple[str, dict[Export, int], set[str]]:
    """Parse GNU readelf -hW --dyn-syms --version-info, ignoring imports."""
    arch, result = dynamic_exports(text, addresses=addresses)
    # A version needed from another DSO cannot satisfy a definition here.
    definitions = text.partition("Version definition section")[2].split("Version needs section")[0]
    nodes = set(re.findall(r"Flags:\s+none\s+Index:.*?Name:\s+(\S+)", definitions))
    if not result:
        raise ValueError("no defined dynamic exports")
    return arch, result, nodes


def x86_fromfp_legacy() -> dict[str, str]:
    versions = {}
    for family in ("fromfp", "ufromfp", "fromfpx", "ufromfpx"):
        for suffix in ("", "f", "l", "f128", "f32", "f64", "f32x", "f64x"):
            old = "2.25" if suffix in ("", "f", "l") else "2.26" if suffix == "f128" else "2.27"
            versions[family + suffix] = f"GLIBC_{old}"
    return versions


def x86_versions() -> dict[str, list[tuple[str, bool]]]:
    # .symver overrides the shared map for these aliases on x86-64.
    versions = {"__isnanf128": [("GLIBC_2.26", False), ("GLIBC_2.34", True)]}
    for name in ("environ", "_environ", "_IO_2_1_stdin_", "_IO_2_1_stdout_", "_IO_2_1_stderr_"):
        versions[name] = [("GLIBC_2.2.5", True)]
    for name, old in x86_fromfp_legacy().items():
        versions[name] = [(old, False), ("GLIBC_2.43", True)]
    return versions


# Only this subset of the assembly exports is also listed in libc.map.
MAPPED_COMPILER_EXPORTS = {
    "GCC_3.0": "__udivti3 __udivmodti4",
    "GCC_4.3.0": "__eqtf2 __getf2 __letf2 __unordtf2",
}
X86_COMPAT_COMPARISONS = ("__netf2", "__lttf2", "__gttf2")


def compiler_exports(arch: str) -> set[Export]:
    # owned_unwind_abi.rs provides these directly via assembly.
    if arch == "x86_64":
        result = {Export(name, node, True) for node, names in MAPPED_COMPILER_EXPORTS.items()
                  for name in names.split()}
        result.add(Export("__umodti3", "GCC_3.0", True))
        for name in ("__addtf3", "__subtf3", "__multf3", "__divtf3", "__fixunstfdi",
                     "__floatunditf", *X86_COMPAT_COMPARISONS):
            result.add(Export(name, "GCC_4.3.0", True))
        return result | {Export(name, "GCC_3.0") for name in X86_COMPAT_COMPARISONS}
    # AArch64 uses single @ to avoid hidden compiler_builtins copies.
    groups = {"GCC_3.0": "__udivti3 __udivmodti4 __umodti3 __eqtf2 __netf2 __getf2 "
                         "__gttf2 __letf2 __lttf2 __addtf3 __subtf3 __multf3 __divtf3 __fixunstfdi "
                         "__extendsftf2 __extenddftf2",
              "GCC_4.2.0": "__floatunditf", "GCC_4.5.0": "__unordtf2"}
    return {Export(name, node) for node, names in groups.items() for name in names.split()}


def thread_db_objects() -> set[str]:
    # Only the actual zero-valued size_t placeholders in td_const! qualify.
    source = (SRC / "glibc_internal_abi.rs").read_text()
    blocks = re.findall(r"^td_const!\(([^)]*)\);", source, re.M)
    names = [name.strip() for block in blocks for name in block.split(",") if name.strip()]
    if (len(names) != 50 or len(set(names)) != len(names)
            or any(not re.fullmatch(r"_thread_db_\w+", name) for name in names)):
        raise ValueError("review the changed td_const! debugger metadata declarations")
    return set(names)


def abi_environment(inventory: dict) -> dict:
    """Compare runtime ABI and interpreter sites. Exclude tooling references."""
    from generate_runtime_env_inventory import ABI_ENV_ROOTS

    prefixes = tuple(root + "/" for root in ABI_ENV_ROOTS)
    result = {}
    for row in inventory["inventory"]:
        key = row["env_key"]
        sites = [site for site in row["accesses"]
                 if site["path"].startswith(prefixes)]
        if sites:
            if key in result:
                raise ValueError(f"duplicate ABI environment key {key}")
            result[key] = {"metadata": row["metadata"], "accesses": sites}
    return result


def inventory_errors(matrix: dict, reality: dict, semantic: dict, environment: dict,
                     live_environment: dict, source_digest: str, map_digest: str) -> list[str]:
    """Keep provenance failures distinct from discrepancies in the inspected ELF."""
    errors = []
    commit = matrix["source_commit"]
    if not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", commit) or commit != reality["source_commit"]:
        errors.append("support_matrix.json source_commit disagrees with reality_report.v1.json")
    if matrix["generated_at_utc"] != reality["generated_at_utc"]:
        errors.append("support_matrix.json generated_at_utc disagrees with reality_report.v1.json")
    surface = semantic["export_surface"]
    rows_digest = hashlib.sha256(json.dumps(matrix["symbols"], sort_keys=True).encode()).hexdigest()
    contract_digest = hashlib.sha256(json.dumps(semantic["entries"], sort_keys=True).encode()).hexdigest()
    for field, digest in (("source_tree_sha256", source_digest), ("version_script_sha256", map_digest),
                          ("support_rows_sha256", rows_digest), ("contract_rows_sha256", contract_digest)):
        if surface.get(field) != digest:
            errors.append(f"stale semantic inventory {field}")
    recorded, live = abi_environment(environment), abi_environment(live_environment)
    for key in sorted(recorded.keys() | live.keys()):
        if recorded.get(key) != live.get(key):
            errors.append(f"stale ABI environment inventory for {key}")
    for row in live_environment["unknown_or_ambiguous"]:
        errors.append(f"undocumented ABI environment key {row['env_key']}")
    return errors


def expected_exports(arch: str, mode: str) -> tuple[dict[Export, dict], dict]:
    from generate_host_delegation_census import (
        CFG_PROFILES, parse_version_script, source_tree_sha256, support_matrix_row_active_for_profile,
    )
    from generate_runtime_env_inventory import ABI_ENV_ROOTS, build_inventory, scan_sources
    from generate_support_matrix_maintenance import validate_matrix_rollups

    profile_name = f"{mode}-release-linux-{arch}"
    profiles = {p.name: p for p in CFG_PROFILES}
    profile = profiles.get(profile_name)
    if profile is None:
        # AArch64 has only a replacement profile in the source census. Derive
        # the interposer predicates from the same target without its features.
        if arch != "aarch64" or mode != "interpose":
            raise ValueError(f"unsupported profile: {profile_name}")
        profile = replace(profiles["standalone-replace-release-linux-aarch64"],
                          name=profile_name, features=frozenset())
    hashes = {}

    def read(path):
        data = path.read_bytes()
        hashes[str(path.relative_to(ROOT))] = hashlib.sha256(data).hexdigest()
        return data.decode()

    def read_json(path):
        try:
            data = json.loads(read(path))
        except json.JSONDecodeError as error:
            raise ValueError(f"{path}: {error}") from error
        if not isinstance(data, dict):
            raise ValueError(f"{path}: expected a JSON object")
        return data

    matrix = read_json(ROOT / "support_matrix.json")
    validate_matrix_rollups(matrix)
    conformance = ROOT / "tests" / "conformance"
    reality = read_json(conformance / "reality_report.v1.json")
    semantic = read_json(conformance / "semantic_contract_inventory.v1.json")
    surface = semantic["export_surface"]
    environment = read_json(conformance / "runtime_env_inventory.v1.json")
    maps = SRC.parent / "version_scripts"
    base_map = parse_version_script(read(maps / "libc.map"))
    source_digest = source_tree_sha256(sorted(SRC.rglob("*.rs")), ROOT)
    live_environment = build_inventory(scan_sources(ROOT, ABI_ENV_ROOTS))
    issues = inventory_errors(matrix, reality, semantic, environment, live_environment, source_digest,
                              hashes[str((maps / "libc.map").relative_to(ROOT))])
    groups = {}
    for group in surface["groups"]:
        for name in group["symbols"]:
            if name in groups or group["version_nodes"] != base_map.get(name, []):
                raise ValueError(f"duplicate or stale version declaration for {name}")
            groups[name] = group
    if base_map.keys() - groups.keys():
        raise ValueError("libc.map has names outside the semantic inventory")
    replacement = mode == "standalone-replace"
    special = x86_versions() if arch == "x86_64" else {}
    baseline = "GLIBC_2.17" if arch == "aarch64" else "GLIBC_2.2.5"
    same_address = {}
    distinct_address = {}
    if arch == "x86_64":
        # The old ABI returns an integer, the C23 ABI a floating-point
        # value. Matching both symbol names at one address is not sufficient.
        for name, old in x86_fromfp_legacy().items():
            distinct_address[name, old] = "GLIBC_2.43"
    if replacement:
        # Read the reference separately from the linker. The resulting ELF
        # must retain the default bit and every reviewed compatibility alias.
        reference = read_json(maps / f"{arch}.json")
        for node, names in reference["defaults"].items():
            for name in names:
                if name in special or base_map.get(name) != ["GLIBC_2.2.5"] or node == baseline:
                    raise ValueError(f"conflicting {arch} assignment for {name}")
                special[name] = [(node, True)]
        for node, names in reference["same_address_functions"].items():
            for name in names:
                versions = special.setdefault(name, [(baseline, True)])
                if (base_map.get(name) != ["GLIBC_2.2.5"] or any(ver == node for ver, _ in versions)
                        or groups[name]["declaration_kinds"] != ["function"]):
                    raise ValueError(f"invalid {arch} function alias for {name}")
                same_address[name, node] = next(v for v, default in versions if default)
                versions.append((node, False))
        for node, names in reference["version_only_functions"].items():
            for name in names:
                if (name in special or base_map.get(name) != ["GLIBC_2.2.5"]
                        or groups[name]["declaration_kinds"] != ["function"]):
                    raise ValueError(f"invalid {arch} version-only function for {name}")
                special[name] = [(node, False)]
        if arch == "aarch64":
            # The shared script also contains pre-AArch64 x86-64 version nodes.
            for name, nodes in base_map.items():
                if nodes[0] in {"GLIBC_2.2.5", "GLIBC_2.3", "GLIBC_2.3.2", "GLIBC_2.9", "GLIBC_2.11"}:
                    special.setdefault(name, [("GLIBC_2.17", True)])
            for name in ("errno", "__h_errno", "__resp", "__libc_dlerror_result"):
                special[name] = [("GLIBC_PRIVATE", True)]
    for name in ("cfgetispeed", "cfgetospeed", "cfsetispeed", "cfsetospeed", "cfsetspeed"):
        if not replacement:
            special[name] = [("GLIBC_2.42", True)]
        if special.get(name) != [("GLIBC_2.42", True)]:
            raise ValueError(f"expected a distinct numeric termios ABI for {name}")
        distinct_address[name, baseline] = "GLIBC_2.42"
        special[name].append((baseline, False))
    if arch == "x86_64" and not replacement:
        anchors = read(maps / "fromfp.map")
        for versions in special.values():
            for node, _ in versions:
                if not re.search(rf"^{re.escape(node)}\s*\{{", anchors, re.M):
                    raise ValueError(f"missing interposer version node {node}")

    expected = {}
    excluded = {}
    tls = {"errno", "__h_errno", "__libc_dlerror_result", "__resp"}
    for row in matrix["symbols"]:
        name = row["symbol"]
        group = groups[name]
        # Some reviewed rows describe the fallback in prose (e.g. "Aborts").
        # The old scanner used boolean true for its unclassified defaults.
        if row.get("default_stub") is True or row["status"] != group["support_status"]:
            raise ValueError(f"unreviewed or inconsistent taxonomy for {name}")
        active = support_matrix_row_active_for_profile(row, profile)
        if profile_name in profiles and active != (profile_name in group["profiles"]):
            raise ValueError(f"matrix and source disagree about {name} in {profile_name}")
        if not active:
            excluded[name] = {"module": row["module"], "requires_features": row.get("requires_features"),
                              "requires_target_arch": row.get("requires_target_arch")}
            continue
        kinds = group["declaration_kinds"]
        if kinds == ["data"]:
            kind = "TLS" if name in tls else "OBJECT"
        elif kinds == ["function"] and name not in tls:
            kind = "FUNC"
        else:
            raise ValueError(f"ambiguous declaration kind for {name}: {kinds}")
        # Only the replacement linker invocation applies libc.map. Retain
        # its declarations for comparison even for plain interposer symbols.
        versions = special.get(name)
        if not versions:
            versions = [(v, True) for v in base_map.get(name, [])] if replacement else []
        for version, default in versions or [("", False)]:
            entry = {
                "module": row["module"], "status": row["status"],
                "semantic_status": group["semantic_status"], "semantic_group": group["id"],
                "libc_map": base_map.get(name, []),
            }
            if name in NIS_EXPORT_CAPABILITY:
                capability = NIS_EXPORT_CAPABILITY[name]
                entry.update(capability=capability, operational_status=NIS_EXPORT_STATUS[capability])
            if (name, version) in same_address:
                entry["alias_of"] = same_address[name, version]
            if (name, version) in distinct_address:
                entry["distinct_from"] = distinct_address[name, version]
            expected[Export(name, version, default, kind)] = entry
    # The shared libc.map contains the x86-64 compiler-runtime assignments.
    # build.rs transforms these nodes for AArch64 at link time.
    assembly = {name: [node] for node, names in MAPPED_COMPILER_EXPORTS.items() for name in names.split()}
    if set(groups) - {row["symbol"] for row in matrix["symbols"]} != assembly.keys():
        raise ValueError("review the semantic inventory names outside the matrix")
    for name, nodes in assembly.items():
        if base_map.get(name) != nodes:
            raise ValueError(f"review the compiler runtime assignment of {name} in libc.map")
    for name in thread_db_objects():
        expected[Export(name, kind="OBJECT")] = {
            "module": "glibc_internal_abi", "role": "thread_db_placeholder",
            "semantic_status": "unsupported_thread_introspection",
        }
    if replacement:
        for key in compiler_exports(arch):
            expected[key] = {"module": "owned_unwind_abi", "role": "compiler_runtime",
                             "semantic_status": "unreviewed", "libc_map": base_map.get(key.name, [])}
            if arch == "x86_64" and key.name in X86_COMPAT_COMPARISONS and not key.default:
                expected[key]["alias_of"] = "GCC_4.3.0"

    # Environment accesses are file-level evidence. They cannot establish
    # that an individual symbol reads the variable, or which mode was run.
    env_files = defaultdict(set)
    for key, item in abi_environment(live_environment).items():
        for site in item["accesses"]:
            env_files[site["path"]].add(key)
    context = {
        "profile": profile_name, "features": sorted(profile.features),
        "matrix_source_commit": matrix["source_commit"], "abi_source_tree_sha256": source_digest,
        "inventory_errors": issues,
        "source_profile_available": profile_name in profiles,
        "input_sha256": hashes, "excluded_matrix_names": excluded,
        "abi_environment_references": {path: sorted(keys) for path, keys in env_files.items()},
    }
    return expected, context


def compare(actual: dict[Export, int], nodes: set[str], expected: dict[Export, dict], *, addresses=None) -> list[str]:
    errors = [f"unexpected {key.label()}" for key in sorted(actual.keys() - expected.keys())]
    errors.extend(f"missing {key.label()}" for key in sorted(expected.keys() - actual.keys()))
    for node in sorted({key.version for key in actual if key.version} - nodes):
        errors.append(f"missing ELF version definition {node}")
    for key in sorted(actual.keys() & expected.keys()):
        if expected[key].get("role") == "thread_db_placeholder" and actual[key] != 8:
            errors.append(f"wrong size for {key.name}: expected sizeof(size_t), got {actual[key]}")
        if key.name == "__libc_single_threaded" and actual[key] != 1:
            errors.append(f"wrong size for {key.name}: expected 1 byte, got {actual[key]}")
        if default := expected[key].get("alias_of"):
            target = key._replace(version=default, default=True)
            if not addresses or key not in addresses or addresses[key] != addresses.get(target):
                errors.append(f"wrong alias address for {key.label()}: expected {target.label()}")
        if default := expected[key].get("distinct_from"):
            target = key._replace(version=default, default=True)
            if not addresses or key not in addresses or target not in addresses or addresses[key] == addresses[target]:
                errors.append(f"missing distinct implementation for {key.label()}")
    return errors


def name_drift(actual: set[Export], expected: set[Export]) -> dict[str, list[str]]:
    """Keep an ABI change such as foo -> foo@@V1 distinct from an absent function."""
    present = {key.name for key in actual}
    required = {key.name for key in expected}
    changed = {key.name for key in actual ^ expected}
    return {
        "unexpected": sorted(present - required),
        "missing": sorted(required - present),
        "changed": sorted(changed & present & required),
    }


def non_exported_definitions(text: str, missing: list[str]) -> dict[str, list[dict]]:
    """Diagnose missing names without treating .symtab as dynamic linkage."""
    diagnostics = defaultdict(list)
    if not missing:
        return diagnostics
    names = set(missing)
    table = text.partition("Symbol table '.symtab' contains ")[2].split("\n\n", 1)[0]
    for line in table.splitlines():
        fields = line.split()
        if len(fields) != 8 or not fields[6].isdigit() or fields[7] not in names:
            continue
        _, _, _, kind, binding, visibility, section, name = fields
        diagnostics[name].append({"kind": kind, "binding": binding,
                                  "visibility": visibility, "section": section})
    return diagnostics


def arm_binding_errors(table: str) -> list[str]:
    """A matching dynsym entry alone cannot establish the constructor's binding."""
    errors = []
    if re.search(r"R_AARCH64_\w+\s+[0-9a-fA-F]+\s+__stack_chk_guard(?:@|\s|$)", table, re.M):
        errors.append("AArch64 stack guard can resolve to the loader's read-only word")
    if re.search(r"\(SYMBOLIC\)|\(FLAGS\).*\bSYMBOLIC\b", table):
        errors.append("DF_SYMBOLIC overrides AArch64 data and allocator preemption")
    return errors


TLS_RELOCATION = {"x86_64": "R_X86_64_TLSDESC", "aarch64": "R_AARCH64_TLSDESC"}
ALLOCATOR_EXPORTS = {
    "malloc", "calloc", "free", "realloc", "reallocarray", "memalign", "aligned_alloc",
    "posix_memalign", "pvalloc", "valloc", "malloc_usable_size", "free_sized", "free_aligned_sized",
}


def allocator_tls_references(lines):
    """Find symbolic references in the linked code, including tail calls and GOT operands.

    The interposer also contains precompiled std code using __tls_get_addr.
    Its import alone cannot tell us whether the allocator can reenter ld.so.
    """
    checked, violations = set(), set()
    caller = None
    header = re.compile(r"^[0-9a-fA-F]+ <(.+)>:$")
    for line in lines:
        if line.endswith((">:\n", ">:")):
            caller = None
            match = header.match(line)
            if not match or "@plt" in match[1]:
                continue
            name = match[1]
            base = name.split("@", 1)[0].split(".", 1)[0].removeprefix("__libc_")
            if base in ALLOCATOR_EXPORTS:
                checked.add(base)
            elif "frankenlibc_membrane" in name:
                checked.add("frankenlibc_membrane")
            elif "malloc_abi" in name or "frankenlibc_core::malloc::" in name:
                checked.add("malloc_abi")
            else:
                continue
            caller = name
        elif caller and "<__tls_get_addr" in line and re.search(r"<__tls_get_addr(?:@|\+|>)", line):
            violations.add(caller)
    return sorted(checked), sorted(violations)


def release_elf_evidence(table, arch, assembly):
    """Read GNU readelf -W program headers, dynamic tags and relocation rows."""
    segments = defaultdict(list)
    needed = []
    bind_now = False
    descriptors = 0
    for line in table.splitlines():
        fields = line.split()
        if len(fields) >= 8 and fields[0] in {"TLS", "GNU_RELRO", "GNU_STACK"}:
            segments[fields[0]].append(fields)
        if len(fields) >= 2 and fields[0].startswith("0x"):
            tag = fields[1]
            if tag == "(NEEDED)":
                needed.append(line.partition("(NEEDED)")[2].strip())
            elif (tag == "(BIND_NOW)" or (tag == "(FLAGS)" and "BIND_NOW" in fields[2:])
                  or (tag == "(FLAGS_1)" and "NOW" in fields[2:])):
                bind_now = True
        if (len(fields) >= 3 and fields[2] == TLS_RELOCATION[arch]
                and re.fullmatch(r"[0-9a-fA-F]+", fields[0]) and re.fullmatch(r"[0-9a-fA-F]+", fields[1])):
            descriptors += 1

    def memsz(name):
        return int(segments[name][0][5], 16) if len(segments[name]) == 1 else 0

    stack = segments["GNU_STACK"]
    checked, violations = allocator_tls_references(assembly)
    return {
        "tls_bytes": memsz("TLS"), "tls_relocation": TLS_RELOCATION[arch], "descriptor_count": descriptors,
        "relro_bytes": memsz("GNU_RELRO"),
        "nx_stack": len(stack) == 1 and "".join(stack[0][6:-1]) in {"R", "RW"},
        "bind_now": bind_now, "needed": needed,
        "dynamic_imports": dynamic_imports(table),
        "allocator_symbols": checked, "allocator_tls_get_addr": violations,
    }


def release_elf_errors(facts, arch, profile):
    """Require the same properties when accepting a retained build."""
    errors = []
    for field in ("tls_bytes", "descriptor_count", "relro_bytes"):
        if type(facts[field]) is not int or facts[field] <= 0:
            errors.append(f"missing or invalid release {field}")
    if facts["tls_relocation"] != TLS_RELOCATION[arch]:
        errors.append(f"expected {TLS_RELOCATION[arch]} relocations")
    for field in ("nx_stack", "bind_now"):
        if facts[field] is not True:
            errors.append(f"release requires {field}")
    if not isinstance(facts["needed"], list) or (profile == "standalone-replace" and facts["needed"]):
        errors.append(f"unexpected DT_NEEDED: {facts['needed']}")
    error = dynamic_import_error(facts.get("dynamic_imports"), freestanding=profile == "standalone-replace")
    if error:
        errors.append(error)
    required = {"malloc", "free", "calloc", "realloc", "malloc_abi", "frankenlibc_membrane"}
    if not isinstance(facts["allocator_symbols"], list) or not required.issubset(facts["allocator_symbols"]):
        errors.append("incomplete allocator and membrane disassembly")
    if facts["allocator_tls_get_addr"] != []:
        errors.append(f"allocator references __tls_get_addr: {facts['allocator_tls_get_addr']}")
    return errors


def inspect_release_elf(library, digest, table, arch):
    # Stream disassembly: a release library produces hundreds of MB of text.
    tool = "objdump" if arch == os.uname().machine else f"{arch}-linux-gnu-objdump"
    command = ["timeout", "60", tool, "-d", "-C", "--no-show-raw-insn", "--", str(library)]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True, errors="replace",
                          env={**os.environ, "LC_ALL": "C"}) as proc:
        facts = release_elf_evidence(table, arch, proc.stdout)
        if proc.wait():
            raise ValueError(f"{tool} failed to disassemble {library}")
    if hashlib.sha256(library.read_bytes()).hexdigest() != digest:
        raise ValueError("library changed during disassembly")
    return facts


def read_library(library: pathlib.Path) -> tuple[str, str]:
    digest = hashlib.sha256(library.read_bytes()).hexdigest()
    table = inspect_startup(["readelf"], library, full_symbols=True, timeout=60)
    if hashlib.sha256(library.read_bytes()).hexdigest() != digest:
        raise ValueError("library changed during inspection")
    return digest, table


def linkage_changes(before: str, after: str) -> list[str]:
    """Compare two real link outputs. Function lengths and virtual addresses can change freely."""
    arch, old, _ = parse_elf(before)
    new_arch, new, _ = parse_elf(after)
    if arch != new_arch:
        raise ValueError(f"cannot compare release architectures {arch} and {new_arch}")
    changes = [f"lost {key.label()}" for key in sorted(old.keys() - new.keys())]
    changes.extend(f"added {key.label()}" for key in sorted(new.keys() - old.keys()))
    for key in sorted(old.keys() & new.keys()):
        if key.kind in {"TLS", "OBJECT"} and old[key] != new[key]:
            changes.append(f"size of {key.label()} changed from {old[key]} to {new[key]}")
    previous, current = version_graph(before), version_graph(after)
    changes.extend(f"lost VERDEF {' '.join(row)}" for row in sorted(previous - current))
    changes.extend(f"added VERDEF {' '.join(row)}" for row in sorted(current - previous))
    old_imports, new_imports = dynamic_imports(before), dynamic_imports(after)
    for group in old_imports:
        left, right = Counter(old_imports[group]), Counter(new_imports[group])
        changes.extend(f"lost {group} import {name}" for name in sorted((left - right).elements()))
        changes.extend(f"added {group} import {name}" for name in sorted((right - left).elements()))
    for tag in ("NEEDED", "SONAME"):
        pattern = rf"\({tag}\)[^\n]*?\[([^\]]+)\]"
        left, right = re.findall(pattern, before), re.findall(pattern, after)
        if left != right:
            changes.append(f"DT_{tag} changed from {left} to {right}")
    return changes


def nis_coverage(actual, expected):
    """Count base names once, even when a provider exports multiple versions."""
    present = {key.name for key in actual}
    declared = {key.name for key in expected}
    return {
        group: {"operational_status": NIS_EXPORT_STATUS[group], "reviewed": len(names),
                "expected": len(names & declared), "exported": len(names & present),
                "symbols": sorted(names & present)}
        for group, names in NIS_EXPORT_GROUPS.items()
    }


# Rust u8::is_ascii_whitespace excludes vertical tabs. Both native
# configuration parsers use this set when trimming lines.
CONFIG_WHITESPACE = b" \t\n\r\f"


# Database::key in frankenlibc-core/src/nss/mod.rs. Hosts have a separate
# parser. The native compat backend reads only its first backing service.
NSS_DATABASES = frozenset("""
    passwd group shadow gshadow initgroups publickey services protocols networks
    ethers rpc netgroup aliases passwd_compat group_compat shadow_compat
""".split())
COMPAT_DATABASES = ("passwd", "shadow", "group", "initgroups")
# rpc_abi::rpc_identity_file reads both databases under the publickey
# NSS policy. authdes_pk_create receives its key from the caller.
RPC_IDENTITY_MAX_BYTES = 16 * 1024 * 1024
RPC_IDENTITY_FILES = {
    "netname2host": "etc/netid",
    "netname2user": "etc/netid",
    "authdes_getucred": "etc/netid",
    "getpublickey": "etc/publickey",
    "getsecretkey": "etc/publickey",
    "authdes_create": "etc/publickey",
}
# These functions go straight to the hosts file even with "hosts: dns".
# _sethtent only resets a cursor. _nss_files_gethostton_r reads /etc/ethers.
DIRECT_HOSTS_MULTI_IMPORTS = {
    "_nss_files_gethostbyname_r", "_nss_files_gethostbyname2_r",
    "_nss_files_gethostbyname3_r", "_nss_files_gethostbyname4_r",
}
DIRECT_HOSTS_IMPORTS = DIRECT_HOSTS_MULTI_IMPORTS | {
    "_gethtent", "_gethtbyname", "_gethtbyname2", "_gethtbyaddr",
    "_nss_files_sethostent", "_nss_files_gethostent_r", "_nss_files_getcanonname_r",
    "_nss_files_gethostbyaddr_r", "_nss_files_gethostbyaddr2_r",
}
# NetdbIteration and the reentrant lookups share these files. The netgroup
# getters only consume an existing cursor. Opening that cursor reads the file.
NSS_FILE_IMPORTS = {
    symbol: database
    for database, names in {
        "services": """
            setservent getservent getservent_r getservbyname getservbyname_r getservbyport getservbyport_r
            _nss_files_setservent _nss_files_getservent_r _nss_files_getservbyname_r _nss_files_getservbyport_r
        """,
        "protocols": """
            setprotoent getprotoent getprotoent_r getprotobyname getprotobyname_r getprotobynumber getprotobynumber_r
            _nss_files_setprotoent _nss_files_getprotoent_r _nss_files_getprotobyname_r _nss_files_getprotobynumber_r
        """,
        "networks": """
            setnetent getnetent getnetent_r getnetbyname getnetbyname_r getnetbyaddr getnetbyaddr_r
            _nss_files_setnetent _nss_files_getnetent_r _nss_files_getnetbyname_r _nss_files_getnetbyaddr_r
        """,
        "rpc": """
            setrpcent getrpcent getrpcent_r getrpcbyname getrpcbyname_r getrpcbynumber getrpcbynumber_r
            _nss_files_setrpcent _nss_files_getrpcent_r _nss_files_getrpcbyname_r _nss_files_getrpcbynumber_r
        """,
        "ethers": """
            ether_hostton ether_ntohost _nss_files_setetherent _nss_files_getetherent_r
            _nss_files_gethostton_r _nss_files_getntohost_r
        """,
        "netgroup": "innetgr setnetgrent _nss_files_setnetgrent __internal_setnetgrent",
        "passwd": """
            setpwent getpwent getpwent_r getpwnam getpwnam_r getpwuid getpwuid_r getpw
            _nss_files_setpwent _nss_files_getpwent_r _nss_files_getpwnam_r _nss_files_getpwuid_r
        """,
        "group": """
            setgrent getgrent getgrent_r getgrnam getgrnam_r getgrgid getgrgid_r
            _nss_files_setgrent _nss_files_getgrent_r _nss_files_getgrnam_r _nss_files_getgrgid_r
        """,
        "initgroups": "initgroups getgrouplist _nss_files_initgroups_dyn",
        "shadow": "setspent getspent getspent_r getspnam getspnam_r "
                  "_nss_files_setspent _nss_files_getspent_r _nss_files_getspnam_r",
        "gshadow": "setsgent getsgent getsgent_r getsgnam getsgnam_r "
                   "_nss_files_setsgent _nss_files_getsgent_r _nss_files_getsgnam_r",
        "aliases": "setaliasent getaliasent getaliasent_r getaliasbyname getaliasbyname_r "
                   "_nss_files_setaliasent _nss_files_getaliasent_r _nss_files_getaliasbyname_r",
    }.items() for symbol in names.split()
}
# The native compat backend has the same keyed and cursor entry points
# as files for these databases. It always opens the local database first.
NSS_FILE_IMPORTS.update({
    symbol.replace("_nss_files_", "_nss_compat_"): database
    for symbol, database in NSS_FILE_IMPORTS.items()
    if database in COMPAT_DATABASES and symbol.startswith("_nss_files_")
})
# These entry points can send queries independently of nsswitch.conf.
# The stateful variants can initialize an unconfigured resolver as well.
DIRECT_DNS_IMPORTS = {
    f"{prefix}res_{state}{op}" for prefix in ("", "__") for state in ("", "n")
    for op in ("query", "querydomain", "search", "send")
} | {
    # GNU libresolv imports these directly. Context creation, hostalias
    # and mkquery alone do not send packets.
    "__res_context_query", "__res_context_search", "__res_context_send",
    "_nss_dns_gethostbyname_r", "_nss_dns_gethostbyname2_r", "_nss_dns_gethostbyname3_r",
    "_nss_dns_gethostbyname4_r", "_nss_dns_gethostbyaddr_r", "_nss_dns_gethostbyaddr2_r",
    "_nss_dns_getnetbyname_r", "_nss_dns_getnetbyaddr_r",
}


def nss_sources(database, policy):
    """Parse the source and status grammar without loading a service module."""
    # Python's bytes regex \s would accept this inside a service or status
    # clause. A native parse failure can restore the files + DNS default.
    if b"\v" in policy:
        raise ValueError(f"invalid {database} policy")
    sources = []
    name = rb"[A-Za-z0-9_-]+" if database == "hosts" else rb"[A-Za-z0-9_.-]+"
    action = re.compile(rb"\s*!?\s*(success|notfound|unavail|tryagain)\s*=\s*(return|continue|merge)\b",
                        re.IGNORECASE)
    for part in re.finditer(rb"\[[^]]*\]|[^\s\[\]]+|[\[\]]", policy):
        token = part[0]
        if re.fullmatch(name, token):
            sources.append(token.decode("ascii"))
        elif sources and token.startswith(b"[") and token.endswith(b"]") and token[1:-1].strip():
            end = len(token) - 1
            cursor = 1
            while cursor < end:
                match = action.match(token, cursor)
                if not match:
                    raise ValueError(f"invalid {database} status clause")
                if database == "hosts" and match[2].lower() == b"merge":
                    raise ValueError("unsupported hosts merge action")
                cursor = match.end()
                while cursor < end and token[cursor:cursor + 1].isspace():
                    cursor += 1
        else:
            raise ValueError(f"invalid {database} policy")
    if database == "hosts" and not sources:
        raise ValueError("empty hosts policy")
    return sources


def image_nss(config, report, errors):
    # HostsPolicy selects the last line. For the other databases the
    # runtime retains the last well-formed line even after a parse error.
    hosts = b"files dns"
    selected, malformed = {}, {}
    for line in config.split(b"\n"):
        key, sep, value = line.partition(b"#")[0].partition(b":")
        if not sep or not key.isascii():
            continue
        database = key.strip(CONFIG_WHITESPACE).decode("ascii")
        if database == "hosts":
            hosts = value.strip(CONFIG_WHITESPACE)
        elif database in NSS_DATABASES:
            try:
                selected[database] = nss_sources(database, value)
                malformed.pop(database, None)
            except ValueError as exc:
                malformed[database] = str(exc)
    errors.extend(malformed.values())
    for database, parent in (("shadow", "passwd"), ("initgroups", "group")):
        if database not in selected and parent in selected:
            selected[database] = selected[parent]

    active = {db: names for db, names in selected.items() if not db.endswith("_compat")}
    # A direct _nss_compat_* import can use a backing policy even if no
    # public lookup selected compat. Only its first source is consulted.
    report["compat_sources"] = {db: names[:1] for db, names in selected.items() if db.endswith("_compat")}
    for database in COMPAT_DATABASES:
        if "compat" in selected.get(database, ()):
            backing = "group_compat" if database == "initgroups" else database + "_compat"
            active[backing] = report["compat_sources"].get(backing, ["nis"])
    report["nss_sources"] = active
    for database, names in active.items():
        for source in dict.fromkeys(names):
            if source == "compat":
                if database not in COMPAT_DATABASES:
                    errors.append(f"unsupported {database} source compat")
            elif source != "files" and (database, source) != ("networks", "dns"):
                errors.append(f"unsupported {database} module libnss_{source}.so.2")
    active["hosts"] = nss_sources("hosts", hosts)
    report["hosts_policy"] = hosts.decode("ascii")
    return active["hosts"]


LOCALE_FILES = ("LC_CTYPE", "LC_NUMERIC", "LC_TIME", "LC_COLLATE", "LC_MONETARY",
                "LC_MESSAGES/SYS_LC_MESSAGES", None, "LC_PAPER", "LC_NAME", "LC_ADDRESS",
                "LC_TELEPHONE", "LC_MEASUREMENT", "LC_IDENTIFICATION")


def locale_spellings(name):
    if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@-]*", name):
        raise ValueError("invalid locale name")
    base, dot, suffix = name.partition(".")
    code, sep, modifier = suffix.partition("@")
    normalized = re.sub("[^a-z0-9]", "", code.lower())
    if normalized.isdigit():
        normalized = "iso" + normalized
    return tuple(dict.fromkeys((name, base + dot + normalized + sep + modifier)))


def check_archive_index(data, table, slots, name, entry, stored):
    # A linear scan can see a record that GNU setlocale cannot reach.
    # localedef starts with the byte length, rotates by nine bits per
    # byte, then uses double hashing for collisions in the name table.
    value = len(name)
    for byte in name:
        value = (((value << 9) | (value >> 23)) + byte) & 0xffffffff
    if stored == value:
        slot = value % slots
        step = 1 + value % (slots - 2)
        for _ in range(slots):  # bound probing even for a malformed table
            at = table + 12 * slot
            if at == entry:
                return
            if struct.unpack_from("<I", data, at + 4)[0] == 0:
                break
            slot = (slot + step) % slots
    raise ValueError(f"invalid locale archive index for {name!r}")


def archive_records(data, spellings):
    """Locate only the requested records in the little-endian LocaleArchive layout."""
    if len(data) < 56:
        raise ValueError("truncated locale archive header")
    magic, _, table, used, slots, strings, size, capacity, records, count, limit = struct.unpack_from("<11I", data)
    stride = 4 + 8 * len(LOCALE_FILES)
    if magic != 0xde020109:
        raise ValueError("unsupported locale archive format")
    if (slots < 3 or used >= slots or size > capacity or count > limit or table < 56
            or table + slots * 12 > strings or strings + capacity > records
            or records + count * stride > len(data)):
        raise ValueError("invalid locale archive tables")
    wanted = {name.encode("ascii"): name for name in spellings}
    found = {}
    occupied = 0
    for at in range(table, table + slots * 12, 12):
        stored, start, record = struct.unpack_from("<III", data, at)
        if not start:
            continue
        occupied += 1
        if not strings <= start < strings + size:
            raise ValueError("invalid locale archive name offset")
        end = data.find(b"\0", start, strings + size)
        if end < 0:
            raise ValueError("unterminated locale archive name")
        key = data[start:end]
        name = wanted.get(key)
        if name is None:
            continue
        check_archive_index(data, table, slots, key, at, stored)
        if (name in found or not records <= record < records + count * stride
                or (record - records) % stride):
            raise ValueError(f"invalid locale record for {name}")
        found[name] = record
    if occupied != used:
        raise ValueError("inconsistent locale archive name count")
    return found


# Encoding variants admitted by SingleByteCodec and StatelessMultibyteCodec,
# checked with setlocale(LC_CTYPE, ...) on all 302 canonical names. Keep this
# positive list separate from iconv availability. For example, CP1258 can
# encode one scalar as multiple bytes, so it cannot back a one-byte locale.
LOCALE_CODECS = {
    1: """
        Ascii Latin1 Koi8R Koi8U Koi8Ru Cp437 Cp1250 Cp1251 Cp1253 Cp1254 Cp1256 Cp1257 Cp874 Tis620 Cp866 Cp862
        Cp863 Cp865 Cp857 Cp860 Cp861 Cp869 Cp737 Cp855 Cp864 Cp775 Viscii Armscii8 Geostd8 GeorgianPs
        GeorgianAcademy Pt154 Rk1048 Mulelao HpRoman8 Nextstep Atarist RiscosLatin1 Cp852 MacCyrillic MacGreek
        MacTurkish MacIceland MacCentralEurope MacUkraine Cp858 MacRomanian MacSami MacCroatian Cp720 MacHebrew
        MacArabic MacThai MacFarsi MacDevanagari MacGurmukhi MacGujarati MacKannada MacTelugu MacOriya
        MacBengali MacMalayalam MacTamil Cp1006 Cp1008 Cp1046 Cp1124 Cp1129 Cp1133 Cp774 Cp773 Cp772 Cp771 Cp770
        Cp868 Cp813 Cp916 Cp1161 Cp1162 Cp1163 Isiri3342 Mik Koi8T EcmaCyrillic Gost1976874 Iso10367Box IecP271
        WinSami2 IsoIr209 MacIs MacUk MsMacCyrillic Cp904 Cp922 Cp4909 Cp5347 Cp037 Cp500 Cp1047 Cp1140 Cp273
        Cp278 Cp280 Cp284 Cp285 Cp297 Cp871 Cp870 Cp875 EbcdicCpDk Cp1025 Cp1026 Cp420 Cp424 Cp880 Cp1112 Cp1122
        Cp1123 Cp1130 Cp1132 Cp1137 Cp1141 Cp1142 Cp1143 Cp1144 Cp1145 Cp1146 Cp1147 Cp1148 Cp1149 Cp12712
        Cp16804 Cp4517 Cp4971 Arabic7 Brf Ca Cn Cuba De Dk E13b Es Es2 Fi Fr Gb Greek7 Greek7old Greekccitt Hu
        Inis Inis8 IsoIr122 IsoIr19 IsoIr197 IsoIr25 IsoIr27 IsoIr51 IsoIr54 Iso5428 It Jp JpOcrB Js Koi7
        Ksc5636 Natsdano Natssefi No No2 Pt Pt2 Se2 Cp038 Cp1097 Cp1153 Cp1154 Cp1155 Cp1156 Cp1157 Cp1158
        Cp1160 Cp1164 Cp1166 Cp274 Cp275 Cp281 Cp290 Cp423 Cp4899 Cp803 Cp9030 Cp905 Cp9066 Cp918 EbcdicInt1
        Ebcdicatde Ebcdicatdea Ebcdiccafr Ebcdicdkno Ebcdicdknoa Ebcdices Ebcdicesa Ebcdicess Ebcdicfise
        Ebcdicfisea Ebcdicfr Ebcdicisfriss Ebcdicit Ebcdicpt Ebcdicuk Ebcdicus Cp866Nav DecMcs HpRoman9 HpGreek8
        HpThai8 HpTurkish8 Cp1004 Ibm1167 Cwi Strk10482002 Csn369103 Ibm902 Ibm901 Cp856 Cp1125 Cp850 Cp851
        MacRoman Cp1252 Iso88592 Iso88593 Iso88594 Iso88595 Iso88596 Iso88597 Iso88598 Iso88599 Iso88599e
        Iso885910 Iso885911 Iso885913 Iso885914 Iso885915 Iso885916
    """,
    2: "ShiftJis Cp932 Big5 Gbk Gb2312 EucKr Cp949 Johab Ibm932 Ibm943 Iso6937 Iso6937_2 T61 AnsiX3110",
    3: "EucJp EucJpMs",
    4: "Gb18030 EucTw",
}


@cache
def locale_codec_widths():
    """Resolve the checkout's codec aliases in classify_encoding order, without loading the image."""
    path = ROOT / "crates/frankenlibc-core/src/iconv/mod.rs"
    try:
        source = path.read_text(encoding="utf-8")
    except OSError as error:
        raise ValueError("unavailable image audit codec registry") from error
    table = re.search(r"^const PHASE1_CODEC_TABLE: \[CodecSpec; (\d+)\] = \[(.*?)^\];", source, re.M | re.S)
    extra = re.search(r"^const ICONV_GLIBC_ALIAS_SUPPLEMENT: .*?= &\[(.*?)^\];", source, re.M | re.S)
    if not table or not extra:
        raise ValueError("missing iconv codec tables")
    specs = re.findall(r'CodecSpec\s*\{\s*encoding:\s*Encoding::(\w+),\s*canonical:\s*"([^"]+)",'
                       r'\s*normalized:\s*"([^"]+)",\s*aliases:\s*&\[([^\]]*)\],\s*\}',
                       re.sub(r"//[^\n]*", "", table[2]))
    widths = {key: width for width, keys in LOCALE_CODECS.items() for key in keys.split()}
    if len(specs) != int(table[1]) or widths.keys() - {key for key, *_ in specs}:
        raise ValueError("incomplete iconv codec table")
    by_name, labels = {}, {}
    for key, canonical, normalized, aliases in specs:
        by_name[canonical] = key
        for label in [normalized, *re.findall(r'"([^"]+)"', aliases)]:
            labels.setdefault(label, key)
    for alias, canonical in re.findall(r'^\s*\("([^"]+)", "([^"]+)"\),', extra[1], re.M):
        if canonical not in by_name:
            raise ValueError("unknown iconv alias target")
        labels.setdefault(alias, by_name[canonical])
    return {label.encode("ascii"): widths[key] for label, key in labels.items() if key in widths}


def check_ctype(data, start, length, items):
    # glibc reports the image's MB_CUR_MAX (item 13). For UTF-8,
    # locale_abi::mb_cur_max always reports six, even if the image differs.
    if items <= 14:
        raise ValueError("missing LC_CTYPE CODESET")
    width_at, name_at = struct.unpack_from("<II", data, start + 8 + 13 * 4)
    end = data.find(b"\0", start + name_at, start + length)
    if end < 0:
        raise ValueError("unterminated LC_CTYPE CODESET")
    codeset = data[start + name_at:end]
    if width_at + 4 > length:
        raise ValueError("truncated LC_CTYPE MB_CUR_MAX")
    width, = struct.unpack_from("<I", data, start + width_at)
    label = codeset.translate(None, b"-_ \t").upper()
    expected = 6 if codeset.upper() == b"UTF-8" else locale_codec_widths().get(label)
    if expected is None:
        raise ValueError(f"unsupported LC_CTYPE CODESET {codeset[:64]!r}")
    if width != expected:
        raise ValueError(f"LC_CTYPE MB_CUR_MAX {width} for {label!r}, expected {expected}")
    return codeset


def check_category(data, category, start, length):
    # CategoryBlob::parse in frankenlibc-core/src/locale/data.rs. LC_ALL is
    # a shared storage range, not a thirteenth category.
    label = LOCALE_FILES[category]
    if length < 8 or start + length > len(data):
        raise ValueError(f"truncated {label}")
    magic, items = struct.unpack_from("<II", data, start)
    expected = {0: 0x20090720, 3: 0x20051017}.get(category, 0x20031115 ^ category)
    table_end = 8 + items * 4
    if magic != expected or not items or table_end > length:
        raise ValueError(f"unsupported {label} data")
    offsets = memoryview(data)[start + 8:start + table_end]
    if any(not table_end <= entry < length for entry, in struct.iter_unpack("<I", offsets)):
        raise ValueError(f"invalid {label} item offset")
    if category == 0:
        return check_ctype(data, start, length, items)


def check_builtin_ctype(data, start, length):
    """Check the tables CtypeTables::from_blob needs for the built-in UTF-8 codec."""
    if check_category(data, 0, start, length).upper() != b"UTF-8":
        raise ValueError("C.utf8 needs LC_CTYPE CODESET UTF-8")
    blob = memoryview(data)[start:start + length]
    count, = struct.unpack_from("<I", blob, 4)

    def item(index, minimum):
        if index >= count:
            raise ValueError("missing LC_CTYPE wide character item")
        begin, = struct.unpack_from("<I", blob, 8 + index * 4)
        end = length
        if index + 1 < count:
            end, = struct.unpack_from("<I", blob, 8 + (index + 1) * 4)
        if end - begin < minimum:
            raise ValueError("truncated LC_CTYPE wide character item")
        return blob[begin:end]

    # Width, class and case maps all start with a five-word header,
    # followed by one offset per entry in the first level.
    def table(index):
        entries = item(index, 20)
        shift1, bound, shift2 = struct.unpack_from("<III", entries)
        if shift1 >= 32 or shift2 >= 32 or not bound or 20 + 4 * bound > len(entries):
            raise ValueError("invalid LC_CTYPE wide character table")

    table(12)
    for names, base, required in (
        (10, 17, b"upper lower alpha digit xdigit space print graph blank cntrl punct alnum"),
        (11, 18, b"toupper tolower"),
    ):
        labels = bytes(item(names, 1)).partition(b"\0\0")[0].split(b"\0")
        offset, = struct.unpack_from("<I", item(base, 4))
        for label in required.split():
            if label not in labels:
                raise ValueError(f"missing LC_CTYPE wide character class or map {label!r}")
            table(offset + labels.index(label))


def builtin_ctype_source(read, archive, records):
    # locale_abi::c_utf8_ctype_tables always requests the compact spelling.
    # Missing tables select the internal Unicode data. Supplied files must
    # pass inspection even though the built-in codec can run without them.
    if "C.utf8" in records:
        start, length = struct.unpack_from("<II", archive, records["C.utf8"] + 4)
        check_builtin_ctype(archive, start, length)
        return "archive"
    data = read("usr/lib/locale/C.utf8/LC_CTYPE", optional=True)
    if data is None:
        return "internal"
    check_builtin_ctype(data, 0, len(data))
    return "directory"


def nss_uses_dns(report):
    sources = report.get("nss_sources", {})
    return any("dns" in sources.get(database, ()) for database in ("hosts", "networks"))


def image_host_conf_error(read, report):
    """Qualify the file policy used by nss_files_hosts_multi without process overrides."""
    try:
        data = read("etc/host.conf", optional=True) or b""
    except ValueError as error:
        return str(error)
    multi = False
    for number, line in enumerate(data.split(b"\n"), 1):
        line = line.partition(b"#")[0].strip(CONFIG_WHITESPACE)
        if not line:
            continue
        fields = re.split(rb"[ \t\r\f]+", line.lower(), maxsplit=2)
        if fields == [b"reorder", b"off"]:
            continue
        if fields[0] != b"multi":
            return f"etc/host.conf:{number}: unsupported hosts directive"
        if len(fields) != 2 or fields[1] not in (b"on", b"off"):
            return f"etc/host.conf:{number}: expected multi on or multi off"
        multi = fields[1] == b"on"
    report["hosts_multi"] = multi
    return None


def image_hosts(read, report, errors):
    sources = image_nss(read("etc/nsswitch.conf", optional=True) or b"", report, errors)
    for source in dict.fromkeys(sources):
        if source not in ("files", "dns"):
            errors.append(f"unsupported hosts module libnss_{source}.so.2")
    if "files" in sources:
        try:
            read("etc/hosts", digest_only=True)
        except ValueError as error:
            errors.append(str(error))
        if error := image_host_conf_error(read, report):
            errors.append(error)
    if nss_uses_dns(report):
        errors.extend(image_nameservers(read, report))


def image_nameserver(token, interfaces, errors, number):
    """Mirror resolv::config::parse_nameserver without looking up interfaces on this host."""
    literal, marker, zone = token.partition(b"%")
    if not marker:
        return str(ipaddress.ip_address(literal.decode("ascii")))
    ip = ipaddress.IPv6Address(literal.decode("ascii"))
    if zone.isdigit():
        digits = zone.lstrip(b"0") or b"0"
        if len(digits) <= 10 and int(digits) <= 0xffffffff:
            return f"{ip}%{digits.decode('ascii')}" if digits != b"0" else str(ip)
    # Test the IPv6 prefix directly. Python's is_link_local can also
    # classify IPv4-mapped 169.254/16 addresses as link-local.
    elif ip in ipaddress.IPv6Network("fe80::/10") or (ip.packed[0] == 0xff and (ip.packed[1] & 15) in (1, 2)):
        # A named zone requires if_nametoindex in the target network namespace.
        if (0 < len(zone) < 16 and zone.isascii() and zone not in (b".", b"..")
                and not re.search(rb"[\x00-\x20\x7f%/:]", zone)):
            name = zone.decode("ascii")
            interfaces.append(name)
            return f"{ip}%{name}"
    # A rejected zone leaves an unscoped IPv6 address in this slot. Dropping
    # the whole entry would incorrectly promote a fourth server into MAXNS.
    errors.append(f"invalid nameserver scope in etc/resolv.conf:{number}")
    return str(ip)


def image_nameservers(read, report):
    errors = []
    try:
        servers = []
        interfaces = []
        for number, line in enumerate(read("etc/resolv.conf").split(b"\n"), 1):
            # ResolverConfig::parse_line separates fields only on spaces
            # and tabs. Other separators can leave it with no nameservers.
            words = re.split(rb"[ \t]+", line.strip(CONFIG_WHITESPACE), maxsplit=2)
            if words[:1] == [b"nameserver"]:
                try:
                    servers.append(image_nameserver(words[1], interfaces, errors, number))
                except (IndexError, ValueError):
                    errors.append("invalid nameserver in etc/resolv.conf")
                if len(servers) == 3:  # frankenlibc_core::resolv::config::MAX_NAMESERVERS
                    break
        report["nameservers"] = servers
        if interfaces:
            report["nameserver_interfaces"] = list(dict.fromkeys(interfaces))
        if not servers:
            errors.append("no explicit nameserver in etc/resolv.conf")
    except ValueError as error:
        errors.append(str(error))
    return errors


def image_locales(read, locales, report, errors):
    sources = report["locales"]
    named = {}
    for name in dict.fromkeys(locales or ["C.UTF-8"]):
        if name in ("C", "POSIX", "C.UTF-8", "C.utf8"):
            sources[name] = "builtin"
        else:
            named[name] = locale_spellings(name)
    utf8 = sources.keys() & {"C.UTF-8", "C.utf8"}
    if not named and not utf8:
        return
    try:
        archive = read("usr/lib/locale/locale-archive", optional=True)
        spellings = {s for names in named.values() for s in names}
        if utf8:
            spellings.add("C.utf8")
        records = archive_records(archive, spellings) if archive is not None else {}
    except ValueError as error:
        errors.append(str(error))
        sources.update(dict.fromkeys(named, "unsupported"))
        if utf8:
            report["builtin_utf8_ctype"] = "unsupported"
            sources.update(dict.fromkeys(utf8, "unsupported"))
        return
    if utf8:
        try:
            report["builtin_utf8_ctype"] = builtin_ctype_source(read, archive, records)
        except ValueError as error:
            errors.append(f"C.utf8: {error}")
            report["builtin_utf8_ctype"] = "unsupported"
            sources.update(dict.fromkeys(utf8, "unsupported"))
    for name, spellings in named.items():
        record = next((records[s] for s in spellings if s in records), None)
        try:
            for category, label in enumerate(LOCALE_FILES):
                if label is None:
                    continue
                if record is not None:
                    start, length = struct.unpack_from("<II", archive, record + 4 + category * 8)
                    check_category(archive, category, start, length)
                else:
                    for spelling in spellings:
                        data = read(f"usr/lib/locale/{spelling}/{label}", optional=True)
                        if data is not None:
                            check_category(data, category, 0, len(data))
                            break
                    else:
                        raise ValueError(f"missing {label}")
            sources[name] = "archive" if record is not None else "directory"
        except ValueError as error:
            errors.append(f"{name}: {error}")
            sources[name] = "unsupported"


def image_reader(root, hashes):
    """Never read a missing file from the audit host."""
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ValueError("image root must be a directory")

    def read(relative, *, optional=False, max_bytes=None, digest_only=False):
        try:
            supplied = root / relative
            path = supplied.resolve(strict=False)
            if not path.is_relative_to(root):
                raise ValueError(f"{relative} resolves outside image")
            if optional and not path.exists() and not supplied.is_symlink():
                return None
            if not path.is_file():
                raise ValueError(f"missing image file {relative}")
            with path.open("rb") as stream:
                # Check that the audit process can open protected account
                # files without reading their contents or publishing hashes.
                if digest_only and relative in ("etc/shadow", "etc/gshadow"):
                    return None
                if digest_only and max_bytes is None:
                    hashes[relative] = hashlib.file_digest(stream, "sha256").hexdigest()
                    return None
                data = stream.read() if max_bytes is None else stream.read(max_bytes + 1)
            if max_bytes is not None and len(data) > max_bytes:
                raise ValueError(f"{relative} exceeds {max_bytes} bytes")
        except (OSError, RuntimeError) as error:
            raise ValueError(f"unreadable image file {relative}") from error
        hashes[relative] = hashlib.sha256(data).hexdigest()
        return data

    return read


def image_configuration(root, locales):
    errors = []
    report = {"files_sha256": {}, "errors": errors, "locales": {}}
    read = image_reader(root, report["files_sha256"])
    try:
        image_hosts(read, report, errors)
    except ValueError as error:
        errors.append(str(error))
    image_locales(read, locales, report, errors)
    report["blocked"] = bool(errors)
    return report


def image_binding_check(root, image, runtime):
    """Check resources used by the winning runtime definition in each program."""
    read = image_reader(root, image["files_sha256"])
    dns_checked = nss_uses_dns(image)
    sources = image.get("nss_sources", {})
    hosts_checked = "files" in sources.get("hosts", ())

    @cache
    def resolver_error():
        return ", ".join(image_nameservers(read, image))

    @cache
    def host_conf_error():
        return image_host_conf_error(read, image)

    @cache
    def file_error(path, max_bytes=None):
        try:
            read(path, max_bytes=max_bytes, digest_only=True)
        except ValueError as error:
            return str(error)
        return None

    def check(provider, name):
        if provider is not runtime.startup:
            return None
        symbol = name.partition("@")[0]
        if symbol in DIRECT_DNS_IMPORTS and not dns_checked:
            error = resolver_error()
        elif symbol in DIRECT_HOSTS_IMPORTS and not hosts_checked:
            error = file_error("etc/hosts")
            if not error and symbol in DIRECT_HOSTS_MULTI_IMPORTS:
                error = host_conf_error()
        elif database := NSS_FILE_IMPORTS.get(symbol):
            # initgroups has its own policy but uses the group file.
            filename = "group" if database == "initgroups" else database
            if symbol.startswith("_nss_compat_"):
                backing = filename + "_compat"
                if image.get("compat_sources", {}).get(backing, ["nis"]) != ["files"]:
                    return f"{name}: requires {backing}: files in etc/nsswitch.conf"
            elif not symbol.startswith("_nss_files_") and symbol != "__internal_setnetgrent":
                # An omitted policy defaults to files. An explicit empty
                # policy disables public lookup, including inherited lists.
                configured = sources.get(database, ("files",))
                if "files" not in configured and not (database in COMPAT_DATABASES and "compat" in configured):
                    # DNS implements keyed network lookups but no enumeration.
                    if database == "networks" and "dns" in configured and symbol.startswith("getnetby"):
                        return None
                    return f"{name}: requires {database}: files in etc/nsswitch.conf"
            error = file_error(f"etc/{filename}")
        elif symbol in RPC_IDENTITY_FILES:
            # Without an explicit selection the runtime defaults to nis nisplus.
            if "files" not in sources.get("publickey", ()):
                return f"{name}: requires publickey: files in etc/nsswitch.conf"
            error = file_error(RPC_IDENTITY_FILES[symbol], RPC_IDENTITY_MAX_BYTES)
        else:
            return None
        return f"{name}: {error}" if error else None

    return check


def consumer_report(path, digest, table, target, providers, interpreter):
    imports = nis_imports(table)
    unsupported = unsupported_loader_requirements(table)
    errors = companion_errors(table, target, providers, interpreter) if target else []
    report = {"path": str(path), "sha256": digest, "imports": imports,
              "unsupported_loader_requirements": unsupported,
              "blocked": bool(errors or unsupported) or any(item["required"] for item in imports)}
    if target:
        report["companion_errors"] = errors
    return report


def qualify_startup_scopes(reports, scopes, image_blocked):
    """Keep program-specific binding failures separate until every root has a verdict."""
    by_path = {pathlib.Path(row["path"]): row for row in reports}
    binding_errors = defaultdict(set)
    verdicts = []
    for scope in scopes:
        blockers = []
        for path in scope.members:
            row = by_path[path]
            failures = scope.errors.get(path, set())
            errors = sorted(failures.union(row["companion_errors"]))
            required = [item for item in row["imports"] if item["required"]]
            unsupported = row["unsupported_loader_requirements"]
            if errors or required or unsupported:
                blockers.append({"path": str(path), "companion_errors": errors, "imports": required,
                                 "unsupported_loader_requirements": unsupported})
            if failures:
                binding_errors[path].update(failures)
        verdicts.append({"root": str(scope.root), "members": list(map(str, scope.members)),
                         "static_tls_modules": scope.static_tls_modules, "static_tls_limit": MAX_STATIC_TLS_MODULES,
                         "blockers": blockers, "image_blocked": image_blocked,
                         "blocked": bool(blockers) or image_blocked})

    # The per-object report includes every failed request from that object.
    # A callback absent in one program can be exported by another program.
    for row in reports:
        if failures := binding_errors.get(pathlib.Path(row["path"])):
            row["companion_errors"] = sorted(failures.union(row["companion_errors"]))
            row["blocked"] = True
    return verdicts


def audit_consumers(paths, runtime=None, image_root=None, locales=None):
    """Check only the supplied files, without loading or running any of them."""
    reports = []
    result = {"scope": "standalone_loader_and_nis_requirements", "consumers": reports}
    inputs = []
    providers = {}
    library_paths = {}
    tables = {}
    target = None
    interpreter = None
    required = set()
    require_soname = set(IMAGE_SONAMES)
    if runtime:
        runtime_hash, table = read_library(runtime)
        target = identity(table)
        if target[:2] != ("ELF64", "2's complement, little endian") or target[2] not in INTERPRETER_ALIASES:
            raise ValueError(f"unsupported runtime architecture {target}")
        if unsupported := unsupported_loader_requirements(table):
            raise ValueError(f"{runtime}: unsupported ELF requirements: {', '.join(unsupported)}")
        runtime_names = dynamic_names(table, "SONAME")
        if any(name in IMAGE_SONAMES for name in runtime_names):
            raise ValueError(f"{runtime}: an image provider cannot be the replacement runtime")
        # A companion audit also accepts a dynamically linked reference libc.
        # A runtime with no dependencies cannot rely on its consumers for imports.
        needed = dynamic_names(table, "NEEDED")
        imports = dynamic_imports(table)
        if error := dynamic_import_error(imports, freestanding=not needed):
            raise ValueError(f"{runtime}: {error}")
        abi = provider_abi(table, path=runtime)
        providers = dict.fromkeys((*LIBC_SONAMES, "libmvec.so.1"), abi)
        result.update(scope="frankenos_versioned_companions", runtime_sha256=runtime_hash, machine=target[2],
                      runtime_needed=needed, runtime_dynamic_imports=imports)
    for path in paths:
        digest, table = read_library(path)
        if not re.search(r"^\s*Type:\s+(?:EXEC|DYN)\b", table, re.M):
            raise ValueError(f"{path}: expected a dynamic executable or shared object")
        inputs.append((path, digest, table))
        if runtime and identity(table) == target:
            tables[path] = table
            required.update(dynamic_names(table, "NEEDED"))
            require_soname.update(name for name, _, _ in version_needs(table).values())
    if runtime:
        required.update(require_soname)
        # A supplied application DSO can itself be the named provider of an
        # earlier or later consumer. Never search the audit host for it.
        for path, digest, table in inputs:
            if identity(table) != target:
                continue
            names = dynamic_names(table, "SONAME")
            if len(names) > 1:
                raise ValueError(f"{path}: multiple DT_SONAME entries")
            if names == ["ld-frankenlibc.so"]:
                if interpreter is not None or digest == runtime_hash:
                    raise ValueError(f"{path}: duplicate or substituted interpreter")
                interpreter_metadata(table, path, machine=target[2])
                interpreter = provider_abi(table, allow_empty=True)
                continue
            # A SONAME-less application DSO linked with -l:filename is
            # requested by basename. An executable cannot supply a DSO.
            name = names[0] if names else path.name
            if name not in required or (not names and name in require_soname):
                continue
            if not re.search(r"^\s*Type:\s+DYN\b", table, re.M) or re.search(r"\(FLAGS_1\).*\bPIE\b", table):
                continue
            if name in providers or digest == runtime_hash:
                raise ValueError(f"{path}: duplicate or substituted image provider {name}")
            providers[name] = provider_abi(table, allow_empty=name not in require_soname, path=path)
            library_paths[name] = path
    image_blocked = False
    if image_root is not None:
        result["image"] = image_configuration(image_root, locales)
        image_blocked = result["image"]["blocked"]
    for path, digest, table in inputs:
        reports.append(consumer_report(path, digest, table, target, providers, interpreter))
    if runtime:
        check = image_binding_check(image_root, result["image"], abi) if image_root is not None else None
        scopes = list(startup_scopes(tables, library_paths, providers, interpreter, check_binding=check))
        # A foreign-architecture input cannot participate in native lookup.
        # Keep its own refusal visible alongside the native scopes.
        foreign = {path for path, _, _ in inputs if path not in tables}
        scopes.extend(StartupScope(path, (path,), {}) for path in sorted(foreign))
        result["startup_scopes"] = qualify_startup_scopes(reports, scopes, image_blocked)
    blocked = image_blocked or any(row["blocked"] for row in reports)
    result["blocked"] = blocked
    print(json.dumps(result, sort_keys=True))
    return 3 if blocked else 0


def library_report(library: pathlib.Path, profile: str, baseline: pathlib.Path | None = None) -> dict:
    """Inspect the ELF against the current source inventories without publishing a receipt."""
    digest, table = read_library(library)
    addresses = {}
    arch, actual, nodes = parse_elf(table, addresses=addresses)
    expected, context = expected_exports(arch, profile)
    errors = context["inventory_errors"] + compare(actual, nodes, expected, addresses=addresses)
    facts = inspect_release_elf(library, digest, table, arch)
    context["release_elf"] = facts
    errors.extend(release_elf_errors(facts, arch, profile))
    if profile != "interpose":
        errors.extend(f"unsupported ELF requirement {name}" for name in unsupported_loader_requirements(table))
    if arch == "aarch64" and profile == "standalone-replace":
        errors.extend(arm_binding_errors(table))
    if baseline is not None:
        if baseline.samefile(library):
            raise ValueError("comparison requires two different library files")
        old_digest, reference = read_library(baseline)
        changes = linkage_changes(reference, table)
        context["comparison"] = {"baseline_sha256": old_digest, "changes": changes}
        errors.extend(f"baseline: {change}" for change in changes)
    drift = name_drift(set(actual), set(expected))
    local = non_exported_definitions(table, drift["missing"])
    owners = {key.name: data["module"] for key, data in expected.items()}
    rows = [{**key._asdict(), "size": actual[key], "matched": key in expected,
             "module": owners.get(key.name), **expected.get(key, {})} for key in sorted(actual)]
    return {
        "schema_version": "abi_audit.v1", "arch": arch, **context, "library_sha256": digest,
        "nis_compatibility": nis_coverage(actual, expected),
        "version_definitions": sorted(nodes), "exports": rows,
        "missing": [{**key._asdict(), **expected[key]} for key in sorted(expected.keys() - actual.keys())],
        "summary": {"entries": len(actual), "base_names": len({k.name for k in actual}),
                    "expected_entries": len(expected), "errors": len(errors),
                    "by_kind": dict(Counter(key.kind for key in actual))},
        "name_drift": drift, "non_exported_definitions": local, "errors": errors,
    }


def library_report_bytes(report: dict) -> bytes:
    """Canonical receipt bytes shared by the audit CLI and full-release replay."""
    return (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()


def audit_library(library: pathlib.Path, profile: str, json_only: bool,
                  baseline: pathlib.Path | None = None) -> int:
    report = library_report(library, profile, baseline)
    errors = report["errors"]
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    output = pathlib.Path(tempfile.mkdtemp(dir=target, prefix="abi-audit-")) / "abi_audit.json"
    with output.open("xb") as handle:
        handle.write(library_report_bytes(report))
    if json_only:
        print(output)
    else:
        print(f"{report['profile']} {library} sha256={report['library_sha256']}")
        if baseline is not None:
            comparison = report["comparison"]
            print(f"Compared with {baseline} sha256={comparison['baseline_sha256']}: "
                  f"{len(comparison['changes'])} linkage changes")
        summary = report["summary"]
        print(f"{summary['entries']} dynamic definitions, {summary['expected_entries']} expected, {len(errors)} errors")
        for group, counts in report["nis_compatibility"].items():
            print(f"  {group}: {counts['exported']}/{counts['expected']} exported, "
                  f"operational status {counts['operational_status']}")
        for category, names in report["name_drift"].items():
            if names:
                print(f"  {len(names)} {category} base names: {', '.join(names[:8])}")
        if local := report["non_exported_definitions"]:
            print(f"  {len(local)} missing names have definitions in .symtab only")
        for error in errors[:20]:
            print(f"  {error}")
        print(f"Report: {output}")
        print("abi_audit: FAILED" if errors else "abi_audit: PASS")
    return 3 if errors else 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--library", type=pathlib.Path, help="release shared object to inspect")
    parser.add_argument("--consumer", type=pathlib.Path, action="append",
                        help="check standalone loader requirements and NIS imports in an executable or DSO (repeatable)")
    parser.add_argument("--frankenos-runtime", type=pathlib.Path,
                        help="check supplied DT_NEEDED dependencies and report startup blockers per program")
    parser.add_argument("--image-root", type=pathlib.Path,
                        help="also check the image's NSS policies, resolver configuration and locale data")
    parser.add_argument("--locale", action="append", help="required image locale (repeatable, default C.UTF-8)")
    parser.add_argument("--compare-to", type=pathlib.Path, help="also check against a previous release ELF")
    parser.add_argument("--profile", choices=["interpose", "standalone", "standalone-replace"],
                        default="interpose")
    parser.add_argument("--json-only", action="store_true", help="print only the new report path")
    parser.add_argument("--deterministic", action="store_true", help="reports always omit timestamps")
    args = parser.parse_args()
    try:
        if args.locale and not args.image_root:
            parser.error("--locale requires --image-root")
        if args.image_root and not args.frankenos_runtime:
            parser.error("--image-root requires --frankenos-runtime")
        if args.consumer:
            if args.library or args.compare_to or args.profile != "interpose" or args.json_only or args.deterministic:
                parser.error("use --consumer without library options")
            return audit_consumers(args.consumer, args.frankenos_runtime, args.image_root, args.locale)
        if args.frankenos_runtime:
            parser.error("--frankenos-runtime requires --consumer")
        if args.library:
            return audit_library(args.library.resolve(strict=True), args.profile, args.json_only, args.compare_to)
        if args.json_only or args.deterministic or args.profile != "interpose" or args.compare_to:
            parser.error("ELF options require --library")
        return check_source()
    except (OSError, KeyError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(f"abi_audit: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
