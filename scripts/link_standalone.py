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
from collections import defaultdict, deque
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
from typing import NamedTuple

# ELF64 r_info types handled by arch_reloc in tools/ld_frankenlibc/src/lib.rs.
# Packed relative relocations have no r_info and use a separate loader path.
STARTUP_RELOCATIONS = {
    "Advanced Micro Devices X86-64": {0, 1, 5, 6, 7, 8, 16, 17, 18, 32, 33, 36, 37},
    "AArch64": {0, 257, 1024, 1025, 1026, 1027, 1028, 1029, 1030, 1031, 1032},
}
RELA_ROW = re.compile(r"^[ \t]*[\da-fA-F]{1,16}[ \t]+([\da-fA-F]{1,16})[ \t]+(\S+)", re.M)
# Shared by ld_frankenlibc startup and the pthread static TLS layout.
MAX_STATIC_TLS_MODULES = 128

LIBC_SONAMES = ("libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1",
                "libutil.so.1", "libanl.so.1", "libresolv.so.2")
# The self-contained WS8 package also exercises its own unwinder and crypt.
# These two providers belong to the image in the FrankenOS profile.
PACKAGED_SONAMES = (*LIBC_SONAMES, "libgcc_s.so.1", "libcrypt.so.1", "libmvec.so.1")
IMAGE_SONAMES = {"libcrypt.so.1", "libcrypt.so.2", "libgcc_s.so.1", "libstdc++.so.6",
                 "libc++.so.1", "libc++abi.so.1", "libunwind.so.1", "libunwind.so.8"}
# The loader resolves the native interpreter name in memory (matches_name
# in tools/ld_frankenlibc). No host ld-linux file belongs in the search path.
INTERPRETER_ALIASES = {
    "Advanced Micro Devices X86-64": "ld-linux-x86-64.so.2",
    "AArch64": "ld-linux-aarch64.so.1",
}
INTERPRETER_NAMES = frozenset(("ld-frankenlibc.so", *INTERPRETER_ALIASES.values()))

# Files and DNS need no NIS provider. Keep local formatting functions such as
# yperr_string out of this list. Required wire imports remain blocked until
# the paired release artifacts have passed the linked consumer checks.
RESTRICTED_NIS = {
    "yp_service": frozenset("""
        yp_all yp_bind yp_first yp_get_default_domain yp_maplist yp_master
        yp_match yp_next yp_order yp_unbind yp_update
    """.split()),
    "yp_private": frozenset({"__yp_check"}),
    "nis_cold_start": frozenset({"readColdStartFile", "writeColdStartFile"}),
    # These NIS+ exports in unistd_abi.rs always return fixed results,
    # discard the operation or print an unsupported message. Local name
    # parsing and error formatting still work in a files-and-DNS image.
    "nisplus_service": frozenset("""
        nis_add nis_add_entry nis_addmember nis_checkpoint nis_creategroup
        nis_destroygroup nis_first_entry nis_getnames nis_getservlist nis_ismember
        nis_list nis_local_directory nis_local_group nis_local_host nis_local_principal
        nis_lookup nis_mkdir nis_modify nis_modify_entry nis_next_entry nis_ping
        nis_remove nis_remove_entry nis_removemember nis_rmdir nis_servstate
        nis_stats nis_verifygroup
    """.split()),
    "nisplus_object": frozenset("""
        nis_clone_directory nis_clone_object nis_clone_result nis_destroy_object
        nis_free_directory nis_free_object nis_free_request nis_freenames nis_freeresult
        nis_freeservlist nis_freetags nis_lerror nis_print_directory nis_print_entry
        nis_print_group nis_print_group_entry nis_print_link nis_print_object
        nis_print_result nis_print_rights nis_print_table nis_read_obj nis_write_obj
    """.split()),
    "nisplus_private": frozenset("""
        __create_ib_request __do_niscall3 __follow_path __free_fdresult
        __nis_default_access __nis_default_group __nis_default_owner __nis_default_ttl
        __nis_finddirectory __nis_hash __nisbind_connect __nisbind_create
        __nisbind_destroy __nisbind_next __prepare_niscall _xdr_ib_request _xdr_nis_result
    """.split()),
    "nis_xdr": frozenset("""
        xdr_cback_data xdr_domainname xdr_keydat xdr_mapname xdr_obj_p xdr_peername
        xdr_valdat xdr_yp_buf xdr_ypall xdr_ypbind_binding xdr_ypbind_resp
        xdr_ypbind_resptype xdr_ypbind_setdom xdr_ypdelete_args xdr_ypmap_parms
        xdr_ypmaplist xdr_yppush_status xdr_yppushresp_xfr xdr_ypreq_key
        xdr_ypreq_nokey xdr_ypreq_xfr xdr_ypresp_all xdr_ypresp_key_val
        xdr_ypresp_maplist xdr_ypresp_master xdr_ypresp_order xdr_ypresp_val
        xdr_ypresp_xfr xdr_ypstat xdr_ypupdate_args xdr_ypxfrstat
    """.split()),
}
NIS_REQUIREMENT = {symbol: group for group, names in RESTRICTED_NIS.items() for symbol in names}
NIS_STATUS = {group: "unverified" if group == "nis_xdr" else "unavailable" for group in RESTRICTED_NIS}


def dynamic_symbol_rows(text):
    """Read the entire wide GNU readelf table. Never substitute .symtab."""
    tables = list(re.finditer(r"^Symbol table '\.dynsym' contains (\d+) entr(?:y|ies):\n[^\n]*\n",
                              text, re.M))
    if len(tables) != 1:
        raise ValueError("expected one dynamic symbol table")
    table, = tables
    rows = text[table.end():].split("\n\n", 1)[0].splitlines()
    if not rows or len(rows) != int(table[1]):
        raise ValueError("incomplete dynamic symbol table")
    for index, row in enumerate(rows):
        fields = row.split()
        if len(fields) < 7 or fields[0] != f"{index}:":
            raise ValueError(f"invalid dynsym row: {row}")
        # On AArch64 readelf inserts the variant calling convention between
        # Vis and Ndx for definitions and imports alike.
        variant_pcs = fields[6] == "[VARIANT_PCS]"
        if variant_pcs:
            if len(fields) < 9:
                raise ValueError(f"incomplete variant PCS symbol: {row}")
            fields = fields[:6] + fields[7:]
        yield row, fields, variant_pcs


def dynamic_imports(table):
    """Include required COPY sources even when the destination is weak."""
    imports = {"required": list(copy_relocations(table).values()), "weak": []}
    for row, fields, _ in dynamic_symbol_rows(table):
        if fields[6] != "UND" or fields[4] == "LOCAL":
            continue
        if len(fields) != 8 and not (len(fields) == 9 and re.fullmatch(r"\(\d+\)", fields[8])):
            raise ValueError(f"invalid dynamic import: {row}")
        imports["weak" if fields[4] == "WEAK" else "required"].append(fields[7])
    return {group: sorted(names) for group, names in imports.items()}


def dynamic_import_error(imports, *, freestanding):
    """Apply the same import policy to live and retained ELF evidence."""
    if (not isinstance(imports, dict) or imports.keys() != {"required", "weak"}
            or any(not isinstance(names, list)
                   or not all(isinstance(s, str) and re.fullmatch(r"\S+", s) for s in names)
                   or names != sorted(names) for names in imports.values())):
        return "missing or invalid dynamic import inventory"
    if not freestanding:
        return None
    required = imports["required"]
    if required:
        return f"{len(required)} required dynamic imports: {', '.join(required[:8])}"
    # Optional toolchain hooks such as __gmon_start__ can remain unresolved.
    # A weak host runtime reference can still bind when a provider is present.
    for symbol in imports["weak"]:
        name = symbol.partition("@")[0]
        if ("@GLIBC_" in symbol or name.startswith(("__libc_", "_Unwind_"))
                or name in {"__tls_get_addr", "__gcc_personality_v0", "posix_spawn_file_actions_addchdir"}):
            return f"weak host runtime import: {symbol}"
    return None


def require_freestanding_imports(table, path):
    """A missing DT_NEEDED list alone does not establish self-containment."""
    error = dynamic_import_error(dynamic_imports(table), freestanding=True)
    if error:
        raise ValueError(f"{path}: {error}")


class Export(NamedTuple):
    name: str
    version: str = ""
    default: bool = False
    kind: str = "FUNC"
    binding: str = "GLOBAL"
    visibility: str = "DEFAULT"
    variant_pcs: bool = False

    def label(self) -> str:
        suffix = ("@@" if self.default else "@") + self.version if self.version else ""
        pcs = " [VARIANT_PCS]" if self.variant_pcs else ""
        return f"{self.name}{suffix} {self.kind} {self.binding} {self.visibility}{pcs}"


def dynamic_exports(text, *, addresses=None):
    """Parse definitions once for both the standalone driver and the ABI audit."""
    machines = {"Advanced Micro Devices X86-64": "x86_64", "AArch64": "aarch64"}
    machine = re.search(r"^\s*Machine:\s+(.+)$", text, re.M)
    if not (machine and machine[1] in machines and re.search(r"Class:\s+ELF64\b", text)
            and re.search(r"Type:\s+DYN\b", text)):
        raise ValueError("expected an x86-64 or AArch64 ELF64 shared object")
    result = {}
    for row, fields, variant_pcs in dynamic_symbol_rows(text):
        _, address, size, kind, binding, visibility, section, *names = fields
        if variant_pcs and machine[1] != "AArch64":
            raise ValueError(f"unexpected variant PCS symbol: {row}")
        if section in {"UND", "ABS"} or binding == "LOCAL":
            continue
        name = re.fullmatch(r"(\w+)(?:(@@?)([\w.]+))?", " ".join(names))
        if not name or not section.isdecimal():
            raise ValueError(f"unrecognized dynamic definition: {row}")
        key = Export(name[1], name[3] or "", name[2] == "@@", kind, binding, visibility, variant_pcs)
        if key in result:
            raise ValueError(f"duplicate dynamic definition: {key.label()}")
        result[key] = int(size, 0)
        if addresses is not None:
            addresses[key] = int(address, 16)
    return machines[machine[1]], result


def version_graph(text: str) -> set[tuple[str, ...]]:
    """Keep definition flags and parents, ignoring table order and the build-specific BASE path."""
    section = text.partition("Version definition section")[2].partition("Version needs section")[0]
    if not section:
        return set()
    count = re.search(r"contains (\d+) entr(?:y|ies):", section)
    entries = re.split(r"\bRev:\s+\d+\s+Flags:\s+", section)[1:]
    if not count or len(entries) != int(count[1]):
        raise ValueError("incomplete version definition section")
    result = set()
    for entry in entries:
        header = re.match(r"(\S+)\s+Index:\s+\d+\s+Cnt:\s+(\d+)\s+Name:\s+(\S+)", entry)
        parents = re.findall(r"Parent \d+:\s+(\S+)", entry)
        if not header or int(header[2]) != len(parents) + 1:
            raise ValueError("invalid version definition")
        flags, _, name = header.groups()
        if flags != "BASE":
            result.add((name, flags, *parents))
    return result


def version_needs(table):
    """Map each GNU version index to the named provider in VERNEED."""
    section = table.partition("Version needs section")[2]
    if not section:
        if "(VERNEED)" in table or "(VERNEEDNUM)" in table:
            raise ValueError("unreadable version needs")
        return {}
    count = re.search(r"contains (\d+) entr(?:y|ies):", section)
    entries = re.split(r"\bVersion:\s+1\s+File:\s+", section)[1:]
    if not count or len(entries) != int(count[1]):
        raise ValueError("incomplete version needs section")
    needs = {}
    for entry in entries:
        header = re.match(r"(\S+)\s+Cnt:\s+(\d+)", entry)
        rows = re.findall(r"Name:\s+(\S+)\s+Flags:\s+(\S+)\s+Version:\s+(\d+)", entry)
        if not header or not rows or len(rows) != int(header[2]):
            raise ValueError("incomplete version requirements")
        for name, flags, index in rows:
            if flags not in ("none", "WEAK") or int(index) < 2 or index in needs:
                raise ValueError(f"invalid version requirement for {header[1]}: {name}")
            needs[index] = (header[1], name, flags == "WEAK")
    return needs


class Definition(NamedTuple):
    kind: str
    variant_pcs: bool
    size: int


class StartupImport(NamedTuple):
    name: str
    kind: str
    variant_pcs: bool
    provider: str | None
    copy_size: int | None


class StartupObject(NamedTuple):
    needed: list[str]
    imports: list[StartupImport]
    exports: dict[str, set[Definition]]
    bare: dict[str, set[Definition]]
    static_tls_module: object | None


class ProviderAbi(NamedTuple):
    versions: set[str]
    symbols: dict[tuple[str, str], set[Definition]]
    startup: StartupObject


def provider_abi(table, *, allow_empty=False, path=None):
    """Keep the version definitions and public dynamic symbols of one supplied DSO."""
    _, exports = dynamic_exports(table)
    # A constructor-only application DSO can legitimately provide no symbols.
    if not exports and not allow_empty:
        raise ValueError("no defined dynamic exports")
    symbols = defaultdict(set)
    for key, size in exports.items():
        if key.visibility in ("DEFAULT", "PROTECTED"):
            definition = Definition(key.kind, key.variant_pcs, size)
            symbols[key.name, key.version].add(definition)
            if key.default:
                symbols[key.name, ""].add(definition)
    return ProviderAbi({row[0] for row in version_graph(table)}, symbols, startup_object(table, path))


def dynamic_names(table, tag):
    """Read NEEDED or SONAME rows in order, ignoring tag-like text in symbol names."""
    return re.findall(rf"^[ \t]*0x[0-9a-fA-F]+[ \t]+\({tag}\).*?\[(.*)\]$", table, re.M)


def compatible_import(kind, variant, definitions):
    return any(d.variant_pcs == variant and (kind in ("NOTYPE", d.kind) or
                                           (kind == "FUNC" and d.kind == "IFUNC"))
               for d in definitions)


def missing_import(library, symbol):
    return f"{library}: missing or incompatible {symbol}"


def import_provider(row, fields, needs):
    """Resolve the GNU version index, even when two DSOs require the same version name."""
    index = re.fullmatch(r"\((\d+)\)", fields[8]) if len(fields) == 9 else None
    version = fields[7].partition("@")[2]
    if not index or index[1] not in needs or needs[index[1]][1] != version:
        raise ValueError(f"unattributed versioned import: {row}")
    return needs[index[1]][0]


def copy_relocations(table):
    """Map ELF64 COPY relocations to their destination indices in .dynsym."""
    if ("'RELA' relocation section" not in table and "'REL' relocation section" not in table
            and re.search(r"^[ \t]*0x[\da-fA-F]+[ \t]+\(RELA?SZ\)[ \t]+[1-9]\d*\b", table, re.M)):
        raise ValueError("missing relocation evidence for COPY checks")
    copies = {}
    for line in table.splitlines():
        if "_COPY" not in line:
            continue
        fields = line.split()
        if len(fields) < 3 or fields[2] not in ("R_X86_64_COPY", "R_AARCH64_COPY"):
            continue
        if len(fields) < 5 or not re.fullmatch(r"[0-9a-fA-F]{1,16}", fields[1]):
            raise ValueError(f"invalid COPY relocation: {line}")
        index = int(fields[1], 16) >> 32
        if not index or index in copies:
            raise ValueError(f"invalid COPY symbol index: {line}")
        copies[index] = fields[4]
    return copies


def static_tls_module(table, path):
    """Identify a nonempty PT_TLS mapping, including pure zero-fill templates."""
    rows = re.findall(r"^[ \t]*TLS(?:[ \t]+.*)?$", table, re.M)
    if not rows:
        return None
    fields = rows[0].split()
    # GNU readelf -lW prints Offset, VirtAddr, PhysAddr, FileSiz, MemSiz,
    # optional flags and Align. TLS symbols do not establish a template.
    if len(rows) != 1 or len(fields) < 7 or not all(
            re.fullmatch(r"0x[0-9a-fA-F]+", value) for value in (*fields[1:6], fields[-1])):
        raise ValueError("invalid or duplicate PT_TLS program header")
    filesz, memsz = int(fields[4], 16), int(fields[5], 16)
    if filesz > memsz:
        raise ValueError("PT_TLS initialization image exceeds its memory size")
    if not memsz:
        return None
    # Match load_startup_object's file identity. Equal bytes at distinct
    # inodes are distinct modules. For an in-memory table only aliases of
    # the same provider share the token.
    if path is None:
        return object()
    stat = path.stat()
    return stat.st_dev, stat.st_ino


def startup_object(table, path=None):
    """Keep only the lookup data needed after the executable is known."""
    needed = dynamic_names(table, "NEEDED")
    imports = []
    exports = defaultdict(set)
    bare = defaultdict(set)
    needs = None
    copies = copy_relocations(table)
    # ld_frankenlibc::versions::match_symbol accepts version index 2
    # before falling back to a visible default version for a bare name.
    versions = table.partition("Version definition section")[2].partition("Version needs section")[0]
    index_two = re.search(r"\bIndex:\s+2\s+Cnt:\s+\d+\s+Name:\s+(\S+)", versions)
    fallback = defaultdict(list)
    for index, (row, fields, variant) in enumerate(dynamic_symbol_rows(table)):
        _, _, size, kind, binding, visibility, section, *names = fields
        copy = copies.pop(index, None)
        if copy is not None and (not section.isdecimal() or kind != "OBJECT" or binding == "LOCAL"
                                 or not names or names[0] != copy):
            raise ValueError(f"invalid COPY destination for {copy}: {row}")
        # A COPY destination is both an exported definition for other DSOs
        # and a request for initial bytes from outside the main program.
        if copy is not None or (section == "UND" and binding not in ("WEAK", "LOCAL")):
            if not names:
                raise ValueError(f"unnamed dynamic import: {row}")
            name = names[0]
            provider = None
            if "@" in name:
                if needs is None:
                    needs = version_needs(table)
                provider = import_provider(row, fields, needs)
            imports.append(StartupImport(name, kind, variant, provider, int(size, 0) if copy else None))
        if section.isdecimal() and names and binding != "LOCAL" and visibility in ("DEFAULT", "PROTECTED"):
            definition = Definition(kind, variant, int(size, 0))
            name, separator, version = names[0].partition("@")
            if separator:
                exports[name + "@" + version.lstrip("@")].add(definition)
            else:
                bare[name].add(definition)
            if not separator or (index_two and version.lstrip("@") == index_two[1]):
                exports[name].add(definition)
            elif version.startswith("@"):
                fallback[name].append(definition)
    if copies:
        raise ValueError(f"missing dynamic symbols for COPY relocations: {sorted(copies)}")
    for name, candidates in fallback.items():
        if name not in exports and len(candidates) == 1:
            exports[name].add(candidates[0])
    return StartupObject(needed, imports, exports, bare, static_tls_module(table, path))


def startup_import_error(request, scope, check_binding=None):
    """Check the first binding in lookup order, including weak definitions."""
    root, executable = scope[0]
    name, kind, variant, provider, copy_size = request
    symbol, versioned, _ = name.partition("@")
    named_error = None
    if copy_size is not None:
        category = "COPY"
    elif provider in INTERPRETER_NAMES:
        category = "versioned interpreter"
    elif versioned:
        category = "versioned"
        # Share the diagnostic with the named provider check. A different
        # object shadowing that provider is a separate, program-specific error.
        named_error = missing_import(provider, name)
    else:
        category = "unversioned"

    for source, obj in scope:
        if copy_size is not None and obj is executable:
            continue  # R_COPY skips the executable's own storage.
        definitions = obj.exports.get(name)
        if versioned and not definitions:
            # Versions::match_symbol permits a plain export for a named
            # request. A default at another version is not a plain export.
            definitions = obj.bare.get(symbol)
        if not definitions:
            continue
        if not compatible_import(kind, variant, definitions):
            if named_error and source == provider:
                return named_error
            return f"{source}: incompatible {category} import {name} in {root}"
        if copy_size is not None and not any(
                d.kind == kind and d.variant_pcs == variant and d.size >= copy_size for d in definitions):
            return f"{source}: undersized COPY import {name} in {root} ({copy_size} bytes)"
        # An image requirement can depend on the winning definition, even
        # when several executables share the same requesting DSO.
        return check_binding(obj, name) if check_binding else None
    return named_error or f"unresolved {category} import {name} in {root}"


class StartupScope(NamedTuple):
    root: Path
    members: tuple[Path, ...]
    errors: dict[Path, set[str]]
    static_tls_modules: int | None = None


def startup_scopes(tables, library_paths, providers, interpreter=None, *, check_binding=None):
    """Resolve imports in each program's own startup scope.

    Only supplied application DSOs have paths here. Runtime aliases are
    terminal providers. An executable can supply callbacks to a DSO, and
    two programs using that DSO need separate checks.
    """
    objects = {path: providers[name].startup for name, path in library_paths.items()}
    roots = tables.keys() - objects.keys()
    objects.update((path, startup_object(tables[path])) for path in roots)
    visited = set()
    # An isolated cycle of supplied DSOs has no incoming root. Check it
    # once as a standalone group instead of dropping the entire component.
    for root in [*sorted(roots), *sorted(objects.keys() - roots)]:
        if root in visited:
            continue
        # Preserve breadth-first order even for constructor-only dependencies
        # with no imported symbols. They can still have missing DT_NEEDED edges.
        members = {root: objects[root]}
        scope = [(str(root), objects[root])]
        tls_modules = {objects[root].static_tls_module}
        queue = deque(objects[root].needed)
        seen = set()
        complete = True
        while queue:
            name = queue.popleft()
            if name in seen:
                continue
            seen.add(name)
            if name in INTERPRETER_NAMES:
                # The kernel maps PT_INTERP, but its exports enter scope
                # only at the corresponding DT_NEEDED position.
                if interpreter is not None:
                    scope.append((name, interpreter.startup))
                continue
            if name not in providers:
                # Missing DSOs are reported on their requester. Avoid
                # guessing which imports the absent object would supply.
                complete = False
                continue
            path = library_paths.get(name)
            if path in members:
                continue
            scope.append((name, providers[name].startup))
            tls_modules.add(providers[name].startup.static_tls_module)
            if path is not None:
                members[path] = objects[path]
                queue.extend(objects[path].needed)
        visited.update(members)
        errors = defaultdict(set)
        tls_modules.discard(None)
        count = len(tls_modules)
        if count > MAX_STATIC_TLS_MODULES:
            errors[root].add(f"too many startup static TLS modules ({count}, maximum {MAX_STATIC_TLS_MODULES})")
        if complete:
            for path, obj in members.items():
                for request in obj.imports:
                    if interpreter is None and request.provider in INTERPRETER_NAMES and request.copy_size is None:
                        continue  # companion_errors reports the missing interpreter.
                    if error := startup_import_error(request, scope, check_binding):
                        errors[path].add(error)
        yield StartupScope(root, tuple(members), dict(errors), count if complete else None)


def startup_errors(tables, library_paths, providers, interpreter=None):
    """Collect all failed bindings for the link driver's single pass/fail decision."""
    errors = defaultdict(set)
    for scope in startup_scopes(tables, library_paths, providers, interpreter):
        for path, issues in scope.errors.items():
            errors[path].update(issues)
    return errors


def companion_errors(table, target, providers, interpreter=None):
    """Check dependencies and named imports without consulting the build host's loader."""
    if identity(table) != target:
        return ["consumer architecture differs from runtime"]
    errors = set()
    needed = set(dynamic_names(table, "NEEDED"))
    needs = version_needs(table)
    for name in needed:
        if name.startswith("libnss_"):
            errors.add(f"unsupported name service module {name}")
        elif name.startswith("ld-linux"):
            if name != INTERPRETER_ALIASES[target[2]]:
                errors.add(f"wrong interpreter dependency {name}")
        elif name != "ld-frankenlibc.so" and name not in providers:
            errors.add(f"missing image provider {name}")
    for library, version, weak in needs.values():
        if library not in needed:
            errors.add(f"version requirement without DT_NEEDED for {library}")
        # ld_frankenlibc::Versions::check_requirements checks version nodes
        # only when the interpreter actually has non-base definitions.
        if library in INTERPRETER_NAMES:
            if interpreter is None or not interpreter.versions:
                continue
            provider = interpreter
        else:
            provider = providers.get(library)
        if not weak and provider is not None and version not in provider.versions:
            errors.add(f"{library}: missing version {version}")
    for row, fields, variant in dynamic_symbol_rows(table):
        if fields[6] != "UND" or fields[4] in ("LOCAL", "WEAK"):
            continue
        if len(fields) < 8:
            raise ValueError(f"unnamed dynamic import: {row}")
        symbol = fields[7]
        name, _, version = symbol.partition("@")
        if version:
            library = import_provider(row, fields, needs)
        elif name.startswith("_ZGV") and "libmvec.so.1" in needed:
            library = "libmvec.so.1"
        else:
            continue
        if library in INTERPRETER_NAMES:
            if interpreter is None:
                errors.add(f"{library}: missing interpreter for {symbol}")
            continue  # startup_errors checks the first definition in scope.
        if library not in providers:
            continue
        definitions = providers[library].symbols.get((name, version), ())
        if not compatible_import(fields[3], variant, definitions):
            errors.add(missing_import(library, symbol))
    return sorted(errors)


def nis_imports(text):
    """Inspect imports only. A weak reference does not require the service."""
    imports = []
    for row, fields, _ in dynamic_symbol_rows(text):
        if fields[6] != "UND" or fields[4] == "LOCAL":
            continue
        if len(fields) < 8:
            raise ValueError(f"unnamed dynamic import: {row}")
        symbol = fields[7]
        name = symbol.partition("@")[0]
        if name in NIS_REQUIREMENT:
            group = NIS_REQUIREMENT[name]
            imports.append({"symbol": symbol, "capability": group, "operational_status": NIS_STATUS[group],
                            "required": fields[4] != "WEAK"})
    return imports


class LinkPlan(NamedTuple):
    target: tuple[str, str, str]
    providers: dict[str, Path]
    dirs: list[Path]
    abis: dict[str, ProviderAbi]
    interpreter: ProviderAbi | None = None

    def check_imports(self, path, table, *, dependency=False):
        """Use the same installed definitions for input DSOs and the linked PIE."""
        imports = nis_imports(table)
        failures = []
        for status in sorted(set(NIS_STATUS.values())):
            required = sorted(item["symbol"] for item in imports
                              if item["required"] and item["operational_status"] == status)
            if required:
                failures.append(f"{status} NIS requirements: {', '.join(required)}")
        failures.extend(companion_errors(table, self.target, self.abis, self.interpreter))
        # A DSO can import callbacks from the final PIE or another input.
        # Check these references only once the linked program is available.
        if not dependency and not failures:
            libraries = {name: p for name, p in self.providers.items() if name != "libc.so.6"}
            errors = startup_errors({path: table}, libraries, self.abis, self.interpreter)
            for requester, issues in errors.items():
                failures.extend(f"{requester}: {issue}" for issue in sorted(issues))
        if failures:
            raise ValueError(f"{path}: {'; '.join(failures)}")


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


def inspect(readelf, *args, env=None, timeout=30):
    return subprocess.check_output(
        [*readelf, *args], text=True, env={**(os.environ if env is None else env), "LC_ALL": "C"}, timeout=timeout
    )


def plt_only_rows(headers, sections):
    """Recover only the file-backed DT_JMPREL range from GNU readelf -SWr."""
    # GNU readelf 2.46 can refuse to decode a PLT-only DSO without
    # DT_RELAENT. The loader uses DT_PLTREL and sizeof(Elf64_Rela) here.
    # Never substitute a similarly named section at a different address.
    def tag(name):
        values = re.findall(rf"^[ \t]*0x[\da-fA-F]+[ \t]+\({name}\)[ \t]+(\S+)", headers, re.M)
        if len(values) != 1:
            raise ValueError(f"missing or ambiguous DT_{name} for PLT relocations")
        return values[0]

    size = int(tag("PLTRELSZ"), 10)
    address = int(tag("JMPREL"), 16)
    if (identity(headers)[:2] != ("ELF64", "2's complement, little endian")
            or size <= 0 or size % 24 or tag("PLTREL") != "RELA"
            or re.search(r"^[ \t]*0x[\da-fA-F]+[ \t]+\((?:RELA|RELASZ|RELAENT)\)", headers, re.M)):
        raise ValueError("invalid PLT-only relocation format")
    offsets = []
    for load in re.findall(r"^[ \t]*LOAD[ \t]+(.+)$", headers, re.M):
        offset, start, _, filesz, memsz = (int(field, 16) for field in load.split()[:5])
        if start <= address and address + size <= start + filesz and filesz <= memsz:
            offsets.append(offset + address - start)
    if len(offsets) != 1:
        raise ValueError("PLT relocation range lacks a unique file mapping")
    # Verify section address, file offset, byte count and ELF64 entry size.
    # Its symbol indices must address the dynamic symbol table.
    rows = re.findall(r"^[ \t]*\[\s*\d+\]\s+\.rela\.plt\s+RELA\s+(\w+)\s+(\w+)\s+(\w+)\s+(\w+)"
                      r"\s+\w*A\w*\s+(\d+)\b", sections, re.M)
    if len(rows) != 1 or tuple(int(x, 16) for x in rows[0][:4]) != (address, offsets[0], size, 24):
        raise ValueError("PLT section does not match DT_JMPREL")
    symtab = re.findall(r"^[ \t]*\[\s*(\d+)\]\s+\.dynsym\s+DYNSYM\s+(\w+)", sections, re.M)
    if len(symtab) != 1 or symtab[0][0] != rows[0][4] or int(symtab[0][1], 16) != int(tag("SYMTAB"), 16):
        raise ValueError("PLT section does not reference DT_SYMTAB")
    blocks = re.findall(r"^Relocation section '\.rela\.plt' at offset (0x\w+) contains (\d+) entr(?:y|ies):\n"
                        r"(.+?)(?=\n\n|\Z)", sections, re.M | re.S)
    if (len(blocks) != 1 or int(blocks[0][0], 16) != offsets[0] or int(blocks[0][1]) * 24 != size
            or sum(1 for _ in RELA_ROW.finditer(blocks[0][2])) * 24 != size):
        raise ValueError("missing or inconsistent PLT relocation rows")
    return blocks[0][2].rstrip("\n")


def inspect_startup(readelf, path, *, full_symbols=False, env=None, timeout=30):
    """Keep the symbol tables intact and follow only dynamic relocation tags."""
    # --use-dynamic also changes symbol selection, dropping .symtab from
    # release audits. Apply it only to relocations so --emit-relocs and
    # debug sections cannot introduce spurious startup or COPY requirements.
    symbols = ["--syms"] if full_symbols else []
    table = inspect(readelf, "-hldW", *symbols, "--dyn-syms", "--version-info", "--", path,
                    env=env, timeout=timeout)
    if re.search(r"^[ \t]*0x[\da-fA-F]+[ \t]+\((?:RELA?|PLTREL)SZ\)[ \t]+[1-9]", table, re.M):
        relocations = inspect(readelf, "-rDW", "--", path, env=env, timeout=timeout)
        missing = re.search(r"^'PLT' relocation section [^\n]*\n(<missing or corrupt dynamic tag: DT_RELAENT>)$",
                            relocations, re.M)
        if missing:
            sections = inspect(readelf, "-SWr", "--", path, env=env, timeout=timeout)
            rows = plt_only_rows(table, sections)
            relocations = relocations[:missing.start(1)] + rows + relocations[missing.end(1):]
        table += "\n\n" + relocations
    return table


def identity(headers):
    fields = dict(re.findall(r"^\s*(Class|Data|Machine):\s*(.+)$", headers, re.M))
    if len(fields) != 3:
        raise ValueError("incomplete ELF header")
    return tuple(fields[name].strip() for name in ("Class", "Data", "Machine"))


def unsupported_relocations(text, tags):
    """Match the standalone loader's ELF64 RELA, PLT and packed RELR paths."""
    machine = identity(text)[2]
    allowed = STARTUP_RELOCATIONS.get(machine)
    if allowed is None:
        return  # Foreign inputs have a separate target check.
    if int(tags.get("RELSZ", 0)):
        yield "DT_REL"
    packed = int(tags.get("RELRSZ", 0))
    if packed:
        if "RELR" not in tags:
            yield "missing DT_RELR"
        if packed % 8 or int(tags.get("RELRENT", 0)) != 8:
            yield "invalid DT_RELR entry size"

    sizes = {"RELA": int(tags.get("RELASZ", 0)), "PLT": int(tags.get("PLTRELSZ", 0))}
    if sizes["PLT"] and tags.get("PLTREL") != "RELA":
        yield "DT_PLTREL=" + tags.get("PLTREL", "missing")
        sizes.pop("PLT")
    if sizes["RELA"] and int(tags.get("RELAENT", 24)) != 24:
        yield "invalid DT_RELAENT"
    # self_relocate runs before the interpreter can resolve any symbols.
    # It visits DT_RELA and DT_RELR only. R_NONE needs no work.
    interpreter = dynamic_names(text, "SONAME") == ["ld-frankenlibc.so"]
    relative = 1027 if machine == "AArch64" else 8
    # GNU readelf -rDW prints a separate block for each dynamic table.
    # RELR rows contain packed offsets and must never be decoded as Rela.
    blocks = re.split(r"^'(\w+)' relocation section [^\n]*\n", text, flags=re.M)
    tables = dict(zip(blocks[1::2], blocks[2::2]))
    for name, size in sizes.items():
        if not size:
            continue
        supported = allowed
        if interpreter:
            supported = {0, relative} if name == "RELA" else {0}
        count = 0
        for row in RELA_ROW.finditer(tables.get(name, "")):
            count += 1
            kind = int(row[1], 16) & 0xffffffff
            if kind not in supported:
                label = row[2] if row[2].startswith("R_") else machine
                yield f"{label} (relocation type {kind})"
        if count * 24 != size:
            raise ValueError(f"incomplete {name} relocation evidence: {count} ELF64 Rela rows for {size} bytes")


def unsupported_loader_requirements(text):
    """Check dynamic tags and runtime relocations, never symbol or library names."""
    tags = {0x6FFFFEFB: "DT_DEPAUDIT", 0x6FFFFEFC: "DT_AUDIT",
            0x7FFFFFFD: "DT_AUXILIARY", 0x7FFFFFFF: "DT_FILTER"}
    unsupported = set()
    relocations = {}
    for raw, kind, value in re.findall(
            r"^[ \t]*(0x[0-9a-fA-F]+)[ \t]+\(([^)\n]+)\)[ \t]*(.*)$", text, re.M):
        tag = int(raw, 16)
        if tag in tags:
            unsupported.add(tags[tag])
        elif tag == 0x6FFFFFFB and kind == "FLAGS_1":
            flags = {"LOADFLTR", "GLOBAUDIT", "WEAKFILTER"}.intersection(value.split())
            unsupported.update("DF_1_" + flag for flag in flags)
        elif kind in ("RELASZ", "RELAENT", "PLTRELSZ", "PLTREL", "RELSZ", "RELR", "RELRSZ", "RELRENT"):
            relocations[kind] = value.partition(" ")[0]
    if relocations:
        unsupported.update(unsupported_relocations(text, relocations))
    return sorted(unsupported)


def dynamic(text, path):
    unsupported = unsupported_loader_requirements(text)
    if unsupported:
        raise ValueError(f"{path}: unsupported ELF requirements: {', '.join(unsupported)}")
    return dynamic_names(text, "NEEDED"), dynamic_names(text, "SONAME")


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


def interpreter_metadata(headers, path, *, machine=None):
    """A zero-dependency DSO alone cannot serve as a program interpreter."""
    if not re.search(r"^\s*Type:\s+DYN\b", headers, re.M) or re.search(r"^\s*INTERP\s", headers, re.M):
        raise ValueError(f"{path}: expected an ET_DYN interpreter without PT_INTERP")
    arch = identity(headers)
    if machine and arch != ("ELF64", "2's complement, little endian", machine):
        raise ValueError(f"{path}: expected little-endian ELF64 {machine}, got {arch}")
    if not executable_entry(headers):
        raise ValueError(f"{path}: interpreter entry is outside executable code")
    needed, soname = dynamic(headers, path)
    if needed:
        raise ValueError(f"interpreter has dynamic dependencies: {needed}")
    require_freestanding_imports(headers, path)
    return arch, soname


def inspect_interpreter(readelf, path, *, machine=None):
    return interpreter_metadata(inspect_startup(readelf, path), path, machine=machine)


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
    interp_headers = inspect_startup(readelf, interp)
    interp_identity, interp_soname = interpreter_metadata(interp_headers, interp)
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
    tables = {}
    for provider in [*libraries, libc]:
        path = provider.absolute()
        table = inspect_startup(readelf, path)
        needed, sonames = dynamic(table, path)
        name = sonames[0] if sonames else path.name
        if provider == libc and not needed:
            require_freestanding_imports(table, path)
        if packaged:
            if identity(table) != interp_identity:
                raise ValueError(f"{path}: wrong architecture for {interp}")
            if provider == libc and (name != "libc.so.6" or needed):
                raise ValueError(f"{path}: expected a freestanding replacement library")
            tables[name] = table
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
    if not packaged:
        return LinkPlan(interp_identity, providers, dirs, {})

    # Resolve the full set before checking any requester. A later input can
    # provide an earlier one's imports. Only WS8 owns all PACKAGED_SONAMES.
    runtime = provider_abi(tables.pop("libc.so.6"), path=libc)
    abis = dict.fromkeys(PACKAGED_SONAMES, runtime)
    for name, table in tables.items():
        abis[name] = provider_abi(table, allow_empty=True, path=providers[name])
    plan = LinkPlan(interp_identity, providers, dirs, abis, provider_abi(interp_headers, allow_empty=True))
    for name, table in tables.items():
        plan.check_imports(providers[name], table, dependency=True)
    return plan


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
    plan = link_providers(readelf, interp, libc, args.library, packaged=bool(args.runtime_dir))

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
        link = pie_command(cc, crt, inputs, interp, plan.providers.values(), plan.dirs, binary,
                           packaged=bool(args.runtime_dir))
        subprocess.run(link, check=True, timeout=600)
        headers = inspect_startup(readelf, binary)
        if not executable_entry(headers) or not re.search(r"Type:\s+DYN\b", headers) or (
                f"[Requesting program interpreter: {interp}]" not in headers):
            parser.error("linked executable does not have the requested PIE/interpreter")
        if identity(headers) != plan.target:
            parser.error(f"interpreter architecture {plan.target} differs from executable {identity(headers)}")
        needed, _ = dynamic(headers, binary)
        if needed != list(plan.providers):
            parser.error(f"unexpected executable dependencies: {needed}; expected {list(plan.providers)}")
        if args.runtime_dir:
            plan.check_imports(binary, headers)
            search = re.findall(r"\((RUNPATH|RPATH)\).*?\[(.*)\]$", headers, re.M)
            if search != [("RPATH", ":".join(map(str, plan.dirs)))]:
                parser.error(f"unexpected installed runtime search path: {search}")
        os.replace(binary, args.o)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error))
