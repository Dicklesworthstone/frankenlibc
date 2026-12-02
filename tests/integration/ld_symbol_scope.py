#!/usr/bin/env python3
"""Compare ELF weak-symbol scope and protected TLS with GNU's interpreter.

ld.so(8), LD_DYNAMIC_WEAK: modern GNU resolves the first matching definition;
the old weak-then-strong search requires an explicit environment setting.
https://man7.org/linux/man-pages/man8/ld.so.8.html
Protected references within their defining object bind locally; external
references retain ordinary scope: https://gabi.xinuos.com/elf/05-symtab.html

The executables and DSOs are freestanding. Each executable is linked once,
then copied with only its reserved PT_INTERP bytes changed. This keeps the
GNU and candidate relocation tables, dependency order and symbols identical.
Generated sources, ELF files, metadata and observations are retained.
"""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import resource
import shlex
import struct
import subprocess
import tempfile


PROVIDER = r"""
#ifdef WEAK
#define BIND __attribute__((weak))
#else
#define BIND
#endif
BIND int scope_function(void) { return VALUE; }
BIND int scope_data = VALUE;
BIND __thread int scope_tls = VALUE;
"""

READER = r"""
extern int scope_function(void);
extern int scope_data;
extern __thread int scope_tls;
int read_function(void) { return scope_function(); }
int read_data(void) { return scope_data; }
int read_tls(void) { return scope_tls; }
"""

UNDEFINED_READER = r"""
extern int missing_function(void) __attribute__((weak));
extern int missing_data __attribute__((weak));
int read_function(void) { return missing_function ? missing_function() : '0'; }
int read_data(void) { return &missing_data ? missing_data : '0'; }
"""

OPTIONAL_TLS = r"""
#if defined(__x86_64__)
static long raw(long nr, long a, long b, long c, long d, long e) {
    register long r10 __asm__("r10") = d, r8 __asm__("r8") = e;
    long result;
    __asm__ volatile("syscall" : "=a"(result)
                     : "0"(nr), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return result;
}
#define WRITE 1
#define CLONE 56
#define EXIT 60
#define WAIT4 61
#elif defined(__aarch64__)
static long raw(long nr, long a, long b, long c, long d, long e) {
    register long x0 __asm__("x0") = a, x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c, x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e, x8 __asm__("x8") = nr;
    __asm__ volatile("svc #0" : "+r"(x0)
                     : "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x8) : "memory");
    return x0;
}
#define WRITE 64
#define CLONE 220
#define EXIT 93
#define WAIT4 260
#endif
static void marker(char value) { (void)raw(WRITE, 1, (long)&value, 1, 0, 0); }

#if defined(READER)
#ifndef REQUIRED
#define OPTIONAL __attribute__((weak))
#else
#define OPTIONAL
#endif
extern __thread int optional_tls[4] OPTIONAL;
unsigned long optional_address(void) { return (unsigned long)optional_tls; }
unsigned long optional_element(void) { return (unsigned long)(optional_tls + 2); }
__attribute__((constructor)) static void init(void) { marker('C'); }
#else
extern unsigned long optional_address(void), optional_element(void);
#ifdef DEFINED
extern unsigned long provider_address(void);
#endif
#ifdef MODULE_ANCHOR
__thread char optional_anchor[64] = {7};
#endif
#if !defined(DEFINED) && !defined(MODULE_ANCHOR)
static unsigned long current_thread_pointer(void) {
    unsigned long tp;
#if defined(__x86_64__)
    __asm__ volatile("mov %%fs:0,%0" : "=r"(tp));
#else
    __asm__ volatile("mrs %0,tpidr_el0" : "=r"(tp));
#endif
    return tp;
}
#endif
#if defined(TRADITIONAL_GD) && !defined(DEFINED) && !defined(MODULE_ANCHOR)
static unsigned long *thread_dtv(void) {
#if defined(__x86_64__)
    unsigned long *dtv;
    __asm__ volatile("mov %%fs:8,%0" : "=r"(dtv));
    return dtv;
#else
    return *(unsigned long **)current_thread_pointer();
#endif
}
#endif
static int check(void) {
#ifdef DEFINED
    unsigned long expected = provider_address() + ADDEND;
#elif defined(INITIAL_EXEC)
    unsigned long expected = current_thread_pointer() + INITIAL_WORD;
#elif defined(MODULE_ANCHOR)
    unsigned long expected = (unsigned long)optional_anchor + INITIAL_WORD;
#elif defined(TRADITIONAL_GD)
    unsigned long expected = thread_dtv()[0] + INITIAL_WORD;
#else
    unsigned long expected = ADDEND;
#endif
    return optional_address() == expected && optional_element() == expected + 2 * sizeof(int);
}
__attribute__((used)) static int probe(void) {
    if (!check()) return 81;
#if !defined(DEFINED) && !defined(MODULE_ANCHOR)
    // Use a new hardware thread pointer and, for traditional GD, a distinct
    // DTV with the current generation. Compare addresses without dereferencing
    // absent weak TLS: IE, traditional GD and TLSDESC have different results.
    // CLONE_VM is absent: the child keeps its own copy of this call stack.
    static _Alignas(64) unsigned long tcb[32];
    tcb[0] = (unsigned long)tcb;
#ifdef TRADITIONAL_GD
    static _Alignas(64) unsigned long dtv[4];
    dtv[0] = thread_dtv()[0];
    dtv[1] = thread_dtv()[1];
#if defined(__x86_64__)
    tcb[1] = (unsigned long)dtv;
#else
    tcb[0] = (unsigned long)dtv;
#endif
#endif
#if defined(__x86_64__)
    long pid = raw(CLONE, 0x80000 | 17, 0, 0, 0, (long)tcb);
#else
    long pid = raw(CLONE, 0x80000 | 17, 0, 0, (long)tcb, 0);
#endif
    if (pid < 0) return 82;
    if (!pid) {
        int good = current_thread_pointer() == (unsigned long)tcb && check();
#ifdef TRADITIONAL_GD
        good = good && thread_dtv() == dtv;
#endif
        if (good) marker('T');
        (void)raw(EXIT, good ? 0 : 83, 0, 0, 0, 0);
        __builtin_unreachable();
    }
    int status;
    long waited;
    do { waited = raw(WAIT4, pid, (long)&status, 0, 0, 0); } while (waited == -4);
    if (waited != pid || status != 0) return 84;
#endif
    marker('M');
    return 0;
}
#if defined(__x86_64__)
__asm__(".text\n.global _start\n_start:\ncall probe\nmov %eax,%edi\nmov $60,%eax\nsyscall");
#elif defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\nbl probe\nmov x8,#93\nsvc #0");
#endif
#endif
"""

PROGRAM = r"""
extern int read_function(void), read_data(void);
#ifndef NO_TLS
extern int read_tls(void);
#endif
#ifdef MAIN_WEAK
__attribute__((weak)) int scope_function(void) { return 'M'; }
__attribute__((weak)) int scope_data = 'M';
__attribute__((weak)) __thread int scope_tls = 'M';
#endif
__attribute__((used)) static int probe(void) {
    char output[] = {
        (char)read_function(), (char)read_data(),
#ifndef NO_TLS
        (char)read_tls(),
#endif
        '\n'
    };
#if defined(__x86_64__)
    long result;
    __asm__ volatile("syscall" : "=a"(result)
                     : "0"(1L), "D"(1L), "S"(output), "d"(sizeof output)
                     : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long result __asm__("x0") = 1;
    register const char *buffer __asm__("x1") = output;
    register unsigned long length __asm__("x2") = sizeof output;
    register long number __asm__("x8") = 64;
    __asm__ volatile("svc #0" : "+r"(result)
                     : "r"(buffer), "r"(length), "r"(number) : "memory");
#endif
    return result == (long)sizeof output ? 0 : 91;
}
#if defined(__x86_64__)
__asm__(".text\n.global _start\n_start:\ncall probe\nmov %eax,%edi\nmov $60,%eax\nsyscall");
#elif defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\nbl probe\nmov x8,#93\nsvc #0");
#else
#error unsupported ELF64 architecture
#endif
"""

PROTECTED_PROVIDER = r"""
__thread int collision __attribute__((visibility("protected"))) = 'P';
int read_owner(void) { return collision; }
void write_owner(int value) { collision = value; }
"""

PROTECTED_READER = r"""
extern __thread int collision;
int read_external(void) { return collision; }
"""

PROTECTED_PROGRAM = r"""
extern int read_owner(void), read_external(void);
extern void write_owner(int);
#ifdef MAIN_DEFINITION
__thread int collision = 'M';
#else
extern __thread int collision;
#endif
__attribute__((used)) static int probe(void) {
    char output[7];
    output[0] = read_owner();
    output[1] = collision;
    output[2] = read_external();
    write_owner('Q');
    output[3] = read_owner();
    output[4] = collision;
    output[5] = read_external();
    output[6] = '\n';
#if defined(__x86_64__)
    long result;
    __asm__ volatile("syscall" : "=a"(result)
                     : "0"(1L), "D"(1L), "S"(output), "d"(sizeof output)
                     : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long result __asm__("x0") = 1;
    register const char *buffer __asm__("x1") = output;
    register unsigned long length __asm__("x2") = sizeof output;
    register long number __asm__("x8") = 64;
    __asm__ volatile("svc #0" : "+r"(result)
                     : "r"(buffer), "r"(length), "r"(number) : "memory");
#endif
    return result == (long)sizeof output ? 0 : 91;
}
#if defined(__x86_64__)
__asm__(".text\n.global _start\n_start:\ncall probe\nmov %eax,%edi\nmov $60,%eax\nsyscall");
#elif defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\nbl probe\nmov x8,#93\nsvc #0");
#endif
"""


def command(args, work):
    result = subprocess.run(args, cwd=work, text=True, capture_output=True, timeout=30)
    with (work / "commands.log").open("a") as log:
        log.write(shlex.join(map(str, args)) + "\n" + result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(f"command exited {result.returncode}: {shlex.join(map(str, args))}\n{result.stderr}")
    return result.stdout


def interpreter_pair(template, host, candidate, work):
    image = template.read_bytes()
    if image[:6] != b"\x7fELF\x02\x01":
        raise RuntimeError("the fixture must be a little-endian ELF64 executable")
    phoff = struct.unpack_from("<Q", image, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", image, 54)
    slots = []
    for index in range(phnum):
        header = phoff + index * phentsize
        if struct.unpack_from("<I", image, header)[0] == 3:
            slots.append((struct.unpack_from("<Q", image, header + 8)[0],
                          struct.unpack_from("<Q", image, header + 32)[0]))
    if len(slots) != 1:
        raise RuntimeError("the fixture must have exactly one PT_INTERP")
    offset, capacity = slots[0]
    paths = {}
    for engine, interpreter in [("gnu", host), ("candidate", candidate)]:
        encoded = os.fsencode(interpreter) + b"\0"
        if len(encoded) > capacity:
            raise RuntimeError("interpreter exceeds the fixture's reserved PT_INTERP")
        patched = image[:offset] + encoded.ljust(capacity, b"\0") + image[offset + capacity:]
        path = work / engine
        path.write_bytes(patched)
        path.chmod(0o755)
        paths[engine] = path
    return paths


def tls_relocation_inputs(path, kind, addend, initial_word=None):
    """Set the ELF addend and, optionally, the original GOT destination word."""
    image = bytearray(path.read_bytes())
    shoff = struct.unpack_from("<Q", image, 40)[0]
    stride, count = struct.unpack_from("<HH", image, 58)
    changed = 0
    for index in range(count):
        section = shoff + index * stride
        if struct.unpack_from("<I", image, section + 4)[0] != 4:  # SHT_RELA
            continue
        offset, size = struct.unpack_from("<QQ", image, section + 24)
        entry_size = struct.unpack_from("<Q", image, section + 56)[0]
        for entry in range(offset, offset + size, entry_size):
            relocation_kind = struct.unpack_from("<Q", image, entry + 8)[0] & 0xffffffff
            if relocation_kind == kind:
                struct.pack_into("<q", image, entry + 16, addend)
                if initial_word is not None:
                    target = struct.unpack_from("<Q", image, entry)[0]
                    phoff = struct.unpack_from("<Q", image, 32)[0]
                    phstride, phcount = struct.unpack_from("<HH", image, 54)
                    found = False
                    for phindex in range(phcount):
                        header = phoff + phindex * phstride
                        if struct.unpack_from("<I", image, header)[0] != 1:  # PT_LOAD
                            continue
                        file_offset, vaddr = struct.unpack_from("<QQ", image, header + 8)
                        filesz = struct.unpack_from("<Q", image, header + 32)[0]
                        if vaddr <= target and target + 8 <= vaddr + filesz:
                            struct.pack_into("<Q", image, file_offset + target - vaddr, initial_word)
                            found = True
                            break
                    if not found:
                        raise RuntimeError("TLS relocation destination is not file backed")
                changed += 1
    if changed != 1:
        raise RuntimeError(f"expected one optional TLS relocation {kind}, found {changed}")
    path.write_bytes(image)


def optional_tls_cases(work, directory, hash_style, compiler, flags, dynamic,
                       host, candidate, placeholder, environment, observations, failures, model):
    x86 = platform.machine() == "x86_64"
    if model == "initial_exec":
        tls_flags = ["-ftls-model=initial-exec"]
        definitions = ["-DINITIAL_EXEC"]
        offset_kind = 18 if x86 else 1030
        relocation_types = ["(?:TPOFF64|TLS_TPREL(?:64)?)"]
    elif model == "traditional_gd":
        dialect = "gnu" if x86 else "trad"
        tls_flags = ["-ftls-model=global-dynamic", f"-mtls-dialect={dialect}"]
        definitions = ["-DTRADITIONAL_GD"]
        offset_kind = 17 if x86 else 1029
        relocation_types = ["(?:DTPMOD64|TLS_DTPMOD(?:64)?)", "(?:DTPOFF64|TLS_DTPREL(?:64)?)"]
    else:
        dialect = "gnu2" if x86 else "desc"
        tls_flags = ["-ftls-model=global-dynamic", f"-mtls-dialect={dialect}"]
        definitions = []
        offset_kind = 36 if x86 else 1031
        relocation_types = ["TLSDESC"]
    prefix = "optional_tls" if model == "tlsdesc" else f"optional_tls_{model}"
    cases = [
        ("missing_zero", False, False, 0, 0, 0),
        ("missing_addend", False, False, 8, 0, 0),
        ("defined_zero", True, False, 0, 0, 0),
        ("defined_addend", True, False, 8, 0, 0),
        ("missing_strong", False, True, 0, 0, 0),
        ("non_tls_provider", True, False, 0, 0, 0),
    ]
    if model != "tlsdesc":
        cases.append(("missing_initial_word", False, False, 8, 24, 0))
    if model == "traditional_gd":
        cases.append(("missing_module_word", False, False, 8, 24, 1))
    for name, defined, required, addend, initial_word, initial_module in cases:
        case = directory / f"{prefix}_{name}"
        case.mkdir(exist_ok=True)
        readers = {}
        for engine, interpreter in [("gnu", host), ("candidate", candidate)]:
            # Traditional GD calls the actual interpreter's __tls_get_addr.
            # As in the protected-GD cases, only this dependency differs.
            reader_dir = case / f"{engine}_reader" if model == "traditional_gd" else case
            readers[engine] = reader_dir
            if engine == "candidate" and model != "traditional_gd":
                continue
            reader_dir.mkdir(exist_ok=True)
            reader = reader_dir / "liboptional_reader.so"
            resolver = [str(interpreter)] if model == "traditional_gd" else []
            command(compiler + flags + dynamic + tls_flags + ["-shared", "-DREADER",
                    *(["-DREQUIRED"] if required else []), str(work / "optional_tls.c"),
                    *resolver, "-Wl,-soname,liboptional_reader.so", "-o", str(reader)], reader_dir)
            tls_relocation_inputs(reader, offset_kind, addend,
                                  initial_word if model != "tlsdesc" else None)
            if model == "traditional_gd":
                tls_relocation_inputs(reader, 16 if x86 else 1028, addend, initial_module)
            symbols = command(["readelf", "--dyn-syms", "-W", str(reader)], reader_dir)
            relocations = command(["readelf", "-rW", str(reader)], reader_dir)
            (reader_dir / "reader.symbols").write_text(symbols)
            (reader_dir / "reader.relocations").write_text(relocations)
            binding = "GLOBAL" if required else "WEAK"
            if not re.search(rf"\bTLS\s+{binding}\s+DEFAULT\s+UND\s+optional_tls$", symbols, re.M):
                raise RuntimeError("optional reader has the wrong TLS symbol contract")
            for relocation in relocation_types:
                if not re.search(rf"{relocation}.*\boptional_tls\b", relocations):
                    raise RuntimeError(f"optional reader must use {relocation}")
        libraries = ["-loptional_reader"]
        if defined:
            (case / "provider.c").write_text(
                "__thread int optional_tls[4] = {11,22,33,44}; "
                "unsigned long provider_address(void) { return (unsigned long)optional_tls; }\n")
            provider_flags = tls_flags if model == "tlsdesc" else []
            command(compiler + flags + dynamic + provider_flags + ["-shared", "provider.c",
                    "-Wl,-soname,liboptional_provider.so", "-o", "liboptional_provider.so"], case)
            libraries.append("-loptional_provider")
        template = case / "template"
        command(compiler + flags + dynamic + definitions + [f"-DADDEND={addend}",
                f"-DINITIAL_WORD={initial_word}", *(["-DMODULE_ANCHOR"] if initial_module else []),
                *(["-DDEFINED"] if defined else []), "-pie", str(work / "optional_tls.c"),
                "-Wl,--no-as-needed,--allow-shlib-undefined", f"-Wl,--dynamic-linker,{placeholder}",
                "-Wl,-rpath,$ORIGIN", f"-L{readers['gnu']}", f"-L{case}",
                *libraries, "-o", str(template)], case)
        needed = command(["readelf", "-dW", str(template)], case)
        (case / "dynamic.txt").write_text(needed)
        expected_needed = ["liboptional_reader.so"] + (["liboptional_provider.so"] if defined else [])
        if re.findall(r"\(NEEDED\).*\[([^\]]+)\]", needed) != expected_needed:
            raise RuntimeError("optional TLS fixture acquired an unexpected dependency")
        wrong = None
        if name == "non_tls_provider":
            wrong = case / "wrong"
            wrong.mkdir(exist_ok=True)
            (wrong / "provider.c").write_text(
                "int optional_tls[4] = {11,22,33,44}; "
                "unsigned long provider_address(void) { return (unsigned long)optional_tls; }\n")
            command(compiler + flags + dynamic + ["-shared", "provider.c",
                    "-Wl,-soname,liboptional_provider.so", "-o", "liboptional_provider.so"], wrong)
        binaries = interpreter_pair(template, host, candidate, case)
        for engine, executable in binaries.items():
            search = ([str(readers[engine])] if model == "traditional_gd" else [])
            if wrong is not None:
                search.append(str(wrong))
            scoped_environment = (dict(environment, LD_LIBRARY_PATH=os.pathsep.join(search))
                                  if search else environment)
            result = subprocess.run([str(executable)], cwd=case, env=scoped_environment,
                                    capture_output=True, text=True, timeout=10)
            (case / f"{engine}.stdout").write_text(result.stdout)
            (case / f"{engine}.stderr").write_text(result.stderr)
            if name == "missing_strong":
                expected = "reject before constructors"
                good = result.returncode == 127 and not result.stdout and bool(result.stderr)
            elif name == "non_tls_provider":
                # An incompatible TLS/data provider is not a valid-program
                # parity case. GNU's observable failure is retained; candidate
                # must reject it during relocation, before any constructor.
                expected = "reject incompatible provider before constructors"
                good = (result.returncode == 127 and not result.stdout and "non-TLS" in result.stderr
                        if engine == "candidate" else result.returncode != 0)
            else:
                expected = "CM" if defined or initial_module else "CTM"
                good = result.returncode == 0 and result.stdout == expected and not result.stderr
            record = {"hash": hash_style, "case": f"{prefix}/{name}", "engine": engine,
                      "status": result.returncode, "stdout": result.stdout,
                      "stderr": result.stderr, "expected": expected}
            observations.append(record)
            print(f"{'PASS' if good else 'FAIL'} {hash_style}/{prefix}/{name}/{engine}: "
                  f"status={result.returncode} stdout={result.stdout!r}")
            if not good:
                failures.append(record)


def main():
    # The malformed TLS/data provider can crash GNU's interpreter. Preserve
    # its signal/status evidence without producing a potentially large core.
    _, core_hard_limit = resource.getrlimit(resource.RLIMIT_CORE)
    resource.setrlimit(resource.RLIMIT_CORE, (0, core_hard_limit))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--work-dir", type=Path)
    args = parser.parse_args()
    candidate = args.candidate.resolve(strict=True)
    if platform.machine() not in ("x86_64", "aarch64"):
        parser.error("this freestanding regression supports x86_64 and aarch64")
    work = (args.work_dir or Path(tempfile.mkdtemp(prefix="frankenlibc-symbol-scope-"))).resolve()
    work.mkdir(parents=True, exist_ok=True)
    host_headers = command(["readelf", "-lW", "/bin/sh"], work)
    host_match = re.search(r"Requesting program interpreter: ([^\]]+)\]", host_headers)
    if not host_match:
        raise RuntimeError("could not discover the native GNU interpreter")
    host = Path(host_match.group(1)).resolve(strict=True)
    if candidate.samefile(host):
        raise RuntimeError("candidate and GNU interpreter must be distinct files")
    compiler = shlex.split(os.environ.get("CC", "cc"))
    flags = ["-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC",
             "-ffreestanding", "-fno-stack-protector", "-nostdlib", "-ftls-model=initial-exec"]
    (work / "provider.c").write_text(PROVIDER)
    (work / "reader.c").write_text(READER)
    (work / "undefined.c").write_text(UNDEFINED_READER)
    (work / "program.c").write_text(PROGRAM)
    (work / "protected.c").write_text(PROTECTED_PROVIDER)
    (work / "external.c").write_text(PROTECTED_READER)
    (work / "protected_program.c").write_text(PROTECTED_PROGRAM)
    (work / "optional_tls.c").write_text(OPTIONAL_TLS)
    environment = {key: value for key, value in os.environ.items() if not key.startswith("LD_")}
    placeholder = "/" + "x" * max(511, len(os.fsencode(host)), len(os.fsencode(candidate)))
    observations = []
    failures = []

    for hash_style in ("gnu", "sysv"):
        directory = work / hash_style
        directory.mkdir(exist_ok=True)
        dynamic = [f"-Wl,--hash-style={hash_style},-z,now"]
        for label, value, binding in [("weak", "87", ["-DWEAK"]), ("strong", "83", [])]:
            soname = f"libscope_{label}.so"
            command(compiler + flags + dynamic + ["-shared", *binding, f"-DVALUE={value}",
                    str(work / "provider.c"), f"-Wl,-soname,{soname}", "-o", soname], directory)
            symbols = command(["readelf", "--dyn-syms", "-W", soname], directory)
            (directory / f"{label}.symbols").write_text(symbols)
            for kind, symbol in [("FUNC", "scope_function"), ("OBJECT", "scope_data"), ("TLS", "scope_tls")]:
                expected_binding = "WEAK" if label == "weak" else "GLOBAL"
                if not re.search(rf"\b{kind}\s+{expected_binding}\s+DEFAULT\s+\d+\s+{symbol}$", symbols, re.M):
                    raise RuntimeError(f"missing {expected_binding} dynamic {symbol}")
        for label, source in [("reader", "reader.c"), ("undefined", "undefined.c")]:
            soname = f"libscope_{label}.so"
            command(compiler + flags + dynamic + ["-shared", str(work / source),
                    f"-Wl,-soname,{soname}", "-o", soname], directory)
            relocations = command(["readelf", "-rW", soname], directory)
            (directory / f"{label}.relocations").write_text(relocations)
            expected = [("JUMP_SLOT", "scope_function"), ("GLOB_DAT", "scope_data"),
                        ("(?:TPOFF64|TLS_TPREL(?:64)?)", "scope_tls")] if label == "reader" else [
                        ("GLOB_DAT", "missing_function"), ("GLOB_DAT", "missing_data")]
            for relocation, symbol in expected:
                if not re.search(rf"{relocation}.*\b{symbol}\b", relocations):
                    raise RuntimeError(f"missing {relocation} relocation for {symbol}")

        cases = [
            ("weak_first", ["reader", "weak", "strong"], [], "WWW\n"),
            ("strong_first", ["reader", "strong", "weak"], [], "SSS\n"),
            ("executable_weak", ["reader", "strong"], ["-DMAIN_WEAK"], "MMM\n"),
            ("undefined_weak", ["undefined"], ["-DNO_TLS"], "00\n"),
        ]
        for name, libraries, definitions, expected in cases:
            case = directory / name
            case.mkdir(exist_ok=True)
            template = case / "template"
            command(compiler + flags + dynamic + definitions + ["-pie", str(work / "program.c"),
                    "-Wl,--export-dynamic,--no-as-needed", f"-Wl,--dynamic-linker,{placeholder}",
                    "-Wl,-rpath,$ORIGIN/..", f"-L{directory}", *[f"-lscope_{item}" for item in libraries],
                    "-o", str(template)], case)
            needed = command(["readelf", "-dW", str(template)], case)
            (case / "dynamic.txt").write_text(needed)
            actual_libraries = re.findall(r"\(NEEDED\).*\[([^\]]+)\]", needed)
            if actual_libraries != [f"libscope_{item}.so" for item in libraries]:
                raise RuntimeError(f"dependency order differs: {actual_libraries}")
            if name == "executable_weak":
                symbols = command(["readelf", "--dyn-syms", "-W", str(template)], case)
                (case / "symbols.txt").write_text(symbols)
                for symbol in ("scope_function", "scope_data", "scope_tls"):
                    if not re.search(rf"\bWEAK\s+DEFAULT\s+\d+\s+{symbol}$", symbols, re.M):
                        raise RuntimeError(f"executable must export weak {symbol}")
            binaries = interpreter_pair(template, host, candidate, case)
            for engine, executable in binaries.items():
                result = subprocess.run([str(executable)], cwd=case, env=environment,
                                        capture_output=True, text=True, timeout=10)
                (case / f"{engine}.stdout").write_text(result.stdout)
                (case / f"{engine}.stderr").write_text(result.stderr)
                record = {"hash": hash_style, "case": name, "engine": engine,
                          "status": result.returncode, "stdout": result.stdout,
                          "stderr": result.stderr, "expected": expected}
                observations.append(record)
                good = result.returncode == 0 and result.stdout == expected and not result.stderr
                print(f"{'PASS' if good else 'FAIL'} {hash_style}/{name}/{engine}: "
                      f"status={result.returncode} stdout={result.stdout!r}")
                if not good:
                    failures.append(record)

        dialects = ("gnu", "gnu2") if platform.machine() == "x86_64" else ("trad", "desc")
        for model, extra_flags, relocation_types in [
            ("initial_exec", [], ["(?:TPOFF64|TLS_TPREL(?:64)?)"]),
            ("traditional_gd", ["-ftls-model=global-dynamic", f"-mtls-dialect={dialects[0]}"],
             ["(?:DTPMOD64|TLS_DTPMOD(?:64)?)", "(?:DTPOFF64|TLS_DTPREL(?:64)?)"]),
            ("tlsdesc", ["-ftls-model=global-dynamic", f"-mtls-dialect={dialects[1]}"], ["TLSDESC"]),
        ]:
            protected = directory / f"protected_{model}"
            protected.mkdir(exist_ok=True)
            command(compiler + flags + dynamic + ["-shared", str(work / "external.c"),
                    "-Wl,-soname,libexternal.so", "-o", "libexternal.so"], protected)
            providers = {}
            for engine, interpreter in [("gnu", host), ("candidate", candidate)]:
                provider = protected / f"{engine}_provider"
                provider.mkdir(exist_ok=True)
                # Traditional GD calls the actual interpreter's resolver. The
                # provider has the same protected TLS relocations on each side;
                # only this interpreter dependency differs.
                resolver = [str(interpreter)] if model == "traditional_gd" else []
                command(compiler + flags + dynamic + extra_flags + ["-shared",
                        str(work / "protected.c"), *resolver, "-Wl,-soname,libprotected.so",
                        "-o", "libprotected.so"], provider)
                symbols = command(["readelf", "--dyn-syms", "-W", "libprotected.so"], provider)
                relocations = command(["readelf", "-rW", "libprotected.so"], provider)
                (provider / "symbols.txt").write_text(symbols)
                (provider / "relocations.txt").write_text(relocations)
                if not re.search(r"\bTLS\s+GLOBAL\s+PROTECTED\s+\d+\s+collision$", symbols, re.M):
                    raise RuntimeError("provider must export a protected TLS definition")
                for relocation in relocation_types:
                    if not re.search(rf"{relocation}.*\bcollision\b", relocations):
                        raise RuntimeError(f"missing protected {relocation} relocation")
                providers[engine] = provider
            for name, definitions, expected in [
                ("executable_interposition", ["-DMAIN_DEFINITION"], "PMMQMM\n"),
                ("external_access", [], "PPPQQQ\n"),
            ]:
                case = protected / name
                case.mkdir(exist_ok=True)
                template = case / "template"
                command(compiler + flags + dynamic + definitions + ["-pie",
                        str(work / "protected_program.c"), "-Wl,--export-dynamic,--no-as-needed",
                        "-Wl,--allow-shlib-undefined", f"-Wl,--dynamic-linker,{placeholder}",
                        "-Wl,-rpath,$ORIGIN/..", f"-L{providers['gnu']}", f"-L{protected}",
                        "-lprotected", "-lexternal", "-o", str(template)], case)
                needed = command(["readelf", "-dW", str(template)], case)
                (case / "dynamic.txt").write_text(needed)
                if re.findall(r"\(NEEDED\).*\[([^\]]+)\]", needed) != ["libprotected.so", "libexternal.so"]:
                    raise RuntimeError("protected fixture must have only its two libc-free dependencies")
                binaries = interpreter_pair(template, host, candidate, case)
                for engine, executable in binaries.items():
                    scoped_environment = dict(environment, LD_LIBRARY_PATH=str(providers[engine]))
                    result = subprocess.run([str(executable)], cwd=case, env=scoped_environment,
                                            capture_output=True, text=True, timeout=10)
                    (case / f"{engine}.stdout").write_text(result.stdout)
                    (case / f"{engine}.stderr").write_text(result.stderr)
                    record = {"hash": hash_style, "case": f"protected_{model}/{name}",
                              "engine": engine, "status": result.returncode,
                              "stdout": result.stdout, "stderr": result.stderr, "expected": expected}
                    observations.append(record)
                    good = result.returncode == 0 and result.stdout == expected and not result.stderr
                    print(f"{'PASS' if good else 'FAIL'} {hash_style}/protected_{model}/{name}/{engine}: "
                          f"status={result.returncode} stdout={result.stdout!r}")
                    if not good:
                        failures.append(record)
        for model in ("tlsdesc", "initial_exec", "traditional_gd"):
            optional_tls_cases(work, directory, hash_style, compiler, flags, dynamic,
                               host, candidate, placeholder, environment, observations, failures, model)
    (work / "results.json").write_text(json.dumps(observations, indent=2) + "\n")
    print(f"Retained artifacts: {work}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
