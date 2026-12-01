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


def main():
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
    (work / "results.json").write_text(json.dumps(observations, indent=2) + "\n")
    print(f"Retained artifacts: {work}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
