#!/usr/bin/env python3
"""Compare freestanding LD_PRELOAD startup with the native GNU interpreter.

Each executable is linked once, then copied with only its reserved PT_INTERP
bytes changed. No fixture depends on libc. The trace observes real symbol
binding, constructors, finalizers, static TLS and IFUNC resolution. Sources,
ELF files, metadata and observations remain in --work-dir (or a fresh retained
temporary directory). --secure-auxv also injects AT_SECURE into an own child's
initial stack at the exec ptrace stop; it requires ptrace permission and does
not change process credentials. An unsupported ptrace operation is an error.
"""

import argparse
import ctypes
import json
import os
from pathlib import Path
import platform
import re
import resource
import shlex
import signal
import struct
import subprocess
import tempfile
import time


PROGRAM = r"""
static char events[128];
static unsigned count;
void record(char value) { if (count < sizeof events) events[count++] = value; }
static void before(void) { record('P'); }
__attribute__((section(".preinit_array"), used))
static void (*preinit)(void) = before;
#ifdef MAIN_DEFINITION
int preload_value(void) { return 'E'; }
int preload_data = 'E';
extern int preload_observe(void) __attribute__((weak));
#else
extern int preload_value(void) __attribute__((weak));
extern int preload_data __attribute__((weak));
#endif
#ifdef CHECK_TLS
extern int preload_tls_value(void) __attribute__((weak));
extern __thread int preload_tls __attribute__((weak, tls_model("initial-exec")));
#endif
#ifdef NEEDED
extern int needed_value(void);
#endif
__attribute__((used)) static void at_entry(void (*finish)(void)) {
#ifdef NEEDED
    if (needed_value() != 'N') record('!');
#endif
    record('[');
#ifdef CHECK_TLS
    // Never dereference absent weak TLS. The function presence guards it.
    record(preload_tls_value ? preload_tls_value() : '-');
    record(preload_tls_value ? preload_tls : '-');
#elif defined(MAIN_DEFINITION)
    record(preload_value());
    record(preload_data);
    record(preload_observe ? preload_observe() : '-');
#else
    record(preload_value ? preload_value() : '-');
    record(&preload_data ? preload_data : '-');
#endif
    record(']');
    record('M');
    if (finish) finish();
    record('\n');
#if defined(__x86_64__)
    long written;
    __asm__ volatile("syscall" : "=a"(written)
                     : "0"(1L), "D"(1L), "S"(events), "d"((long)count)
                     : "rcx", "r11", "memory");
    __asm__ volatile("syscall" : : "a"(60L), "D"(written == count ? 0L : 91L)
                     : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long result __asm__("x0") = 1;
    register char *buffer __asm__("x1") = events;
    register unsigned long length __asm__("x2") = count;
    register long number __asm__("x8") = 64;
    __asm__ volatile("svc #0" : "+r"(result)
                     : "r"(buffer), "r"(length), "r"(number) : "memory");
    result = result == count ? 0 : 91;
    number = 93;
    __asm__ volatile("svc #0" : : "r"(result), "r"(number) : "memory");
#endif
    __builtin_unreachable();
}
#if defined(__x86_64__)
__asm__(".text\n.global _start\n_start:\nmov %rdx,%rdi\ncall at_entry\nud2");
#elif defined(__aarch64__)
__asm__(".text\n.global _start\n_start:\nbl at_entry\nbrk #0");
#endif
"""

PROVIDER = r"""
extern void record(char);
#ifndef DEPENDENCY_SYMBOL
#define DEPENDENCY_SYMBOL dep_value
#endif
#ifndef DEPENDENCY_MARK
#define DEPENDENCY_MARK 'D'
#endif
#ifdef DEPENDENCY
static int ready;
int DEPENDENCY_SYMBOL(void) { return ready ? DEPENDENCY_MARK : '!'; }
__attribute__((constructor)) static void init(void) { ready = 1; record(DEPENDENCY_MARK); }
__attribute__((destructor)) static void fini(void) { record(DEPENDENCY_MARK + ('a' - 'A')); }
#elif defined(TLS)
__thread int preload_tls = 'G';
int preload_tls_value(void) { return preload_tls; }
__attribute__((constructor)) static void init(void) {
    record(preload_tls == 'G' ? 'T' : '!');
    preload_tls = 'H';
}
__attribute__((destructor)) static void fini(void) { record('t'); }
#else
#ifdef IFUNC
static int selected;
static int implementation(void) { return 'I'; }
static int (*choose(void))(void) { ++selected; return implementation; }
int preload_value(void) __attribute__((ifunc("choose")));
#else
int preload_value(void) { return VALUE; }
#endif
int preload_data = VALUE;
int preload_observe(void) {
    int function_value = preload_value();
    return function_value == preload_data ? function_value : '!';
}
#ifdef NEEDED
int needed_value(void) { return 'N'; }
#endif
#ifdef PARENT
extern int DEPENDENCY_SYMBOL(void);
#endif
#ifdef TWO_DEPENDENCIES
extern int other_dep_value(void);
#endif
__attribute__((constructor)) static void init(void) {
#ifdef PARENT
    if (DEPENDENCY_SYMBOL() != DEPENDENCY_MARK) record('!');
#endif
#ifdef TWO_DEPENDENCIES
    if (other_dep_value() != 'E') record('!');
#endif
#ifdef IFUNC
    if (!selected) record('!');
#endif
    record(VALUE);
}
__attribute__((destructor)) static void fini(void) { record(VALUE + ('a' - 'A')); }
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
    stride, count = struct.unpack_from("<HH", image, 54)
    slots = []
    for index in range(count):
        header = phoff + index * stride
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
        if patched[:offset] != image[:offset] or patched[offset + capacity:] != image[offset + capacity:]:
            raise RuntimeError("executable payload changed outside PT_INTERP")
        path = work / engine
        path.write_bytes(patched)
        path.chmod(0o755)
        paths[engine] = path
    return paths


def secure_exec(executable, environment, directory):
    """Set AT_SECURE=1 at an own-child exec stop, before its interpreter runs."""
    libc = ctypes.CDLL(None, use_errno=True)
    ptrace = libc.ptrace
    ptrace.argtypes = [ctypes.c_uint, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
    ptrace.restype = ctypes.c_long

    def trace(request, pid, address=0, data=0):
        ctypes.set_errno(0)
        result = ptrace(request, pid, ctypes.c_void_p(address), ctypes.c_void_p(data))
        error = ctypes.get_errno()
        if result == -1 and error:
            raise OSError(error, "own-child ptrace is required for the AT_SECURE regression")
        return result

    stdout_path, stderr_path = directory / "stdout", directory / "stderr"
    with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
        pid = os.fork()
        if not pid:
            try:
                os.dup2(stdout.fileno(), 1)
                os.dup2(stderr.fileno(), 2)
                os.chdir(directory)
                trace(0, 0)  # PTRACE_TRACEME
                os.execve(executable, [str(executable)], environment)
            except BaseException as error:
                os.write(2, f"secure exec setup failed: {error}\n".encode())
                os._exit(125)
        deadline = time.monotonic() + 10
        reaped = False

        def wait():
            nonlocal reaped
            while time.monotonic() < deadline:
                waited, status = os.waitpid(pid, os.WNOHANG)
                if waited:
                    reaped = os.WIFEXITED(status) or os.WIFSIGNALED(status)
                    return status
                time.sleep(0.005)
            raise TimeoutError("secure exec exceeded ten seconds")

        try:
            status = wait()
            if not os.WIFSTOPPED(status) or os.WSTOPSIG(status) != signal.SIGTRAP:
                raise RuntimeError(f"no initial exec ptrace stop: status={status}; {stderr_path.read_text()}")

            class Iovec(ctypes.Structure):
                _fields_ = [("base", ctypes.c_void_p), ("length", ctypes.c_size_t)]

            registers = (ctypes.c_uint64 * 34)()
            vector = Iovec(ctypes.addressof(registers), ctypes.sizeof(registers))
            trace(0x4204, pid, 1, ctypes.addressof(vector))  # GETREGSET, NT_PRSTATUS
            sp_index = 19 if platform.machine() == "x86_64" else 31
            if vector.length < (sp_index + 1) * 8:
                raise RuntimeError("initial register set does not contain the stack pointer")
            stack = registers[sp_index]

            def word(address):
                return trace(2, pid, address) & ((1 << 64) - 1)  # PEEKDATA

            argc = word(stack)
            if not 0 < argc < 1024 or word(stack + 8 * (argc + 1)):
                raise RuntimeError("invalid initial argc/argv layout")
            cursor = stack + 8 * (argc + 2)
            for _ in range(65536):
                entry = word(cursor)
                cursor += 8
                if not entry:
                    break
            else:
                raise RuntimeError("initial environment lacks a terminator")
            injection = None
            for _ in range(128):
                key, value = word(cursor), word(cursor + 8)
                if key == 23:  # AT_SECURE
                    trace(5, pid, cursor + 8, 1)  # POKEDATA
                    if word(cursor + 8) != 1:
                        raise RuntimeError("AT_SECURE injection did not persist")
                    injection = {"address": cursor + 8, "before": value, "after": 1}
                    break
                if not key:
                    break
                cursor += 16
            if injection is None:
                raise RuntimeError("kernel initial stack has no AT_SECURE entry")
            trace(7, pid)  # PTRACE_CONT
            while True:
                status = wait()
                if reaped:
                    break
                if not os.WIFSTOPPED(status):
                    raise RuntimeError(f"unexpected traced child status {status}")
                trace(7, pid, 0, os.WSTOPSIG(status))
            result = subprocess.CompletedProcess([str(executable)], os.waitstatus_to_exitcode(status),
                                                 stdout_path.read_text(), stderr_path.read_text())
            return result, injection
        finally:
            if not reaped:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)


def main():
    _, core_limit = resource.getrlimit(resource.RLIMIT_CORE)
    resource.setrlimit(resource.RLIMIT_CORE, (0, core_limit))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument("--secure-auxv", action="store_true",
                        help="also require own-child ptrace AT_SECURE injection")
    args = parser.parse_args()
    candidate = args.candidate.resolve(strict=True)
    if platform.machine() not in ("x86_64", "aarch64"):
        parser.error("this freestanding regression supports x86_64 and aarch64")
    work = (args.work_dir or Path(tempfile.mkdtemp(prefix="frankenlibc-preload-"))).resolve()
    work.mkdir(parents=True, exist_ok=True)
    headers = command(["readelf", "-lW", "/bin/sh"], work)
    match = re.search(r"Requesting program interpreter: ([^\]]+)\]", headers)
    if not match:
        raise RuntimeError("could not discover the native GNU interpreter")
    host = Path(match.group(1)).resolve(strict=True)
    if candidate.samefile(host):
        raise RuntimeError("candidate and GNU interpreter must be distinct files")
    compiler = shlex.split(os.environ.get("CC", "cc"))
    flags = ["-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC",
             "-ffreestanding", "-fno-stack-protector", "-fno-plt", "-nostdlib",
             "-Wl,--hash-style=both,-z,now"]
    (work / "program.c").write_text(PROGRAM)
    (work / "provider.c").write_text(PROVIDER)
    libs, deps, search, runpath = [work / name for name in ("libs", "libs/deps", "search", "runpath")]
    for directory in (libs, deps, search, runpath):
        directory.mkdir(parents=True, exist_ok=True)

    def library(directory, name, definitions, extra=()):
        path = directory / name
        command(compiler + flags + ["-shared", *definitions, str(work / "provider.c"),
                f"-Wl,-soname,{name}", *extra, "-o", str(path)], directory)
        metadata = command(["readelf", "-ldrsW", str(path)], directory)
        (directory / f"{name}.readelf").write_text(metadata)
        return path

    a = library(libs, "liba.so", ["-DVALUE=65"])
    b = library(libs, "libb.so", ["-DVALUE=66"])
    library(libs, "libneeded.so", ["-DVALUE=78", "-DNEEDED"])
    library(deps, "libdep.so", ["-DDEPENDENCY"])
    parent = library(libs, "libparent.so", ["-DVALUE=82", "-DPARENT"],
                     [f"-L{deps}", "-ldep", "-Wl,-rpath,$ORIGIN/deps"])
    other_definitions = ["-DDEPENDENCY_SYMBOL=other_dep_value", "-DDEPENDENCY_MARK=69"]
    library(deps, "libotherdep.so", ["-DDEPENDENCY", *other_definitions])
    other_parent = library(libs, "libotherparent.so", ["-DVALUE=83", "-DPARENT", *other_definitions],
                           [f"-L{deps}", "-lotherdep", "-Wl,-rpath,$ORIGIN/deps"])
    two_dependencies = library(libs, "libtwo.so", ["-DVALUE=82", "-DPARENT", "-DTWO_DEPENDENCIES"],
                               [f"-L{deps}", "-ldep", "-lotherdep", "-Wl,-rpath,$ORIGIN/deps"])
    two_needed = re.findall(r"\(NEEDED\).*\[([^\]]+)\]", (libs / "libtwo.so.readelf").read_text())
    if two_needed != ["libdep.so", "libotherdep.so"]:
        raise RuntimeError("two-dependency fixture must preserve D then E DT_NEEDED order")
    # Keep the bootstrap link input separate: the final A and B both have
    # DT_NEEDED edges forming a real cycle, and neither input is discarded.
    bootstrap = work / "cycle-bootstrap"
    bootstrap.mkdir(exist_ok=True)
    library(bootstrap, "libcycle_a.so", ["-DVALUE=67"])
    library(libs, "libcycle_b.so", ["-DVALUE=75"],
            ["-Wl,--no-as-needed", f"-L{bootstrap}", "-lcycle_a", "-Wl,-rpath,$ORIGIN"])
    cycle = library(libs, "libcycle_a.so", ["-DVALUE=67"],
                    ["-Wl,--no-as-needed", f"-L{libs}", "-lcycle_b", "-Wl,-rpath,$ORIGIN"])
    for owner, dependency in [("a", "b"), ("b", "a")]:
        cycle_needed = re.findall(r"\(NEEDED\).*\[([^\]]+)\]",
                                  (libs / f"libcycle_{owner}.so.readelf").read_text())
        if cycle_needed != [f"libcycle_{dependency}.so"]:
            raise RuntimeError("cycle fixture must have both A-to-B and B-to-A edges")
    library(search, "libchoice.so", ["-DVALUE=76"])
    library(runpath, "libchoice.so", ["-DVALUE=82"])
    (libs / "versions.map").write_text("PRELOAD_1 { global: preload_value; preload_data; needed_value; };\n")
    library(libs, "libversioned.so", ["-DVALUE=86", "-DNEEDED"],
            [f"-Wl,--version-script,{libs / 'versions.map'}"])
    tls = library(libs, "libtls.so", ["-DTLS", "-ftls-model=initial-exec"])
    ifunc = library(libs, "libifunc.so", ["-DVALUE=73", "-DIFUNC"])
    if not re.search(r"\bTLS\b", (libs / "libtls.so.readelf").read_text()):
        raise RuntimeError("TLS preload fixture has no TLS metadata")
    if not re.search(r"\bIFUNC\b.*\bpreload_value\b", (libs / "libifunc.so.readelf").read_text()):
        raise RuntimeError("IFUNC preload fixture has no IFUNC symbol")
    alias = libs / "liba-hardlink.so"
    os.link(a, alias)
    if not a.samefile(alias):
        raise RuntimeError("duplicate-file fixture must share an inode")

    binaries = {}
    placeholder = "/" + "reserved-interpreter-" * 32
    for name, definitions, extra in [
        ("weak", [], []),
        ("main", ["-DMAIN_DEFINITION"], []),
        ("needed", ["-DNEEDED"], ["-Wl,--no-as-needed", f"-L{libs}", "-lneeded"]),
        ("needed_a", [], ["-Wl,--no-as-needed", f"-L{libs}", "-la"]),
        ("needed_parent_b", [], ["-Wl,--no-as-needed", f"-L{libs}", "-lparent", "-lb"]),
        ("needed_two_parents", [], ["-Wl,--no-as-needed", f"-L{libs}", "-lparent", "-lotherparent"]),
        ("versioned", ["-DNEEDED"], ["-Wl,--no-as-needed", f"-L{libs}", "-lversioned"]),
        ("tls", ["-DCHECK_TLS"], ["-ftls-model=initial-exec"]),
    ]:
        directory = work / name
        directory.mkdir(exist_ok=True)
        template = directory / "template"
        command(compiler + flags + definitions + ["-pie", str(work / "program.c"),
                "-Wl,-E", f"-Wl,--dynamic-linker,{placeholder}",
                f"-Wl,-rpath,{runpath}:{libs}", *extra, "-o", str(template)], directory)
        metadata = command(["readelf", "-ldrsW", str(template)], directory)
        (directory / "template.readelf").write_text(metadata)
        needed = re.findall(r"\(NEEDED\).*\[([^\]]+)\]", metadata)
        expected_needed = {"needed": ["libneeded.so"], "needed_a": ["liba.so"],
                           "needed_parent_b": ["libparent.so", "libb.so"],
                           "needed_two_parents": ["libparent.so", "libotherparent.so"],
                           "versioned": ["libversioned.so"]}.get(name, [])
        if needed != expected_needed:
            raise RuntimeError(f"{name} fixture acquired an unexpected DT_NEEDED: {needed}")
        if name == "weak" and not re.search(r"\bWEAK\s+DEFAULT\s+UND\s+preload_value$", metadata, re.M):
            raise RuntimeError("no-dependency main must retain its unresolved weak function")
        if name == "versioned" and not all(f"{symbol}@PRELOAD_1" in metadata
                                           for symbol in ("preload_value", "preload_data")):
            raise RuntimeError("versioned main must retain function and data version requirements")
        binaries[name] = interpreter_pair(template, host, candidate, directory)

    invalid = work / "invalid"
    invalid.mkdir(exist_ok=True)
    (invalid / "text.so").write_text("This is not an ELF object.\n" * 4)
    (invalid / "short.so").write_bytes(b"\x7fELF")
    wrong_class = bytearray(a.read_bytes())
    wrong_class[4] = 1
    (invalid / "class.so").write_bytes(wrong_class)
    wrong_machine = bytearray(a.read_bytes())
    struct.pack_into("<H", wrong_machine, 18, 183 if platform.machine() == "x86_64" else 62)
    (invalid / "machine.so").write_bytes(wrong_machine)

    cases = [
        ("control", "weak", {}, "P[--]M\n", [], False),
        ("no_needed", "weak", {"LD_PRELOAD": str(a)}, "PA[AA]Ma\n", [], False),
        ("ordered_ab", "weak", {"LD_PRELOAD": f"{a}:{b}"}, "PBA[AA]Mab\n", [], False),
        ("ordered_ba", "weak", {"LD_PRELOAD": f"{b}:{a}"}, "PAB[BB]Mba\n", [], False),
        ("space_colon", "weak", {"LD_PRELOAD": f" : {a}::  {b} : "}, "PBA[AA]Mab\n", [], False),
        ("tab_is_filename", "weak", {"LD_PRELOAD": "liba.so\tlibb.so", "LD_LIBRARY_PATH": str(libs)},
         "P[--]M\n", ["liba.so\tlibb.so"], False),
        ("main_precedence", "main", {"LD_PRELOAD": str(a)}, "PA[EEE]Ma\n", [], False),
        ("versioned_interposition", "versioned", {"LD_PRELOAD": str(a)}, "PVA[AA]Mav\n", [], False),
        ("dependency_lifetime", "needed", {"LD_PRELOAD": str(parent)}, "PDNR[RR]Mrnd\n", [], False),
        ("needed_dependency_order", "needed_parent_b", {}, "PDBR[RR]Mrbd\n", [], False),
        ("preload_dependency_order", "weak", {"LD_PRELOAD": f"{parent}:{b}"}, "PDBR[RR]Mrbd\n", [], False),
        ("needed_two_dependency_order", "needed_two_parents", {}, "PEDSR[RR]Mrsde\n", [], False),
        ("preload_two_dependency_order", "weak", {"LD_PRELOAD": f"{parent}:{other_parent}"},
         "PEDSR[RR]Mrsde\n", [], False),
        ("duplicate_needed_root", "needed_a", {"LD_PRELOAD": f"{a}:{b}"}, "PBA[AA]Mab\n", [], False),
        ("dependency_is_root", "weak", {"LD_PRELOAD": f"{deps / 'libdep.so'}:{parent}"},
         "PDR[RR]Mrd\n", [], False),
        ("root_is_dependency", "weak", {"LD_PRELOAD": f"{parent}:{deps / 'libdep.so'}"},
         "PDR[RR]Mrd\n", [], False),
        ("prior_roots_dependency_order", "weak", {"LD_PRELOAD":
         f"{deps / 'libdep.so'}:{deps / 'libotherdep.so'}:{two_dependencies}"},
         "PDER[RR]Mred\n", [], False),
        ("cyclic_dependencies", "weak", {"LD_PRELOAD": str(cycle)}, "PCK[CC]Mkc\n", [], False),
        ("duplicate_identity", "weak", {"LD_PRELOAD": f"liba.so:{a}:./libs/liba.so:{alias}:liba.so",
         "LD_LIBRARY_PATH": str(libs)}, "PA[AA]Ma\n", [], False),
        ("search_environment", "weak", {"LD_PRELOAD": "libchoice.so", "LD_LIBRARY_PATH": str(search)},
         "PL[LL]Ml\n", [], False),
        ("search_runpath", "weak", {"LD_PRELOAD": "libchoice.so"}, "PR[RR]Mr\n", [], False),
        ("tls", "tls", {"LD_PRELOAD": str(tls)}, "PT[HH]Mt\n", [], False),
        ("ifunc", "weak", {"LD_PRELOAD": str(ifunc)}, "PI[II]Mi\n", [], False),
        ("missing_continue", "weak", {"LD_PRELOAD": f"libmissing-preload.so:{a}"},
         "PA[AA]Ma\n", ["libmissing-preload.so"], False),
    ]
    for name in ("text", "short", "class", "machine"):
        path = invalid / f"{name}.so"
        cases.append((f"invalid_{name}_continue", "weak", {"LD_PRELOAD": f"{path}:{a}"},
                      "PA[AA]Ma\n", [str(path)], False))
    if args.secure_auxv:
        cases.append(("secure_auxv_injected", "weak", {"LD_PRELOAD": str(a)},
                      "P[--]M\n", [], True))
    environment = {key: value for key, value in os.environ.items() if not key.startswith("LD_")}
    observations, failures = [], []
    for name, program, overrides, expected, diagnostics, secure in cases:
        for engine, executable in binaries[program].items():
            directory = work / "observations" / name / engine
            directory.mkdir(parents=True, exist_ok=True)
            scoped = dict(environment, **overrides)
            if secure:
                result, injection = secure_exec(executable, scoped, directory)
            else:
                result = subprocess.run([str(executable)], cwd=work, env=scoped,
                                        capture_output=True, text=True, timeout=10)
                injection = None
            (directory / "stdout").write_text(result.stdout)
            (directory / "stderr").write_text(result.stderr)
            good_diagnostic = (all(token in result.stderr for token in diagnostics)
                               and "preload" in result.stderr.lower() if diagnostics else not result.stderr)
            good = result.returncode == 0 and result.stdout == expected and good_diagnostic
            record = {"case": name, "engine": engine, "status": result.returncode,
                      "stdout": result.stdout, "stderr": result.stderr, "expected": expected,
                      "environment": overrides, "secure_auxv_injection": injection, "passed": good}
            observations.append(record)
            if not good:
                failures.append(record)
            print(f"{'PASS' if good else 'FAIL'} {name}/{engine}: "
                  f"status={result.returncode} stdout={result.stdout!r}", flush=True)
            (work / "observations.json").write_text(json.dumps(observations, indent=2) + "\n")
    print(f"{len(observations) - len(failures)}/{len(observations)} preload checks passed; artifacts: {work}")
    if failures:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
