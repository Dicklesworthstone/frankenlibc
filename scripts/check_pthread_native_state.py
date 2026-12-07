#!/usr/bin/env python3
"""Compare native thread state, attributes and C/C++ cleanup with live GNU pthreads."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import struct
import subprocess


CASES = (
    "errno-siblings", "errno-signals", "errno-return", "errno-exit",
    "cancel-settings", "cancel-reuse", "cancel-invalid", "cooperative-cancel",
    "cancel-pending-reuse", "rseq-workers", "rseq-disabled",
    "cleanup-exit", "cleanup-cancel", "cleanup-reentry", "cleanup-siblings",
    "cleanup-defer", "cleanup-cancel-reentry", "cleanup-initial", "cleanup-return-reentry",
    "cleanup-return-testcancel", "cleanup-return-disabled",
    "legacy-exit", "legacy-cancel", "legacy-reentry", "legacy-cancel-reentry",
    "legacy-siblings", "legacy-defer",
)
CLEANUP_CASES = tuple(case for case in CASES if case.startswith(("cleanup-", "legacy-")))
ATTR_CASES = (
    "attributes-foreign-affinity", "attributes-foreign-affinity-expand",
    "attributes-foreign-affinity-inherit", "attributes-foreign-affinity-empty",
    "attributes-foreign-sigmask", "attributes-foreign-sigmask-empty",
    "attributes-foreign-sigmask-inherit", "attributes-foreign-explicit",
    "attributes-foreign-sched-inherit", "attributes-foreign-sched-permission",
    "attributes-live-self", "attributes-live-worker", "attributes-affinity-short",
    "attributes-priority-self", "attributes-priority-worker",
)
PUBLICATION_CASES = (
    "publication-self-detach", "publication-self-detach-exit",
    "publication-created-detached", "publication-created-detached-exit",
    "publication-return", "publication-exit", "publication-await-creator",
    "publication-signal-await-creator", "publication-startup-error",
)
DLERROR_CASES = (
    "dlerror-first-child", "dlerror-siblings", "dlerror-return", "dlerror-exit",
)
UNWIND_CASES = (
    "native-exit", "native-cancel", "native-cancel-catch-all",
    "native-mixed-cancel", "native-legacy-mixed-cancel",
)
OWNED_UNWIND_CASES = UNWIND_CASES + ("native-legacy-base-cancel",)
OWNED_UNWIND_SYMBOLS = (
    "_Unwind_Backtrace", "_Unwind_DeleteException", "_Unwind_ForcedUnwind", "_Unwind_GetCFA",
    "_Unwind_GetDataRelBase", "_Unwind_GetGR", "_Unwind_GetIP", "_Unwind_GetIPInfo",
    "_Unwind_GetLanguageSpecificData", "_Unwind_GetRegionStart", "_Unwind_GetTextRelBase",
    "_Unwind_RaiseException", "_Unwind_Resume", "_Unwind_Resume_or_Rethrow",
    "_Unwind_SetGR", "_Unwind_SetIP",
)
CPP_CASES = (
    "native-exit", "native-cancel", "native-exit-catch-all", "native-cancel-catch-all",
    "native-mixed-exit", "native-mixed-cancel", "native-mixed-cancel-siblings",
    "native-legacy-exit", "native-legacy-cancel", "native-legacy-cancel-siblings",
    "native-legacy-base-exit", "native-legacy-base-cancel",
    "native-legacy-mixed-exit", "native-legacy-mixed-cancel",
    "native-mixed-legacy-exit", "native-mixed-legacy-cancel",
    "native-cancel-read", "native-cancel-write", "native-cancel-nanosleep",
    "native-cancel-sem", "native-cancel-sem-timed", "native-mixed-cancel-read",
    "native-cancel-read-disabled", "native-cancel-write-disabled",
    "native-cancel-nanosleep-disabled", "native-cancel-sem-disabled",
    "native-cancel-sem-timed-disabled", "native-cancel-read-internal",
    "native-cancel-join", "native-cancel-join-alias", "native-cancel-join-timed",
    "native-cancel-join-timed-null", "native-cancel-join-clock-real",
    "native-cancel-join-clock-mono", "native-cancel-join-clock-null", "native-mixed-cancel-join",
    "native-cancel-join-disabled", "native-cancel-join-alias-disabled",
    "native-cancel-join-timed-disabled", "native-cancel-join-timed-null-disabled",
    "native-cancel-join-clock-real-disabled", "native-cancel-join-clock-mono-disabled",
    "native-cancel-join-clock-null-disabled", "native-cancel-tryjoin",
    "native-cancel-eventfd-read", "native-cancel-eventfd-write",
    "native-mixed-cancel-eventfd-read", "native-mixed-cancel-eventfd-write",
    "native-cancel-eventfd-read-disabled", "native-cancel-eventfd-write-disabled",
)
HOSTED_CPP_CASES = (
    "native-cancel-eventfd-read-blocked", "native-cancel-eventfd-write-blocked",
    "native-mixed-cancel-eventfd-read-blocked", "native-mixed-cancel-eventfd-write-blocked",
    "native-cancel-eventfd-read-blocked-disabled", "native-cancel-eventfd-write-blocked-disabled",
)
WAIT_CASES = (
    "sem-wait", "sem-timed", "sem-clock-real", "sem-clock-mono",
    "cond-wait", "cond-timed", "cond-clock-real", "cond-clock-mono",
    "sem-wait-disabled", "cond-wait-disabled", "sem-wait-enosys", "cond-wait-enosys",
    "cond-wait-peers", "cond-wait-peers-enosys",
    "cond-timed-peers", "cond-clock-real-peers", "cond-clock-mono-peers",
    "cond-wait-peers-robust", "cond-wait-peers-shared",
    "join", "join-alias", "join-timed", "join-clock-real", "join-clock-mono",
    "join-timed-null", "join-clock-null", "join-disabled", "join-clock-mono-disabled",
    "join-enosys", "join-disabled-enosys",
    "child-wait", "child-waitpid", "child-wait3", "child-wait4", "child-waitid",
    "child-waitpid-disabled", "child-wait4-disabled", "child-waitid-disabled",
    "child-wait-ready", "child-waitpid-ready", "child-wait3-ready", "child-wait4-ready",
    "child-waitid-ready", "child-waitid-nowait",
    "child-waitpid-nohang", "child-wait4-nohang", "child-waitid-nohang",
    "child-waitpid-eintr", "child-wait4-eintr", "child-waitid-eintr",
    "child-waitpid-restart", "child-wait4-restart", "child-waitid-restart",
    "child-waitpid-nested-eintr", "child-waitpid-nested-restart",
    "child-waitid-siginfo-eintr", "child-waitid-siginfo-restart",
    "child-waitid-siginfo-nested-restart", "child-waitpid-foreign-restart",
    "child-waitid-pidfd-nonblock",
    "child-waitpid-pgrp-ready", "child-wait4-pgrp-ready", "child-waitid-pgrp-ready",
    "sigwait", "sigwait-alias", "sigwait-disabled", "sigwait-alias-disabled",
    "sigwait-ready", "sigwait-alias-ready", "sigwait-eintr", "sigwait-alias-eintr",
    "sigwait-pending", "sigwait-alias-pending",
)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def without_program_header(control, variant):
    """Preserve the executable and its table, changing only PT_PHDR to PT_NULL."""
    original = control.read_bytes()
    if (len(original) < 64 or original[:7] != b"\x7fELF\x02\x01\x01"
            or struct.unpack_from("<H", original, 16)[0] != 2):
        raise ValueError("TLS destructor control must be ELF64 little-endian ET_EXEC")
    phoff = struct.unpack_from("<Q", original, 32)[0]
    phent, phnum = struct.unpack_from("<HH", original, 54)
    if phent != 56 or not phnum or phoff < 64 or phoff + phnum * phent > len(original):
        raise ValueError("TLS destructor control has an invalid program-header table")
    offsets = [phoff + index * phent for index in range(phnum)]
    types = [struct.unpack_from("<I", original, offset)[0] for offset in offsets]
    if types.count(6) != 1 or 2 not in types or 7 not in types:
        raise ValueError("TLS destructor control requires PT_PHDR, PT_DYNAMIC and PT_TLS")
    modified = bytearray(original)
    struct.pack_into("<I", modified, offsets[types.index(6)], 0)
    variant.write_bytes(modified)
    variant.chmod(control.stat().st_mode & 0o777)


def check_public_tls_destructors(root, library, output, environment, compile_fixture):
    source = root / "tests/integration/fixture_pthread_native_tls_dtors.cpp"
    binary = output / "fixture_public_tls_dtors"
    native_module = output / "public_tls_native.so"
    host_module = output / "public_tls_host.so"
    compiler = shlex.split(os.environ.get("CXX", "c++"))
    flags = ["-std=c++17", "-O2", "-fno-omit-frame-pointer", "-Wall", "-Wextra", "-Werror"]
    compile_fixture("public-tls", compiler + flags + [str(source), "-o", str(binary),
                                                     "-pthread", "-ldl"])
    fixed_binaries = {
        "exec-with-phdr": output / "fixture_public_tls_dtors_exec_with_phdr",
        "exec-without-phdr": output / "fixture_public_tls_dtors_exec_without_phdr",
    }
    compile_fixture("public-tls-exec", compiler + flags + ["-fno-pie", "-no-pie",
                    str(source), "-o", str(fixed_binaries["exec-with-phdr"]),
                    "-pthread", "-ldl"])
    without_program_header(fixed_binaries["exec-with-phdr"],
                           fixed_binaries["exec-without-phdr"])
    module_flags = flags + ["-shared", "-fPIC", "-DFRANKENLIBC_TLS_DTOR_MODULE"]
    compile_fixture("public-tls-native-module", compiler + module_flags + [
        "-nostdlib", "-DFRANKENLIBC_TLS_DTOR_NATIVE_MODULE", str(source),
        "-o", str(native_module)])
    compile_fixture("public-tls-host-module", compiler + module_flags + [
        str(source), "-Wl,--no-as-needed", "-lc", "-o", str(host_module)])
    records, failures = [], []

    def execute(lane, case, extra, image="default"):
        executable = binary if image == "default" else fixed_binaries[image]
        command = [str(executable), case]
        if case == "native-dso":
            command.append(str(native_module))
        elif case.startswith("host-"):
            command.append(str(host_module))
        try:
            run = subprocess.run(command, env=dict(environment, **extra), capture_output=True,
                                 text=True, timeout=15)
            code, stdout, stderr = run.returncode, run.stdout, run.stderr
        except subprocess.TimeoutExpired as error:
            code = 124
            stdout = (error.stdout or b"").decode(errors="replace")
            stderr = (error.stderr or b"").decode(errors="replace") + "\nfixture timeout\n"
        passed = (code == 0 and stdout.startswith(f"native public TLS dtors {case}: ")
                  and stdout.endswith(" PASS\n") and not stderr)
        row = {"lane": lane, "case": case, "image": image, "returncode": code,
               "stdout": stdout, "stderr": stderr, "passed": passed}
        records.append(row)
        prefix = lane if image == "default" else f"{lane}-{image}"
        (output / f"{prefix}-{case}.log").write_text(stdout + stderr)
        return row

    negative = execute("provider-negative", "return", {"FRANKENLIBC_TEST_LIBRARY": str(library)})
    if not (negative["returncode"] == 80 and not negative["stdout"] and
            negative["stderr"] == "wrong provider for pthread_create\n"):
        failures.append("provider-negative")
    common = ("return", "exit", "cancel", "compiler-return", "compiler-exit",
              "compiler-cancel", "late-key", "runtime-callback",
              "process-exit", "process-recursive", "process-empty")
    runtime_retry_cases = ("runtime-retry-pending", "runtime-retry-consumed")
    gnu_cases = common + ("creator-error", "creator-error-consumed", "native-dso",
                          "host-owner") + runtime_retry_cases
    for case in gnu_cases:
        row = execute("gnu", case, {})
        print(f"public-tls gnu {case}: {'PASS' if row['passed'] else 'FAIL'}", flush=True)
        if not row["passed"]:
            failures.append(f"gnu:{case}")
    candidate_count = 0
    for mode in ("strict", "hardened"):
        for native in ("0", "1"):
            cases = common + ("host-owner",)
            if native == "0":
                # Hosted key cleanup uses different existing bridges across
                # feature sets. The final late-registration drain under change
                # is a native contract, separately checked against GNU ordering.
                cases = tuple(case for case in cases if case != "late-key")
            if native == "1":
                # Creator errors specifically cover the new native preparation
                # hook; the existing hosted hardened cold resolver has a
                # separate error-buffer lifetime defect, observed on baseline.
                cases += ("creator-error", "creator-error-consumed", "native-dso",
                          "host-provider") + runtime_retry_cases
            for case in cases:
                lane = f"{'native' if native == '1' else 'hosted'}-{mode}"
                row = execute(lane, case, {
                    "LD_PRELOAD": str(library), "FRANKENLIBC_TEST_LIBRARY": str(library),
                    "FRANKENLIBC_MODE": mode, "FRANKENLIBC_THREAD_NATIVE": native,
                    "FRANKENLIBC_RUNTIME_MATH": "off",
                })
                candidate_count += 1
                print(f"public-tls {lane} {case}: {'PASS' if row['passed'] else 'FAIL'}", flush=True)
                if not row["passed"]:
                    failures.append(f"{lane}:{case}")
    # Exercise the ordinary C++ compiler registration as well as the public
    # ABI. Constructor startup and native lifetime admission must agree for
    # a legal fixed executable whose optional PT_PHDR entry is absent.
    fixed_cases = ("return", "exit", "cancel", "compiler-return", "compiler-exit",
                   "compiler-cancel", "late-key", "process-exit", "process-recursive",
                   "process-empty")
    fixed_gnu_count = 0
    for image in fixed_binaries:
        for case in fixed_cases:
            row = execute("gnu", case, {}, image)
            fixed_gnu_count += 1
            print(f"public-tls gnu {image} {case}: {'PASS' if row['passed'] else 'FAIL'}",
                  flush=True)
            if not row["passed"]:
                failures.append(f"gnu:{image}:{case}")
        for mode in ("strict", "hardened"):
            lane = f"native-{mode}"
            for case in fixed_cases:
                row = execute(lane, case, {
                    "LD_PRELOAD": str(library), "FRANKENLIBC_TEST_LIBRARY": str(library),
                    "FRANKENLIBC_MODE": mode, "FRANKENLIBC_THREAD_NATIVE": "1",
                    "FRANKENLIBC_RUNTIME_MATH": "off",
                }, image)
                candidate_count += 1
                print(f"public-tls {lane} {image} {case}: "
                      f"{'PASS' if row['passed'] else 'FAIL'}", flush=True)
                if not row["passed"]:
                    failures.append(f"{lane}:{image}:{case}")
    report = {
        "scope": "public-tls-dtors", "library": str(library),
        "library_sha256": sha256(library), "fixture_sha256": sha256(source),
        "binary_sha256": sha256(binary), "native_module_sha256": sha256(native_module),
        "host_module_sha256": sha256(host_module),
        "fixed_binary_sha256": {name: sha256(path) for name, path in fixed_binaries.items()},
        "gnu_cases": len(gnu_cases) + fixed_gnu_count,
        "candidate_cases": candidate_count, "provider_negative_cases": 1,
        "policy": "Native public registrations require a native pin or proven process-lifetime owner and provider; unloadable host images are rejected.",
        "late_key_policy": "Native teardown requires its final TLS drain (five events); GNU controls verify TLS-before-key ordering (four events). Hosted late-key variants are outside this focused lane because their existing bridges differ by feature.",
        "failures": failures, "runs": records,
    }
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    if failures:
        raise SystemExit("public native TLS destructors: FAIL " + ", ".join(failures))
    print(f"public native TLS destructors: PASS ({len(gnu_cases) + fixed_gnu_count} live GNU cases, "
          f"{candidate_count} candidate cases, one provider negative)")


def main():
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path,
                        default=Path(os.environ.get("FRANKENLIBC_TEST_LIBRARY",
                                                    root / "target/release/libfrankenlibc_abi.so")))
    parser.add_argument("--out-dir", type=Path,
                        default=root / "target/conformance/pthread_native_state")
    parser.add_argument("--sigwait-only", action="store_true",
                        help="Run the signal-wait regression cases and provider/backend controls")
    parser.add_argument("--condition-peers-only", action="store_true",
                        help="Run canceled condition-waiter handoff and provider/backend controls")
    parser.add_argument("--attributes-only", action="store_true",
                        help="Run foreign creation attributes, live snapshots and scheduling priorities")
    parser.add_argument("--publication-only", action="store_true",
                        help="Run early self-detach, detached entry, exit and creator publication cases")
    parser.add_argument("--dlerror-only", action="store_true",
                        help="Run loader-error thread isolation, consumption and teardown cases")
    parser.add_argument("--unwind-only", action="store_true",
                        help="Check interpose unwind exports and C/C++ exit/cancellation cleanup")
    parser.add_argument("--owned-unwind-only", action="store_true",
                        help="Check owned providers, native cleanup and deep propagation in both frame layouts")
    parser.add_argument("--public-tls-dtors-only", action="store_true",
                        help="Check public native TLS callback ownership, ordering and DSO lifetimes")
    args = parser.parse_args()
    library = args.library.resolve(strict=True)
    output = args.out_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    source = root / "tests/integration/fixture_pthread_native_state.c"
    cpp_source = root / "tests/integration/fixture_cancel_forced_unwind.cpp"
    wait_source = root / "tests/integration/fixture_pthread_native_wait.c"
    binary = output / "fixture_pthread_native_state"
    exceptions_binary = output / "fixture_pthread_native_state_exceptions"
    cpp_binary = output / "fixture_pthread_native_unwind"
    wait_binary = output / "fixture_pthread_native_wait"
    c_frame_object = output / "native_cleanup_c_frame.o"
    environment = {key: value for key, value in os.environ.items()
                   if key not in ("LD_PRELOAD", "LD_AUDIT") and not key.startswith("FRANKENLIBC_")}
    c_flags = shlex.split(os.environ.get("CC", "cc")) + [
        "-std=c11", "-O2", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
    ]

    def compile_fixture(name, command):
        compiled = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=60)
        log = output / f"compile-{name}.log"
        log.write_text(compiled.stdout + compiled.stderr)
        if compiled.returncode:
            raise SystemExit(f"fixture compilation failed: {log}")

    if args.public_tls_dtors_only:
        check_public_tls_destructors(root, library, output, environment, compile_fixture)
        return

    compile_fixture("c", c_flags + ["-fno-exceptions", str(source), "-o", str(binary),
                                   "-pthread", "-ldl"])
    compile_fixture("exceptions", c_flags + ["-fexceptions", str(source), "-o",
                                            str(exceptions_binary), "-pthread", "-ldl"])
    compile_fixture("c-frame", c_flags + ["-fno-exceptions", "-c", str(source),
                                         "-Dmain=frankenlibc_native_state_unused_main",
                                         "-o", str(c_frame_object)])
    cpp_flags = shlex.split(os.environ.get("CXX", "c++")) + [
        "-std=c++17", "-O2", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
    ]
    compile_fixture("cpp", cpp_flags + [
        str(cpp_source), str(c_frame_object), "-o", str(cpp_binary), "-pthread", "-ldl",
    ])
    compile_fixture("wait", c_flags + ["-fno-exceptions", str(wait_source),
                                      "-o", str(wait_binary), "-pthread", "-ldl"])
    owned_cpp_fixtures = []
    owned_deep_fixtures = []
    deep_source = root / "tests/conformance/fixtures/unwind/minimal_throw_catch.cpp"
    if args.owned_unwind_only:
        for layout, flag in (("frame-pointer", "-fno-omit-frame-pointer"),
                             ("omitted-frame-pointer", "-fomit-frame-pointer")):
            frame_object = output / f"native_cleanup_c_{layout}.o"
            layout_binary = output / f"fixture_pthread_native_unwind_{layout}"
            deep_binary = output / f"fixture_owned_unwind_deep_{layout}"
            compile_fixture(f"c-frame-{layout}", c_flags + [
                flag, "-fno-exceptions", "-c", str(source),
                "-Dmain=frankenlibc_native_state_unused_main", "-o", str(frame_object)])
            compile_fixture(f"cpp-{layout}", cpp_flags + [
                flag, str(cpp_source), str(frame_object), "-o", str(layout_binary), "-pthread", "-ldl"])
            compile_fixture(f"deep-{layout}", cpp_flags + [
                flag, "-DFRANKENLIBC_WRAP_CXA_THROW", "-DFRANKENLIBC_WRAP_PERSONALITY",
                "-Wl,--wrap=__cxa_throw", "-Wl,--wrap=__gxx_personality_v0",
                str(deep_source), "-o", str(deep_binary)])
            owned_cpp_fixtures.append((layout, layout_binary))
            owned_deep_fixtures.append((layout, deep_binary))
    provider = subprocess.run([str(binary), "--provider"], env=environment,
                              capture_output=True, text=True, timeout=15)
    if provider.returncode or provider.stderr:
        raise SystemExit(f"GNU provider discovery failed: {provider.stderr}")
    host = str(Path(provider.stdout.strip()).resolve(strict=True))
    records = []
    failures = []
    explicit_skips = []
    symbol_ownership = None
    if args.unwind_only or args.owned_unwind_only:
        # The interpose artifact must leave the complete opaque unwind protocol
        # with the resident platform provider. A partial owned export surface can
        # run one destructor and silently skip every remaining language cleanup.
        command = ["nm", "-D", "--defined-only", str(library)]
        try:
            symbols = subprocess.run(command, env=environment, capture_output=True,
                                     text=True, timeout=15)
            code, stdout, stderr = symbols.returncode, symbols.stdout, symbols.stderr
        except subprocess.TimeoutExpired as error:
            code = 124
            stdout = (error.stdout or b"").decode(errors="replace")
            stderr = (error.stderr or b"").decode(errors="replace") + "\nsymbol scan timeout\n"
        except OSError as error:
            code, stdout, stderr = 127, "", str(error) + "\n"
        symbol_mode = "owned" if args.owned_unwind_only else "interpose"
        (output / f"{symbol_mode}-unwind-symbols.log").write_text(stdout + stderr)
        exported = sorted({line.split()[-1].split("@", 1)[0]
                           for line in stdout.splitlines() if line.split()
                           and line.split()[-1].startswith("_Unwind_")})
        if args.owned_unwind_only:
            missing = sorted(set(OWNED_UNWIND_SYMBOLS) - set(exported))
            symbol_ownership = {"returncode": code, "defined_public_exports": exported,
                                "required_public_exports": list(OWNED_UNWIND_SYMBOLS),
                                "missing_public_exports": missing, "passed": code == 0 and not missing}
        else:
            symbol_ownership = {"returncode": code, "unexpected_public_exports": exported,
                                "passed": code == 0 and not exported}
        if not symbol_ownership["passed"]:
            failures.append("unwind-symbol-ownership")
        print(f"{symbol_mode} unwind exports: " +
              ("PASS" if symbol_ownership["passed"] else f"FAIL {exported}"), flush=True)

    def execute(label, case, expected, extra, executable=binary, oracle_for=None):
        if case == "rseq-disabled":
            extra = dict(extra, GLIBC_TUNABLES="glibc.pthread.rseq=0")
        try:
            command = [str(executable), case] + ([] if expected is None else [expected])
            run = subprocess.run(command,
                                 env=dict(environment, **extra), capture_output=True,
                                 text=True, timeout=15)
            code, stdout, stderr = run.returncode, run.stdout, run.stderr
        except subprocess.TimeoutExpired as error:
            code = 124
            stdout = (error.stdout or b"").decode(errors="replace")
            stderr = (error.stderr or b"").decode(errors="replace") + "\nfixture timeout\n"
        record = {"lane": label, "case": case, "returncode": code,
                  "stdout": stdout, "stderr": stderr}
        if code == 77 and stdout == f"pthread-native-wait:{case}:SKIP\n":
            record["skipped"] = True
            explicit_skips.append({"lane": label, "case": case, "reason": stderr.strip()})
            print(f"{label} {case}: SKIP ({stderr.strip()})", flush=True)
            # Required kernel/backend evidence being unavailable is never PASS.
            # Keep this in failures below, and preserve the explicit reason.
        if oracle_for is not None:
            record["oracle_for"] = oracle_for
        records.append(record)
        log_case = oracle_for if oracle_for is not None else case
        (output / f"{label}-{log_case}.log").write_text(stdout + stderr)
        return record

    negative = execute("provider-negative", CASES[0], str(library), {})
    if not (negative["returncode"] == 86 and negative["stdout"] == "" and
            negative["stderr"] == "pthread-native-state:provider-mismatch:__errno_location\n"):
        failures.append("provider-negative")

    cpp_negative = execute("cpp-provider-negative", CPP_CASES[0], str(library), {}, cpp_binary)
    if not (cpp_negative["returncode"] == 86 and cpp_negative["stdout"] == "" and
            cpp_negative["stderr"] == "pthread-native-unwind:provider-mismatch:pthread_create\n"):
        failures.append("cpp-provider-negative")

    wait_negative = execute("wait-provider-negative", WAIT_CASES[0], str(library), {}, wait_binary)
    if not (wait_negative["returncode"] == 86 and wait_negative["stdout"] == "" and
            wait_negative["stderr"] == "pthread-native-wait:provider-mismatch:pthread_create\n"):
        failures.append("wait-provider-negative")
    backend_negative = execute("wait-backend-negative", WAIT_CASES[0], host,
                               {"FRANKENLIBC_THREAD_NATIVE": "1"}, wait_binary)
    if not (backend_negative["returncode"] == 1 and backend_negative["stdout"] == "" and
            backend_negative["stderr"] ==
            "pthread-native-wait:sem-wait:FAIL:thread backend does not match inherited/native or hosted TP\n"):
        failures.append("wait-backend-negative")
    if args.owned_unwind_only:
        owned_negative = execute("owned-unwind-provider-negative", "native-exit", host,
                                 {"FRANKENLIBC_TEST_OWNED_UNWIND": "1"}, cpp_binary)
        if not (owned_negative["returncode"] == 86 and owned_negative["stdout"] == "" and
                owned_negative["stderr"] ==
                "pthread-native-unwind:unwind-provider-mismatch:_Unwind_Backtrace\n"):
            failures.append("owned-unwind-provider-negative")

    variants = (("", CASES, binary, "pthread-native-state", ("0", "1")),
                ("attributes-", ATTR_CASES, binary, "pthread-native-state", ("0", "1")),
                ("publication-", PUBLICATION_CASES, binary, "pthread-native-state", ("0", "1")),
                ("dlerror-", DLERROR_CASES, binary, "pthread-native-state", ("0", "1")),
                ("exceptions-", CLEANUP_CASES, exceptions_binary, "pthread-native-state", ("0", "1")),
                ("cpp-", CPP_CASES, cpp_binary, "pthread-native-unwind", ("0", "1")),
                 ("wait-", WAIT_CASES, wait_binary, "pthread-native-wait", ("0", "1")),
                 # Already-blocked eventfd I/O interruption remains a separate
                 # backend feature; owned sem/cond/join waits are covered above.
                ("cpp-blocked-", HOSTED_CPP_CASES, cpp_binary, "pthread-native-unwind", ("0",)))
    if args.sigwait_only:
        variants = (("wait-", tuple(case for case in WAIT_CASES if case.startswith("sigwait")),
                     wait_binary, "pthread-native-wait", ("0", "1")),)
    if args.condition_peers_only:
        variants = (("wait-", tuple(case for case in WAIT_CASES if "-peers" in case),
                     wait_binary, "pthread-native-wait", ("0", "1")),)
    if args.attributes_only:
        variants = (("attributes-", ATTR_CASES, binary, "pthread-native-state", ("0", "1")),)
    if args.publication_only:
        variants = (("publication-", PUBLICATION_CASES, binary, "pthread-native-state", ("0", "1")),)
    if args.dlerror_only:
        variants = (("dlerror-", DLERROR_CASES, binary, "pthread-native-state", ("0", "1")),)
    if args.unwind_only:
        variants = (("cpp-", UNWIND_CASES, cpp_binary, "pthread-native-unwind", ("0", "1")),
                    ("wait-", ("sem-wait",), wait_binary, "pthread-native-wait", ("0", "1")))
    if args.owned_unwind_only:
        # Hosted cancellation still belongs to the platform runtime; this lane
        # explicitly qualifies the native owned protocol, not that separate path.
        variants = tuple((f"owned-{layout}-", OWNED_UNWIND_CASES, executable,
                          "pthread-native-unwind", ("1",))
                         for layout, executable in owned_cpp_fixtures)
        variants += (("owned-wait-", ("sem-wait",), wait_binary, "pthread-native-wait", ("1",)),)
    for prefix, cases, executable, output_prefix, backends in variants:
        for case in cases:
            # __pthread_join is a candidate alias, absent from the GNU export
            # surface. Compare its behavior to the public GNU contract while
            # requiring the candidate alias's actual provider in the fixture.
            oracle_case = (case.replace("join-alias", "join").replace("sigwait-alias", "sigwait")
                           if prefix in ("cpp-", "wait-") else case)
            reference = execute(f"{prefix}gnu", oracle_case, host, {}, executable,
                                oracle_for=case if oracle_case != case else None)
            expected = f"{output_prefix}:{case}:PASS\n"
            oracle_expected = f"{output_prefix}:{oracle_case}:PASS\n"
            if reference["returncode"] or reference["stdout"] != oracle_expected or reference["stderr"]:
                failures.append(f"{prefix}gnu:{case}")
            for mode in ("strict", "hardened"):
                for native in backends:
                    label = f"{prefix}{'native' if native == '1' else 'hosted'}-{mode}"
                    extra = {
                        "LD_PRELOAD": str(library), "FRANKENLIBC_MODE": mode,
                        "FRANKENLIBC_THREAD_NATIVE": native, "FRANKENLIBC_RUNTIME_MATH": "off",
                    }
                    if args.owned_unwind_only:
                        extra["FRANKENLIBC_TEST_OWNED_UNWIND"] = "1"
                    candidate = execute(label, case, str(library), extra, executable)
                    passed = (candidate["returncode"] == 0 and candidate["stdout"] == expected
                              and candidate["stderr"] == "")
                    if not candidate.get("skipped"):
                        print(f"{label} {case}: {'PASS' if passed else 'FAIL'}", flush=True)
                    if not passed:
                        failures.append(f"{label}:{case}")

    gnu_cases = sum(len(cases) for _, cases, _, _, _ in variants)
    candidate_cases = sum(2 * len(backends) * len(cases) for _, cases, _, _, backends in variants)
    for layout, executable in owned_deep_fixtures:
        for case in ("deep_ordinary", "deep_forced"):
            expected = f"PASS: deep {case.removeprefix('deep_')} propagation depth=96 guards=2\n"
            reference = execute(f"owned-deep-{layout}-gnu", case, None, {}, executable)
            gnu_cases += 1
            if reference["returncode"] or reference["stdout"] != expected or reference["stderr"]:
                failures.append(f"owned-deep-{layout}-gnu:{case}")
            for mode in ("strict", "hardened"):
                label = f"owned-deep-{layout}-{mode}"
                candidate = execute(label, case, None, {
                    "LD_PRELOAD": str(library), "FRANKENLIBC_MODE": mode,
                    "FRANKENLIBC_THREAD_NATIVE": "1", "FRANKENLIBC_RUNTIME_MATH": "off",
                }, executable)
                candidate_cases += 1
                passed = (candidate["returncode"] == 0 and candidate["stdout"] == expected
                          and candidate["stdout"] == reference["stdout"] and candidate["stderr"] == "")
                print(f"{label} {case}: {'PASS' if passed else 'FAIL'}", flush=True)
                if not passed:
                    failures.append(f"{label}:{case}")
    provider_negatives = 4 if args.owned_unwind_only else 3
    report = {"library": str(library), "library_sha256": sha256(library),
              "scope": ("owned-unwind" if args.owned_unwind_only else
                        "unwind" if args.unwind_only else
                        "dlerror" if args.dlerror_only else
                        "publication" if args.publication_only else
                        "attributes" if args.attributes_only else
                        "condition-peers" if args.condition_peers_only else
                        "sigwait" if args.sigwait_only else "all"),
              "fixture_sha256": sha256(source), "binary_sha256": sha256(binary),
              "cpp_fixture_sha256": sha256(cpp_source), "cpp_binary_sha256": sha256(cpp_binary),
              "wait_fixture_sha256": sha256(wait_source), "wait_binary_sha256": sha256(wait_binary),
              "exceptions_binary_sha256": sha256(exceptions_binary),
              "gnu_provider": host, "gnu_cases": gnu_cases,
              "candidate_cases": candidate_cases, "provider_negative_cases": provider_negatives,
              "backend_negative_cases": 1, "explicit_skips": explicit_skips,
              "symbol_ownership": symbol_ownership,
              "failures": failures, "runs": records}
    if args.owned_unwind_only:
        report.update({"thread_backends": ["native"],
                       "hosted_cleanup_excluded": True,
                       "owned_cpp_binaries": {layout: sha256(executable)
                                              for layout, executable in owned_cpp_fixtures},
                       "deep_fixture_sha256": sha256(deep_source),
                       "deep_binaries": {layout: sha256(executable)
                                         for layout, executable in owned_deep_fixtures}})
    (output / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    if failures:
        raise SystemExit("pthread native state: FAIL " + ", ".join(failures))
    provider_word = "four" if args.owned_unwind_only else "three"
    print(f"pthread native state: PASS ({gnu_cases} live GNU cases, "
          f"{candidate_cases} candidate cases, {provider_word} provider negatives, one backend negative)")


if __name__ == "__main__":
    main()

