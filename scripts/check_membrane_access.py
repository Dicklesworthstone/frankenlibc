#!/usr/bin/env python3
"""Execute real exported memory/string operations in fresh preload processes.

Usage: python3 scripts/check_membrane_access.py LIBRARY [--output DIRECTORY]
Add --benchmark for the deployed overhead group (also used by the bench crate
and ld_preload_smoke.sh). It returns 1 on unmet performance targets, 2 on setup
or behavior/provider failure, and never calls a partial measurement a pass.
Use --compare-codegen with two measured run directories for a paired comparison.
Add --standalone to benchmark native replacement libraries with their own loader.
Set FLC_FIXTURE_REUSE_DIR to reuse a verified RCH fixture directory without compiling.
No missing compiler, missing library, timeout, wrong provider, or failed case is
counted as a pass. The gate never uses a reference libc for invalid accesses.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from fractions import Fraction
import hashlib
import json
import os
from pathlib import Path
import random
import re
import secrets
import shutil
import statistics
import subprocess
import sys
import tempfile
import threading
import time

from audit_abi_exports import linkage_changes, read_library
from link_standalone import inspect_interpreter, installed_runtime
from startup_workload import NODE_EVAL, NODE_OUTPUT, allocation_bindings, host_libc
from ws8_build import (
    INTERPOSE_LIB, build_c_caller, build_outputs, coreutils_program, fixture_runtime_accounting,
    matches_digest, prepare_fixture, runtime_fixtures, source_identity, worker_record,
    stage_app_libraries, stage_runtime, verify_codegen_pair, verify_standalone_codegen_pair,
    workload_command, workload_maps, workload_process,
)

OPERATIONS = (
    "memcpy-dst", "memcpy-src", "memmove-dst", "memmove-src", "memset",
    "strlen", "strnlen", "memcmp-lhs", "memcmp-rhs",
)

PYTHON_WORKLOAD = (
    "import hashlib, json, re\n"
    "rx = re.compile(r'[a-z]+_[0-9]+')\n"
    "items = [{'id': i, 'tag': f'item_{i % 997}', 'vals': [i, i * 3, i ^ 0x5a5a]} for i in range(6000)]\n"
    "blob = json.dumps(items, separators=(',', ':'))\n"
    "parsed = json.loads(blob)\n"
    "hits = sum(1 for row in parsed if rx.fullmatch(row['tag']))\n"
    "print(f'{hits}:{hashlib.sha256(blob.encode()).hexdigest()[:16]}')\n"
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_versioned_call(probe, operation, mode, env):
    """Run the release caller outside the timing loop and require its completion marker."""
    result = subprocess.run([sys.executable, "-I", "-S", "-B", str(probe), operation],
                            env=env, capture_output=True, timeout=20)
    if result.returncode or result.stdout != f"{operation} {mode} passed\n".encode():
        raise ValueError(f"{operation} {mode} failed for {env['LD_PRELOAD']}: "
                         f"exit={result.returncode} stdout={result.stdout[-256:]!r} stderr={result.stderr[-1024:]!r}")


def paired_latency(samples, cases, count):
    """Compare within each measured round. Independent arm medians can hide a regression."""
    rows = []
    for operation, length in cases:
        def times(arm):
            values = samples.get((operation, length, arm), ())
            if len(values) != count or any(type(v) is not int or v <= 0 for v in values):
                raise ValueError(f"incomplete paired timings for {operation}/{length}/{arm}")
            return values

        def ratio(left, right):
            return statistics.median(Fraction(x, y) for x, y in zip(left, right, strict=True))

        host = times("glibc")
        for mode in ("strict", "hardened"):
            candidate, baseline = times(mode), times("incumbent-" + mode)
            relative = ratio(candidate, baseline)
            rows.append(dict(operation=operation, length=length, mode=mode, pairs=count,
                             candidate_over_baseline=float(relative),
                             candidate_over_glibc=float(ratio(candidate, host)),
                             baseline_over_glibc=float(ratio(baseline, host)),
                             passed=relative <= Fraction(102, 100)))
    return rows


SHORT_LENGTHS = (0, 1, 7, 15, 31, 63)
SHORT_MEMORY = ("strlen", "memcmp", "strcmp", "memcpy", "strnlen", "memmove", "memset")
SHORT_OPERATIONS = tuple(f"{name}-{kind}" for name in SHORT_MEMORY for kind in ("stack", "heap"))
STEADY_BYTE_VECTORS = (
    "argz_count", "argz_next", "bcmp", "bcopy", "bzero", "explicit_bzero", "index", "memccpy",
    "memchr", "memmem", "mempcpy", "memrchr", "rindex", "stpcpy", "stpncpy", "strcasecmp",
    "strcasestr", "strcat", "strchr", "strchrnul", "strcoll", "strcpy", "strcspn", "strncasecmp",
    "strncat", "strncmp", "strncpy", "strpbrk", "strrchr", "strspn", "strstr", "strxfrm", "swab",
)
STEADY_WIDE_VECTORS = (
    "wcscat", "wcschr", "wcscmp", "wcscpy", "wcslen", "wcsncmp", "wcsncpy", "wcsnlen",
    "wcsrchr", "wcsstr", "wcswidth", "wmemchr", "wmemcmp", "wmemcpy", "wmemmove", "wmemset",
)
STEADY_VECTORS = STEADY_BYTE_VECTORS + STEADY_WIDE_VECTORS
STEADY_MEMORY = SHORT_MEMORY + STEADY_VECTORS
STEADY_SCALARS = (
    "isalnum", "isalpha", "isdigit", "islower", "isprint", "ispunct", "isspace", "isupper", "isxdigit",
    "tolower", "toupper", "btowc", "wctob", "__ctype_b_loc", "__ctype_tolower_loc", "__ctype_toupper_loc",
    "__errno_location", "__h_errno_location",
)
VECTOR_OPERATIONS = tuple(f"{name}-{kind}" for name in STEADY_VECTORS for kind in ("stack", "heap")) + STEADY_SCALARS
PAIRED_OPERATIONS = SHORT_OPERATIONS + VECTOR_OPERATIONS


def short_checksum(operation, length, iterations):
    """Expected sum for the seven direct loops in fixture_membrane_access.c."""
    if operation not in SHORT_OPERATIONS:
        raise ValueError(f"unknown short operation {operation}")
    if operation.startswith(("strlen-", "strnlen-")):
        return length * iterations
    if operation.startswith("memcmp-"):
        # Alternating operands, with the smaller one first. Empty inputs tie.
        return iterations // 2 if length else 0
    # strcmp counts correct signs, and the writers count returned destinations.
    return iterations


def steady_lengths(plan, operation):
    # Scalar calls have no buffer. Run them once per arm and round.
    return (0,) if operation in STEADY_SCALARS else plan["lengths"]


def steady_trials(plan):
    """Keep a host observation adjacent to both candidate arms in every round."""
    arms = ("host", "strict", "hardened")
    for index in range(-plan["warmups"], plan["samples"]):
        offset = index % len(arms)
        for operation in plan["operations"]:
            for length in steady_lengths(plan, operation):
                for arm in arms[offset:] + arms[:offset]:
                    yield index, operation, length, arm


def steady_command(plan, library, operation, length, arm):
    return [plan["probe"], "host" if arm == "host" else str(library),
            "benchmark", operation, str(length), str(plan["iterations"])]


def steady_cpus():
    """Use a second core only with a sufficiently large affinity mask and known topology."""
    allowed = sorted(os.sched_getaffinity(0))
    first = allowed[0]
    if len(allowed) >= 4:
        try:
            topology = Path(f"/sys/devices/system/cpu/cpu{first}/topology/thread_siblings")
            siblings = int(topology.read_text().strip().replace(",", ""), 16)
            for other in allowed[1:]:
                if siblings & (1 << first) and not siblings & (1 << other):
                    return [first, other]
        except (OSError, ValueError):
            pass
    return [first]


def steady_cpu(plan, operation, length):
    # Keep every warmup, sample and host/candidate triple for a case on the
    # same CPU. The original memory and scalar operations stay on CPU zero
    # of the allowed set. Split new cases by length, never by arm or round.
    cpus = plan["cpus"]
    if len(cpus) == 2 and operation.partition("-")[0] in STEADY_VECTORS:
        return cpus[plan["lengths"].index(length) % 2]
    return cpus[0]


def collect_steady(directory, plan, library, run_id):
    """Run only valid, warmed C calls. The caller clocks the loop, excluding startup and logging."""
    cpus = plan["cpus"]
    if cpus != steady_cpus():
        raise ValueError("steady-state CPU unavailable")
    trials = list(steady_trials(plan))
    rows = [None] * len(trials)
    stop = threading.Event()

    def collect(cpu):
        # Linux affinity is per thread. Each child inherits the launching
        # thread's mask and its reported CPU is checked again on replay.
        try:
            os.sched_setaffinity(0, {cpu})
            for number, (index, operation, length, arm) in enumerate(trials):
                if stop.is_set():
                    return
                if steady_cpu(plan, operation, length) != cpu:
                    continue
                trial = f"{run_id}-{number}"
                command = steady_command(plan, library, operation, length, arm)
                env = dict(LC_ALL="C", FLC_STEADY_TRIAL=trial)
                log = directory / f"{number}.jsonl"
                if arm != "host":
                    env.update(LD_PRELOAD=str(library), FRANKENLIBC_MODE=arm,
                               FRANKENLIBC_RUNTIME_MATH="on", FRANKENLIBC_LOG=str(log))
                with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                    try:
                        stdout, stderr = child.communicate(timeout=10)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.communicate()
                        raise
                row = dict(trial=trial, round=index, arm=arm, command=command, pid=child.pid,
                           exit_code=child.returncode, stdout=stdout.decode(), stderr=stderr.decode(),
                           log_sha256=sha256(log) if log.is_file() else None)
                rows[number] = json.dumps(row) + "\n"
                if child.returncode or stderr:
                    raise ValueError(f"{trial} {arm}/{operation}/{length} exited {child.returncode}: {stderr[:256]!r}")
        except Exception:
            stop.set()
            raise

    # Only the parent writes the evidence file. Preserve partial evidence
    # on failure and order completed rows by trial ID, not completion time.
    with (directory / "samples.jsonl").open("x") as stream:
        try:
            with ThreadPoolExecutor(max_workers=len(cpus)) as pool:
                list(pool.map(collect, cpus))
        finally:
            stream.writelines(row for row in rows if row is not None)


def paired_overhead(samples, plan):
    """Pair before taking the median. Batch averages cannot establish a single-call p99."""
    results = {}
    iterations = plan["iterations"]
    if type(iterations) is not int or iterations <= 0 or type(plan["samples"]) is not int or plan["samples"] < 3:
        raise ValueError("steady-state comparisons need positive iterations and at least three measured rounds")
    for op in plan["operations"]:
        for length in steady_lengths(plan, op):
            def times(arm):
                values = samples.get((op, length, arm), ())
                if len(values) != plan["samples"] or any(type(v) is not int or v <= 0 for v in values):
                    raise ValueError(f"incomplete steady-state samples for {arm}/{op}/{length}")
                return values

            host = times("host")
            for mode in ("strict", "hardened"):
                candidate = times(mode)
                paired = sorted(x - y for x, y in zip(candidate, host, strict=True))
                median = statistics.median(paired[1:-1])
                budget = plan["budgets"][mode]
                cv = max(100 * statistics.stdev(v) / statistics.mean(v) for v in (host, candidate))
                reasons = []
                if median > iterations * budget:
                    reasons.append("paired overhead")
                if mode == "hardened" and max(candidate) > iterations * 200:
                    reasons.append("maximum batch mean")
                if cv > plan["max_cv_pct"]:
                    reasons.append("excess variance")
                results[f"{mode}/{op}/{length}"] = dict(
                    pairs=len(paired), host_ns=statistics.median(host) / iterations,
                    candidate_ns=statistics.median(candidate) / iterations,
                    paired_overhead_ns=median / iterations, budget_ns=budget,
                    max_batch_mean_ns=max(candidate) / iterations, cv_pct=cv, failures=reasons)
    return results


def measured_pair(args):
    if args.standalone:
        return verify_standalone_codegen_pair(args.library, args.incumbent, args.compare_codegen,
                                              source_identity(), os.uname().machine)
    return verify_codegen_pair(args.library, args.incumbent, args.compare_codegen)


def standalone_loader(library):
    loader = library.with_name("ld-frankenlibc.so")
    if (library.name != "libfrankenlibc_replace.so" or loader.is_symlink()
            or not loader.is_file() or not os.access(loader, os.X_OK)):
        raise ValueError(f"expected a replacement library and executable standalone loader in {library.parent}")
    machine = {"x86_64": "Advanced Micro Devices X86-64", "aarch64": "AArch64"}[os.uname().machine]
    _, sonames = inspect_interpreter(["readelf"], loader, machine=machine)
    if sonames != ["ld-frankenlibc.so"]:
        raise ValueError("wrong standalone loader SONAME")
    return loader


def standalone_programs(arms, executable, sort, output, artifacts, builds):
    """Preflight both programs outside the timed interval. Observe the actual GNU sort mappings."""
    apps = output / "apps"
    stage_app_libraries(apps, [sort])
    inputs = {path: sha256(path) for path in apps.iterdir()}
    runtimes, commands, mappings = {}, {}, []
    for arm, path, mode in arms:
        if path is None:
            continue
        if path not in runtimes:
            label = "baseline" if arm.startswith("incumbent-") else "candidate"
            runtime = output / label
            loader = standalone_loader(path)
            expected = builds[label]["build"]["ld_so_sha256"] if builds else sha256(loader)
            stage_runtime(runtime, path, loader)
            staged, interpreter = installed_runtime(runtime)
            inputs.update({loader: expected, interpreter: expected, staged: artifacts[path]})
            if not matches_digest(sha256(staged), artifacts[path]) or not matches_digest(sha256(interpreter), expected):
                raise ValueError(f"{label} runtime changed during staging")
            runtimes[path] = runtime
        runtime = runtimes[path]
        micro, _ = workload_command(executable, output, mode, runtime, apps)
        macro, child_env = workload_command(sort, output, mode, runtime, apps)
        child_env["FRANKENLIBC_RUNTIME_MATH"] = "on"
        commands[arm] = (micro, macro, runtime / "libfrankenlibc_replace.so")
        with workload_process(macro, output, child_env) as process:
            maps = workload_maps(process, output / f"{arm}.maps", runtime, (Path(sort),))
            result, errors = process.communicate(b"b\na\n", timeout=10)
            if process.returncode or errors or result != b"a\nb\n":
                raise ValueError(f"standalone sort control failed: {arm}")
        mappings.append(dict(arm=arm, kind="sort", maps=maps, maps_sha256=sha256(Path(maps))))
    return commands, mappings, inputs


def benchmark_child(command, env):
    """Keep the launcher's PID independent of the child's output and runtime log."""
    with subprocess.Popen(command, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            stdout, stderr = child.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            child.kill()
            child.communicate()
            raise
    return child.pid, subprocess.CompletedProcess(command, child.returncode, stdout, stderr)


def benchmark_runtime(log, mode, pid):
    account = fixture_runtime_accounting(log, mode, pid)
    return dict(account, mode=mode, log=log.name, log_sha256=sha256(log))


def short_sample(raw, launch, *, provider, mode, log):
    """Validate the timed loop and the caller's post-clock observations before aggregation."""
    row = worker_record(raw, "benchmark_sample")
    trial, operation = launch["trial"], launch["operation"]
    length, iterations = launch["length"], launch["iterations"]
    if operation in VECTOR_OPERATIONS:
        # The scalar domain includes EOF, negative ctype indices or both
        # errno slots. Buffer probes report two returns and both full buffers.
        size = 130
        if operation in STEADY_SCALARS:
            if length != 0:
                raise ValueError(f"unexpected scalar length for {trial}")
            if operation.startswith("__ctype_"):
                size = 384
            elif operation in ("__errno_location", "__h_errno_location"):
                size = 2
            else:
                size = 257
        values = row.get("values")
        if not isinstance(values, list) or len(values) != size or any(type(v) is not int for v in values):
            raise ValueError(f"invalid observations for {trial}/{operation}")
        # Buffer and TLS loops count matching returns. Byte functions sum
        # the unsigned results for 0..255 repeatedly, excluding the EOF slot.
        checksum = iterations
        if size == 257:
            cycle = [v & 0xFFFFFFFF for v in values[1:]]
            rounds, tail = divmod(iterations, 256)
            checksum = rounds * sum(cycle) + sum(cycle[:tail])
    else:
        checksum = short_checksum(operation, length, iterations)
    expected = dict(launch, math=int(mode is not None), checksum=checksum)
    if (any(type(row.get(k)) is not type(v) or row[k] != v for k, v in expected.items())
            or type(row.get("elapsed_ns")) is not int or row["elapsed_ns"] <= 0):
        raise ValueError(f"invalid measured result for {trial}: {row}")
    if not Path(row["provider"]).samefile(provider):
        raise ValueError(f"measured provider differs from requested artifact: {row}")
    if mode is None:
        if log.exists():
            raise ValueError(f"unexpected host runtime log: {trial}")
    else:
        account = benchmark_runtime(log, mode, launch["pid"])
        if any(account[key] for key in ("healing_attempts", "repair_decisions", "policy_denials", "abi_denials")):
            raise ValueError(f"repair or denial during valid benchmark: {trial}")
        row["runtime"] = account
    return row


def compare_values(operation, length, observed):
    """Compare every arm to the live host even when the host runs last."""
    if observed.keys() != {"glibc", "strict", "hardened", "incumbent-strict", "incumbent-hardened"}:
        raise ValueError(f"incomplete comparison {operation}/{length}")
    host = observed["glibc"]
    for arm, values in observed.items():
        if values != host:
            index = next(i for i, (a, b) in enumerate(zip(values, host, strict=True)) if a != b)
            if operation in STEADY_SCALARS:
                section, offset = "value", index + {257: -1, 384: -128}.get(len(host), 0)
            elif index < 2:
                section, offset = "return", index
            elif index < 66:
                section, offset = "source", index - 2
            else:
                section, offset = "destination", index - 66
            raise ValueError(f"result mismatch {arm}/{operation}/{length} {section}[{offset}]: "
                             f"expected {host[index]}, got {values[index]}")


def deployed_benchmark(args, library, source, executable, output, env, *, incumbent, builds, caller) -> int:
    """Measure the deployed ABI, not representative Rust or an rlib.

    A failed budget is a real gate failure. Raw warmups, order, checksums and
    timings remain available even when no performance claim can be made.
    """
    if sys.platform != "linux":
        raise ValueError("deployed benchmark requires Linux/GNU libc")
    allowed = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {allowed[0]})
    sort = str(coreutils_program("sort", require_gnu=True)) if args.standalone else shutil.which("sort")
    if not sort:
        raise ValueError("sort executable is required")
    env = dict(LC_ALL="C", HOME=str(output), TMPDIR=str(output)) if args.standalone else dict(env, LC_ALL="C")
    arms = [("glibc", None, "strict"), ("strict", library, "strict"),
            ("hardened", library, "hardened")]
    if incumbent:
        arms.extend((("incumbent-strict", incumbent, "strict"),
                     ("incumbent-hardened", incumbent, "hardened")))
    host_library = host_libc().resolve(strict=True)
    artifacts = {path: sha256(path) for path in (host_library, library, incumbent) if path}
    if builds and (artifacts[library] != builds["candidate"]["elf_sha256"]
                   or artifacts[incumbent] != builds["baseline"]["elf_sha256"]):
        raise ValueError("codegen library changed during caller compilation")
    # An unpreloaded process must reject the requested artifact, not merely
    # return an arbitrary nonzero status or time out.
    control = subprocess.run(
        [str(executable), str(library), "benchmark", "memcmp-heap", "7", "100"],
        env=env, capture_output=True, text=True, timeout=20,
    )
    provider_rejected = control.returncode == 2 and "provider rejection" in control.stderr
    if not provider_rejected:
        raise ValueError(f"wrong-provider control failed: {control}")
    invalid_controls = []
    for operation, length, iterations in (("invalid", "7", "100"),
                                           ("strlen-stack", "64", "100"),
                                           ("memcmp-heap", "7", "0")):
        result = subprocess.run([str(executable), "host", "benchmark", operation, length, iterations],
                                env=env, capture_output=True, text=True, timeout=20)
        invalid_controls.append(dict(operation=operation, length=length, iterations=iterations,
                                     returncode=result.returncode, stderr=result.stderr))
        if result.returncode != 2:
            raise ValueError(f"invalid benchmark arguments accepted: {result}")
    rng = random.Random(20261022)
    corpus = output / "sort100k.txt"
    corpus.write_text("".join(f"{rng.uniform(-1e6, 1e6):.17g}\n" for _ in range(100_000)))
    # Keep the regular smoke test short. Include all steady-state cases in
    # comparisons before accepting a change to the release compiler profile.
    operations = PAIRED_OPERATIONS if incumbent else SHORT_OPERATIONS
    plan = dict(operations=operations, lengths=SHORT_LENGTHS)
    workloads = [("sort100k-lexical", 100_000, [sort, str(corpus)]),
                 ("sort100k-numeric", 100_000, [sort, "-g", str(corpus)])]
    scope = "short-call batch means and 100k sort"
    if incumbent:
        scope += ", scalar results and byte and wide buffers"
    if incumbent and not args.standalone:
        workloads.append(("python3-json-regex", 6000, [sys.executable, "-I", "-c", PYTHON_WORKLOAD]))
        scope += ", plus Python"
        if node := shutil.which("node"):
            workloads.append(("node-eval", 3, [node, "-e", NODE_EVAL]))
            scope += " and Node.js"
    programs = {command[0]: sha256(Path(command[0])) for _, _, command in workloads}
    helper = Path(__file__).with_name("startup_workload.py")
    programs[str(helper)] = sha256(helper)
    samples = {}
    raw_count = 0
    providers = {}
    versions = {}
    bindings = []
    standalone = {}
    if args.standalone:
        standalone, bindings, inputs = standalone_programs(arms, executable, sort, output, artifacts, builds)
        programs.update({str(path): checksum for path, checksum in inputs.items()})
    load_before = Path("/proc/loadavg").read_text().strip()

    def host_sample():
        clock = Path(f"/sys/devices/system/cpu/cpu{allowed[0]}/cpufreq/scaling_cur_freq")
        return dict(loadavg=list(os.getloadavg()),
                    cpu_khz=clock.read_text().strip() if clock.is_file() else None)

    def arm_env(path, mode):
        child_env = dict(env, FRANKENLIBC_MODE=mode, FRANKENLIBC_RUNTIME_MATH="on")
        if path is not None and not args.standalone:
            child_env["LD_PRELOAD"] = str(path)
        return child_env

    versioned_calls = []
    if builds and not args.standalone:
        # A matching dynamic symbol table cannot tell whether dlvsym returns
        # an imported ThinLTO copy. Check both measured builds in both modes.
        probe = source.with_name("test_preload_release.py")
        programs[str(probe)] = sha256(probe)
        for arm, path, mode in arms:
            if path is not None:
                for operation in ("speeds", "fromfp"):
                    check_versioned_call(probe, operation, mode, arm_env(path, mode))
                    versioned_calls.append(dict(arm=arm, mode=mode, operation=operation))

    run_id = secrets.token_hex(16)
    with (output / "benchmark.raw.jsonl").open("x") as raw:
        for round_index in range(-2, args.samples):
            warmup = round_index < 0
            offset = round_index % len(arms)
            order = arms[offset:] + arms[:offset]
            if incumbent and round_index % 2:
                order.reverse()
            for operation in operations:
                for length in steady_lengths(plan, operation):
                    observed = {}
                    for arm, path, mode in order:
                        host = host_sample()
                        micro, _, expected = standalone.get(arm, ([executable], None, path))
                        trial = f"{run_id}-{raw_count}"
                        log = output / f"{trial}.jsonl"
                        child_env = dict(arm_env(path, mode), FLC_STEADY_TRIAL=trial)
                        if path is not None:
                            child_env["FRANKENLIBC_LOG"] = str(log)
                        pid, result = benchmark_child(
                            [*micro, str(expected) if expected else "host", "benchmark",
                             operation, str(length), str(args.iterations)],
                            child_env,
                        )
                        if result.returncode or result.stderr:
                            raise ValueError(f"benchmark child failed ({arm}/{operation}/{length}): {result}")
                        launch = dict(operation=operation, length=length, iterations=args.iterations,
                                      trial=trial, pid=pid, cpu=allowed[0])
                        row = short_sample(result.stdout, launch,
                                           provider=expected or host_library, mode=mode if path else None, log=log)
                        if operation in VECTOR_OPERATIONS:
                            observed[arm] = row["values"]
                        provider = Path(row["provider"]).resolve(strict=True)
                        if arm in providers and providers[arm] != str(provider):
                            raise ValueError("provider changed within invocation")
                        providers[arm] = str(provider)
                        versions[arm] = row["glibc_version"]
                        row.update(arm=arm, round=round_index, warmup=warmup,
                                   ns_per_call=row["elapsed_ns"] / args.iterations, host=host)
                        raw.write(json.dumps(row) + "\n")
                        raw.flush()
                        raw_count += 1
                        if not warmup:
                            samples.setdefault((operation, length, arm), []).append(row["elapsed_ns"])
                    if operation in VECTOR_OPERATIONS:
                        compare_values(operation, length, observed)
            for operation, length, command in workloads:
                reference = subprocess.run(command, env=env, capture_output=True, timeout=30)
                if reference.returncode or reference.stderr:
                    raise ValueError(f"host {operation} failed: {reference}")
                if operation == "node-eval" and reference.stdout != NODE_OUTPUT:
                    raise ValueError(f"unexpected Node.js reference output: {reference.stdout!r}")
                reference_hash = hashlib.sha256(reference.stdout).hexdigest()
                if round_index == -2:
                    (output / f"{operation}.expected").write_bytes(reference.stdout)
                for arm, path, mode in order:
                    child_env = arm_env(path, mode)
                    check_bindings = round_index == -2 and arm not in standalone
                    if check_bindings:
                        child_env["LD_DEBUG"] = "bindings"
                    # Process timing includes exit. Observe the mode during the
                    # first warmup only, keeping log I/O out of timed launches.
                    check_mode = round_index == -2 and path is not None
                    if check_mode:
                        log = output / f"{operation}-{arm}.jsonl"
                        child_env["FRANKENLIBC_LOG"] = str(log)
                    invocation = [*standalone[arm][1], *command[1:]] if arm in standalone else command
                    host = host_sample()
                    start = time.perf_counter_ns()
                    try:
                        pid, result = benchmark_child(invocation, child_env)
                    except subprocess.TimeoutExpired as exc:
                        raw.write(json.dumps(dict(operation=operation, length=length, arm=arm,
                                                  round=round_index, warmup=warmup, status="timeout",
                                                  timeout_seconds=exc.timeout, host=host)) + "\n")
                        raise ValueError(f"{operation}/{arm}: timeout after {exc.timeout}s") from exc
                    elapsed = time.perf_counter_ns() - start
                    if result.returncode or result.stdout != reference.stdout:
                        (output / f"{operation}-{arm}-failure.stdout").write_bytes(result.stdout)
                        (output / f"{operation}-{arm}-failure.stderr").write_bytes(result.stderr)
                        raise ValueError(f"parity failed: {operation}/{arm}, returncode={result.returncode}")
                    if check_bindings:
                        (output / f"{operation}-{arm}.bindings").write_bytes(result.stderr)
                        found = allocation_bindings(result.stderr, command[0], operation.split("-")[0], providers[arm])
                        bindings.append(dict(kind=operation.removeprefix("sort100k-"), arm=arm, symbols=found))
                    elif result.stderr:
                        raise ValueError(f"unexpected {operation} stderr: {result.stderr!r}")
                    row = dict(operation=operation, length=length, arm=arm, round=round_index, pid=pid,
                               warmup=warmup, elapsed_ns=elapsed, output_sha256=reference_hash, host=host)
                    if check_mode:
                        row["runtime"] = benchmark_runtime(log, mode, pid)
                    raw.write(json.dumps(row) + "\n")
                    raw.flush()
                    raw_count += 1
                    if not warmup:
                        samples.setdefault((operation, length, arm), []).append(elapsed)
            print(f"deployed overhead: round {round_index + 1}/{args.samples}", flush=True)
    summaries = []
    failures = []
    for (operation, length, arm), values in sorted(samples.items()):
        if len(values) != args.samples:
            raise ValueError("missing measured samples")
        if operation in operations:
            values = [value / args.iterations for value in values]
        summary = dict(operation=operation, length=length, arm=arm, samples=len(values),
                       median=statistics.median(values), maximum=max(values), minimum=min(values))
        summaries.append(summary)
        if arm == "hardened" and operation in operations and max(values) > 200:
            failures.append(dict(operation=operation, length=length,
                                 target="max_batch_mean_ns<=200", observed=max(values)))
    macro_ratios = []
    for kind in ("lexical", "numeric"):
        operation = f"sort100k-{kind}"
        medians = {arm: statistics.median(samples[(operation, 100_000, arm)]) for arm, _, _ in arms}
        ratios = dict(kind=kind, hardened_over_glibc=medians["hardened"] / medians["glibc"],
                      hardened_over_strict=medians["hardened"] / medians["strict"])
        macro_ratios.append(ratios)
        for target, maximum in (("hardened_over_glibc", 3), ("hardened_over_strict", 2)):
            if ratios[target] > maximum:
                failures.append(dict(operation=operation, target=f"{target}<={maximum}", observed=ratios[target]))
    paired = []
    if incumbent:
        cases = [(op, n) for op in operations for n in steady_lengths(plan, op)]
        cases.extend((name, length) for name, length, _ in workloads)
        paired = paired_latency(samples, cases, args.samples)
        failures.extend(dict(operation=row["operation"], length=row["length"], mode=row["mode"],
                             target="median_paired_candidate_over_baseline<=1.02",
                             observed=row["candidate_over_baseline"]) for row in paired if not row["passed"])
    if (any(sha256(path) != expected for path, expected in artifacts.items())
            or any(sha256(Path(path)) != expected for path, expected in programs.items())
            or sha256(source) != caller["source_sha256"] or sha256(executable) != caller["executable_sha256"]):
        raise ValueError("benchmark input changed during measurement")
    if args.standalone:
        for _, _, staged in standalone.values():
            installed_runtime(staged.parent)
    if builds and measured_pair(args) != builds:
        raise ValueError("codegen builds changed during measurement")
    report = dict(schema="frankenlibc.deployed_overhead.v1", passed=not failures,
                  profile="standalone-replace" if args.standalone else "interpose",
                  scope=scope, run_id=run_id, host_libc_sha256=artifacts[host_library],
                  runtime_mode_checks="each short call batch and first workload warmup",
                  library=str(library), library_sha256=artifacts[library],
                  fixture_sha256=caller["source_sha256"], runner_sha256=sha256(Path(__file__)),
                  executable_sha256=caller["executable_sha256"], sort=str(Path(sort).resolve()),
                  sort_sha256=programs[sort], workload_programs=programs, corpus_sha256=sha256(corpus), corpus_rows=100_000,
                  seed=20261022, samples=args.samples, warmups=2, iterations=args.iterations,
                  **plan, runtime_math="on", cpu=allowed[0],
                  allowed_cpus_before=allowed, platform=list(os.uname()),
                  cpuinfo=Path("/proc/cpuinfo").read_text(),
                  compiler=caller["compiler"], caller_build=caller, codegen_builds=builds,
                  versioned_calls=versioned_calls, paired_latency=paired, raw_sha256=sha256(output / "benchmark.raw.jsonl"),
                  load_before=load_before, load_after=Path("/proc/loadavg").read_text().strip(),
                  raw_records=raw_count, providers=providers, glibc_versions=versions, bindings=bindings,
                  arm_libraries={arm: dict(path=str(path), sha256=artifacts[path])
                                 for arm, path, _ in arms if path is not None},
                  provider_control=dict(passed=provider_rejected, returncode=control.returncode,
                                        stdout=control.stdout, stderr=control.stderr),
                  invalid_controls=invalid_controls, summaries=summaries, macro_ratios=macro_ratios,
                  failures=failures)
    (output / "benchmark.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(dict(deployed_overhead_passed=not failures, raw_records=raw_count,
                         macro_ratios=macro_ratios, paired_checks=len(paired), failures=failures)), flush=True)
    return 0 if not failures else 1


def parse_strace_syscall_counts(stderr_text: str) -> dict[str, int]:
    """Parse `strace -f -c` summary table into `{syscall_name: call_count}`."""
    counts: dict[str, int] = {}
    for line in stderr_text.splitlines():
        parts = line.split()
        # Format: % time   seconds  usecs/call  calls  [errors]  syscall
        if len(parts) in (5, 6) and parts[3].isdigit():
            name = parts[-1]
            if name != "total":
                counts[name] = int(parts[3])
    return counts


def multithread_sort_gate(args, library: Path, output: Path, env: dict[str, str]) -> int:
    """Same-invocation multithreaded sort100k latency + gettid syscall ceiling gate.

    Restores full multi-CPU affinity so GNU `sort --parallel=N` exercises concurrent
    threads calling hardened `memcpy`/`memcmp`/`strlen`/`malloc` while sibling threads
    hold validation guards (catching cross-thread `SYS_gettid` storms that single-CPU
    pinning hides).
    """
    if sys.platform != "linux":
        raise ValueError("multithread sort gate requires Linux/GNU libc")
    sort = shutil.which("sort")
    strace = shutil.which("strace")
    if not sort:
        raise ValueError("sort executable is required")
    if not strace:
        raise ValueError("strace executable is required for gettid syscall ceiling")
    if args.mt_samples < 1:
        raise ValueError("--mt-samples must be >= 1")
    allowed = sorted(os.sched_getaffinity(0))
    parallel = max(2, min(4, len(allowed)))
    env = dict(env, LC_ALL="C")
    env.pop("LD_DEBUG", None)
    env.pop("LD_AUDIT", None)

    rng = random.Random(20261022)
    corpus = output / "sort100k_mt.txt"
    corpus.write_text("".join(f"{rng.uniform(-1e6, 1e6):.17g}\n" for _ in range(100_000)))

    ref = subprocess.run([sort, f"--parallel={parallel}", str(corpus)], env=env, capture_output=True, timeout=30)
    if ref.returncode or ref.stderr:
        raise ValueError(f"host multithread sort failed: {ref}")
    ref_sha = hashlib.sha256(ref.stdout).hexdigest()

    arms: list[tuple[str, Path | None, str]] = [
        ("glibc", None, "strict"),
        ("strict", library, "strict"),
        ("hardened", library, "hardened"),
    ]
    if args.incumbent:
        inc = args.incumbent.resolve(strict=True)
        if not inc.is_file():
            raise ValueError("incumbent library must be a regular file")
        arms.extend((("incumbent-strict", inc, "strict"), ("incumbent-hardened", inc, "hardened")))

    def arm_env(path: Path | None, mode: str) -> dict[str, str]:
        child_env = dict(env, FRANKENLIBC_MODE=mode, FRANKENLIBC_RUNTIME_MATH="on")
        if path is not None:
            child_env["LD_PRELOAD"] = str(path)
        return child_env

    bindings: dict[str, dict[str, str]] = {}
    samples_ms: dict[str, list[float]] = {arm: [] for arm, _, _ in arms}
    for round_idx in range(-1, args.mt_samples):
        order = arms[round_idx % len(arms):] + arms[:round_idx % len(arms)]
        for arm, path, mode in order:
            child_env = arm_env(path, mode)
            verify_bindings = round_idx == -1 and path is not None
            if verify_bindings:
                child_env["LD_DEBUG"] = "bindings"
            t0 = time.perf_counter_ns()
            res = subprocess.run(
                [sort, f"--parallel={parallel}", str(corpus)],
                env=child_env,
                capture_output=True,
                timeout=30,
            )
            dt_ms = (time.perf_counter_ns() - t0) / 1e6
            if res.returncode != 0 or res.stdout != ref.stdout:
                raise ValueError(f"multithread sort parity failed ({arm}): rc={res.returncode} stderr={res.stderr[:200]!r}")
            if verify_bindings:
                assert path is not None
                found: dict[str, str] = {}
                for line in res.stderr.decode(errors="replace").splitlines():
                    match = re.search(
                        r"binding file (.*?) \[.*?\] to (.*?) \[.*?\]: normal symbol `([^']+)'",
                        line,
                    )
                    if match and Path(match[1]).name == Path(sort).name and match[3] in (
                        "malloc", "free", "memcmp", "strlen", "memcpy",
                    ):
                        provider = Path(match[2]).resolve(strict=True)
                        if not provider.samefile(path):
                            raise ValueError(f"multithread sort provider mismatch ({arm}): {line}")
                        found[match[3]] = str(provider)
                if not {"malloc", "free"} <= found.keys():
                    raise ValueError(f"multithread sort allocation bindings not observed ({arm}): {found}")
                bindings[arm] = found
            elif res.stderr:
                raise ValueError(f"unexpected multithread sort stderr ({arm}): {res.stderr[:200]!r}")
            if round_idx >= 0:
                samples_ms[arm].append(dt_ms)

    strace_counts: dict[str, dict[str, int]] = {}
    for arm, path, mode in arms:
        if arm not in ("glibc", "strict", "hardened", "incumbent-hardened"):
            continue
        res = subprocess.run(
            [strace, "-f", "-c", "-e", "trace=gettid,futex", sort, f"--parallel={parallel}", str(corpus)],
            env=arm_env(path, mode),
            capture_output=True,
            timeout=60,
        )
        if res.returncode != 0 or res.stdout != ref.stdout:
            raise ValueError(f"strace multithread sort failed ({arm}): rc={res.returncode}")
        strace_counts[arm] = parse_strace_syscall_counts(res.stderr.decode(errors="replace"))

    medians = {arm: statistics.median(vals) for arm, vals in samples_ms.items()}
    if medians["glibc"] <= 0:
        raise ValueError(f"non-positive glibc median latency: {medians['glibc']}")
    strict_ratio = medians["strict"] / medians["glibc"]
    hardened_ratio = medians["hardened"] / medians["glibc"]
    hardened_gettid = strace_counts["hardened"].get("gettid", 0)
    hardened_futex = strace_counts["hardened"].get("futex", 0)

    failures = []
    if strict_ratio > args.max_strict_ratio:
        failures.append(dict(metric="strict_over_glibc", observed=round(strict_ratio, 4), limit=args.max_strict_ratio))
    if hardened_ratio > args.max_hardened_ratio:
        failures.append(dict(metric="hardened_over_glibc", observed=round(hardened_ratio, 4), limit=args.max_hardened_ratio))
    if hardened_gettid > args.max_gettid:
        failures.append(dict(metric="hardened_gettid_calls", observed=hardened_gettid, limit=args.max_gettid))

    root = Path(__file__).resolve().parent.parent
    try:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True,
                                         stderr=subprocess.DEVNULL, timeout=15).strip()
    except (OSError, subprocess.SubprocessError):
        commit = "unknown"

    record = dict(
        schema="frankenlibc.hardened_reentry_perf_gate.v1",
        source_commit=commit,
        lib_path=str(library),
        lib_sha256=sha256(library),
        corpus_rows=100_000,
        output_sha256=ref_sha,
        parallel_threads=parallel,
        samples=args.mt_samples,
        glibc_ms=round(medians["glibc"], 3),
        strict_ms=round(medians["strict"], 3),
        hardened_ms=round(medians["hardened"], 3),
        strict_ratio=round(strict_ratio, 4),
        hardened_ratio=round(hardened_ratio, 4),
        gettid_calls=hardened_gettid,
        futex_calls=hardened_futex,
        strict_gettid_calls=strace_counts["strict"].get("gettid", 0),
        glibc_gettid_calls=strace_counts["glibc"].get("gettid", 0),
        samples_ms={arm: [round(v, 3) for v in vals] for arm, vals in samples_ms.items()},
        bindings=bindings,
        strace_counts=strace_counts,
        failures=failures,
        verdict="pass" if not failures else "fail",
    )
    if args.incumbent:
        record["incumbent_hardened_ms"] = round(medians["incumbent-hardened"], 3)
        record["incumbent_hardened_ratio"] = round(medians["incumbent-hardened"] / medians["glibc"], 4)
        record["incumbent_hardened_gettid_calls"] = strace_counts["incumbent-hardened"].get("gettid", 0)
        if medians["hardened"] > 0:
            record["hardened_speedup_vs_incumbent"] = round(medians["incumbent-hardened"] / medians["hardened"], 4)

    log_path = args.jsonl_log.resolve()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")
    (output / "multithread_sort_gate.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    print(json.dumps(record, indent=2, sort_keys=True), flush=True)
    return 0 if not failures else 1


def count_tls_relocations(library: Path) -> int | None:
    """Count ELF TLS relocations in a shared object via `readelf -rW`."""
    readelf = shutil.which("readelf")
    if not readelf:
        return None
    res = subprocess.run([readelf, "-rW", str(library)], capture_output=True, text=True, timeout=30)
    if res.returncode != 0:
        return None
    return sum(
        1
        for line in res.stdout.splitlines()
        if any(tok in line for tok in ("TPOFF", "DTPMOD", "DTPOFF", "TLSDESC", "__tls_get_addr"))
    )


def owned_tls_cache_gate(
    args, library: Path, source: Path, executable: Path, output: Path, env: dict[str, str]
) -> int:
    """Same-invocation gate for `--features owned-tls-cache` (bd-reality-202609-lx578q.6.15).

    Compares `library` (and optional `--incumbent`) in the SAME invocation against host glibc on:
    - `/usr/bin/sort 100k` (`LC_ALL=C`): strict <= 1.5x, hardened <= 2.5x, gettid <= 1000, byte-exact SHA-256
    - `python3` JSON + regex workload: strict <= 1.5x, hardened <= 2.5x, byte-exact output digest
    - `memcmp(63)` microbench (`memcmp-heap 63`): hardened <= 50 ns/call
    - Warm-cache trailing-canary corruption detection (`memcpy-dst`, `memcmp-lhs`, `strlen` canary faults)
    """
    if sys.platform != "linux":
        raise ValueError("owned-tls-cache gate requires Linux/GNU libc")
    sort = shutil.which("sort")
    strace = shutil.which("strace")
    py = sys.executable
    if not sort:
        raise ValueError("sort executable is required")
    if not strace:
        raise ValueError("strace executable is required")
    samples = max(3, args.mt_samples)
    env = dict(env, LC_ALL="C")
    env.pop("LD_DEBUG", None)
    env.pop("LD_AUDIT", None)

    def arm_env(path: Path | None, mode: str) -> dict[str, str]:
        child_env = dict(env, FRANKENLIBC_MODE=mode, FRANKENLIBC_RUNTIME_MATH="on")
        if path is not None:
            child_env["LD_PRELOAD"] = str(path)
        return child_env

    lib_sha = sha256(library)
    tls_relocs = count_tls_relocations(library)
    trace_id = f"owned-tls-cache-{int(time.time())}-{lib_sha[:12]}"
    bead_id = "bd-reality-202609-lx578q.6.15"
    feature_set = args.feature_set

    arms: list[tuple[str, Path | None, str]] = [
        ("glibc", None, "strict"),
        ("strict", library, "strict"),
        ("hardened", library, "hardened"),
    ]
    if args.incumbent:
        inc = args.incumbent.resolve(strict=True)
        if not inc.is_file():
            raise ValueError("incumbent library must be a regular file")
        arms.extend((("incumbent-strict", inc, "strict"), ("incumbent-hardened", inc, "hardened")))

    # 1. Warm-cache trailing-canary corruption verification (anti-weakening control).
    canary_ops = ("memcpy-dst", "memcmp-lhs", "strlen")
    canary_results: dict[str, bool] = {}
    for op in canary_ops:
        res = subprocess.run(
            [str(executable), str(library), op, "canary"],
            env=arm_env(library, "hardened"),
            capture_output=True,
            text=True,
            timeout=20,
        )
        expected = f"operation={op} fault=canary result=pass\n"
        canary_results[op] = res.returncode == 0 and res.stdout == expected
    canary_detected = all(canary_results.values())

    # 2. `/usr/bin/sort 100k` corpus & parity reference.
    rng = random.Random(20261022)
    corpus = output / "sort100k_owned_tls.txt"
    corpus.write_text("".join(f"{rng.uniform(-1e6, 1e6):.17g}\n" for _ in range(100_000)))
    sort_ref = subprocess.run([sort, str(corpus)], env=env, capture_output=True, timeout=60)
    if sort_ref.returncode or sort_ref.stderr:
        raise ValueError(f"host sort failed: {sort_ref}")
    sort_sha = hashlib.sha256(sort_ref.stdout).hexdigest()

    sort_ms: dict[str, list[float]] = {arm: [] for arm, _, _ in arms}
    for round_idx in range(-1, samples):
        order = arms[round_idx % len(arms):] + arms[:round_idx % len(arms)]
        for arm, path, mode in order:
            child_env = arm_env(path, mode)
            verify_bindings = round_idx == -1 and path is not None
            if verify_bindings:
                child_env["LD_DEBUG"] = "bindings"
            t0 = time.perf_counter_ns()
            res = subprocess.run([sort, str(corpus)], env=child_env, capture_output=True, timeout=90)
            dt_ms = (time.perf_counter_ns() - t0) / 1e6
            if res.returncode != 0 or res.stdout != sort_ref.stdout:
                raise ValueError(f"sort100k parity failed ({arm}): rc={res.returncode}")
            if verify_bindings:
                assert path is not None
                bound = False
                for line in res.stderr.decode(errors="replace").splitlines():
                    match = re.search(
                        r"binding file (.*?) \[.*?\] to (.*?) \[.*?\]: normal symbol `(malloc|free)'",
                        line,
                    )
                    if match and Path(match[1]).name == Path(sort).name:
                        if Path(match[2]).resolve(strict=True).samefile(path):
                            bound = True
                            break
                if not bound:
                    raise ValueError(f"sort100k provider binding not observed ({arm})")
            elif res.stderr:
                raise ValueError(f"unexpected sort100k stderr ({arm}): {res.stderr[:200]!r}")
            if round_idx >= 0:
                sort_ms[arm].append(dt_ms)

    sort_strace: dict[str, int] = {}
    for arm, path, mode in arms:
        if arm not in ("glibc", "strict", "hardened"):
            continue
        res = subprocess.run(
            [strace, "-f", "-c", "-e", "trace=gettid", sort, str(corpus)],
            env=arm_env(path, mode),
            capture_output=True,
            timeout=120,
        )
        if res.returncode != 0 or res.stdout != sort_ref.stdout:
            raise ValueError(f"strace sort100k failed ({arm}): rc={res.returncode}")
        sort_strace[arm] = parse_strace_syscall_counts(res.stderr.decode(errors="replace")).get("gettid", 0)

    # 3. `python3` JSON + regex workload.
    py_script = PYTHON_WORKLOAD
    py_ref = subprocess.run([py, "-c", py_script], env=env, capture_output=True, text=True, timeout=60)
    if py_ref.returncode != 0 or py_ref.stderr:
        raise ValueError(f"host python3 workload failed: {py_ref}")
    py_ms: dict[str, list[float]] = {arm: [] for arm, _, _ in arms}
    for round_idx in range(-1, samples):
        order = arms[round_idx % len(arms):] + arms[:round_idx % len(arms)]
        for arm, path, mode in order:
            t0 = time.perf_counter_ns()
            res = subprocess.run(
                [py, "-c", py_script],
                env=arm_env(path, mode),
                capture_output=True,
                text=True,
                timeout=90,
            )
            dt_ms = (time.perf_counter_ns() - t0) / 1e6
            if res.returncode != 0 or res.stdout != py_ref.stdout:
                raise ValueError(f"python3 parity failed ({arm}): rc={res.returncode} out={res.stdout!r}")
            if round_idx >= 0:
                py_ms[arm].append(dt_ms)

    py_strace: dict[str, int] = {}
    for arm, path, mode in arms:
        if arm not in ("glibc", "strict", "hardened"):
            continue
        res = subprocess.run(
            [strace, "-f", "-c", "-e", "trace=gettid", py, "-c", py_script],
            env=arm_env(path, mode),
            capture_output=True,
            timeout=120,
        )
        if res.returncode != 0 or res.stdout.decode(errors="replace") != py_ref.stdout:
            raise ValueError(f"strace python3 failed ({arm}): rc={res.returncode}")
        py_strace[arm] = parse_strace_syscall_counts(res.stderr.decode(errors="replace")).get("gettid", 0)

    # 4. `memcmp(63)` deployed heap microbench.
    memcmp_iters = min(args.iterations, 200_000)
    memcmp_ns: dict[str, list[float]] = {arm: [] for arm, _, _ in arms}
    for round_idx in range(-1, samples):
        order = arms[round_idx % len(arms):] + arms[:round_idx % len(arms)]
        for arm, path, mode in order:
            res = subprocess.run(
                [str(executable), str(path) if path else "host", "benchmark", "memcmp-heap", "63", str(memcmp_iters)],
                env=arm_env(path, mode),
                capture_output=True,
                text=True,
                timeout=60,
            )
            if res.returncode != 0 or res.stderr:
                raise ValueError(f"memcmp(63) microbench failed ({arm}): {res}")
            row = json.loads(res.stdout)
            if row.get("checksum") != memcmp_iters // 2 or row.get("elapsed_ns", 0) <= 0:
                raise ValueError(f"invalid memcmp(63) output ({arm}): {row}")
            if round_idx >= 0:
                memcmp_ns[arm].append(row["elapsed_ns"] / memcmp_iters)

    sort_med = {arm: statistics.median(vals) for arm, vals in sort_ms.items()}
    py_med = {arm: statistics.median(vals) for arm, vals in py_ms.items()}
    memcmp_med = {arm: statistics.median(vals) for arm, vals in memcmp_ns.items()}

    failures: list[dict[str, object]] = []
    if not canary_detected:
        failures.append(dict(metric="canary_detected", observed=canary_results, limit="all_true"))
    if sort_med["strict"] / sort_med["glibc"] > args.max_strict_ratio:
        failures.append(dict(
            workload="sort100k", metric="strict_over_glibc",
            observed=round(sort_med["strict"] / sort_med["glibc"], 4), limit=args.max_strict_ratio,
        ))
    if sort_med["hardened"] / sort_med["glibc"] > args.max_owned_tls_hardened_ratio:
        failures.append(dict(
            workload="sort100k", metric="hardened_over_glibc",
            observed=round(sort_med["hardened"] / sort_med["glibc"], 4), limit=args.max_owned_tls_hardened_ratio,
        ))
    if sort_strace["hardened"] > args.max_gettid:
        failures.append(dict(
            workload="sort100k", metric="hardened_gettid_calls",
            observed=sort_strace["hardened"], limit=args.max_gettid,
        ))
    if py_med["strict"] / py_med["glibc"] > args.max_strict_ratio:
        failures.append(dict(
            workload="python3_json_re", metric="strict_over_glibc",
            observed=round(py_med["strict"] / py_med["glibc"], 4), limit=args.max_strict_ratio,
        ))
    if py_med["hardened"] / py_med["glibc"] > args.max_owned_tls_hardened_ratio:
        failures.append(dict(
            workload="python3_json_re", metric="hardened_over_glibc",
            observed=round(py_med["hardened"] / py_med["glibc"], 4), limit=args.max_owned_tls_hardened_ratio,
        ))
    if memcmp_med["hardened"] > args.max_memcmp63_hardened_ns:
        failures.append(dict(
            workload="memcmp_heap_63", metric="hardened_ns_per_call",
            observed=round(memcmp_med["hardened"], 3), limit=args.max_memcmp63_hardened_ns,
        ))

    records = []
    for mode_name in ("strict", "hardened"):
        records.append(dict(
            trace_id=trace_id,
            bead_id=bead_id,
            artifact_sha256=lib_sha,
            mode=mode_name,
            feature_set=feature_set,
            workload="sort100k",
            glibc_ms=round(sort_med["glibc"], 3),
            candidate_ms=round(sort_med[mode_name], 3),
            ratio=round(sort_med[mode_name] / sort_med["glibc"], 4),
            gettid_count=sort_strace[mode_name],
            cache_hit_rate=None,
            canary_detected=canary_detected,
            output_sha256=sort_sha,
            tls_relocs=tls_relocs,
            status="pass" if not any(f.get("workload") == "sort100k" for f in failures) and canary_detected else "fail",
        ))
        records.append(dict(
            trace_id=trace_id,
            bead_id=bead_id,
            artifact_sha256=lib_sha,
            mode=mode_name,
            feature_set=feature_set,
            workload="python3_json_re",
            glibc_ms=round(py_med["glibc"], 3),
            candidate_ms=round(py_med[mode_name], 3),
            ratio=round(py_med[mode_name] / py_med["glibc"], 4),
            gettid_count=py_strace[mode_name],
            cache_hit_rate=None,
            canary_detected=canary_detected,
            tls_relocs=tls_relocs,
            status="pass" if not any(f.get("workload") == "python3_json_re" for f in failures) and canary_detected else "fail",
        ))
        records.append(dict(
            trace_id=trace_id,
            bead_id=bead_id,
            artifact_sha256=lib_sha,
            mode=mode_name,
            feature_set=feature_set,
            workload="memcmp_heap_63",
            glibc_ms=round(memcmp_med["glibc"] * memcmp_iters / 1e6, 3),
            candidate_ms=round(memcmp_med[mode_name] * memcmp_iters / 1e6, 3),
            glibc_ns_per_call=round(memcmp_med["glibc"], 3),
            candidate_ns_per_call=round(memcmp_med[mode_name], 3),
            ratio=round(memcmp_med[mode_name] / memcmp_med["glibc"], 4),
            gettid_count=0,
            cache_hit_rate=None,
            canary_detected=canary_detected,
            tls_relocs=tls_relocs,
            status="pass" if not any(f.get("workload") == "memcmp_heap_63" for f in failures) and canary_detected else "fail",
        ))

    log_path = (
        args.jsonl_log.resolve()
        if args.jsonl_log != Path("target/conformance/hardened_reentry_perf_gate.log.jsonl")
        else Path("target/conformance/owned_tls_cache_verification.log.jsonl").resolve()
    )
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")

    summary = dict(
        schema="frankenlibc.owned_tls_cache_gate.v1",
        trace_id=trace_id,
        bead_id=bead_id,
        library=str(library),
        artifact_sha256=lib_sha,
        feature_set=feature_set,
        tls_relocs=tls_relocs,
        canary_detected=canary_detected,
        canary_results=canary_results,
        sort100k_ms={k: round(v, 3) for k, v in sort_med.items()},
        sort100k_hardened_ratio=round(sort_med["hardened"] / sort_med["glibc"], 4),
        sort100k_strict_ratio=round(sort_med["strict"] / sort_med["glibc"], 4),
        sort100k_gettid=sort_strace,
        python3_ms={k: round(v, 3) for k, v in py_med.items()},
        python3_hardened_ratio=round(py_med["hardened"] / py_med["glibc"], 4),
        python3_strict_ratio=round(py_med["strict"] / py_med["glibc"], 4),
        python3_gettid=py_strace,
        memcmp63_ns_per_call={k: round(v, 3) for k, v in memcmp_med.items()},
        jsonl_log=str(log_path),
        failures=failures,
        verdict="pass" if not failures else "fail",
    )
    (output / "owned_tls_cache_gate.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, indent=2, sort_keys=True), flush=True)
    return 0 if not failures else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("library", type=Path, help="DSO path, or measured candidate run directory with --compare-codegen")
    parser.add_argument("--output", type=Path, default=Path("target/membrane-access"))
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--benchmark", action="store_true", help="enforce deployed short-call and sort100k budgets")
    modes.add_argument("--compare-codegen", type=int, choices=(4, 8, 16),
                       help="benchmark a measured ThinLTO run against a measured one-unit --incumbent run")
    parser.add_argument("--standalone", action="store_true",
                        help="run native replacement libraries under their adjacent ld-frankenlibc.so")
    modes.add_argument("--multithread-sort-gate", action="store_true",
                        help="enforce multithreaded sort100k latency and gettid syscall ceiling")
    modes.add_argument("--owned-tls-cache-gate", action="store_true",
                        help="enforce owned-tls-cache sort100k, python3, memcmp(63), gettid, and warm canary gate")
    parser.add_argument("--feature-set", default="owned-tls-cache",
                        help="feature label recorded in owned-tls-cache JSONL verification log")
    parser.add_argument("--max-owned-tls-hardened-ratio", type=float, default=2.5)
    parser.add_argument("--max-memcmp63-hardened-ns", type=float, default=50.0)
    parser.add_argument("--mt-samples", type=int, default=5)
    parser.add_argument("--max-strict-ratio", type=float, default=1.5)
    parser.add_argument("--max-hardened-ratio", type=float, default=2.2)
    parser.add_argument("--max-gettid", type=int, default=1000)
    parser.add_argument("--jsonl-log", type=Path,
                        default=Path("target/conformance/hardened_reentry_perf_gate.log.jsonl"))
    parser.add_argument("--samples", type=int, default=9)
    parser.add_argument("--iterations", type=int, default=200_000)
    parser.add_argument("--incumbent", type=Path, help="comparison DSO, or one-unit run directory with --compare-codegen")
    args = parser.parse_args()
    benchmark = args.benchmark or args.compare_codegen is not None
    if args.standalone and not benchmark:
        parser.error("--standalone requires --benchmark or --compare-codegen")
    builds = None
    incumbent = None
    library = args.library.resolve(strict=True)
    if args.compare_codegen:
        if not args.incumbent:
            parser.error("--compare-codegen requires --incumbent ONE_UNIT_RUN_DIR")
        args.library = library
        args.incumbent = args.incumbent.resolve(strict=True)
        builds = measured_pair(args)
        if args.standalone:
            library = build_outputs(args.library)[0]
            incumbent = build_outputs(args.incumbent)[0]
        else:
            library = Path(builds["candidate"]["target_dir"]) / "release" / INTERPOSE_LIB
            incumbent = Path(builds["baseline"]["target_dir"]) / "release" / INTERPOSE_LIB
        baseline_sha, before = read_library(incumbent)
        candidate_sha, after = read_library(library)
        if baseline_sha != builds["baseline"]["elf_sha256"] or candidate_sha != builds["candidate"]["elf_sha256"]:
            raise ValueError("codegen library changed before comparison")
        changes = linkage_changes(before, after)
        if changes:
            raise ValueError(f"codegen ABI drift: {changes[:10]}")
    elif args.benchmark and args.incumbent:
        incumbent = args.incumbent.resolve(strict=True)
    elif args.incumbent and not (args.owned_tls_cache_gate or args.multithread_sort_gate):
        parser.error("--incumbent requires a benchmark or performance gate")
    if not library.is_file():
        raise ValueError("library must be a regular file")
    if benchmark:
        if args.samples < 3 or not 1 <= args.iterations <= 100_000_000:
            parser.error("benchmark needs >=3 samples and 1..100000000 iterations")
        if incumbent and (not incumbent.is_file() or sha256(library) == sha256(incumbent)):
            raise ValueError("benchmark requires distinct libraries")
        if args.standalone:
            loader = standalone_loader(library)
            if incumbent and not matches_digest(sha256(loader), sha256(standalone_loader(incumbent))):
                raise ValueError("standalone comparison requires the same loader")
    root = Path(__file__).resolve().parent.parent
    source = root / "tests/integration/fixture_membrane_access.c"
    output = args.output.resolve()
    if benchmark and output.exists() and any(output.iterdir()):
        raise ValueError("benchmark output directory must be empty; preserve earlier evidence")
    output.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.pop("LD_PRELOAD", None)
    env.pop("LD_LIBRARY_PATH", None)
    env.pop("LD_AUDIT", None)
    env.pop("LD_DEBUG", None)
    env.pop("LD_DEBUG_OUTPUT", None)
    env.pop("FRANKENLIBC_LOG", None)
    env.pop("FLC_STEADY_TRIAL", None)
    env.pop("FRANKENLIBC_INTEGRITY_BOUNDS_CHILD", None)
    if args.multithread_sort_gate:
        return multithread_sort_gate(args, library, output, env)
    build = output if benchmark else Path(tempfile.mkdtemp(prefix="build-", dir=output))
    executable = build / "caller/probe"
    if reuse := os.environ.get("FLC_FIXTURE_REUSE_DIR"):
        fixtures = Path(reuse).resolve(strict=True)
        source, command = runtime_fixtures(fixtures)[source.stem]
        probe, receipt, caller = prepare_fixture(fixtures, source, source.stem, command, reuse_only=True)
        # Keep a private, byte-checked copy with this run. A shared fixture
        # can be replaced while a comparison is launching hundreds of children.
        executable.parent.mkdir()
        for src, dst, key in ((probe, executable, "executable_sha256"),
                              (receipt, build / "compile.log", "log_sha256")):
            with src.open("rb") as reader, dst.open("xb") as writer:
                shutil.copyfileobj(reader, writer)
            if not matches_digest(sha256(dst), caller[key]):
                raise ValueError(f"fixture changed while staging: {src}")
        executable.chmod(0o700)
    else:
        caller = build_c_caller(source, build, "-std=c11", "-fno-builtin", log_name="compile.log",
                                arch=os.uname().machine if args.standalone else "x86_64")
    if args.owned_tls_cache_gate:
        return owned_tls_cache_gate(args, library, source, executable, output, env)
    if benchmark:
        return deployed_benchmark(args, library, source, executable, output, env,
                                  incumbent=incumbent, builds=builds, caller=caller)
    cases = []
    for math in ("on", "off"):
        for mode in ("strict", "hardened"):
            cases.extend((mode, math, op, "valid") for op in OPERATIONS)
        for fault in ("header", "canary"):
            cases.extend(("hardened", math, op, fault) for op in OPERATIONS)
        cases.extend(("hardened", math, op, "end") for op in OPERATIONS if op not in ("strlen", "strnlen"))
        cases.extend(("hardened", math, op, "quarantine") for op in (
            "memcpy-src", "memmove-src", "strlen", "strnlen", "memcmp-lhs", "memcmp-rhs",
        ))
    assert len(cases) == 98
    records = []
    for mode, math, operation, fault in cases:
        case_env = dict(env, LD_PRELOAD=str(library), FRANKENLIBC_MODE=mode, FRANKENLIBC_RUNTIME_MATH=math)
        command = [str(executable), str(library), operation, fault]
        try:
            result = subprocess.run(command, env=case_env, capture_output=True, text=True, timeout=20)
            expected = f"operation={operation} fault={fault} result=pass\n"
            record = dict(mode=mode, math=math, operation=operation, fault=fault,
                          returncode=result.returncode, stdout=result.stdout, stderr=result.stderr,
                          passed=result.returncode == 0 and result.stdout == expected, timeout=False)
        except subprocess.TimeoutExpired as exc:
            def decoded(value: bytes | str | None) -> str:
                return value.decode(errors="replace") if isinstance(value, bytes) else (value or "")
            record = dict(mode=mode, math=math, operation=operation, fault=fault,
                          returncode=None, stdout=decoded(exc.stdout), stderr=decoded(exc.stderr),
                          passed=False, timeout=True)
        records.append(record)
        print(json.dumps(record), flush=True)
    # A caller without the preload must reject the expected candidate before
    # touching allocator metadata; the failure must be provider-specific.
    control = subprocess.run([str(executable), str(library), "memcpy-dst", "valid"],
                             env=env, capture_output=True, text=True, timeout=20)
    provider_rejected = control.returncode == 2 and "provider rejection" in control.stderr
    passed = sum(row["passed"] for row in records)
    report = dict(library=str(library), library_sha256=sha256(library),
                  fixture_sha256=sha256(source), total=len(cases), passed=passed,
                  failed=len(cases)-passed, provider_control=dict(passed=provider_rejected,
                  returncode=control.returncode, stdout=control.stdout, stderr=control.stderr), cases=records)
    (output / "results.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"membrane access ABI: {passed}/{len(cases)} passed; wrong provider rejected={provider_rejected}")
    return 0 if passed == len(cases) and provider_rejected else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        print(f"membrane access gate error: {exc}", file=sys.stderr)
        raise SystemExit(2)
