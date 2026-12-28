"""Bind paired startup measurements to the command actually timed."""

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import NamedTuple


# Names resolved inside the fixed smoke commands. Keep these out of the
# measured argv. In particular, tar launches its compressor on our behalf.
HELPERS = {
    "aa_features_abi_unknown_option": ("aa-features-abi",),
    "catopen_nlspath_search": ("/bin/sh", "rm"),
    "environ_semantics": ("/bin/sh",),
    "find_sorted": ("find", "sort"),
    "fork_multithreaded_parent": ("/bin/echo", "/bin/sh", "/bin/true"),
    "gencat_create_merge": ("mktemp", "gencat", "od"),
    "getent_initgroups": ("getent",),
    "getent_usage_error": ("getent",),
    "gnulib_regressions": ("/bin/sh",),
    "gzip_roundtrip": ("gzip",),
    "iconv_prog_omit_invalid": ("iconv",),
    "pthread_cancel": ("/bin/sh", "sleep"),
    "python3_subprocess": ("echo",),
    "rlimit_data_10mb_shell_tools": ("/bin/echo", "/usr/bin/env", "/bin/grep"),
    "sed_global_word_anchor": ("sed",),
    "spawn_concurrent_fork": ("/bin/true",),
    "ssh_canonicalize_localhost": ("ssh", "grep"),
    "stdio_file_layout_popen": ("/bin/sh",),
    "stdio_read_window": ("/bin/sh",),
    "tar_gzip_roundtrip": ("tar", "gzip"),
    "tar_xz_roundtrip": ("tar", "xz"),
}
PLUGIN_CASES = {"dlopen_ctor_threads", "dlclose_tls_slot_free"}

NODE_EVAL = 'console.log([1, 2, 3].map((x) => x * 7).join(","))'
NODE_OUTPUT = b"7,14,21\n"
RUNTIMES = {
    "python3": ("print_one", ["-c", "print(1)"], b"1\n"),
    "perl": ("print_one", ["-e", "print 1"], b"1"),
    "node": ("node_eval", ["-e", NODE_EVAL], NODE_OUTPUT),
}


def allocation_bindings(trace, executable, runtime, expected, *, required=("malloc", "free")):
    """Require external allocation calls from the workload itself or its runtime DSO."""
    watched = {"memcmp", "strlen", "memcpy", *required}
    return program_bindings(trace, executable, dict.fromkeys(watched, expected), runtime=runtime,
                            optional=watched.difference(required))


def program_bindings(trace, executable, providers, *, runtime="caller", optional=()):
    """Verify each call against its own provider, including split host libc/libm."""
    libraries = {"python3": r"libpython3\.\d+[a-z]*\.so", "perl": r"libperl\.so", "node": r"libnode\.so"}
    program = Path(executable)
    found = {}
    for line in trace.decode(errors="replace").splitlines():
        match = re.search(r"binding file (.*?) \[.*?\] to (.*?) \[.*?\]: normal symbol `([^']+)'", line)
        if not match or match[3] not in providers:
            continue
        owner = Path(match[1])
        if owner != program and not (runtime in libraries
                                     and re.fullmatch(libraries[runtime] + r"(?:\.\d+)*", owner.name)):
            continue
        provider = Path(match[2]).resolve(strict=True)
        # A non-PIE interpreter can bind its own PLT before resolving the
        # external implementation. A self-binding alone proves nothing.
        if runtime in libraries and provider.samefile(program):
            continue
        if not provider.samefile(providers[match[3]]):
            raise ValueError(f"{runtime} provider mismatch: {line}")
        found[match[3]] = str(provider)
    if missing := providers.keys() - found.keys() - set(optional):
        raise ValueError(f"{runtime} bindings not observed: {sorted(missing)}")
    return found


def helper_names(label, argv):
    # Both arms are timed through timeout -> env, even for direct fixtures.
    yield from ("timeout", "env")
    yield from HELPERS.get(label, ())
    if label in PLUGIN_CASES:
        if len(argv) != 2 or not argv[1]:
            raise ValueError(f"{label}: missing startup plugin argument")
        yield argv[1]


def startup_plan(run_dir, hostname):
    """Expand the smoke runner's commands without executing any of them."""
    if not isinstance(run_dir, str) or not run_dir or "\0" in run_dir:
        raise ValueError("invalid startup run directory")
    if (not isinstance(hostname, str) or not hostname or hostname.startswith("-")
            or re.search(r"[\s/\0]", hostname)):
        raise ValueError("invalid startup hostname")
    script = Path(__file__).with_name("ld_preload_smoke.sh")
    # Keep the replay host's environment (including BASH_ENV, STRESS_ITERS
    # and any compiler settings) and all recorded inputs out of the shell.
    result = subprocess.run(
        ["/bin/bash", str(script), "--print-startup-plan"],
        env={"PATH": os.defpath, "LC_ALL": "C"}, stdout=subprocess.PIPE, timeout=15,
    )
    if result.returncode or not result.stdout.endswith(b"\0"):
        raise ValueError("could not read startup plan")
    fields = result.stdout[:-1].decode().split("\0")
    plan = {"strict": {}, "hardened": {}}
    pos = 0
    while pos < len(fields):
        size = int(fields[pos])
        end = pos + 1 + size
        if size < 3 or end > len(fields):
            raise ValueError("truncated startup plan")
        mode, name, *argv = fields[pos + 1:end]
        if mode not in plan or not name or name in plan[mode]:
            raise ValueError(f"unexpected or duplicate planned workload {mode}/{name}")
        plan[mode][name] = command_spec([
            hostname if arg == "@HOSTNAME@" else arg.replace("@RUN_DIR@", run_dir)
            for arg in argv
        ], name)
        pos = end
    return plan


def replay_commands(directory, hostname, names):
    """Use trusted local fixtures and current argv, never commands from an old report."""
    root = directory.resolve(strict=True)
    # Several fixed shell commands interpolate a single-quoted corpus path.
    if not (root / "bin").is_dir() or "'" in str(root) or "\n" in str(root):
        raise ValueError(f"invalid startup fixture directory: {root}")
    if not names or len(names) != len(set(names)):
        raise ValueError("specify one or more distinct startup workloads")
    plan = startup_plan(str(root), hostname)
    if names == ["--required"]:
        selected = required_workloads(
            Path(__file__).resolve().parents[1] / "tests/conformance/replacement_levels.json", plan)
        return [(mode, name, plan[mode][name]["argv"]) for mode in plan for name in selected[mode]]
    unknown = set(names).difference(*plan.values())
    if unknown:
        raise ValueError(f"unknown paired startup workloads: {sorted(unknown)}")
    return [(mode, name, commands[name]["argv"]) for mode, commands in plan.items()
            for name in names if name in commands]


def startup_plan_conflicts(plan, commands, required):
    """Check all named argv and pin each executable across the whole run."""
    providers = {}
    for mode, names in required.items():
        for name in sorted(names):
            command = commands[name]
            argv = command["argv"]
            if name not in plan[mode] or argv != plan[mode][name]["argv"]:
                yield f"smoke {mode}/{name}: startup command differs from workload plan"
                continue
            if command["helpers"].keys() != plan[mode][name]["helpers"].keys():
                yield f"smoke {mode}/{name}: startup helpers differ from workload plan"
                continue
            programs = [(argv[e["index"]], e["sha256"]) for e in command["executables"]]
            for program, actual in [*programs, *command["helpers"].items()]:
                digest, first = providers.setdefault(program, (actual, name))
                if digest != actual:
                    yield (f"smoke {mode}/{name}: startup executable {program!r} "
                           f"differs from {first}")


def executable_indices(argv):
    """Include the target behind env assignments as well as env itself."""
    index = 0
    while True:
        if not argv[index]:
            raise ValueError("empty startup executable")
        yield index
        if os.path.basename(argv[index]) != "env":
            return
        index += 1
        while index < len(argv) and re.match(r"[A-Za-z_][A-Za-z_0-9]*=", argv[index]):
            if argv[index].startswith("PATH="):
                raise ValueError("startup env must retain the measured search path")
            if argv[index].startswith(("LD_PRELOAD=", "LD_AUDIT=", "FRANKENLIBC_MODE=")):
                raise ValueError("startup env cannot override the measured library or mode")
            index += 1
        if index == len(argv):
            return  # The coreutils_env workload prints its own environment.
        if argv[index].startswith("-"):
            raise ValueError("unsupported startup env option")


def command_spec(argv, label=None):
    if not argv:
        raise ValueError("empty startup command")
    executables = [{"index": i} for i in executable_indices(argv)]
    if (os.path.basename(argv[executables[-1]["index"]]) in ("sh", "bash")
            and "-c" in argv and label not in HELPERS):
        raise ValueError(f"{label}: missing shell workload helper inventory")
    return {"argv": argv, "executables": executables, "helpers": dict.fromkeys(helper_names(label, argv), "")}


def file_digest(name, *, plugin=False):
    program = name if plugin else shutil.which(name)
    if not program or not Path(program).is_file():
        raise ValueError(f"missing startup {'plugin' if plugin else 'executable'} {name!r}")
    with open(program, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def capture(argv, label=None):
    command = command_spec(argv, label)
    for executable in command["executables"]:
        executable["sha256"] = file_digest(argv[executable["index"]])
    for name in command["helpers"]:
        command["helpers"][name] = file_digest(name, plugin=label in PLUGIN_CASES and name == argv[1])
    return command


def workload_digest(command, label=None):
    """Validate a recorded command without resolving report paths on the replay host."""
    if not isinstance(command, dict) or command.keys() != {"argv", "executables", "helpers"}:
        raise ValueError("missing or malformed startup command")
    argv, executables = command["argv"], command["executables"]
    if (not isinstance(argv, list) or not argv
            or any(not isinstance(arg, str) or "\0" in arg for arg in argv)):
        raise ValueError("invalid startup argv")
    plan = command_spec(argv, label)
    helpers = command["helpers"]
    if (not isinstance(helpers, dict) or helpers.keys() != plan["helpers"].keys()
            or any(not isinstance(d, str) or not re.fullmatch("[0-9a-f]{64}", d) for d in helpers.values())):
        raise ValueError("missing or invalid startup helper identity")
    indices = [item["index"] for item in plan["executables"]]
    if not isinstance(executables, list) or len(executables) != len(indices):
        raise ValueError("incomplete startup executable list")
    for index, record in zip(indices, executables, strict=True):
        if (not isinstance(record, dict) or record.keys() != {"index", "sha256"}
                or type(record["index"]) is not int or record["index"] != index
                or not isinstance(record["sha256"], str)
                or not re.fullmatch("[0-9a-f]{64}", record["sha256"])):
            raise ValueError(f"invalid startup executable at argv[{index}]")
    encoded = json.dumps(command, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


def record(path, argv):
    # The runner always stores MODE/CASE/startup.json. Use that trusted
    # case name for capture and verification, never a list from the report.
    label = path.parent.name
    command = capture(argv, label)
    digest = workload_digest(command, label)
    with path.open("x", encoding="utf-8") as stream:
        json.dump(command, stream, sort_keys=True)
    return digest


def load_command(path):
    with path.open(encoding="utf-8") as stream:
        try:
            return json.load(stream)
        except ValueError as exc:
            raise ValueError(f"{path}: invalid startup command JSON: {exc}") from exc


def verify(path, expected):
    command = load_command(path)
    label = path.parent.name
    if workload_digest(command, label) != expected or capture(command["argv"], label) != command:
        raise ValueError(f"{path}: startup command or executable changed during timing")


def stream_digest(path, normalize_env, expected_env=None):
    """Hash the bytes compared by compare_case_stdout or cmp, including binary output."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        if normalize_env:
            injected = []
            for line in stream:
                if line.startswith((b"FRANKENLIBC_MODE=", b"LD_PRELOAD=")):
                    injected.append(line)
                else:
                    digest.update(line)
            if expected_env is not None and sorted(injected) != sorted(expected_env):
                raise ValueError(f"{path}: unexpected startup mode or library environment")
        else:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
    return digest.hexdigest()


def read_samples(directory, row, run_id, lib_sha256, lib_path=None):
    source = directory / "timing.tsv"
    if not source.is_file() and row["perf_required"] == "0":
        return None, []  # Preload-only probes and optional skips have no baseline.
    command = load_command(directory / "startup.json")
    expected = workload_digest(command, row["label"])
    pairs = []
    with source.open(encoding="utf-8") as stream:
        for fields in csv.reader(stream, delimiter="\t"):
            (index, base, pre, ppm, base_rc, pre_rc, stdout, stderr,
             run, mode, label, digest, workload) = fields
            if (run, mode, label, digest) != (run_id, row["mode"], row["label"], lib_sha256):
                raise ValueError(f"{source}: timing sample belongs to another run or library")
            if workload != expected:
                raise ValueError(f"{source}: sample {index} workload SHA-256 mismatch")
            if index != str(len(pairs) + 1) or len(pairs) >= 3:
                raise ValueError(f"{source}: invalid sample number {index}")
            prefix = "" if index == "1" else f"confirm-{index}."
            hashes = {}
            for channel, flag in (("stdout", stdout), ("stderr", stderr)):
                normalize = label == "coreutils_env" and channel == "stdout"
                injected = None
                if normalize and pre_rc == "0":
                    if not lib_path:
                        raise ValueError(f"{source}: missing startup library path")
                    injected = [f"FRANKENLIBC_MODE={mode}\n".encode(), b"LD_PRELOAD=" + os.fsencode(lib_path) + b"\n"]
                host = stream_digest(directory / f"{prefix}baseline.{channel}.txt", normalize, [])
                candidate = stream_digest(directory / f"{prefix}{channel}.txt", normalize, injected)
                if flag != str(int(host == candidate)):
                    raise ValueError(f"{source}: sample {index} {channel} differs from recorded comparison")
                hashes[f"baseline_{channel}_sha256"] = host
                hashes[f"preload_{channel}_sha256"] = candidate
            pairs.append(dict(sample=int(index), run_id=run, mode=mode, case=label, lib_sha256=digest,
                              workload_sha256=workload, baseline_latency_ns=int(base),
                              preload_latency_ns=int(pre), latency_ratio_ppm=int(ppm),
                              baseline_rc=int(base_rc), preload_rc=int(pre_rc),
                              stdout_match=stdout == "1", stderr_match=stderr == "1", **hashes))
    if not pairs:
        raise ValueError(f"{source}: incomplete startup measurements")
    selected = int(row["selected_sample"])
    complete = len(pairs) == 3 and all(
        p["baseline_rc"] == p["preload_rc"] == 0 and p["stdout_match"] and p["stderr_match"]
        and min(p["baseline_latency_ns"], p["preload_latency_ns"]) > 0 for p in pairs)
    if row["perf_required"] == "1" and row["status"] == "pass" and not complete:
        raise ValueError(f"{source}: incomplete startup measurements")
    for pair in pairs:
        base, pre = pair["baseline_latency_ns"], pair["preload_latency_ns"]
        if min(base, pre) > 0 and pair["latency_ratio_ppm"] != pre * 1_000_000 // base:
            raise ValueError(f"{source}: sample {pair['sample']} latency ratio mismatch")
    if (not 1 <= selected <= len(pairs)
            or (not complete and selected != len(pairs))
            or (complete and pairs[selected - 1]["latency_ratio_ppm"]
                != sorted(p["latency_ratio_ppm"] for p in pairs)[1])):
        raise ValueError(f"{source}: selected sample is not the median or final attempt")
    for key in ("baseline_rc", "preload_rc", "stdout_match", "stderr_match",
                "baseline_latency_ns", "preload_latency_ns", "latency_ratio_ppm"):
        if key in row and int(row[key]) != pairs[selected - 1][key]:
            raise ValueError(f"{source}: selected sample contradicts {key}")
    return command, pairs


def startup_pair_error(case, report):
    """Replay successful measurements offline without opening any reported path."""
    samples = case.get("startup_samples")
    if not isinstance(samples, list) or len(samples) != 3:
        return "expected three startup pairs"
    try:
        expected = workload_digest(case.get("startup_command"), case["case"])
    except ValueError as exc:
        return str(exc)
    ratios = []
    for index, pair in enumerate(samples, 1):
        if (not isinstance(pair, dict) or type(pair.get("sample")) is not int
                or pair["sample"] != index):
            return f"invalid sample number {index}"
        for field in ("run_id", "lib_sha256", "mode", "case"):
            source = report if field in ("run_id", "lib_sha256") else case
            if pair.get(field) != source[field]:
                return f"sample {index} {field} mismatch"
        if pair.get("workload_sha256") != expected:
            return f"sample {index} workload SHA-256 mismatch"
        for field in ("baseline_rc", "preload_rc"):
            if type(pair.get(field)) is not int or pair[field] != 0:
                return f"sample {index} invalid {field}"
        if pair.get("stdout_match") is not True or pair.get("stderr_match") is not True:
            return f"sample {index} stream mismatch"
        for channel in ("stdout", "stderr"):
            digest = pair.get(f"baseline_{channel}_sha256")
            if (not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)
                    or pair.get(f"preload_{channel}_sha256") != digest):
                return f"sample {index} {channel} digest mismatch"
        base, pre = pair.get("baseline_latency_ns"), pair.get("preload_latency_ns")
        if type(base) is not int or base <= 0 or type(pre) is not int or pre <= 0:
            return f"sample {index} invalid duration"
        ratio = pre * 1_000_000 // base
        if type(pair.get("latency_ratio_ppm")) is not int or pair["latency_ratio_ppm"] != ratio:
            return f"sample {index} ratio mismatch"
        ratios.append(ratio)
    low, median, high = sorted(ratios)
    bounds = case.get("latency_ratio_range_ppm")
    if bounds != [low, high] or any(type(value) is not int for value in bounds):
        return "startup ratio range mismatch"
    selected = case.get("selected_sample")
    if type(selected) is not int or not 1 <= selected <= len(samples):
        return "invalid selected startup sample"
    pair = samples[selected - 1]
    if pair["latency_ratio_ppm"] != median or any(
            type(case.get(key)) is not int or pair[key] != case[key]
            for key in ("latency_ratio_ppm", "baseline_latency_ns", "preload_latency_ns")):
        return "selected startup pair is not the measured median"
    return None


def startup_command_conflicts(commands, measured_names):
    """Find required labels that count the same command twice within a mode."""
    # run_suite_for_mode repeats the link and sort fixtures and one Python
    # expression. Each stress_echo iteration has a distinct argument.
    repeats = {"link": "integration_link_test", "sort": "coreutils_sort_fixture",
               "python": "stress_python"}

    def workload(name):
        match = re.fullmatch(r"stress_(link|sort|python)_[0-9]+", name)
        return repeats[match[1]] if match else name

    seen = {}
    for name in sorted(measured_names):
        command = commands[name]
        argv = tuple(command["argv"])
        if argv in seen:
            other = seen[argv]
            if workload(name) != workload(other):
                yield f"{other} and {name} use the same command"
            elif command != commands[other]:
                yield f"{other} and {name} repeat a command with different executables"
        else:
            seen[argv] = name


def required_workloads(contract, plan):
    """Resolve the same per-mode obligations as the replacement-level gate."""
    try:
        levels = json.loads(contract.read_text(encoding="utf-8"))["levels"]
        scope, = (item["required_startup_cases"] for item in levels[1]["objective_gate"]["obligations"]
                  if item["id"] == "hardened_smoke_battery")
        selected = {mode: scope["both"] + scope[mode] for mode in plan}
        for mode, labels in selected.items():
            if (not isinstance(labels, list) or not labels or len(set(labels)) != len(labels)
                    or not set(labels) <= plan[mode].keys()):
                raise ValueError(f"incomplete or duplicate {mode} startup plan")
    except (IndexError, KeyError, TypeError, ValueError) as exc:
        raise ValueError(f"{contract}: invalid paired startup obligations: {exc}") from exc
    return selected


def host_libc():
    for line in Path("/proc/self/maps").read_text().splitlines():
        if line.endswith("/libc.so.6"):
            return Path(line.split(maxsplit=5)[5])
    raise ValueError("no loaded host libc.so.6 for startup comparison")


def profile_mappings(events, program, library, preload):
    """Check executable mappings in the same exec image as the interpreter."""
    images = {}
    matches = []
    for line in events.splitlines():
        if match := re.search(r"PERF_RECORD_COMM exec: .*:(\d+)/\d+$", line):
            pid = int(match[1])
            images[pid] = set()
        elif match := re.search(r"PERF_RECORD_MMAP2? (\d+)/\d+: .*: r-x[ps] (/.+)$", line):
            pid = int(match[1])
            if pid not in images:
                continue
            image = images[pid]
            image.add(match[2])
            if match[2] == program:
                matches.append((pid, image))
    if not matches or any((library in image) != preload for _, image in matches):
        raise ValueError("missing interpreter or wrong preload in perf mappings")
    return [pid for pid, _ in matches]


def python_profile(directory, library, timeout, frequency, *argv):
    """Keep perf and loader diagnostics out of the three paired timing rounds."""
    modes = ("baseline", "strict", "hardened")
    timeout, frequency = int(timeout), int(frequency)
    if timeout <= 0 or frequency < 0:
        raise ValueError("invalid Python profile settings")
    program = shutil.which(argv[0])
    if not program:
        raise ValueError(f"missing executable {argv[0]}")
    command = [os.path.abspath(program), *argv[1:]]
    executable = str(Path(program).resolve(strict=True))
    library = str(Path(library).resolve(strict=True))
    digest = file_digest(library, plugin=True)
    original = file_digest(command[0])
    host = host_libc()
    rows = {mode: {"samples_ns": [], "errors": []} for mode in modes}
    report = dict(library=library, library_sha256=digest, executable=executable,
                  executable_sha256=original, command_sha256=latency_command(command), modes=rows,
                  timing="median of three rotating rounds including timeout and env, excluding perf")
    clean = os.environ.copy()
    for key in ("LD_PRELOAD", "LD_AUDIT", "LD_DEBUG", "LD_DEBUG_OUTPUT", "FRANKENLIBC_MODE"):
        clean.pop(key, None)
    # Keep timeout on the host. Its process group also bounds descendants of
    # the workload. Inject LD_PRELOAD only after the wrapper starts.
    limit = ["timeout", "--kill-after=1", "--", str(timeout)]
    launches = {"baseline": [], **{m: [f"LD_PRELOAD={library}", f"FRANKENLIBC_MODE={m}"]
                                  for m in ("strict", "hardened")}}
    expected = None
    for mode, row in rows.items():
        env = launches[mode]
        data = directory / f"{mode}.perf.data"
        flags = ["-F", str(frequency)] if frequency else []
        record = ["perf", "record", *flags, "-g", "-o", str(data), "--", "env", *env, *command]
        result = subprocess.run([*limit, *record], env=clean, capture_output=True, timeout=timeout + 5)
        (directory / f"{mode}.record.stderr").write_bytes(result.stderr)
        row.update(profile_exit=result.returncode, stdout_sha256=hashlib.sha256(result.stdout).hexdigest())
        if mode == "baseline":
            expected = result.stdout
        try:
            if result.returncode:
                raise ValueError(f"perf record exited {result.returncode}")
            if result.stdout != expected:
                raise ValueError("workload stdout differs from baseline")
            trace = subprocess.run(["perf", "script", "--show-mmap-events", "--show-task-events",
                                    "-F", "comm,pid", "-i", str(data)], env=clean, capture_output=True,
                                   timeout=max(timeout, 10))
            if trace.returncode:
                raise ValueError(f"perf script failed with exit {trace.returncode}")
            row["mapped_pids"] = profile_mappings(trace.stdout.decode(errors="replace"),
                                                   executable, library, mode != "baseline")
            probe = subprocess.run([*limit, "env", "LD_DEBUG=bindings", *env, *command],
                                   env=clean, capture_output=True, timeout=timeout + 5)
            if probe.returncode or probe.stdout != expected:
                raise ValueError("loader probe failed or changed workload stdout")
            row["bindings"] = allocation_bindings(probe.stderr, command[0], "python3",
                                                  host if mode == "baseline" else library)
        except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
            row["errors"].append(str(exc))

    # Each arm runs once at every position. Retain the raw nanoseconds so
    # consumers can distinguish elapsed workload time from profiler startup.
    for index in range(len(modes)):
        if any(row["errors"] for row in rows.values()):
            break
        for mode in modes[index:] + modes[:index]:
            timed = [*limit, "env", *launches[mode], *command]
            start = time.perf_counter_ns()
            try:
                result = subprocess.run(timed, env=clean, capture_output=True, timeout=timeout + 5)
            except subprocess.TimeoutExpired:
                rows[mode]["errors"].append("workload timed out")
                break
            elapsed = time.perf_counter_ns() - start
            if result.returncode or result.stdout != expected or result.stderr or elapsed <= 0:
                rows[mode]["errors"].append(
                    f"invalid timing round {index + 1}, exit {result.returncode}, "
                    f"stdout matched {result.stdout == expected}, stderr bytes {len(result.stderr)}")
                break
            rows[mode]["samples_ns"].append(elapsed)
    if file_digest(library, plugin=True) != digest or file_digest(command[0]) != original:
        raise ValueError("Python profiling inputs changed during execution")
    report["ok"] = all(not row["errors"] and len(row["samples_ns"]) == 3 for row in rows.values())
    for mode, row in rows.items():
        row["median_ns"] = sorted(row["samples_ns"])[1] if report["ok"] else None
        for reason in row["errors"]:
            print(f"{mode}: {reason}", file=sys.stderr)
    with (directory / "workload.json").open("x") as stream:
        json.dump(report, stream, indent=2)
    return report


def rlimit_symbols(imports, functions):
    """FORTIFY may redirect the fixture's stdio calls to checked exports."""
    required = {"malloc", "free", "setrlimit", "mmap"}
    for name in functions:
        variants = imports.intersection((name, f"__{name}_chk"))
        if not variants:
            raise ValueError(f"allocator fixture missing {name} import")
        required.update(variants)
    return required


def rlimit_startup():
    """Run both early resource caps in fresh processes with an unpreloaded supervisor."""
    root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(root / "scripts"))
    from ws8_build import digest, matches_digest, smoke_library, stage_fixture

    library = smoke_library(fixtures=True, existing_only=bool(os.environ.get("FLC_FIXTURE_REUSE_DIR")))
    checksum = os.environ.get("E2E_EXPECTED_LIBRARY_SHA256") or digest(library)
    (root / "target").mkdir(exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="rlimit-startup-", dir=root / "target"))
    print(f"Allocator startup evidence: {run}", flush=True)
    program = stage_fixture("fixture_rlimit_as_first", run)
    executable_sha = digest(program)
    table = subprocess.check_output(["readelf", "--dyn-syms", "--wide", program], text=True, timeout=10)
    imports = set(re.findall(r"\bUND\s+(\w+)", table))
    cases = (
        ("address", [], b"realloc ok\n42 done\n", rlimit_symbols(imports, ("realloc", "printf", "fprintf"))),
        ("data", ["rlimit_data"],
         b"rlimit_data_10mb: enomem_12mb=1 probe_before=1 dprintf_fprintf=200 probe_after=1\n",
         rlimit_symbols(imports, ("dprintf", "fprintf"))),
    )
    with (run / "results.jsonl").open("x") as log:
        for label, args, expected, required in cases:
            for mode in ("host", "strict", "hardened"):
                env = {"LC_ALL": "C", "PATH": os.defpath}
                provider = host_libc()
                if mode != "host":
                    env.update(FRANKENLIBC_MODE=mode, LD_PRELOAD=str(library))
                    provider = library
                # Keep the first capped allocation free of tracing effects.
                for trace in (False, True):
                    if trace:
                        env["LD_DEBUG"] = "bindings"
                    result = subprocess.run([program, *args], env=env, capture_output=True, timeout=15)
                    if result.returncode or result.stdout != expected or (result.stderr and not trace):
                        raise ValueError(f"{label}/{mode} trace={trace}: exit={result.returncode} "
                                         f"stdout={result.stdout!r} stderr={result.stderr[-512:]!r}")
                    if trace:
                        symbols = allocation_bindings(result.stderr, program, label, provider, required=required)
                        row = dict(case=label, mode=mode, bindings=symbols, stdout=result.stdout.decode(),
                                   executable_sha256=executable_sha, library_sha256=checksum)
                        print(json.dumps(row), file=log, flush=True)
                        print(f"rlimit {label}/{mode} passed")
    if not matches_digest(digest(library), checksum) or not matches_digest(digest(program), executable_sha):
        raise ValueError("allocator startup inputs changed during execution")


def latency_cases(heavy):
    for mode in (("strict",) if heavy else ("strict", "hardened")):
        for name, (case, args, expected) in RUNTIMES.items():
            if program := shutil.which(name):
                yield mode, name, case, [program, *args], expected
        if not heavy:
            yield mode, "ls", "list_root", ["/bin/ls", "-la", "/"], None
            yield mode, "cat", "cat_hosts", ["/bin/cat", "/etc/hosts"], None
            yield mode, "echo", "echo_hello", ["/bin/echo", "hello"], b"hello\n"
            if program := shutil.which("busybox"):
                yield mode, "busybox", "uname", [program, "uname", "-a"], None
    if not heavy:
        large = "x" * 10000
        yield "strict", "echo", "large_arg", ["/bin/echo", large], large.encode() + b"\n"
        yield "strict", "cat", "pipe", ["/bin/cat", "/etc/hosts"], None


def latency_command(argv):
    return hashlib.sha256(json.dumps(argv, separators=(",", ":")).encode()).hexdigest()


def static_control(name, program):
    if name != "busybox":
        return False
    headers = subprocess.check_output(["readelf", "-lW", program], timeout=5)
    return b"INTERP" not in headers


def listing_bytes(output):
    # /proc's link count changes when unrelated processes start or exit.
    # Compare permissions, ownership, size, date and every other entry.
    return re.sub(rb"^(d\S+ +)[0-9]+(?= +\S+ +\S+ +\S+ +\S+ +\S+ +\S+ proc$)",
                  rb"\g<1>*", output, flags=re.MULTILINE)


class LatencySettings(NamedTuple):
    samples: int
    warmups: int
    timeout: float
    heavy: bool


def latency_shell(label, probe):
    # Keep the timed command unchanged. For the untimed pipeline trace, only
    # cat may emit bindings. The loader writes a line in several pieces and
    # head's concurrent trace can split the caller from its provider.
    if label == "pipe":
        command = ('LD_DEBUG=bindings ' if probe else '') + '"$@" | head -1'
    else:
        command = 'exec "$@"'
    return ('[[ ${LD_PRELOAD-} == "$1" && ${FRANKENLIBC_MODE-} == "$2" ]] || exit 125; '
            '[[ -z $1 || ( ${LD_PRELOAD@a} == *x* && ${FRANKENLIBC_MODE@a} == *x* ) ]] || exit 125; '
            'shift 2; ' + command)


def stdout_mismatch(expected, actual, index, settings):
    """Keep enough evidence for intermittent differences without logging file contents."""
    if index < 0:
        stage = f"warmup {index + settings.warmups + 1}"
    elif index == settings.samples:
        stage = "binding probe"
    else:
        stage = f"sample {index + 1}"
    return output_difference(expected, actual, stage)


def output_difference(expected, actual, stage):
    offset = next((i for i, (a, b) in enumerate(zip(expected, actual)) if a != b),
                  min(len(expected), len(actual)))
    line = expected.count(b"\n", 0, offset) + 1
    return (f"stdout mismatch in {stage} at byte offset {offset}, line {line}, "
            f"expected {len(expected)} bytes sha256={hashlib.sha256(expected).hexdigest()}, "
            f"got {len(actual)} bytes sha256={hashlib.sha256(actual).hexdigest()}")


def latency_row(case, library, host, budget, settings):
    samples, warmups, timeout, heavy = settings
    mode, name, label, argv, expected = case
    row = dict(mode=mode, case_type=label, command_sha256=latency_command(argv),
               budget_ppm=budget, exit_code=0, status="FAIL", bindings={})
    if heavy:
        row.update(runtime=name, ratio_p999_ppm=None)
    else:
        row.update(binary=name, latency_ns=None, ratio_ppm=None, message="")
    times = {"baseline": [], "preload": []}
    fingerprints = {"baseline": [], "preload": []}
    phase = "baseline"

    def failed(reason, code=0):
        print(f"[{mode}] {name}/{label}: {phase} failed (exit {code}): {reason}", file=sys.stderr)
        row.update(phase=phase, exit_code=code, message=reason)
        return row

    try:
        row.update(executable=argv[0], executable_sha256=file_digest(argv[0]))
        static = static_control(name, argv[0])
        row["coverage"] = "static_control" if static else "dynamic"
        # Preserve the shell startup and pipefail checks in both arms. Verify
        # the environment after shell initialization, including in timed runs.
        for index in range(-warmups, samples + 1):
            probe = index == samples
            launch = latency_shell(label, probe)
            # Compare live output within a pair so changes between rounds
            # (e.g. /tmp metadata in the root listing) don't spoil the run.
            outputs = {}
            order = ("preload", "baseline") if (index + warmups) % 2 else ("baseline", "preload")
            for phase in order:
                env = dict(os.environ, LC_ALL="C")
                if phase == "preload":
                    env.update(LD_PRELOAD=str(library), FRANKENLIBC_MODE=mode)
                if probe and label != "pipe":
                    env["LD_DEBUG"] = "bindings"
                cmd = ["/bin/bash", "-o", "pipefail", "-c", launch, "--",
                       env.get("LD_PRELOAD", ""), env.get("FRANKENLIBC_MODE", ""), *argv]
                start = time.perf_counter_ns()
                result = subprocess.run(cmd, env=env, capture_output=True, timeout=timeout)
                elapsed = time.perf_counter_ns() - start
                if result.returncode:
                    return failed("command failed", result.returncode)
                outputs[phase] = listing_bytes(result.stdout) if label == "list_root" else result.stdout
                if expected is not None and result.stdout != expected:
                    return failed(stdout_mismatch(expected, result.stdout, index, settings))
                if probe:
                    if not static:
                        provider = library if phase == "preload" else host
                        row["bindings"][phase] = allocation_bindings(result.stderr, argv[0], name, provider)
                elif result.stderr:
                    return failed(f"unexpected stderr: {result.stderr[:256]!r}")
                elif elapsed <= 0:
                    return failed("invalid clock interval")
                elif index >= 0:
                    times[phase].append(elapsed)
                    fingerprints[phase].append(hashlib.sha256(outputs[phase]).hexdigest())
            if outputs["preload"] != outputs["baseline"]:
                phase = "preload"
                return failed(stdout_mismatch(outputs["baseline"], outputs["preload"], index, settings))
        if file_digest(argv[0]) != row["executable_sha256"]:
            return failed("workload executable changed")
    except subprocess.TimeoutExpired:
        return failed("timeout", 124)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        return failed(str(error), 1)

    # Keep the existing nearest-rank p99 and max-as-p99.9 budgets. Neither
    # loader diagnostics nor warmups contribute to a percentile.
    probe_hashes = {arm: hashlib.sha256(data).hexdigest() for arm, data in outputs.items()}
    row.update(samples_ns=times, sample_output_sha256=fingerprints,
               probe_output_sha256=probe_hashes, output_sha256=probe_hashes["baseline"])
    for phase, values in times.items():
        ordered = sorted(values)
        if len(ordered) != samples:
            return failed("incomplete sample set")
        for pct in ((50, 95, 100) if heavy else (99,)):
            row[f"{phase}_p{999 if pct == 100 else pct}_ns"] = ordered[(samples * pct + 99) // 100 - 1]
    tail = "p999_ns" if heavy else "p99_ns"
    ratio = row["preload_" + tail] * 1_000_000 // row["baseline_" + tail]
    if heavy:
        row["ratio_p999_ppm"] = ratio
    else:
        row.update(latency_ns=row["preload_p99_ns"], ratio_ppm=ratio)
    if row["preload_" + tail] * 1_000_000 <= row["baseline_" + tail] * budget:
        row["status"] = "PASS"
    print(f"[{mode}] {name}/{label} ({row['coverage']}): {ratio} ppm, budget {budget} {row['status']}")
    return row


def latency_gate(gate, args):
    parser = argparse.ArgumentParser()
    parser.add_argument("--out-dir", type=Path)
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--claim-run", action="store_true")
    options = parser.parse_args(args)
    if options.claim_run:
        run_id = os.environ.get("FLC_CLAIM_RECON_RUN_ID", "")
        if (not re.fullmatch("[0-9a-f]{32}", run_id) or not options.out_dir
                or not os.environ.get("FRANKENLIBC_TEST_LIBRARY")
                or not os.environ.get("E2E_EXPECTED_LIBRARY_SHA256")):
            parser.error("claim run needs a fresh output directory, run ID and pinned library")
        # Never accept a cached successful report after an interrupted run.
        options.out_dir.mkdir(parents=True, exist_ok=False)
    heavy = gate == "heavyweight_runtime_perf"
    if not heavy and gate != "preload_e2e_battery":
        parser.error("unknown latency gate")
    for key in ("LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "LD_DEBUG", "LD_DEBUG_OUTPUT", "FRANKENLIBC_MODE"):
        os.environ.pop(key, None)

    def count(key, default, minimum):
        value = os.environ.get(key) or str(default)
        if not re.fullmatch("0|[1-9][0-9]*", value) or int(value) < minimum:
            parser.error(f"{key} must be an integer >= {minimum}")
        return int(value)

    samples = count("SAMPLE_COUNT", 10 if heavy else 5, 1)
    warmups = count("WARMUP_RUNS", 2 if heavy else 1, 0)
    seconds = os.environ.get("TIMEOUT_SEC") or "10"
    if (not re.fullmatch(r"(0|[1-9][0-9]*)([.][0-9]+)?", seconds)
            or not math.isfinite(float(seconds)) or float(seconds) <= 0):
        parser.error("TIMEOUT_SEC must be a positive number of seconds")
    budgets = {name: 2_000_000 for name in ("ls", "cat", "echo")}
    if heavy:
        for name in RUNTIMES:
            key = name.upper() + "_BUDGET_PPM"
            budgets[name] = count(key, 3_000_000, 1)
            if budgets[name] > 3_000_000:
                parser.error(f"{key} cannot exceed 3000000")
    root = Path(__file__).resolve().parents[1]
    preflight = root / "scripts/rch_build_preflight.sh"
    # An unpinned invocation may dispatch the measured RCH build (3900 s).
    selected = subprocess.run([preflight, "--smoke-library"], stdout=subprocess.PIPE, text=True, timeout=4200)
    if selected.returncode:
        return 2
    library = Path(selected.stdout.strip()).resolve(strict=True)
    digest = file_digest(library, plugin=True)
    if digest != (os.environ.get("E2E_EXPECTED_LIBRARY_SHA256") or digest):
        parser.error("selected library changed after preflight")
    host = host_libc()
    cases = list(latency_cases(heavy))
    if heavy and not {"python3", "perl"} <= {case[1] for case in cases}:
        print("FAIL: need python3 and perl", file=sys.stderr)
        return 1
    out = options.out_dir or root / "tests/conformance"
    out.mkdir(parents=True, exist_ok=True)
    settings = LatencySettings(samples, warmups, float(seconds), heavy)
    rows = []
    for case in cases:
        row = latency_row(case, library, host, budgets.get(case[1], 3_000_000), settings)
        row["timestamp"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows.append(row)
        if options.verbose:
            print(json.dumps(row))
    report = dict(schema_version=gate + ".v1", bead_id="bd-35hjg.4" if heavy else "bd-35hjg.7",
                  lib_path=str(library), lib_sha256=digest, sample_count=samples, warmup_runs=warmups,
                  timeout_sec=float(seconds), unavailable_runtimes=sorted(set(RUNTIMES) - {c[1] for c in cases}))
    if heavy:
        report["results"] = rows
    else:
        start = time.perf_counter_ns()
        command = ["env", "FRANKENLIBC_MODE=strict", f"LD_PRELOAD={library}", "/nonexistent_binary"]
        try:
            code = subprocess.run(command, capture_output=True, timeout=5).returncode
        except subprocess.TimeoutExpired:
            code = 124
        elapsed = time.perf_counter_ns() - start
        ok = code == 127
        rows.append(dict(mode="strict", binary="nonexistent", case_type="missing_binary",
                         status="EXPECTED_FAIL" if ok else "FAIL", exit_code=code,
                         message="correctly_failed" if ok else "expected_exit_127",
                         latency_ns=elapsed if ok else None, ratio_ppm=0 if ok else None,
                         timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))
    if options.claim_run:
        report["claim_run"] = run_id
        for row in rows:
            row.update(claim_run=run_id, lib_sha256=digest)
    if not heavy:
        if options.claim_run:
            results = out / "results.jsonl"
        else:
            parent = options.out_dir or root / "target" / gate
            parent.mkdir(parents=True, exist_ok=True)
            results = Path(tempfile.mkdtemp(prefix="run.", dir=parent)) / "results.jsonl"
        results.write_text("".join(json.dumps(row) + "\n" for row in rows))
        report["results_jsonl"] = str(results.resolve())
    if file_digest(library, plugin=True) != digest:
        parser.error("library changed during latency measurements")
    failures = sum(row["status"] == "FAIL" for row in rows)
    report.update(failures=failures, overall_status="fail" if failures else "pass",
                  generated_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    path = out / (gate + ".v1.json")
    path.write_text(json.dumps(report, indent=2) + "\n")
    print(f"Results written to: {path} ({failures} failures)")
    return int(bool(failures))


class IsaCase(NamedTuple):
    cpu: str
    argv: list[str]
    expected: bytes | None
    mode: str


def isa_observation(arm, provider, case, trace, execution):
    code, stdout, stderr = execution
    argv, expected = case.argv, case.expected
    if type(code) is not int or code or (stderr and not trace):
        raise ValueError(f"{arm} exit={code} stderr={stderr[:256]!r}")
    output = listing_bytes(stdout) if argv[0] == "/bin/ls" else stdout
    if argv[0] == "/bin/ls" and not output:
        raise ValueError(f"{arm} empty root listing")
    if expected is not None and output != expected:
        raise ValueError(output_difference(expected, output, arm))
    observation = dict(exit_code=code, stdout_sha256=hashlib.sha256(output).hexdigest(),
                       stderr_sha256=hashlib.sha256(stderr).hexdigest())
    if trace:
        observation["bindings"] = allocation_bindings(stderr, argv[0], Path(argv[0]).name, provider)
    return output, observation


def isa_program_pair(qemu, case, library, timeout, trace, capture=None):
    """Run the same guest twice. Only the candidate gets the mode and library."""
    outputs = {}
    observations = {}
    for arm, provider in (("host", host_libc()), ("preload", library)):
        options = ["-cpu", case.cpu]
        if arm == "preload":
            options.extend(["-E", f"FRANKENLIBC_MODE={case.mode}", "-E", f"LD_PRELOAD={library}"])
        if trace:
            options.extend(["-E", "LD_DEBUG=bindings"])
        result = subprocess.run([qemu, *options, *case.argv], env={"LC_ALL": "C", "PATH": os.defpath},
                                timeout=timeout, capture_output=True)
        if capture is not None:
            for stream in ("stdout", "stderr"):
                with (capture / f"{arm}.{stream}").open("xb") as file:
                    file.write(getattr(result, stream))
        outputs[arm], observations[arm] = isa_observation(
            arm, provider, case, trace, (result.returncode, result.stdout, result.stderr))
    if outputs["host"] != outputs["preload"]:
        raise ValueError(output_difference(outputs["host"], outputs["preload"], "guest comparison"))
    return observations


def isa_programs(corpus):
    return (
        (["/bin/echo", "baseline-isa"], b"baseline-isa\n"),
        (["/bin/ls", "-la", "/"], None),
        (["/usr/bin/sort", str(corpus)], b"apple\nfig\npear\n"),
        (["/usr/bin/python3", "-c", "print(sum(range(100)))"], b"4950\n"),
    )


def isa_inputs(qemu, library, corpus):
    inputs = [qemu, *(argv[0] for argv, _ in isa_programs(corpus))]
    return {p: file_digest(p) for p in inputs} | {
        str(p): file_digest(p, plugin=True) for p in (library, host_libc(), corpus)}


def baseline_isa_programs(directory, qemu, library, checksum, timeout, *cpus):
    """Keep normal runs and loader probes separate, including for non-PIE Python."""
    qemu = shutil.which(qemu)
    timeout = float(timeout)
    if not qemu or not cpus or len(set(cpus)) != len(cpus) or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("invalid emulator, CPU list or timeout")
    library = Path(library).resolve(strict=True)
    # ld.so splits LD_PRELOAD on colons and whitespace. The observed library
    # must be the single object whose bytes were fingerprinted.
    if (re.search(r"[:\s]", str(library)) or library.samefile(host_libc())
            or file_digest(library, plugin=True) != checksum):
        raise ValueError("missing or changed ISA interposer")
    corpus = directory / "sort.in"
    programs = isa_programs(corpus)
    before = isa_inputs(qemu, library, corpus)
    claim_run = os.environ.get("FLC_CLAIM_RECON_RUN_ID")
    cases = [IsaCase(cpu, argv, expected, mode) for cpu in cpus
             for argv, expected in programs for mode in ("strict", "hardened")]
    errors = 0
    with (directory / "programs.jsonl").open("x") as log:
        for number, case in enumerate(cases):
            row = dict(cpu=case.cpu, argv=case.argv, mode=case.mode, library=str(library), qemu=qemu, inputs=before)
            for phase, trace in (("run", False), ("probe", True)):
                capture = None
                if claim_run:
                    row["claim_run"] = claim_run
                    capture = directory / f"guest-{number}-{phase}"
                    capture.mkdir()
                try:
                    row[phase] = isa_program_pair(qemu, case, library, timeout, trace, capture)
                except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
                    row[phase] = dict(error=str(exc))
                    print(f"FAIL: cpu={case.cpu} mode={case.mode} {case.argv[0]} {phase}: {exc}", file=sys.stderr)
                    errors += 1
            print(json.dumps(row), file=log, flush=True)
    if isa_inputs(qemu, library, corpus) != before or before[str(library)] != checksum:
        raise ValueError("baseline ISA inputs changed")
    if errors:
        raise ValueError(f"{errors} failed ISA program comparisons")
    print(f"PASS: {len(cases)} ISA program cases matched host output and providers")


def differential_outputs(baseline, candidate, labels):
    """Keep row order and line endings significant, including the final newline."""
    host = baseline.splitlines(keepends=True)
    if (not labels or len(set(labels)) != len(labels)
            or [line.partition(b": ")[0] for line in host] != labels
            or any(b": " not in line or not line.endswith(b"\n") for line in host)):
        raise ValueError("incomplete or misordered glibc output")
    actual = candidate.splitlines(keepends=True)
    matching = sum(left == right for left, right in zip(host, actual))
    return dict(total_test_lines=len(host), matching_lines=matching,
                divergent_lines=max(len(host), len(actual)) - matching,
                parity_pct=round(100 * matching / max(len(host), len(actual)), 2))


def differential_glibc(directory, library):
    """Build once on RCH, then observe the same caller with and without interposition."""
    from ws8_build import digest, fixture_runtime_accounting, matches_digest, remote_caller

    source = directory / "differential_test.c"
    binary = directory / "caller/probe"
    report = dict(schema_version="v1", run_id=directory.name, test_binary=str(binary),
                  baseline="host glibc", subject="FrankenLibC (LD_PRELOAD)",
                  library=str(library), status="FAIL")
    try:
        report["library_sha256"] = digest(library)
        expected = os.environ.get("E2E_EXPECTED_LIBRARY_SHA256")
        if expected and not matches_digest(expected, report["library_sha256"]):
            raise ValueError("changed library pin")
        labels = re.findall(rb'^    printf\("([a-zA-Z0-9_]+): ', source.read_bytes(), re.M)
        if len(labels) != 44:
            raise ValueError("unexpected differential test inventory")
        command = ["gcc", "-std=c11", "-O0", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
                   "caller.c", "-lm", "-o", "probe"]
        report["compilation"] = remote_caller(directory, {"caller.c": source}, command)
        env = {"LC_ALL": "C", "PATH": os.defpath}
        linked = subprocess.check_output(["ldd", binary], text=True, env=env, timeout=10)
        libraries = {parts[0]: Path(parts[2]).resolve(strict=True) for line in linked.splitlines()
                     if len(parts := line.split()) >= 3 and parts[1] == "=>"}
        libc, libm = libraries["libc.so.6"], libraries["libm.so.6"]
        if not libc.samefile(host_libc()) or any(library.samefile(host) for host in (libc, libm)):
            raise ValueError("expected independent host and candidate libraries")
        math = {"sqrt", "pow", "sin", "fabs", "ceil", "floor"}
        symbols = {label.split(b"_")[0].decode("ascii") for label in labels} | {"printf"}
        host = {s: libm if s in math else libc for s in symbols}
        hashes = {libc: digest(libc), libm: digest(libm), library: report["library_sha256"],
                  binary: report["compilation"]["executable_sha256"]}
        report["sha256"] = {str(path): sha for path, sha in hashes.items()}
        outputs = {}
        with (directory / "trace.jsonl").open("x") as trace:
            for arm in ("baseline", "strict", "hardened"):
                prefix = directory / f"{arm}.bindings"
                settings = dict(env, LD_DEBUG="bindings", LD_DEBUG_OUTPUT=str(prefix))
                providers = host
                runtime = directory / f"{arm}.runtime.jsonl"
                if arm != "baseline":
                    providers = dict.fromkeys(symbols, library)
                    settings.update(LD_PRELOAD=str(library), FRANKENLIBC_MODE=arm, FRANKENLIBC_LOG=str(runtime))
                with subprocess.Popen([binary], env=settings, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
                    try:
                        stdout, stderr = child.communicate(timeout=30)
                    except subprocess.TimeoutExpired:
                        child.kill()
                        raise
                (directory / f"{arm}.txt").write_bytes(stdout)
                (directory / f"{arm}.stderr").write_bytes(stderr)
                report[f"{arm}_exit"] = child.returncode
                if child.returncode or stderr:
                    raise ValueError(f"{arm} exited {child.returncode} or emitted diagnostics")
                loader = Path(f"{prefix}.{child.pid}")
                bindings = program_bindings(loader.read_bytes(), binary, providers)
                observation = dict(arm=arm, pid=child.pid, providers=bindings, trace=loader.name,
                                   stdout_sha256=hashlib.sha256(stdout).hexdigest(), trace_sha256=digest(loader))
                if arm != "baseline":
                    observation["runtime"] = fixture_runtime_accounting(runtime, arm, child.pid)
                print(json.dumps(observation), file=trace)
                outputs[arm] = stdout
        comparisons = {mode: differential_outputs(outputs["baseline"], outputs[mode], labels)
                       for mode in ("strict", "hardened")}
        report["comparisons"] = comparisons
        for field in ("total_test_lines", "matching_lines", "divergent_lines"):
            report[field] = sum(row[field] for row in comparisons.values())
        report["parity_pct"] = round(100 * report["matching_lines"] /
                                     (report["matching_lines"] + report["divergent_lines"]), 2)
        for mode, counts in comparisons.items():
            if counts["divergent_lines"]:
                raise ValueError(output_difference(outputs["baseline"], outputs[mode], mode))
        if any(not matches_digest(digest(path), sha) for path, sha in hashes.items()):
            raise ValueError("differential caller or provider changed")
        report["status"] = "PASS"
    except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
        report["reason"] = str(error)
        print(f"FAIL: {error}", file=sys.stderr)
    with (directory / "report.json").open("x") as stream:
        json.dump(report, stream, indent=2)
    print(f"check_differential_glibc: {report['status']}")
    return int(report["status"] != "PASS")


if __name__ == "__main__":
    try:
        if sys.argv[1:] == ["rlimit"]:
            rlimit_startup()
            raise SystemExit(0)
        action, filename, *args = sys.argv[1:]
        if action == "baseline-isa" and len(args) >= 5:
            baseline_isa_programs(Path(filename), *args)
        elif action == "python-profile" and len(args) >= 4:
            result = python_profile(Path(filename), *args)
            for mode, row in result["modes"].items():
                print(mode, row["profile_exit"], row["median_ns"] or 0)
        elif action == "latency":
            raise SystemExit(latency_gate(filename, args))
        elif action == "record" and args:
            print(record(Path(filename), args))
        elif action == "verify" and len(args) == 1:
            verify(Path(filename), args[0])
        elif action == "plan" and len(args) == 1:
            print(json.dumps(startup_plan(filename, args[0]), sort_keys=True))
        elif action == "replay" and len(args) >= 2:
            for mode, label, argv in replay_commands(Path(filename), args[0], args[1:]):
                program = argv[list(executable_indices(argv))[-1]]
                # Report a missing optional inner tool as an unrun case even
                # when the shell that would have launched it is installed.
                for helper in HELPERS.get(label, ()):
                    if not shutil.which(helper):
                        program = helper
                        break
                for field in (str(len(argv)), mode, label, program, *argv):
                    sys.stdout.buffer.write(field.encode() + b"\0")
        else:
            raise ValueError("expected python-profile DIR LIB TIMEOUT FREQUENCY COMMAND..., "
                             "record FILE COMMAND..., verify FILE SHA256, plan RUN_DIR HOSTNAME, "
                             "replay RUN_DIR HOSTNAME CASE..., rlimit, latency GATE [--out-dir DIR] "
                             "or baseline-isa DIR QEMU LIB SHA256 TIMEOUT CPU...")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"startup_workload: {error}")
