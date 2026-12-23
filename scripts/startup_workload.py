"""Bind paired startup measurements to the command actually timed."""

import csv
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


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


if __name__ == "__main__":
    try:
        action, filename, *args = sys.argv[1:]
        if action == "record" and args:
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
            raise ValueError("expected record FILE COMMAND..., verify FILE SHA256, plan RUN_DIR HOSTNAME "
                             "or replay RUN_DIR HOSTNAME CASE...")
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise SystemExit(f"startup_workload: {error}")
