"""Build identity and provider checks shared by the standalone WS8 runners."""

import hashlib
import hmac
import json
import math
import os
import pathlib
import re
import resource
import secrets
import select
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from collections import Counter
from contextlib import ExitStack, closing, contextmanager
from typing import Any, NamedTuple

from audit_abi_exports import compare, parse_elf, read_library, release_elf_errors
from link_standalone import (
    Export, INTERPRETER_ALIASES, PACKAGED_SONAMES, dynamic, executable_entry, inspect, inspect_interpreter, inspect_startup,
    installed_runtime, link_providers, pie_command,
)

ROOT = pathlib.Path(__file__).resolve().parents[1]
ELF_MACHINES = {"x86_64": "Advanced Micro Devices X86-64", "aarch64": "AArch64"}
HOST_LIBRARY = re.compile(r"^(?:lib(?:c|pthread|dl|m|rt|util|anl|resolv|gcc_s|crypt|mvec)[.-]|ld-linux|ld-musl)")
REQUIRED_PROVIDERS = {"malloc", "free", "calloc", "realloc", "strlen", "memcpy", "memmove", "strcmp", "snprintf",
                      "__frankenlibc_healing_action_count", "__frankenlibc_is_runtime_ready"}
REQUIRED_CHECKS = {
    "string_pipeline": {"copy_exact", "length_exact", "overlap_move"},
    "memory_lifecycle": {"calloc_zeroed", "realloc_grow_preserves", "realloc_shrink_preserves"},
    "format_stdio": {"format_exact", "format_truncation"},
    "edge_boundary": {"format_zero_capacity", "empty_format", "empty_string", "zero_allocation_then_live_allocation"},
    "error_handling": {"null_strlen_healed", "foreign_free_healed", "double_free_allocation", "double_free_healed"},
}
FEATURES = ["owned-tls-cache", "owned-unwind-stub", "standalone"]
LIBRARY_COMMAND = [
    "cargo", "build", "-j", "1", "--locked", "-Z", "checksum-freshness", "-Z", "build-std=std,panic_abort",
    "--config", 'target.x86_64-unknown-linux-gnu.linker="scripts/link_replacement.py"',
    "-p", "frankenlibc-abi", "--lib", "--release", "--features", ",".join(FEATURES),
]
LOADER_COMMAND = ["cargo", "build", "-Z", "checksum-freshness", "--release",
                  "--manifest-path", "tools/ld_frankenlibc/Cargo.toml"]
ARM_TARGET = "aarch64-unknown-linux-gnu"
ARM_INTERPOSE_COMMAND = [
    "cargo", "build", "-j", "1", "--locked", "-Z", "checksum-freshness", "--release",
    "--target", ARM_TARGET, "-p", "frankenlibc-abi", "--lib",
]
ARM_LIBRARY_COMMAND = [
    "cargo", "build", "-j", "1", "--locked", "-Z", "checksum-freshness", "-Z", "build-std=std,panic_abort",
    "--target", ARM_TARGET, "--config", f'target.{ARM_TARGET}.linker="scripts/link_replacement.py"',
    "--config", f'target.{ARM_TARGET}.rustflags=["-Z","threads=4","-Cllvm-args=-enable-tlsdesc",'
    '"-Z","unstable-options","-C","linker-features=+lld","-Clink-arg=--frankenlibc-aarch64"]',
    "-p", "frankenlibc-abi", "--lib", "--release", "--features", ",".join(FEATURES),
]
ARM_LOADER_COMMAND = [
    *LOADER_COMMAND, "--target", ARM_TARGET, "--config", f'target.{ARM_TARGET}.linker="aarch64-linux-gnu-gcc"',
    # Outlined atomics pull in compiler-rt's getauxval probe before libc exists.
    "--config", f'target.{ARM_TARGET}.rustflags=["-Z","threads=4","-Cllvm-args=-enable-tlsdesc",'
    '"-Ctarget-feature=-outline-atomics"]',
]
INPUTS = [
    "Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain.toml", "support_matrix.json",
    "packaging_spec.json", ".cargo", "crates", "tools", "tests/conformance",
    "tests/integration/fixture_malloc.c", "tests/integration/allocator_provider.h",
    "tests/integration/fixture_termios_versions.c", "tests/integration/fixture_membrane_access.c",
    "scripts/check_membrane_access.py", "scripts/startup_workload.py",
    "tests/integration/fixture_cxx_runtime.cpp",
    "tests/integration/fixture_cancel_forced_unwind.cpp", "tests/integration/ws8_maps.hpp",
    "scripts/check_aarch64_crosscompile.sh", "scripts/generate_host_delegation_census.py",
    "scripts/check_distribution_packaging_contract.sh",
    "scripts/check_soak_artifact_freshness.sh", "scripts/check_ws8_e2e_standalone_verification.sh",
    "scripts/check_ws8_real_workloads_e2e.sh", "scripts/ws8_build.py", "scripts/link_standalone.py",
    "scripts/link_replacement.py", "scripts/audit_abi_exports.py", "scripts/rch_build_preflight.sh",
    "scripts/generate_runtime_env_inventory.py", "scripts/generate_support_matrix_maintenance.py",
    "packaging/build-deb.sh", "packaging/test-deb-install.sh",
]

MIN_RAM_MIB = 12 * 1024
MIN_DISK_GIB = 20
# The Linux workers' sbh check rejects volumes below 14% even when many
# GiB remain. The root filesystem and Cargo build volume can differ.
MIN_DISK_RATIO = 0.14
MAX_RELEASE_RSS_KIB = 6 * 1024 * 1024
RSS_LIMIT_ACTIONS = ("stop_requested", "over_limit_at_exit")
INTERPOSE_LIB = "libfrankenlibc_abi.so"
RUSTC_WRAPPER = "scripts/rch_build_preflight.sh"
COMPILER_DRIVER = "scripts/ws8_build.py"
CODEGEN_MANIFEST = "tools/abi_codegen/Cargo.toml"
CODEGEN_INPUTS = {
    CODEGEN_MANIFEST: "codegen_manifest_sha256",
    "tools/abi_codegen/Cargo.lock": "codegen_lock_sha256",
    "tools/abi_codegen/src/main.rs": "codegen_driver_sha256",
}
CODEGEN_UNITS = (1, 4, 8, 16)


def build_disk_headroom(capabilities):
    """Return bytes available for growth on the tightest reserved filesystem.

    RCH omits the ledger when there are no active reservations. Each row
    already aggregates the live budgets and largest floor on one filesystem.
    """
    if not isinstance(capabilities, dict):
        raise ValueError("missing_build_disk_capabilities")
    ledger = capabilities.get("build_disk_reservations_v1", [])
    if not isinstance(ledger, list):
        raise ValueError("invalid_build_disk_reservations")
    limits = []
    for entry in ledger:
        if not isinstance(entry, dict):
            raise ValueError("invalid_build_disk_reservations")
        values = [entry.get(key) for key in ("free_bytes", "reserved_bytes", "floor_bytes")]
        if any(type(value) is not int or value < 0 for value in values):
            raise ValueError("invalid_build_disk_reservations")
        free, reserved, floor = values
        limits.append(max(0, free - reserved - floor))
    return min(limits, default=None)


def build_cpu_headroom(capabilities):
    """Worker-wide reservations already include this dispatcher's builds."""
    if "build_cpu_reservation_v1" not in capabilities:
        return None  # Older workers expose only the daemon's slot counts.
    cpu = capabilities["build_cpu_reservation_v1"]
    if not isinstance(cpu, dict):
        raise ValueError("invalid_build_cpu_reservation")
    capacity, reserved = cpu.get("capacity_slots"), cpu.get("reserved_slots")
    if type(capacity) is not int or capacity <= 0 or type(reserved) is not int or reserved < 0:
        raise ValueError("invalid_build_cpu_reservation")
    return max(0, capacity - reserved)


def standalone_rust_components(arch):
    """The library rebuilds std from source. The cross loader uses rustup's target std."""
    # Only the dispatcher needs to read the pin. Workers also import this module.
    try:
        import tomllib
    except ModuleNotFoundError as exc:
        raise ValueError("standalone preflight requires Python 3.11 or newer") from exc
    channel = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    toolchain = f"{channel}-x86_64-unknown-linux-gnu"
    required = [f"{toolchain}:rust-src"]
    if arch == "aarch64":
        required.append(f"{toolchain}:rust-std-{ARM_TARGET}")
    return required


def release_workers(daemon, db, now, requested, reports, *, required_components=()):
    """Use RCH's absolute memory sample. Its pressure percentage includes swap and dirty pages."""
    if daemon["admission"]["admission_closed"] is not False:
        raise ValueError("rch_admission_closed")
    capabilities = {}
    for report in reports:
        name = report["id"]
        if name in capabilities:
            raise ValueError("duplicate_worker_capabilities")
        capabilities[name] = report.get("capabilities")
    rows = []
    seen = set()
    for worker in daemon["workers"]:
        name = worker["id"]
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", name):
            raise ValueError("invalid_worker_id")
        if requested and name not in requested:
            continue
        if name in seen:
            raise ValueError("duplicate_worker_id")
        seen.add(name)
        used, slots = worker.get("used_slots"), worker.get("total_slots")
        disk = worker.get("pressure_build_disk_free_gb")
        total = worker.get("pressure_build_disk_total_gb")
        if type(disk) not in (float, int) or not math.isfinite(disk):
            disk = None
        ratio = worker.get("pressure_disk_free_ratio")
        if total is not None:
            ratio = (disk / total if disk is not None and type(total) in (float, int)
                     and math.isfinite(total) and total > 0 else None)
        if type(ratio) not in (int, float) or not 0 <= ratio <= 1:
            ratio = None
        sample = db.execute(
            "SELECT timestamp, memory_available_mb FROM telemetry_snapshots "
            "WHERE worker_id = ? ORDER BY timestamp DESC, id DESC LIMIT 1", (name,)
        ).fetchone()
        stamp, ram = sample or (None, None)
        # RCH accounts for reservations separately from the physical sbh ratio.
        # Record both even when a different threshold blocks the worker.
        headroom = cpu_slots = None
        try:
            report = capabilities.get(name)
            headroom = build_disk_headroom(report)
            cpu_slots = build_cpu_headroom(report)
            capacity_error = None
        except ValueError as exc:
            capacity_error = str(exc)
        components = report.get("rustup_components") if isinstance(report, dict) else None
        if not isinstance(components, list):
            components = []
        missing = [item for item in required_components if item not in components]
        if worker["status"] != "healthy" or worker.get("circuit_state") != "closed":
            reason = "unhealthy"
        elif type(used) is not int or type(slots) is not int or used < 0 or slots < 0:
            reason = "invalid_slots"
        elif used >= slots:
            reason = "busy"
        elif worker.get("pressure_telemetry_fresh") is not True or type(stamp) is not int or not 0 <= now - stamp <= 120:
            reason = "stale_or_missing_telemetry"
        elif disk is None or disk < MIN_DISK_GIB:
            reason = "insufficient_build_disk"
        elif ratio is None:
            reason = "missing_build_disk_ratio"
        elif ratio < MIN_DISK_RATIO:
            reason = "build_disk_pressure"
        elif type(ram) is not int or ram < MIN_RAM_MIB:
            reason = "insufficient_ram"
        elif worker.get("pressure_state") != "healthy":
            reason = "worker_pressure"
        elif capacity_error:
            reason = capacity_error
        elif headroom is not None and headroom < MIN_DISK_GIB * 2**30:
            reason = "insufficient_unreserved_build_disk"
        elif cpu_slots == 0:
            reason = "worker_cpu_reserved"
        elif missing:
            reason = "missing_standalone_rust_components"
        else:
            reason = "eligible"
        row = {"worker_id": name, "reason": reason, "available_mib": ram,
               "build_disk_headroom_bytes": headroom, "build_cpu_available_slots": cpu_slots,
               "disk_free_gib": disk, "disk_free_ratio": ratio, "sample_time": stamp}
        if required_components:
            row["missing_rust_components"] = missing
        rows.append(row)
    return rows


def select_release_worker(rows):
    # Prefer the largest percentage margin above the worker's sbh floor.
    return max((row for row in rows if row["reason"] == "eligible"), default=None,
               key=lambda row: (row["disk_free_ratio"] or 0, row["disk_free_gib"],
                                row["available_mib"], row["worker_id"]))


def release_admission(rows, space):
    """Use the same decision for the capacity CLI and the actual build."""
    best = select_release_worker(rows)
    if best is None:
        return dict(status="blocked", reason="no_eligible_worker", worker_id=None)
    if not space["executed"] or space["exit_code"] != 0 or space.get("timed_out"):
        return dict(status="blocked", reason="dispatcher_disk_check_failed", worker_id=None)
    return dict(status="pass", reason="eligible", worker_id=best["worker_id"])


def worker_available_kib():
    """Recheck on the selected Linux worker after queueing and transferring the tree."""
    for line in pathlib.Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            available = int(line.split()[1])
            break
    else:
        raise ValueError("missing MemAvailable")
    # A worker in a cgroup can see host memory it cannot allocate.
    root = pathlib.Path("/sys/fs/cgroup")
    for line in pathlib.Path("/proc/self/cgroup").read_text().splitlines():
        if line.startswith("0::/"):
            group = (root / line[4:]).resolve()
            while group.is_relative_to(root):
                limit = group / "memory.max"
                if limit.is_file() and (value := limit.read_text().strip()) != "max":
                    used = int((group / "memory.current").read_text())
                    available = min(available, max(0, int(value) - used) // 1024)
                group = group.parent
    return available


def release_preflight(arch, trace, commit, *, standalone=False):
    """Choose one eligible worker before transferring sources. RCH still owns final admission."""
    row = {"trace_id": trace, "bead_id": "bd-reality-202609-lx578q.88", "source_commit": commit,
           "profile": "release", "target": f"{arch}-unknown-linux-gnu", "worker_id": None,
           "event": "preflight", "timestamp": int(time.time()), "status": "blocked",
           "min_available_mib": MIN_RAM_MIB, "min_build_disk_gib": MIN_DISK_GIB,
           "min_build_disk_ratio": MIN_DISK_RATIO}
    try:
        required = standalone_rust_components(arch) if standalone else []
        if standalone:
            row.update(standalone=True, required_rust_components=required)
        status = json.loads(subprocess.check_output(
            ["rch", "--json", "status", "--workers"], timeout=15, text=True))
        if status["success"] is not True:
            raise ValueError("rch_status_failed")
        capabilities = json.loads(subprocess.check_output(
            ["rch", "--json", "workers", "capabilities"], timeout=15, text=True))
        if capabilities["success"] is not True:
            raise ValueError("rch_capabilities_failed")
        # RCH's daemon persists these snapshots in its platform data directory.
        data = (pathlib.Path.home() / "Library/Application Support/com.rch.rch" if os.uname().sysname == "Darwin"
                else pathlib.Path(os.environ.get("XDG_DATA_HOME") or pathlib.Path.home() / ".local/share") / "rch")
        path = data / "telemetry/telemetry.db"
        requested = os.environ.get("RCH_WORKER") or os.environ.get("RCH_WORKERS") or ""
        with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)) as db:
            rows = release_workers(status["data"]["daemon"], db, int(time.time()),
                                   {name.strip() for name in requested.split(",") if name.strip()},
                                   capabilities["data"]["workers"], required_components=required)
        # A healthy worker is insufficient if we cannot receive its outputs.
        # Retain both observations even when neither side has enough space.
        space = run_program("sbh", ["check", "--need", "20G"])
        row.update(candidates=rows, dispatcher_disk=space)
        row.update(release_admission(rows, space))
    except (OSError, sqlite3.Error, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        row["reason"] = f"rch_telemetry_unavailable: {exc}"
    log = ROOT / "target/conformance/rch_build_preflight.log.jsonl"
    log.parent.mkdir(exist_ok=True, parents=True)
    with log.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(row, sort_keys=True) + "\n")
    return row


def release_measurement_ok(rss, wall):
    return type(rss) is int and 0 < rss <= MAX_RELEASE_RSS_KIB and type(wall) is int and wall > 0


def worker_capacity_ok(base, available_kib):
    space = shutil.disk_usage(base)
    return (available_kib >= MIN_RAM_MIB * 1024 and space.free >= MIN_DISK_GIB * 2**30
            and space.total > 0 and space.free / space.total >= MIN_DISK_RATIO)


def codegen_args(units):
    """Keep the same release experiment across the interpose and standalone builds."""
    if type(units) is not int or units not in CODEGEN_UNITS:
        raise ValueError("unsupported_codegen_units")
    args = ["--config", f"profile.release.package.frankenlibc-abi.codegen-units={units}"]
    if units != 1:
        args.extend(["--config", 'profile.release.lto="thin"'])
    return args


def abi_library_command(library, units):
    """Keep the one-unit build intact and restrict ThinLTO experiments to the cdylib."""
    args = codegen_args(units)
    if units == 1:
        return library
    # Cargo skips cross-crate LTO if any requested output is an rlib.
    # The worker already runs inside an RCH job and can select the
    # cdylib directly without changing the workspace manifest.
    return ["cargo", "rustc", "--crate-type", "cdylib", *library[2:], *args]


def standalone_commands(arch, units):
    if arch == "x86_64":
        library, loader = LIBRARY_COMMAND, LOADER_COMMAND
    elif arch == "aarch64":
        library, loader = ARM_LIBRARY_COMMAND, ARM_LOADER_COMMAND
    else:
        raise ValueError("unsupported_build_architecture")
    return abi_library_command(library, units), loader


def interpose_args(capacity, units):
    """Measure the ABI compiler on the worker, excluding dependency builds and transfer."""
    if capacity["status"] != "pass" or capacity["target"] != "x86_64-unknown-linux-gnu":
        raise ValueError("interpose_requires_x86_64_capacity")
    if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", capacity["worker_id"])
            or not re.fullmatch(r"[0-9a-f]{40}", capacity["source_commit"])
            or not re.fullmatch(r"[0-9a-f]{32}", capacity["trace_id"])):
        raise ValueError("invalid_dispatch_identity")
    # RCH's Cargo lane provides the clean Git root, per-file receipts and
    # artifact retrieval. It recognizes cargo run but not cargo rustc.
    cargo = (["cargo", "build"] if units == 1 else
             ["cargo", "run", "--release", "--manifest-path", CODEGEN_MANIFEST, "--frozen", "--"])
    return [
        "exec", "--require-remote", "--worker", capacity["worker_id"],
        "--base", capacity["source_commit"], "--clean-overlay", "--no-overlay", "--source-content-receipt", "--",
        *cargo, "-j", "1", "--release", "--lib", "--locked",
        "-Z", "checksum-freshness", "-p", "frankenlibc-abi", "--message-format=json-render-diagnostics",
        "--config", f'build.rustc-wrapper="./{RUSTC_WRAPPER}"',
        "--config", f'env.FLC_RELEASE_TRACE="{capacity["trace_id"]}"',
        "--config", f'env.FLC_RELEASE_UNITS="{units}"',
        *codegen_args(units),
    ]


def compiler_codegen(command):
    """Keep repeated options visible, including overrides appended through RUSTFLAGS."""
    options = []
    args = iter(command[1:])
    for arg in args:
        if arg == "--crate-type" or arg.startswith("--crate-type="):
            kinds = next(args, "") if arg == "--crate-type" else arg.split("=", 1)[1]
            options.extend("crate-type=" + kind for kind in kinds.split(","))
            continue
        if arg.startswith("@"):
            # rustc expands response files after the wrapper sees argv.
            # Their contents cannot be inferred from this measurement.
            options.append("unverified-response-file")
            continue
        if arg in ("-C", "--codegen", "-Z"):
            option = next(args, "")
        elif arg.startswith(("-C", "-Z")):
            option = arg[2:]
        elif arg.startswith("--codegen="):
            option = arg.split("=", 1)[1]
        else:
            continue
        # rustc also accepts underscores in option names. Preserve duplicate
        # settings so an override cannot hide behind an earlier correct flag.
        key, sep, value = option.removeprefix("=").partition("=")
        key = key.replace("_", "-")
        if key in ("opt-level", "codegen-units", "lto", "linker-plugin-lto", "llvm-args",
                   "target-cpu", "target-feature", "threads", "no-parallel-llvm"):
            options.append(key + sep + value)
    return sorted(options)


def expected_compiler_codegen(units):
    # Cargo's requested profile alone cannot show what reached the ABI compiler.
    # All measured profiles use the workspace's four frontend threads and
    # the target's default ISA. Runtime-dispatched kernels remain legal.
    if type(units) is not int or units not in CODEGEN_UNITS:
        raise ValueError("unsupported_codegen_units")
    expected = [f"codegen-units={units}", "crate-type=cdylib", "llvm-args=-enable-tlsdesc",
                "opt-level=3", "threads=4"]
    if units == 1:
        expected.extend(["crate-type=staticlib", "crate-type=rlib"])
    else:
        expected.append("lto=thin")
    return sorted(expected)


def check_compiler_codegen(log, trace, units):
    expected = expected_compiler_codegen(units)
    samples = [line for line in log.splitlines() if line.startswith("FLC_CODEGEN:")]
    if samples != [f"FLC_CODEGEN:{trace}:{json.dumps(expected)}"]:
        raise ValueError(f"worker_codegen_mismatch: expected {expected}, observed {samples}")


def compiler_children(pid):
    """Any rustc thread can spawn cc, which can in turn spawn collect2 and ld."""
    try:
        for path in pathlib.Path(f"/proc/{pid}/task").glob("*/children"):
            try:
                yield from map(int, path.read_bytes().split())
            except OSError:
                continue  # Thread exited, or procfs lacks this optional file.
    except OSError:
        return  # The process itself exited during enumeration.


def stop_oversized_helpers(pid, fd):
    """Apply the same per-process RSS cap to live linker drivers and their children."""
    # Unlike our direct child, those PIDs can be reaped and reused mid-scan.
    # Pin both ends of each parent/child relationship before trusting PPid.
    if not hasattr(signal, "pidfd_send_signal"):
        return 0
    peak = 0
    pending = [(pid, fd)]
    seen = {pid}
    with ExitStack() as handles:
        while pending:
            parent, parent_fd = pending.pop()
            for child in compiler_children(parent):
                if child in seen:
                    continue
                seen.add(child)
                try:
                    child_fd = os.pidfd_open(child)
                    handles.callback(os.close, child_fd)
                    status = pathlib.Path(f"/proc/{child}/status").read_bytes()
                    owner = re.search(rb"^PPid:\s+(\d+)$", status, re.M)
                    exited = select.poll()
                    exited.register(parent_fd, select.POLLIN)
                    exited.register(child_fd, select.POLLIN)
                    if not owner or int(owner[1]) != parent or exited.poll(0):
                        continue
                    match = re.search(rb"^VmHWM:\s+(\d+) kB$", status, re.M)
                    if match and int(match[1]) > MAX_RELEASE_RSS_KIB:
                        signal.pidfd_send_signal(child_fd, signal.SIGKILL)
                        peak = max(peak, int(match[1]))
                    else:
                        pending.append((child, child_fd))
                except OSError:
                    # A helper can exit between any two reads. Never fall
                    # back to signalling a numeric helper PID.
                    continue
    return peak


def wait_abi_compiler(pid):
    """Stop a compiler or linker that exceeds the per-process release RSS budget."""
    # wait4 remains authoritative for short-lived peaks and child processes.
    # Poll the pidfd so normal exits don't pay a sampling interval in wall_ms.
    try:
        fd = os.pidfd_open(pid)
    except (AttributeError, OSError):
        fd = None
    requested = False
    sampled = 0
    try:
        poll = select.poll()
        if fd is not None:
            poll.register(fd, select.POLLIN)
        status_path = pathlib.Path(f"/proc/{pid}/status")
        while not poll.poll(100):
            if fd is None:
                # Older kernels have no pidfd. Reap only with wait4 so the
                # fallback retains the same peak measurement.
                exited, status, usage = os.wait4(pid, os.WNOHANG)
                if exited:
                    return status, max(sampled, usage.ru_maxrss), False
            try:
                status = status_path.read_bytes()
            except OSError:
                # The child can exit between polling and opening procfs.
                continue
            match = re.search(rb"^VmHWM:\s+(\d+) kB$", status, re.M)
            compiler_peak = int(match[1]) if match else 0
            sampled = max(sampled, compiler_peak)
            if compiler_peak > MAX_RELEASE_RSS_KIB:
                # This unreaped direct child's PID cannot have been reused.
                # Never signal Cargo, its process group, or sibling builds.
                os.kill(pid, signal.SIGKILL)
                requested = True
                break
            if fd is not None and (peak := stop_oversized_helpers(pid, fd)):
                # Let rustc reap its driver and report the real compiler exit.
                sampled = max(sampled, peak)
                requested = True
        _, status, usage = os.wait4(pid, 0)
        return status, max(sampled, usage.ru_maxrss), requested
    finally:
        if fd is not None:
            os.close(fd)


def run_abi_compiler(command, trace, library, units):
    """Run the worker's compiler with Cargo's standard streams and jobserver FDs."""
    observed = compiler_codegen(command)
    print(f"FLC_CODEGEN:{trace}:{json.dumps(observed)}", file=sys.stderr, flush=True)
    # Avoid consuming the worker's memory on a run we already know cannot
    # qualify. No compiler measurement or ELF receipt exists for this case.
    expected = expected_compiler_codegen(units)
    if observed != expected:
        print(f"worker_codegen_mismatch: expected {expected}, observed {observed}", file=sys.stderr)
        return 2
    start = time.monotonic_ns()
    pid = os.posix_spawnp(command[0], command, os.environ, setsigdef=(signal.SIGPIPE,))
    status, peak, requested = wait_abi_compiler(pid)
    # Retain the hundredths format. GNU time's %x can report zero for a
    # signal death, so use the same wait status for the sample and Cargo.
    seconds, hundredths = divmod((time.monotonic_ns() - start) // 10_000_000, 100)
    code = os.waitstatus_to_exitcode(status)
    if code < 0:
        code = 128 - code
    print(f"FLC_RELEASE:{trace}:{peak}:{seconds}.{hundredths:02d}:{code}", file=sys.stderr)
    if peak > MAX_RELEASE_RSS_KIB:
        action = "stop_requested" if requested else "over_limit_at_exit"
        print(f"FLC_RSS_LIMIT:{trace}:{MAX_RELEASE_RSS_KIB}:{action}", file=sys.stderr)
        # A short burst might only be visible at wait4. Preserve the actual
        # exit status above but don't let Cargo stage even a successful ELF.
        return code or 2
    if code == 0:
        # Bind the actual compiler output before Cargo stages it in release/.
        print(f"FLC_ELF:{trace}:{digest(library)}", file=sys.stderr)
    return code


def compiler_measurements(log, trace):
    pattern = re.compile(rf"FLC_RELEASE:{re.escape(trace)}:(\d+):(\d+)\.(\d{{2}}):(\d+)")
    samples = [line for line in log.splitlines() if line.startswith("FLC_RELEASE:")]
    if len(samples) != 1 or not (sample := pattern.fullmatch(samples[0])):
        raise ValueError("missing_or_ambiguous_worker_measurement")
    rss, seconds, hundredths, code = map(int, sample.groups())
    result = {"peak_rss_kib": rss, "wall_ms": seconds * 1000 + hundredths * 10,
              "compiler_exit_code": code}
    limits = [line for line in log.splitlines() if line.startswith("FLC_RSS_LIMIT:")]
    if limits:
        prefix = f"FLC_RSS_LIMIT:{trace}:{MAX_RELEASE_RSS_KIB}:"
        if (rss <= MAX_RELEASE_RSS_KIB or len(limits) != 1
                or limits[0] not in (prefix + action for action in RSS_LIMIT_ACTIONS)):
            raise ValueError("invalid_worker_rss_limit")
        result.update(rss_limit_kib=MAX_RELEASE_RSS_KIB, rss_limit_action=limits[0][len(prefix):])
    return result


def check_compiler_elf(log, trace, sha):
    hashes = [line for line in log.splitlines() if line.startswith("FLC_ELF:")]
    if len(hashes) != 1 or not matches_digest(hashes[0], f"FLC_ELF:{trace}:{sha}"):
        raise ValueError("worker_elf_mismatch")


STANDALONE_MEASUREMENTS = ("peak_rss_kib", "wall_ms", "compiler_exit_code",
                           "cargo_peak_rss_kib", "cargo_wall_ms")


def standalone_execution(build, cargo_peak, worker_id, target_dir):
    """Keep the original wrapper records and Cargo observations in the pair receipt."""
    # Keep duplicate and malformed markers too. Never reconstruct stderr from
    # the counters it is meant to check or include unrelated Cargo diagnostics.
    markers = "".join(line for line in build["stderr"].splitlines(keepends=True)
                      if line.startswith("FLC_"))
    return dict(worker_id=worker_id, target_dir=target_dir, command=build["command"],
                executed=build["executed"], timed_out=build.get("timed_out", False),
                exit_code=build["exit_code"], elapsed_seconds=build["elapsed_seconds"],
                cargo_peak_rss_kib=cargo_peak, stderr=markers)


def execution_digest(execution):
    return hashlib.sha256(json.dumps(execution, sort_keys=True, allow_nan=False).encode()).hexdigest()


def replay_standalone_execution(receipt):
    """Cross-check a successful transfer or installed pair against the worker's raw sample."""
    execution = receipt.get("library_execution")
    if not isinstance(execution, dict):
        raise ValueError("missing_standalone_execution")
    elapsed = execution.get("elapsed_seconds")
    target = execution.get("target_dir")
    if (execution.get("executed") is not True or execution.get("timed_out") is not False
            or type(execution.get("exit_code")) is not int or execution["exit_code"] != 0
            or execution.get("worker_id") != receipt["worker_id"] or execution.get("command") != receipt["command"]
            or not isinstance(target, str) or not pathlib.Path(target).is_absolute() or ".." in pathlib.Path(target).parts
            or not isinstance(elapsed, float) or elapsed <= 0 or not math.isfinite(elapsed * 1000)
            or not isinstance(execution.get("stderr"), str)
            or not matches_digest(receipt.get("library_execution_sha256"), execution_digest(execution))):
        raise ValueError("invalid_standalone_execution")
    log, trace = execution["stderr"], receipt["trace_id"]
    check_compiler_codegen(log, trace, receipt["codegen_units"])
    check_compiler_elf(log, trace, receipt["artifact_sha256"])
    observed = compiler_measurements(log, trace)
    observed.update(cargo_peak_rss_kib=execution.get("cargo_peak_rss_kib"), cargo_wall_ms=round(elapsed * 1000))
    for key in STANDALONE_MEASUREMENTS:
        if type(observed[key]) is not int or observed[key] != receipt[key]:
            raise ValueError(f"standalone_execution_mismatch: {key}")


def standalone_measurement_ok(row):
    # Keep the original ceiling on the largest child of the entire build
    # (including build-std). Only the wrapper measures the ABI invocation.
    return ("rss_limit_action" not in row and "rss_limit_kib" not in row
            and type(row.get("compiler_exit_code")) is int and row["compiler_exit_code"] == 0
            and release_measurement_ok(row.get("peak_rss_kib"), row.get("wall_ms"))
            and release_measurement_ok(row.get("cargo_peak_rss_kib"), row.get("cargo_wall_ms"))
            and row["wall_ms"] <= row["cargo_wall_ms"]
            and row["peak_rss_kib"] <= row["cargo_peak_rss_kib"])


def standalone_build_metrics(build, compiled, trace, cargo_peak, *, units=1):
    """Preserve available measurements on failure without certifying a partial library."""
    success = build["exit_code"] == 0 and not build.get("timed_out") and compiled.is_file()
    row = dict(status="blocked" if success else "failed", exit_code=build["exit_code"],
               cargo_peak_rss_kib=cargo_peak, cargo_wall_ms=round(build["elapsed_seconds"] * 1000),
               peak_rss_kib=None, wall_ms=None, compiler_exit_code=None,
               artifact_sha256=digest(compiled) if success else None,
               artifact_bytes=compiled.stat().st_size if success else None)
    try:
        row.update(compiler_measurements(build["stderr"], trace))
        if "rss_limit_action" in row:
            row.update(status="failed", reason="compiler_rss_limit_exceeded",
                       artifact_sha256=None, artifact_bytes=None)
            return row
        if success:
            check_compiler_elf(build["stderr"], trace, row["artifact_sha256"])
            check_compiler_codegen(build["stderr"], trace, units)
            if not standalone_measurement_ok(row):
                raise ValueError("invalid_or_over_budget_release_measurement")
            row["status"] = "built"
    except ValueError as exc:
        row["reason"] = str(exc)
    return row


def arm_cross_request(remote, units):
    """Pin one worker and one source identity for both links in the cross-compile gate."""
    codegen_args(units)  # Reject an unsupported profile before dispatch or source hashing.
    trace = secrets.token_hex(16)
    worker = "local"
    if remote:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, timeout=15).strip()
        capacity = release_preflight("aarch64", trace, commit)
        if capacity["status"] != "pass":
            raise SystemExit(json.dumps(capacity, sort_keys=True))
        worker = capacity["worker_id"]
    identity = source_identity()
    if remote and identity["source_commit"] != commit:
        raise ValueError("source_changed_during_preflight")
    return dict(identity=identity, worker_id=worker, trace_id=trace, codegen_units=units)


def arm_cross_fields(request, variant):
    if variant not in ("interpose", "standalone-replace"):
        raise ValueError("unknown AArch64 link profile")
    standalone = variant == "standalone-replace"
    units = request["codegen_units"]
    library = ARM_LIBRARY_COMMAND if standalone else ARM_INTERPOSE_COMMAND
    return dict(event="library_build", bead_id="bd-reality-202609-lx578q.88", **request["identity"],
                worker_id=request["worker_id"], trace_id=request["trace_id"], profile="release",
                target=ARM_TARGET, codegen_units=units, standalone=standalone, features=FEATURES if standalone else [],
                command=abi_library_command(library, units))


def run_arm_cross_link(request, variant, target, output):
    """One fresh Cargo target per flavor. Both links otherwise produce the same filename."""
    row = arm_cross_fields(request, variant)
    target.mkdir()
    compiled = target / ARM_TARGET / "release" / INTERPOSE_LIB
    env = dict(CARGO_TARGET_DIR=str(target), RUSTC_WRAPPER=str(ROOT / RUSTC_WRAPPER),
               FLC_RELEASE_TRACE=row["trace_id"], FLC_RELEASE_UNITS=str(row["codegen_units"]),
               CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc",
               AR_aarch64_unknown_linux_gnu="aarch64-linux-gnu-ar",
               CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="aarch64-linux-gnu-gcc")
    if row["standalone"]:
        env.update(CARGO_PROFILE_RELEASE_PANIC="immediate-abort",
                   CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=str(ROOT / "scripts/link_replacement.py"))
    if not worker_capacity_ok(target, worker_available_kib()):
        raise ValueError("worker_capacity_changed")
    build = run_cmd(row["command"], timeout=1800, env=env)
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    row.update(target_dir=str(target), **standalone_build_metrics(
        build, compiled, row["trace_id"], peak, units=row["codegen_units"]))
    with (output / f"{variant}.compiler.log").open("x") as stream:
        stream.write(build["stderr"])
    with (output / "library_build.jsonl").open("a") as stream:
        stream.write(json.dumps(row, sort_keys=True) + "\n")
    print(build["stdout"], end="")
    print(build["stderr"], end="", file=sys.stderr)
    if row["status"] != "built":
        raise ValueError(row.get("reason", "AArch64 release link failed"))


def verify_arm_cross_links(request, mode, evidence, products):
    """Replay the compiler evidence against the staged files, including after RCH transfer."""
    if mode not in ("link", "interpose-only"):
        raise ValueError("unknown AArch64 link mode")
    variants = [("interpose", "interpose_libfrankenlibc_abi.so")]
    if mode == "link":
        variants.append(("standalone-replace", "libfrankenlibc_replace.so"))

    def checked(path):
        if path.is_symlink() or not path.is_file() or path.stat().st_nlink != 1:
            raise ValueError(f"missing or indirect AArch64 evidence: {path}")
        return path

    samples = checked(evidence / "library_build.jsonl").read_bytes().splitlines()
    if len(samples) != len(variants):
        raise ValueError("missing or ambiguous AArch64 measurements")
    hashes = set()
    for (variant, filename), raw in zip(variants, samples, strict=True):
        row = worker_record(raw, "arm_measurement")
        log = checked(evidence / f"{variant}.compiler.log").read_text()
        library = checked(products / filename)
        sha = digest(library)
        if sha in hashes:
            raise ValueError("AArch64 interpose and standalone products are identical")
        hashes.add(sha)
        trace = request["trace_id"]
        check_compiler_elf(log, trace, sha)
        check_compiler_codegen(log, trace, request["codegen_units"])
        expected = dict(arm_cross_fields(request, variant), status="built", exit_code=0,
                        artifact_sha256=sha, artifact_bytes=library.stat().st_size,
                        **compiler_measurements(log, trace))
        if (not standalone_measurement_ok(row)
                or any(type(row.get(k)) is not type(v) or row[k] != v for k, v in expected.items())):
            raise ValueError(f"wrong AArch64 {variant} measurement")
        target = pathlib.Path(row["target_dir"])
        if not target.is_absolute() or target.name != variant or ".." in target.parts:
            raise ValueError("wrong AArch64 target directory")


def verify_interpose_output(log, row, library):
    """Join the RCH source proof to one freshly compiled Cargo cdylib and its retrieved ELF."""
    if row["exit_code"] != 0 or row["compiler_exit_code"] != 0 or "[RCH] local" in log:
        raise ValueError("remote_build_failed")
    marker = "[RCH] source content receipt: "
    receipts = []
    outputs = []
    for line in log.splitlines():
        if line.startswith(marker):
            receipts.append(worker_record(line[len(marker):], "source_receipt"))
        elif line.startswith("{") and line.endswith("}"):
            event = worker_record(line, "cargo_event")
            if event.get("reason") == "compiler-artifact" and event["target"]["name"] == "frankenlibc_abi":
                outputs.append(event)
    if len(receipts) != 1 or len(outputs) != 1:
        raise ValueError("missing_or_ambiguous_build_evidence")
    proof, output = receipts[0], outputs[0]
    if (proof["schema"] != "rch.source_content_receipt.v1"
            or proof["worker_id"] != row["worker_id"]
            or type(proof["command_exit_code"]) is not int or proof["command_exit_code"] != 0
            or proof["root_count"] != 1 or len(proof["roots"]) != 1):
        raise ValueError("wrong_worker_or_source_proof")
    root = proof["roots"][0]
    overlay = root["filter_policy"]["clean_overlay"]
    inputs = {"Cargo.lock": row["cargo_lock_sha256"], RUSTC_WRAPPER: row["wrapper_sha256"],
              COMPILER_DRIVER: row["compiler_driver_sha256"]}
    if row["codegen_units"] != 1:
        inputs.update({path: row.get(field) for path, field in CODEGEN_INPUTS.items()})
    measured = [entry for entry in root["files"] if entry["path"] in inputs]
    if (root["is_primary"] is not True or overlay["base_commit"] != row["source_commit"]
            or overlay["tree_object"] != row["git_tree_sha"] or overlay["overlay_paths"] != []
            or overlay.get("overlay_deletions") or len(measured) != len(inputs) or None in inputs.values()
            or {entry["path"]: entry["sha256"] for entry in measured} != inputs):
        raise ValueError("wrong_build_inputs")
    if (output["fresh"] is not False or output["profile"]["opt_level"] != "3"
            or output["profile"]["test"] is not False or output["features"] not in ([], ["default"])
            or "cdylib" not in output["target"]["crate_types"]
            or (row["codegen_units"] != 1 and output["target"]["crate_types"] != ["cdylib"])
            or not any(pathlib.Path(f).parts[-2:] == ("release", INTERPOSE_LIB)
                       for f in output["filenames"])):
        raise ValueError("cached_or_wrong_abi_build")
    if library.is_symlink() or not library.is_file():
        raise ValueError("missing_interpose_library")
    with library.open("rb") as stream:
        header = stream.read(64)
    if (len(header) != 64 or not header.startswith(b"\x7fELF\x02\x01")
            or header[16:20] != b"\x03\x00\x3e\x00"):
        raise ValueError("invalid_x86_64_shared_object")
    sha = digest(library)
    check_compiler_elf(log, row["trace_id"], sha)
    check_compiler_codegen(log, row["trace_id"], row["codegen_units"])
    return {"rch_build_id": proof["build_id"], "source_content_root": root["content_root"],
            "artifact_sha256": sha, "artifact_bytes": library.stat().st_size}


def build_interpose(directory, units=1):
    """Build one immutable revision including its lockfile and measuring wrapper."""
    if type(units) is not int or units not in CODEGEN_UNITS:
        raise ValueError("unsupported_codegen_units")
    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    if any(directory.iterdir()):
        raise ValueError("interpose_run_directory_not_empty")
    target = directory / "cargo-target"
    target.mkdir()  # A previous invocation must never supply this invocation's ELF.
    library = target / "release" / INTERPOSE_LIB
    try:
        commit, tree = subprocess.check_output(["git", "log", "-1", "--format=%H%n%T", "HEAD"],
                                               cwd=ROOT, timeout=15, text=True).splitlines()
    except subprocess.SubprocessError as exc:
        raise ValueError(f"source_identity_unavailable: {exc}") from exc
    capacity = release_preflight("x86_64", secrets.token_hex(16), commit)
    row = {key: capacity[key] for key in ("trace_id", "bead_id", "source_commit", "worker_id",
                                         "profile", "target")}
    # Admission is not a build result. An interrupted subprocess must never
    # leave the preflight's pass in library_build.jsonl via the finally block.
    row.update(status="blocked", reason="build_incomplete")
    row.update(event="interpose_build", git_head_sha=commit, git_tree_sha=tree,
               cargo_profile="release", target_triple=capacity["target"], standalone=False,
               codegen_units=units, features=[], target_dir=str(target), exit_code=None,
               artifact_sha256=None, peak_rss_kib=None, wall_ms=None)
    log_path = directory / "rch_build.log"
    with (directory / "library_build.jsonl").open("x") as telemetry:
        try:
            if capacity["status"] != "pass":
                row["reason"] = capacity["reason"]
                return row
            lock = ROOT / "Cargo.lock"
            if not lock.is_file() or lock.is_symlink():
                raise ValueError("missing_or_indirect_lockfile")
            # --no-overlay cannot include a local ABI edit. Check before
            # reserving a worker as well as after build and audit.
            if interpose_revision(ROOT) != (commit, tree):
                raise ValueError("source_changed_during_interpose_preflight")
            row.update(cargo_lock_sha256=digest(lock), wrapper_sha256=digest(ROOT / RUSTC_WRAPPER),
                       compiler_driver_sha256=digest(ROOT / COMPILER_DRIVER))
            if units != 1:
                row.update({field: digest(ROOT / path) for path, field in CODEGEN_INPUTS.items()})
            args = interpose_args(capacity, units)
            row["command"] = ["rch", *args]
            # A fresh local destination alone doesn't prevent a pooled remote
            # target from satisfying Cargo without executing the ABI wrapper.
            env = dict(os.environ, RCH_REQUIRE_REMOTE="1", RCH_DISABLE_TARGET_REUSE="1",
                       CARGO_TARGET_DIR=str(target), LC_ALL="C")
            allowlist = env.get("RCH_ENV_ALLOWLIST", "").split(",")
            if "CARGO_TARGET_DIR" not in allowlist:
                env["RCH_ENV_ALLOWLIST"] = ",".join(filter(None, [*allowlist, "CARGO_TARGET_DIR"]))
            with log_path.open("xb") as stream:
                row["exit_code"] = subprocess.run(["rch", *args], cwd=ROOT, env=env, stdout=stream,
                                                  stderr=subprocess.STDOUT, timeout=3900).returncode
            row["log_sha256"] = digest(log_path)
            log = log_path.read_text(errors="replace")
            try:
                row.update(compiler_measurements(log, row["trace_id"]))
            except ValueError:
                if row["exit_code"] == 0:
                    raise
            if "rss_limit_action" in row:
                raise ValueError("compiler_rss_limit_exceeded")
            if row["exit_code"] != 0:
                codes = sorted(set(re.findall(r"RCH-[EI]\d{3}", log)))
                raise ValueError(f"remote_build_failed: exit {row['exit_code']} {' '.join(codes)}".strip())
            row.update(verify_interpose_output(log, row, library))
            if not release_measurement_ok(row["peak_rss_kib"], row["wall_ms"]):
                raise ValueError("invalid_or_over_budget_release_measurement")
            # A different CGU count can change which .symver directives reach
            # the linker. Keep the measurements on drift, but no pass manifest.
            if interpose_revision(ROOT) != (commit, tree):
                raise ValueError("source_changed_during_interpose_build")
            audit = audit_staged_library(library, row["artifact_sha256"], "x86_64", directory,
                                         run_cmd, profile="interpose")
            if audit["status"] != "pass":
                row.update(status="fail", reason=audit["reason"], audit=audit)
                return row
            if interpose_revision(ROOT) != (commit, tree):
                raise ValueError("source_changed_during_interpose_audit")
            completed = dict(row, status="pass", reason="measured_interpose_build",
                             abi_audit_sha256=audit["sha256"],
                             elf_sha256=row["artifact_sha256"])
            with (directory / "binary_build_manifest.json").open("x") as manifest:
                manifest.write(json.dumps(completed, indent=2, sort_keys=True) + "\n")
            row = completed
        except (KeyError, ValueError, TypeError, OSError, subprocess.SubprocessError) as exc:
            row.update(status="blocked", reason=str(exc))
        finally:
            telemetry.write(json.dumps(row, sort_keys=True) + "\n")
    return row


def select_library_path(*, existing_only=False, e2e=False, fixtures=False):
    """Resolve an explicit test input or build a single measured interposer for the suite."""
    keys = ["FRANKENLIBC_SMOKE_LIB_PATH", "FRANKENLIBC_TEST_LIBRARY"]
    if e2e or fixtures:
        keys.append("FRANKENLIBC_E2E_LIB_PATH")
    if fixtures:
        keys.append("FRANKENLIBC_LIB")
    expected = os.environ.get("E2E_EXPECTED_LIBRARY_SHA256")
    supplied = {key: pathlib.Path(os.environ[key]).resolve(strict=True) for key in keys if os.environ.get(key)}
    if supplied:
        library = next(iter(supplied.values()))
        if not all(library.samefile(path) for path in supplied.values()):
            raise ValueError("conflicting library pins: " + ", ".join(supplied))
    elif expected or (fixtures and existing_only):
        raise ValueError("fixture replay requires an explicit library pin")
    elif existing_only:
        # The legacy CRT probe explicitly runs against an existing build.
        targets = [ROOT / "target", pathlib.Path(os.environ.get("CARGO_TARGET_DIR") or "/data/tmp/cargo-target")]
        for target in targets:
            candidate = target / "release" / INTERPOSE_LIB
            if candidate.is_file():
                library = candidate.resolve(strict=True)
                break
        else:
            raise ValueError("no existing interposer; set FRANKENLIBC_SMOKE_LIB_PATH")
    else:
        # Never let an ambient target/release file satisfy a fresh build.
        (ROOT / "target").mkdir(exist_ok=True)
        run = pathlib.Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="smoke-interpose-"))
        row = build_interpose(run)
        if row["status"] != "pass":
            raise ValueError(f"{row['reason']} (see {run / 'library_build.jsonl'})")
        if verify_interpose_build(run) != row:
            raise ValueError(f"interpose evidence changed: {run}")
        library = run / "cargo-target" / "release" / INTERPOSE_LIB

    # ld.so can ignore an invalid preload and still run the workload on
    # glibc. Check the actual DSO, including the two membrane entry points.
    # Callers also interpolate the canonical path into their JSON reports.
    if not library.is_file() or re.search(r'[:\s$"\\\x00-\x1f]', str(library)):
        raise ValueError(f"invalid smoke library path: {library}")
    if expected and not matches_digest(expected, digest(library)):
        raise ValueError(f"fixture library SHA-256 mismatch: {library}")
    return library


def require_smoke_exports(library):
    arch, symbols, _ = parse_elf(inspect(["readelf"], "-hW", "--dyn-syms", library))
    if arch != os.uname().machine:
        raise ValueError(f"wrong smoke library architecture: {arch}")
    names = {s.name for s in symbols if s.kind in ("FUNC", "IFUNC") and s.visibility == "DEFAULT"
             and (not s.version or s.default)}
    if missing := REQUIRED_PROVIDERS - names:
        raise ValueError(f"{library}: missing runtime exports: {sorted(missing)}")


def smoke_library(*, existing_only=False, e2e=False, fixtures=False):
    library = select_library_path(existing_only=existing_only, e2e=e2e, fixtures=fixtures)
    require_smoke_exports(library)
    return library


def interpose_revision(root):
    """Local source and inventory inputs must match the pinned remote checkout."""
    commit, tree = subprocess.check_output(
        ["git", "log", "-1", "--format=%H%n%T", "HEAD"], cwd=root, text=True, timeout=15
    ).splitlines()
    # --no-overlay builds HEAD. A clean remote tree cannot validate a local
    # edit that never reached the compiler, including a new Rust module.
    inputs = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo", "build.rs", "crates",
              "support_matrix.json", "tests/conformance/host_delegation_census.v1.json",
              "tests/conformance/packaging_spec.json", "tests/conformance/replacement_profile.json",
              "tests/conformance/reality_report.v1.json", "tests/conformance/semantic_contract_inventory.v1.json",
              "tests/conformance/runtime_env_inventory.v1.json", "scripts/audit_abi_exports.py",
              "scripts/link_standalone.py",
              "tests/integration/test_preload_release.py", "tests/integration/native_dns_fixture.py",
              "tests/integration/fixture_membrane_access.c",
              "scripts/check_membrane_access.py", "scripts/startup_workload.py", "scripts/check_differential_glibc.sh",
              "scripts/generate_runtime_env_inventory.py", "scripts/generate_support_matrix_maintenance.py",
              "scripts/generate_host_delegation_census.py", RUSTC_WRAPPER, COMPILER_DRIVER,
              *CODEGEN_INPUTS]
    dirty = subprocess.check_output(
        ["git", "--no-optional-locks", "status", "--porcelain", "--untracked-files=normal", "--", *inputs],
        cwd=root, text=True, timeout=30
    )
    if dirty:
        raise ValueError(f"uncommitted interpose inputs: {dirty.splitlines()[0]}")
    return commit, tree


def verify_interpose_build(directory, *, root=ROOT, units=1):
    """Recheck the requested configuration. Release callers always require one unit."""
    if type(units) is not int or units not in CODEGEN_UNITS:
        raise ValueError("unsupported_codegen_units")
    directory = directory.resolve(strict=True)
    target = directory / "cargo-target"
    library = target / "release" / INTERPOSE_LIB
    manifest = directory / "binary_build_manifest.json"
    telemetry = directory / "library_build.jsonl"
    log_path = directory / "rch_build.log"
    inventory = directory / "abi_audit.json"
    for path in (manifest, telemetry, log_path, library, inventory):
        if not path.is_file() or path.resolve() != path:
            raise ValueError(f"missing or indirect interpose input: {path}")
    if re.search(r"[:\s$]", str(library)):
        raise ValueError("ambiguous LD_PRELOAD path")

    row = worker_record(manifest.read_bytes(), "interpose_manifest")
    # Compare canonical JSON, including the distinction between false and 0.
    sample = worker_record(telemetry.read_bytes(), "interpose_telemetry")
    if json.dumps(row, sort_keys=True) != json.dumps(sample, sort_keys=True):
        raise ValueError("interpose_manifest_telemetry_mismatch")
    commit, tree = interpose_revision(root)
    expected = dict(event="interpose_build", status="pass", reason="measured_interpose_build",
                    profile="release", cargo_profile="release", features=[], standalone=False,
                    target="x86_64-unknown-linux-gnu", target_triple="x86_64-unknown-linux-gnu",
                    source_commit=commit, git_head_sha=commit, git_tree_sha=tree, target_dir=str(target),
                    codegen_units=units, exit_code=0, compiler_exit_code=0,
                    cargo_lock_sha256=digest(root / "Cargo.lock"), wrapper_sha256=digest(root / RUSTC_WRAPPER),
                    compiler_driver_sha256=digest(root / COMPILER_DRIVER))
    if units != 1:
        expected.update({field: digest(root / path) for path, field in CODEGEN_INPUTS.items()})
    for key, value in expected.items():
        if type(row.get(key)) is not type(value) or row[key] != value:
            raise ValueError(f"wrong interpose release field: {key}")
    if row.get("command") != ["rch", *interpose_args(row, units)]:
        raise ValueError("wrong_interpose_release_command")
    if not release_measurement_ok(row.get("peak_rss_kib"), row.get("wall_ms")):
        raise ValueError("invalid_or_over_budget_release_measurement")
    raw = log_path.read_bytes()
    if not matches_digest(row.get("log_sha256"), hashlib.sha256(raw).hexdigest()):
        raise ValueError("interpose_log_changed")
    log = raw.decode(errors="replace")
    observed = compiler_measurements(log, row["trace_id"])
    observed.update(verify_interpose_output(log, row, library))
    observed["elf_sha256"] = observed["artifact_sha256"]
    observed["abi_audit_sha256"] = verified_inventory_digest(
        inventory, library, observed["elf_sha256"], "x86_64", "interpose")
    for key, value in observed.items():
        if type(row.get(key)) is not type(value) or row[key] != value:
            raise ValueError(f"interpose worker evidence mismatch: {key}")
    return row


def verify_codegen_pair(candidate, baseline, units, *, root=ROOT):
    """Bind the comparison to two independent builds of the same committed inputs."""
    if units == 1:
        raise ValueError("expected a ThinLTO candidate")
    current = verify_interpose_build(candidate, root=root, units=units)
    previous = verify_interpose_build(baseline, root=root)
    if current["source_commit"] != previous["source_commit"]:
        raise ValueError("codegen builds are from different revisions")
    if (current["trace_id"] == previous["trace_id"]
            or current["rch_build_id"] == previous["rch_build_id"]
            or current["elf_sha256"] == previous["elf_sha256"]):
        raise ValueError("codegen comparison requires independent builds and distinct libraries")
    return {"candidate": current, "baseline": previous}


def source_paths(root):
    """Enumerate the same inputs in a checkout and in RCH's Git-free copy."""
    def raise_walk_error(error):
        raise error

    paths = set()
    for name in INPUTS:
        path = root / name
        if path.is_symlink():
            raise ValueError(f"indirect source input: {name}")
        if path.is_file():
            paths.add(name)
        elif path.is_dir():
            for directory, children, files in os.walk(path, onerror=raise_walk_error):
                parent = pathlib.Path(directory).relative_to(root)
                children[:] = [d for d in children if d not in (".git", "target", "__pycache__")]
                if any((root / parent / d).is_symlink() for d in children):
                    raise ValueError(f"indirect source directory under {parent}")
                for filename in files:
                    if name == ".cargo" and filename in ("credentials", "credentials.toml"):
                        continue
                    if parent == pathlib.Path("tests/conformance") and re.fullmatch(r".*-case-runner-.*\.bin", filename):
                        continue  # Local test executables excluded by .rchignore.
                    if (filename == "Cargo.lock" and name in ("tools", "crates")
                            and str(parent / filename) not in CODEGEN_INPUTS):
                        continue  # Untracked locks generated by other nested Cargo projects.
                    paths.add(str(parent / filename))
    return paths


def source_identity(requested=None, *, root=ROOT):
    """Only the caller needs Git. Both sides independently hash the source bytes."""
    if requested is not None and (not isinstance(requested, dict)
                                  or set(requested) != {"source_commit", "source_hash"}):
        raise ValueError("invalid requested source identity")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, timeout=60, text=True)

    try:
        names = source_paths(root)
        if requested is None:
            commit = git("rev-parse", "HEAD").strip()
            # Never silently narrow the previous Git-based coverage, even
            # for tracked files that a later ignore rule would now exclude.
            required = git("ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *INPUTS)
            missing = set(required.split("\0")) - {""} - names
            if missing:
                raise ValueError(f"source input missing from transfer inventory: {min(missing)}")
        else:
            commit = requested["source_commit"]
    except subprocess.SubprocessError as exc:
        raise ValueError(f"source_identity_unavailable: {exc}") from exc
    if not isinstance(commit, str) or not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", commit) or not names:
        raise ValueError("source_identity_unavailable")
    hasher = hashlib.sha256()
    for name in sorted(names):
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"not a regular source input: {name}")
        hasher.update(name.encode() + b"\0")
        # A fixed-length digest keeps file boundaries unambiguous for binary inputs.
        hasher.update(file_sha256(path))
    result = {"source_commit": commit, "source_hash": hasher.hexdigest()}
    if requested is not None and requested != result:
        raise ValueError("worker_source_mismatch")
    return result


def file_sha256(path):
    """Hash release libraries and RCH logs without an artifact-sized allocation."""
    content = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            content.update(block)
    return content.digest()


def digest(path):
    return file_sha256(path).hex()


def matches_digest(value, expected):
    return isinstance(value, str) and value.isascii() and hmac.compare_digest(value, expected)


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def worker_record(raw, kind):
    try:
        record = json.loads(raw, object_pairs_hook=unique_fields)
    except ValueError as exc:
        raise ValueError(f"invalid_{kind}: {exc}") from exc
    if not isinstance(record, dict):
        raise ValueError(f"invalid_{kind}: expected a JSON object")
    return record


def valid_caller_job(row):
    worker = row.get("worker_id")
    job = row.get("build_id")
    return (isinstance(worker, str) and bool(worker.strip())
            and ((type(job) is int and job > 0) or (isinstance(job, str) and bool(job.strip()))))


def caller_receipt(log, hashes, source_name="caller.c"):
    marker = "[RCH] source content receipt: "
    receipts = [worker_record(line[len(marker):], "caller_receipt")
                for line in log.splitlines() if line.startswith(marker)]
    if len(receipts) != 1 or "[RCH] local" in log:
        raise ValueError("expected one remote caller receipt")
    receipt = receipts[0]
    if (receipt.get("schema") != "rch.source_content_receipt.v1" or not valid_caller_job(receipt)
            or type(receipt.get("command_exit_code")) is not int
            or receipt["command_exit_code"] != 0 or type(receipt.get("root_count")) is not int
            or receipt["root_count"] != 1 or not isinstance(receipt.get("roots"), list)
            or len(receipt["roots"]) != 1):
        raise ValueError("invalid remote caller receipt")
    root = receipt["roots"][0]
    if (not isinstance(root, dict) or root.get("is_primary") is not True
            or not isinstance(root.get("files"), list) or not all(isinstance(item, dict) for item in root["files"])):
        raise ValueError("invalid remote caller root")
    remaining = dict(hashes)
    if source_name not in remaining:
        raise ValueError("missing caller source")
    for item in root["files"]:
        name = item.get("path")
        if name == ".rchignore":
            continue
        if (not isinstance(name, str) or name not in remaining
                or not matches_digest(item.get("sha256"), remaining.pop(name))):
            raise ValueError(f"unexpected or changed worker input: {name}")
    if remaining:
        raise ValueError(f"missing worker inputs: {sorted(remaining)}")
    return receipt


def compiler_identity(comments, driver):
    """Linked startup objects can contribute a different compiler's .comment."""
    name = pathlib.Path(driver).name
    if name == "rustc":
        pattern = r"rustc version "
    elif name in ("gcc", "g++"):
        pattern = r"GCC: "
    elif name in ("clang", "clang++"):
        pattern = r"(?:.* )?clang version "
    else:
        return driver
    versions = {line.partition("]")[2].strip() for line in comments.splitlines() if "]" in line}
    matches = [version for version in versions if re.match(pattern, version)]
    return matches[0] if len(matches) == 1 else driver


def fixture_compiler(probe, driver):
    # A missing .comment section is valid. readelf reports it on stderr
    # and exits successfully, leaving only the recorded driver to report.
    comments = subprocess.check_output(["readelf", "-p", ".comment", "--", str(probe)], text=True,
                                       stderr=subprocess.PIPE, timeout=10)
    return compiler_identity(comments, driver)


def probe_environment():
    """Keep the caller's loader settings out of both compilation and execution."""
    env = dict(os.environ, LC_ALL="C")
    for key in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"):
        env.pop(key, None)
    return env


def remote_caller(directory, inputs, command, log_name="rch.log", *, source_name="caller.c", object_only=False,
                  job_probe=False):
    """Stage a closed set of link inputs. Only the probe is a build output."""
    directory = directory.resolve(strict=True)
    build = directory / "caller"
    build.mkdir()
    hashes = {name: digest(path) for name, path in inputs.items()}
    for name, path in inputs.items():
        shutil.copyfile(path, build / name)
    (build / ".rchignore").write_text("/probe\n")
    log_path = directory / log_name
    # A probe used inside an RCH job runs on that worker. The enclosing
    # dispatch owns the receipt. Reusable fixtures and link objects always
    # need their own receipt, even when requested from another job.
    enclosing_job = job_probe and on_rch_worker()
    env = probe_environment()
    argv = command
    if not enclosing_job:
        env.update(RCH_CANONICAL_PROJECT_ROOT=str(directory), RCH_ALIAS_PROJECT_ROOT=str(directory),
                   RCH_REQUIRE_REMOTE="1")
        argv = ["rch", "exec", "--require-remote", "--source-content-receipt", "--", *command]
    with log_path.open("xb") as log:
        rc = subprocess.run(argv, cwd=build, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=300).returncode
    if rc:
        raise ValueError(f"remote caller compilation failed (exit {rc}), see {log_path}")
    if enclosing_job:
        origin = {"execution": "enclosing_rch_job"}
    else:
        receipt = caller_receipt(log_path.read_text(errors="replace"), hashes, source_name)
        origin = {"worker_id": receipt["worker_id"], "build_id": receipt["build_id"]}
    probe = build / "probe"
    if not probe.is_file() or probe.resolve() != probe or probe.stat().st_nlink != 1:
        raise ValueError("missing or indirect caller output")
    if object_only:
        if "-c" not in command or not re.search(r"^\s*Type:\s+REL\b", inspect(["readelf"], "-hW", probe), re.M):
            raise ValueError("expected a relocatable caller object")
    elif not os.access(probe, os.X_OK):
        raise ValueError("missing or indirect caller executable")
    for name, source in inputs.items():
        if not all(matches_digest(digest(path), hashes[name]) for path in (source, build / name)):
            raise ValueError(f"caller input changed during compilation: {name}")
    compiler = fixture_compiler(probe, command[0])
    result = dict(command=command, compiler=compiler, **origin,
                  input_sha256=hashes, source_sha256=hashes[source_name], log_sha256=digest(log_path))
    result["object_sha256" if object_only else "executable_sha256"] = digest(probe)
    return result


def build_c_caller(source, directory, *flags, log_name="rch.log", arch="x86_64"):
    cc = {"x86_64": ["gcc"], "aarch64": ["clang", "--target=aarch64-linux-gnu"]}[arch]
    command = [*cc, *flags, "-O2", "-Wall", "-Wextra", "-Werror", "caller.c", "-ldl", "-o", "probe"]
    return remote_caller(directory, {"caller.c": source}, command, log_name, job_probe=True)


def fixture_inputs(source):
    """Include the local headers and included C sources in the RCH transfer and replay checks."""
    inputs = {}
    pending = [source]
    while pending:
        path = pending.pop()
        if path.name in inputs:
            continue
        if path.is_symlink() or not path.is_file() or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", path.name):
            raise ValueError(f"invalid fixture input: {path}")
        inputs[path.name] = path
        for header in re.findall(r'^\s*#\s*include\s*"([^"]+)"', path.read_text(), re.M):
            if pathlib.Path(header).name != header:
                raise ValueError(f"expected a sibling fixture include: {header}")
            pending.append(source.parent / header)
    return inputs


def fixture_commands(source, spec):
    """The suite and its compilation gate must use the same flags."""
    name = source.stem
    compiler = "g++" if source.suffix == ".cpp" else "gcc"
    if spec is not None:
        if spec["id"] != name or ROOT / spec["source"] != source:
            raise ValueError(f"wrong fixture source: {source}")
        flags, libs = spec["compile_flags"], spec["link_flags"]
    else:
        # Filtered development fixtures need not yet have a spec entry.
        flags = ["-O2", "-Wall", "-Wextra"]
        libs = ["-pthread"] if compiler == "g++" or name.startswith("fixture_pthread") else []
        if name in ("fixture_setjmp_edges", "fixture_setjmp_nested"):
            flags.extend(["-std=c11", "-fPIE", "-pie", "-DFLC_VERIFY_SETJMP_PROVIDER"])
            libs.append("-ldl")
        if name == "fixture_hardened_first_heal":
            flags.append("-fno-builtin-strlen")
            libs.append("-Wl,-z,now")
    yield name, [compiler, *flags, source.name, "-o", "probe", *libs]
    if name == "fixture_hardened_first_heal":
        yield name + "_fork_signal_injector.so", [
            "gcc", "-O2", "-Wall", "-Wextra", "-fPIC", "-shared", "-DFRANKENLIBC_FORK_SIGNAL_INJECTOR",
            source.name, "-o", "probe", "-ldl", "-pthread",
        ]


def fixture_runtime_entries(path, mode):
    """Read the actual sink records, including mode on diagnostics as well as summaries."""
    from gentoo.log_parser import LogParser, ParseError
    from gentoo.log_validator import LogValidator

    if mode not in ("strict", "hardened"):
        raise ValueError(f"unknown fixture mode: {mode}")
    try:
        entries = list(LogParser(strict=True).parse_file(path))
    except ParseError as exc:
        raise ValueError(f"invalid runtime log: {exc}") from exc
    if not entries:
        raise ValueError("runtime log is empty")
    issues = LogValidator().validate(entries, expected_mode=mode)
    if issues:
        first = issues[0]
        raise ValueError(f"runtime log validation failed ({len(issues)} issues), "
                         f"line {first.line}: {first.message}")
    if not any(entry.event == "exit_summary" for entry in entries):
        raise ValueError("runtime log is missing exit_summary")
    return entries


def fixture_runtime_accounting(path, mode, pid):
    """Reconcile a single-process trace against a PID supplied by the launcher."""
    from gentoo.log_stats import RuntimeAccounting

    entries = fixture_runtime_entries(path, mode)
    accounting = RuntimeAccounting()
    for entry in entries:
        accounting.record(entry)
    report = accounting.report([pid])
    if not report["complete"]:
        reasons = report["issues"] + report["processes"][pid]["issues"]
        raise ValueError(f"incomplete runtime log for pid {pid}: {', '.join(reasons)}")

    return dict(pid=pid, runtime_records=len(entries), **report["exact"])


def fixture_verdict(stdout, fixture, mode):
    name = fixture["id"]
    expected = fixture.get("mode_expectations", {}).get(mode, {})
    if "expected_stdout" in expected and stdout != expected["expected_stdout"].encode():
        raise ValueError("stdout mismatch")
    marker = expected.get("expected_stdout_contains")
    if marker and marker.encode() not in stdout:
        raise ValueError(f"stdout missing {marker!r}")
    # Every current spec caller reports its count, except the C++ driver
    # which prints one success line per check before the final verdict.
    prefix = name.encode() + b": PASS"
    lines = stdout.splitlines()
    if sum(line.startswith(name.encode() + b": ") for line in lines) != 1:
        raise ValueError("missing or duplicate fixture verdict")
    if name == "fixture_cxx_runtime":
        count = sum(line.startswith(b"ok: ") for line in lines)
        if lines[-1] != prefix:
            raise ValueError("missing C++ fixture verdict")
    else:
        verdict = re.match(re.escape(prefix) + rb" \(([1-9]\d*) tests\)(?: |$)", lines[-1])
        if not verdict:
            raise ValueError("invalid final fixture verdict")
        count = int(verdict[1])
    if type(fixture["tests"]) is not int or count <= 0 or count != fixture["tests"]:
        raise ValueError(f"reported {count} tests, spec declares {fixture['tests']}")
    return count


def fixture_observation(case, fixture, mode, library):
    """Recheck the same process, provider and output at launch and at handoff."""
    pid_bytes = (case / "pid.txt").read_bytes()
    if not re.fullmatch(rb"[1-9][0-9]{0,9}\n", pid_bytes) or int(pid_bytes) >= 2**31:
        raise ValueError("invalid fixture launch pid")
    observation = fixture_runtime_accounting(case / "runtime.jsonl", mode, int(pid_bytes))
    if fixture["id"] in ("fixture_malloc", "fixture_malloc_stress"):
        if (case / "provider.tsv").read_bytes() != os.fsencode(f"{mode}\t{library}\n"):
            raise ValueError("allocator provider mismatch")
    observation["tests_passed"] = fixture_verdict((case / "stdout.txt").read_bytes(), fixture, mode)
    return observation


def printf_route_rows(data):
    """Validate the typed probe independently, including both size-zero calls."""
    formats = (("HELLO", "none", b"HELLO"), ("L%%L", "none", b"L%L"),
               ("%.2f", "double", b"1.25"), ("%.18Lf", "long-double", b"1.000000000000000001"),
               ("A%cB", "int", b"A\0B"), ("HELLO%n", "int*", b"HELLO"),
               *(("%d", "int", b"12345"),) * 4)
    expected = {(name, i) for name, count in (("sprintf", 6), ("snprintf", 10)) for i in range(count)}
    rows = {}
    for line in data.decode("ascii").splitlines():
        name, index, fmt, arg, cap, dst, rc, err, count, storage = line.split("\t")
        i = int(index)
        key = name, i
        if key not in expected or key in rows:
            raise ValueError(f"duplicate or unknown printf call {key}")
        wanted = formats[i][2]
        if (fmt, arg) != formats[i][:2] or int(cap) != (64 if i < 6 else (0, 0, 6, 3)[i - 6]):
            raise ValueError(f"printf format, type or bound mismatch {key}")
        if dst != ("null" if i == 6 else "live"):
            raise ValueError(f"printf destination mismatch {key}")
        raw = bytes.fromhex(storage)
        if len(raw) != 66 or int(rc) != len(wanted) or int(err) or int(count) != (5 if i == 5 else -1):
            raise ValueError(f"printf count, errno or storage mismatch {key}")
        n = min(int(rc), max(0, int(cap) - 1))
        end = 1 + n + bool(int(cap))
        if (raw[0] != 0x5a or raw[1:1 + n] != wanted[:n] or raw[end:] != b"Z" * (66 - end)
                or (int(cap) and raw[1 + n] != 0)
                or (name == "sprintf" and int(rc) >= int(cap))):
            raise ValueError(f"printf output, terminator, bound or sentinel mismatch {key}")
        rows[key] = dict(symbol=name, case=i, format_sha256=hashlib.sha256(fmt.encode()).hexdigest(),
                         argument=arg, destination=dst, capacity=int(cap), result=int(rc), errno=int(err),
                         count=int(count), storage=storage)
    if expected != rows.keys():
        raise ValueError(f"missing printf calls: {sorted(expected - rows.keys())}")
    return rows


def verify_printf_routes(binary, library, output):
    """Pair actual public-symbol calls in separate live processes, never the Rust adapter."""
    env = {"LC_ALL": "C", "PATH": "/usr/bin:/bin"}
    linked = subprocess.check_output(["ldd", binary], text=True, env=env, timeout=10)
    host = pathlib.Path(next(line.split()[2] for line in linked.splitlines()
                            if line.strip().startswith("libc.so.6 => "))).resolve(strict=True)
    if host.samefile(library):
        raise ValueError("candidate is the host libc")
    hashes = {path: digest(path) for path in (binary, host, library)}
    versions = {}
    for provider in (host, library):
        arch, symbols, _ = parse_elf(inspect(["readelf"], "-hW", "--dyn-syms", provider))
        version = {"x86_64": "GLIBC_2.2.5", "aarch64": "GLIBC_2.17"}[arch]
        for name in ("sprintf", "snprintf"):
            found = [s.version for s in symbols if s.name == name and s.kind == "FUNC"
                     and s.visibility == "DEFAULT" and (s.default or not s.version)]
            if found != [version] and not (provider == library and found == [""]):
                raise ValueError(f"{provider}: unexpected {name} versions: {found}")
            versions[provider, name] = found[0] or "unversioned"

    def run(label, settings):
        result = subprocess.run([binary, "--printf-routes"], env={**env, **settings},
                                capture_output=True, timeout=30)
        for stream in ("stdout", "stderr"):
            with (output / f"printf-routes.{label}.{stream}").open("xb") as log:
                log.write(getattr(result, stream))
        return result

    wrong = run("no-preload", {"FRANKENLIBC_TEST_LIBRARY": str(library)})
    if wrong.returncode != 2 or b"wrong provider" not in wrong.stderr:
        raise ValueError("printf route provider control failed")
    reference = run("host", {})
    if reference.returncode or reference.stderr:
        raise ValueError(f"host printf route failed, see {output}")
    oracle = printf_route_rows(reference.stdout)
    failed = []
    with (output / "printf-routes.jsonl").open("x") as log:
        for mode in ("strict", "hardened"):
            result = run(mode, dict(LD_PRELOAD=str(library), FRANKENLIBC_TEST_LIBRARY=str(library),
                                    FRANKENLIBC_MODE=mode))
            if result.returncode or result.stderr:
                failed.append(f"{mode} process exit {result.returncode} or unexpected diagnostics")
            try:
                actual = printf_route_rows(result.stdout)
            except ValueError as exc:
                failed.append(f"{mode} {exc}")
                print(json.dumps(dict(requested_mode=mode, error=str(exc), exit_code=result.returncode,
                                      provider_sha256=hashes[library], evidence=str(output))), file=log)
                continue
            for key, want in oracle.items():
                got = actual[key]
                mismatch = next((i for i, (a, b) in enumerate(zip(bytes.fromhex(want["storage"]),
                                                                    bytes.fromhex(got["storage"])))
                                 if a != b), None)
                if got != want:
                    failed.append(f"{mode} {key}")
                row = dict(requested_mode=mode, target=arch, binary_sha256=hashes[binary],
                           host=str(host), host_sha256=hashes[host], host_version=versions[host, key[0]],
                           provider=str(library), provider_sha256=hashes[library],
                           provider_version=versions[library, key[0]], expected=want, observed=got,
                           first_storage_difference=mismatch, exit_code=result.returncode,
                           matched=want == got and not result.returncode and not result.stderr,
                           evidence=str(output))
                print(json.dumps(row, sort_keys=True), file=log)
    if any(not matches_digest(digest(path), value) for path, value in hashes.items()):
        raise ValueError("printf route inputs changed during execution")
    if failed:
        raise ValueError(f"printf route mismatch {failed}, see {output}")


def stdio_fixtures():
    """Keep the native stdio variants distinct from the ordinary suite builds."""
    strict = ["-std=c11", "-O2", "-fno-builtin", "-Wall", "-Wextra", "-Werror"]
    gnu = ["-D_GNU_SOURCE", "-D_POSIX_C_SOURCE=200809L"]
    variants = {
        "fixture_stdio_errors.bin": ("fixture_stdio.c", strict, ["-pthread", "-ldl"]),
        "fixture_stdio_input_flush.bin": ("fixture_stdio_flush_points.c", strict, ["-ldl"]),
        "fixture_exit_sequence.bin": ("fixture_exit_sequence.c", strict, ["-ldl"]),
        "fixture_stdio_printf.bin": ("fixture_stdio_printf.c",
                                     [*gnu, "-std=c11", "-O2", "-Wno-format-truncation"],
                                     ["-ldl", "-lm", "-pthread"]),
        "fixture_callback_unwind.bin": ("fixture_callback_unwind.cpp",
                                        ["-D_GNU_SOURCE", "-std=c++17", "-O2", "-Wall", "-Wextra", "-Werror"],
                                        ["-ldl", "-pthread"]),
    }
    for style, flags in (("copy", ["-fno-pic", "-no-pie"]), ("pie-copy", ["-fPIE", "-pie"]),
                         ("got", ["-fPIC", "-pie"])):
        variants[f"fixture_stdio_globals.{style}.bin"] = ("fixture_stdio_globals.c",
                                                          [*gnu, *strict, *flags], ["-ldl"])
    return {
        name: (ROOT / "tests/integration" / source,
               ["g++" if source.endswith(".cpp") else "gcc", *flags, source, "-o", "probe", *libs])
        for name, (source, flags, libs) in variants.items()
    }


def runtime_fixtures(directory):
    """Keep generated probes in their run directory, including both ELF startup layouts."""
    startup = ["-O2", "-pthread", "-Wl,-init,probe_elf_init"]
    variants = {
        "fixture_membrane_access": (
            ROOT / "tests/integration/fixture_membrane_access.c",
            ["-std=c11", "-O2", "-fno-builtin", "-Wall", "-Wextra", "-Werror"], ["-ldl"]),
        "fixture_rlimit_as_first": (
            ROOT / "tests/integration/fixture_rlimit_as_first.c",
            ["-O2", "-fno-builtin", "-Wall", "-Wextra", "-Werror"], []),
        "fixture_runtime_ready_arm": (
            ROOT / "tests/integration/fixture_runtime_ready_arm.cpp",
            ["-std=c++17", "-O2", "-fno-builtin", "-Wall", "-Wextra", "-Werror"], ["-pthread", "-ldl"]),
        "fixture_cxx_ctors": (directory / "fixture_cxx_ctors.cpp", ["-O2"], []),
        "fixture_observe_feedback": (directory / "fixture_observe_feedback.c", ["-O2"], []),
        "fixture_pcc_double_free": (directory / "fixture_pcc_double_free.c", ["-O2", "-fno-builtin"], []),
        "fixture_liveness": (directory / "fixture_liveness.c", ["-O2", "-fno-builtin"], []),
        "fixture_routing_influence": (directory / "fixture_routing_influence.c",
                                      ["-O2", "-pthread", "-fPIE", "-pie"], ["-ldl"]),
        "fixture_killswitch": (directory / "fixture_killswitch.c", [*startup, "-fPIE", "-pie"], ["-ldl"]),
        # PIC keeps weak imports dynamic even in the fixed-address executable.
        "fixture_killswitch_nonpie": (directory / "fixture_killswitch.c", [*startup, "-fPIC", "-no-pie"], ["-ldl"]),
    }
    return {
        name: (source, ["g++" if source.suffix == ".cpp" else "gcc", *flags, source.name, "-o", "probe", *libs])
        for name, (source, flags, libs) in variants.items()
    }


def prepare_fixture(directory, source, name, command, *, reuse_only=False):
    """Publish a complete fixture atomically. A failed link leaves other remote results reusable."""
    # RCH hashes the shell-quoted command. It quotes arguments containing
    # equals signs. Still require one exact command digest.
    words = []
    for arg in command:
        if arg in ("-std=c11", "-std=c++17", "-D_POSIX_C_SOURCE=200809L"):
            words.append(f"'{arg}'")
        elif isinstance(arg, str) and re.fullmatch(r"[a-zA-Z0-9_.,+/-]+", arg):
            words.append(arg)
        else:
            raise ValueError(f"unsupported fixture command: {command}")
    command_hash = hashlib.sha256(" ".join(words).encode()).hexdigest()
    inputs = fixture_inputs(source)
    destination = directory / name
    entry = destination
    if not reuse_only and not destination.exists() and not destination.is_symlink():
        entry = pathlib.Path(tempfile.mkdtemp(prefix=name + "-", dir=directory))
        record = remote_caller(entry, inputs, command, source_name=source.name)
        with (entry / "build.json").open("x") as stream:
            json.dump(record, stream, indent=2)
            stream.write("\n")
    probe, log, stamp = entry / "caller/probe", entry / "rch.log", entry / "build.json"
    if any(not p.is_file() or p.resolve() != p or p.stat().st_nlink != 1 for p in (probe, log, stamp)):
        raise ValueError(f"missing or indirect fixture build: {entry}")
    record = worker_record(stamp.read_bytes(), "fixture_build")
    hashes = {key: digest(path) for key, path in inputs.items()}
    receipt = caller_receipt(log.read_text(errors="replace"), hashes, source.name)
    if (not matches_digest(receipt.get("command_sha256"), command_hash)
            or record.get("command") != command or record.get("input_sha256") != hashes
            or not matches_digest(record.get("source_sha256"), hashes[source.name])
            or not matches_digest(record.get("log_sha256"), digest(log))
            or not matches_digest(record.get("executable_sha256"), digest(probe))
            or not os.access(probe, os.X_OK)
            or record.get("compiler") != fixture_compiler(probe, command[0])
            or any(record.get(key) != receipt[key] for key in ("worker_id", "build_id"))):
        raise ValueError(f"fixture build mismatch: {name}")
    if entry != destination:
        entry.rename(destination)
    return destination / "caller/probe", destination / "rch.log", record


def on_rch_worker():
    return (os.environ.get("RCH_CARGO_WRAPPER_ORIGIN") == "rch"
            and os.environ.get("RCH_CARGO_WRAPPER_BYPASS") == "1")


def scheduler_test_count(output):
    """Require one complete libtest run of the production design module."""
    required = {
        "plan_respects_budget", "hardened_selects_at_least_as_many_probes",
        "high_risk_forces_safety_probes", "identifiability_increases_with_observations",
        "identifiability_matches_information_volume_after_updates_and_forgetting",
        "fast_path_over_budget_shrinks_budget_and_defers_expensive_topology_probes",
        "high_risk_keeps_topology_probes_eligible_even_when_over_budget",
        "summary_tracks_last_selected_plan", "per_call_monitor_count_bounded_by_budget",
        "greedy_selection_achieves_submodular_optimality_bound", "rank_one_logdet_gain_matches_full_update",
    }
    tests = re.findall(r"^test runtime_math::design::tests::(\w+) \.\.\. ok$", output, re.M)
    if missing := required - set(tests):
        raise ValueError(f"missing scheduler tests: {sorted(missing)}")
    count = len(tests)
    summaries = [line for line in output.splitlines() if line.startswith("test result:")]
    if (len(set(tests)) != count or len(summaries) != 1
            or re.findall(r"^running (\d+) tests$", output, re.M) != [str(count)]
            or not summaries[0].startswith(f"test result: ok. {count} passed; 0 failed; 0 ignored;")
            or "[RCH] local" in output):
        raise ValueError("ambiguous or incomplete scheduler test run")
    return count


def fixture_test_binary(output, package, target, retrieved):
    """Resolve only the named libtest from this invocation's Cargo messages."""
    messages = [json.loads(line) for line in output.splitlines() if line.startswith('{"reason":')]
    if [m["success"] is True for m in messages if m["reason"] == "build-finished"] != [True]:
        raise ValueError(f"missing successful Cargo build for {target}")
    (artifact,) = [m for m in messages if m["reason"] == "compiler-artifact"
                   and m["target"]["name"] == target and m["target"]["kind"] == ["test"]
                   and m["target"]["test"] is True and m["profile"]["test"] is True]
    binary = pathlib.Path(artifact["executable"])
    if (not binary.is_absolute() or artifact["filenames"] != [str(binary)]
            or not re.fullmatch(re.escape(target) + r"-[0-9a-f]{16}", binary.name)):
        raise ValueError(f"unexpected Cargo executable for {target}: {binary}")
    if retrieved is not None:
        # RCH rewrites the target root. Accept Cargo's conventional deps layout
        # and its per-package build layout, never a glob over cached targets.
        suffix = binary.name[-16:]
        for directory in (pathlib.Path("debug/deps"), pathlib.Path("debug/build", package, suffix, "out")):
            relative = directory / binary.name
            if binary.parts[-len(relative.parts):] == relative.parts:
                binary = retrieved / relative
                break
        else:
            raise ValueError(f"unknown Cargo artifact layout: {binary}")
    if binary.resolve(strict=True) != binary or not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError(f"missing executable for {target}: {binary}")
    return binary


def build_fixture_test(package, target):
    """Build once before timing cases, including when nested in a remote harness."""
    env = os.environ.copy()
    retrieved = None
    dispatch = []
    if not on_rch_worker():
        base = ROOT / (env.get("CARGO_TARGET_DIR") or "target")
        base.mkdir(parents=True, exist_ok=True)
        retrieved = pathlib.Path(tempfile.mkdtemp(prefix="pthread-", dir=base.resolve()))
        env["CARGO_TARGET_DIR"] = str(retrieved)
        allowlist = env.get("RCH_ENV_ALLOWLIST", "").split(",")
        if "CARGO_TARGET_DIR" not in allowlist:
            env["RCH_ENV_ALLOWLIST"] = ",".join(filter(None, [*allowlist, "CARGO_TARGET_DIR"]))
        dispatch = ["rch", "exec", "--require-remote", "--source-content-receipt", "--"]
    command = [*dispatch, "cargo", "test", "--locked", "-j", "1", "-p", package, "--test", target,
               "--no-run", "--message-format=json-render-diagnostics"]
    # RCH can forward Cargo JSON over stderr. Keep its diagnostics and source
    # receipt visible while reserving the caller's stdout for the executable.
    result = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, check=False, timeout=1800)
    for line in result.stdout.splitlines():
        if not line.startswith('{"reason":'):
            print(line, file=sys.stderr)
    result.check_returncode()
    return fixture_test_binary(result.stdout, package, target, retrieved)


def stage_fixture(name, bin_dir):
    """Use the CI suite's checked executable, or compile the spec command once on RCH."""
    runtime = runtime_fixtures(bin_dir).get(name)
    if native := runtime or stdio_fixtures().get(name):
        source, command = native
        output = name
    else:
        if name in ("fixture_pthread_robust", "fixture_setjmp_edges", "fixture_setjmp_nested",
                    "fixture_iconv_flags"):
            # These native checks have their own drivers outside the suite catalog.
            fixture = None
            source = ROOT / "tests/integration" / f"{name}.c"
        else:
            spec = worker_record((ROOT / "tests/conformance/c_fixture_spec.json").read_bytes(), "fixture_spec")
            (fixture,) = [row for row in spec["fixtures"] if row["id"] == name]
            source = ROOT / fixture["source"]
        ((output, command),) = fixture_commands(source, fixture)
    binary = bin_dir / output
    reuse = os.environ.get("FLC_FIXTURE_REUSE_DIR")
    if not reuse and on_rch_worker():
        # A harness integration test already on a worker must not dispatch recursively.
        command[command.index("-o") + 1] = str(binary)
        subprocess.run(command, cwd=source.parent, env=probe_environment(), check=True, stdout=sys.stderr, timeout=300)
    else:
        if reuse:
            directory = pathlib.Path(reuse).resolve(strict=True)
        elif runtime:
            # The feedback and strict probes share a run, never an ambient target binary.
            directory = bin_dir / "build"
            directory.mkdir(exist_ok=True)
        else:
            (ROOT / "target").mkdir(exist_ok=True)
            directory = pathlib.Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="fixture-"))
        probe, _, record = prepare_fixture(directory, source, output, command, reuse_only=bool(reuse))
        shutil.copy2(probe, binary)
        if not matches_digest(digest(binary), record["executable_sha256"]):
            raise ValueError(f"fixture changed while staging: {name}")
    return binary


def prepare_healing_inputs():
    """Publish the same release and probe for both workspace tests and the standalone gate."""
    reuse = os.environ.get("FLC_FIXTURE_REUSE_DIR")
    library = smoke_library(fixtures=True, existing_only=bool(reuse))
    library_sha = os.environ.get("E2E_EXPECTED_LIBRARY_SHA256") or digest(library)
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    run = pathlib.Path(tempfile.mkdtemp(dir=target, prefix="healing-"))
    # Keep the oracle's unoptimized, no-builtin command distinct from
    # the suite's optimized fixture_malloc and retain the RCH input receipt.
    source = ROOT / "tests/integration/fixture_malloc.c"
    command = ["gcc", "-O0", "-fno-builtin", "-Wall", "-Wextra", source.name, "-ldl", "-o", "probe"]
    directory = pathlib.Path(reuse).resolve(strict=True) if reuse else run
    probe, log, record = prepare_fixture(directory, source, "healing_probe", command, reuse_only=bool(reuse))
    probe_sha = record["executable_sha256"]
    print(f"Healing probe RCH evidence: {log}", file=sys.stderr)
    # RCH excludes target/ from the source transfer. Publish only complete
    # files and never link directly to a reusable fixture receipt's probe.
    inputs = ROOT / "ci-artifacts"
    inputs.mkdir(exist_ok=True)
    for path, sha in ((library, library_sha), (probe, probe_sha)):
        pin = inputs / f"{sha}.elf"
        if not pin.exists():
            staged = run / pin.name
            shutil.copy2(path, staged)
            if not matches_digest(digest(staged), sha):
                raise ValueError(f"input changed during staging: {path}")
            try:
                pin.hardlink_to(staged)
            except FileExistsError:
                pass  # A concurrent publisher must have produced the same bytes.
        if pin.is_symlink() or not pin.is_file() or not matches_digest(digest(pin), sha):
            raise ValueError(f"invalid healing input: {pin}")
        if path == probe and not os.access(pin, os.X_OK):
            raise ValueError(f"healing probe is not executable: {pin}")
    return library_sha, probe_sha


def check_contract_fixture(name, mode, errors, *, add_error=None):
    """Include fixture evidence in the verdict before the checker writes its report and log."""
    execution = dict(fixture=name, mode=mode, status="skipped", exit_code=None)
    if errors:
        return execution
    try:
        run_contract_fixture(name, mode, execution)
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as exc:
        message = f"Cannot run contract fixture: {exc}"
        execution.update(status="fail", exit_code=2, error=message)
        if add_error is None:
            errors.append(message)
        else:
            add_error("contract_fixture_failed", message)
        print(message, file=sys.stderr)
    else:
        execution.update(status="pass", exit_code=0)
    return execution


def run_contract_fixture(name, mode, execution):
    """Run the contract's original C caller against the same interposer as the Rust harness."""
    rejection = {
        "fixture_malloc": "allocator: provider or mode mismatch",
        "fixture_malloc_stress": "allocator: provider or mode mismatch",
        "fixture_math": "FAIL: wrong provider for sin",
        "fixture_startup": "FAIL: missing startup hooks",
        "fixture_io": "FAIL: open resolved to ",
        "fixture_string": "FAIL: memcpy resolved to ",
        "fixture_nss": "FAIL: getpwnam resolved to ",
        "fixture_stdio": "FAIL: wrong stdio provider for fscanf",
        "fixture_stdio_printf": "FAIL: wrong provider for snprintf",
        "fixture_iconv_flags": "FAIL: iconv_open resolved to ",
    }
    if mode not in ("strict", "hardened") or name not in rejection:
        raise ValueError(f"unknown contract fixture or mode: {name} {mode}")

    # CI transfers one ELF outside target/. A worker or fixture replay must
    # never dispatch a second release build or use an ambient target/release.
    replay = on_rch_worker() or bool(os.environ.get("FLC_FIXTURE_REUSE_DIR"))
    library = smoke_library(existing_only=replay, fixtures=True)
    sha = os.environ.get("E2E_EXPECTED_LIBRARY_SHA256") or digest(library)
    execution["library_sha256"] = sha
    (ROOT / "target").mkdir(exist_ok=True)
    directory = pathlib.Path(tempfile.mkdtemp(dir=ROOT / "target", prefix="contract-"))
    binary = stage_fixture(name, directory)
    execution["executable_sha256"] = digest(binary)
    provider = directory / "provider.tsv"
    settings = dict(FRANKENLIBC_TEST_LIBRARY=str(library), FRANKENLIBC_MODE=mode)
    allocator = name in ("fixture_malloc", "fixture_malloc_stress")
    if allocator:
        settings.update(FRANKENLIBC_ALLOCATOR_PROVIDER=str(library), FRANKENLIBC_ALLOCATOR_RECORD=str(provider))

    args = [str(binary)]
    if name == "fixture_iconv_flags":
        # This fixture prints observations and exits zero even on conversion errors.
        host = run_cmd(args)
        if host["exit_code"] != 0 or not host["stdout"]:
            raise ValueError(f"host iconv run failed: {host['stderr']}")
        args.append("--verify-provider")
    # run_cmd clears inherited LD_PRELOAD and LD_AUDIT. The same binary must
    # reject the host for the right reason before it can earn a pass.
    negative = run_cmd(args, env=settings)
    execution["missing_preload_exit_code"] = negative["exit_code"]
    if negative["exit_code"] != 2 or rejection[name] not in negative["stderr"]:
        raise ValueError(f"{name} missing-preload control exited {negative['exit_code']}: {negative['stderr']}")
    if not matches_digest(sha, digest(library)):
        raise ValueError(f"interposer changed while staging {name}")
    runtime_log = directory / "runtime.jsonl"
    result = run_cmd(args, env=dict(settings, LD_PRELOAD=str(library), FRANKENLIBC_LOG=str(runtime_log)), timeout=60)
    execution["process_exit_code"] = result["exit_code"]
    if not matches_digest(execution["executable_sha256"], digest(binary)):
        raise ValueError(f"fixture changed while running {name}")
    if not matches_digest(sha, digest(library)):
        raise ValueError(f"interposer changed while running {name}")
    if result["exit_code"] != 0:
        raise ValueError(f"{name} {mode} exited {result['exit_code']}: {result['stderr']}")
    execution.update(pid=result["pid"], runtime_log=str(runtime_log))
    execution["runtime_sha256"] = digest(runtime_log)
    execution["runtime"] = fixture_runtime_accounting(runtime_log, mode, result["pid"])
    if allocator and provider.read_bytes() != os.fsencode(f"{mode}\t{library}\n"):
        raise ValueError(f"{name} {mode} allocator provider mismatch")
    if name == "fixture_iconv_flags":
        if result["stdout"] != host["stdout"]:
            raise ValueError(f"{name} {mode} differs from host iconv")
        execution["host_output_matched"] = True
    else:
        spec = worker_record((ROOT / "tests/conformance/c_fixture_spec.json").read_bytes(), "fixture_spec")
        (fixture,) = [row for row in spec["fixtures"] if row["id"] == name]
        execution["tests_passed"] = fixture_verdict(result["stdout"].encode(), fixture, mode)
    print(f"{name} {mode} passed with {library} sha256={sha}")


def replay_export_table(report, library, library_sha, arch):
    """Reconstruct dynamic definitions from the measured ELF, independent of report totals."""
    sha, table = read_library(library)
    if not matches_digest(sha, library_sha):
        raise ValueError("library changed before export replay")
    addresses = {}
    machine, actual, nodes = parse_elf(table, addresses=addresses)
    if machine != arch:
        raise ValueError("wrong ELF architecture")
    recorded = {}
    for row in report["exports"]:
        key = Export(**{field: row[field] for field in Export._fields})
        if (type(key.default) is not bool or type(key.variant_pcs) is not bool
                or not all(isinstance(s, str) for s in (key.name, key.version, key.kind, key.binding, key.visibility))
                or type(row["size"]) is not int):
            raise ValueError("malformed dynamic export")
        if key in recorded:
            raise ValueError(f"duplicate export {key.label()}")
        if key not in actual or row["size"] != actual[key]:
            raise ValueError(f"export differs from ELF: {key.label()}")
        recorded[key] = row
    errors = compare(actual, nodes, recorded, addresses=addresses)
    if errors:
        raise ValueError(errors[0])
    summary = report["summary"]
    if (type(summary["base_names"]) is not int or summary["base_names"] != len({key.name for key in actual})
            or not isinstance(summary["by_kind"], dict)
            or any(type(count) is not int for count in summary["by_kind"].values())
            or summary["by_kind"] != dict(Counter(key.kind for key in actual))):
        raise ValueError("dynamic symbol totals differ from ELF")
    versions = report["version_definitions"]
    if not isinstance(versions, list) or sorted(versions) != sorted(nodes):
        raise ValueError("version definitions differ from ELF")
    if report["name_drift"] != {"changed": [], "missing": [], "unexpected": []}:
        raise ValueError("contradictory symbol drift")


def check_abi_inventory(inventory, library, library_sha, arch, profile):
    kind = "standalone" if profile == "standalone-replace" else profile
    try:
        raw = inventory.read_bytes()
        report = worker_record(raw, "abi_audit")
        if (report["schema_version"] != "abi_audit.v1"
                or report["profile"] != f"{profile}-release-linux-{arch}"
                or not matches_digest(report["library_sha256"], library_sha)
                or report["arch"] != arch):
            return {"status": "fail", "reason": f"{kind}_audit_identity_mismatch"}
        summary = report["summary"]
        if (type(summary["errors"]) is not int or not isinstance(report["errors"], list)
                or summary["errors"] != len(report["errors"])
                or type(summary["entries"]) is not int or summary["entries"] <= 0
                or type(summary["expected_entries"]) is not int
                or not isinstance(report["exports"], list) or summary["entries"] != len(report["exports"])):
            raise ValueError("inconsistent audit totals")
        if (summary["errors"] or summary["entries"] != summary["expected_entries"]
                or report["missing"] != [] or report["inventory_errors"] != []
                or not all(isinstance(item, dict) and item.get("matched") is True for item in report["exports"])):
            return {"status": "fail", "reason": f"{kind}_version_audit_failed", "summary": summary}
        errors = release_elf_errors(report["release_elf"], arch, profile)
        if errors:
            return {"status": "fail", "reason": f"{kind}_elf_audit_failed", "errors": errors}
        replay_export_table(report, library, library_sha, arch)
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        return {"status": "fail", "reason": f"invalid_{kind}_audit", "detail": str(exc)}
    return {"status": "pass", "summary": summary, "sha256": hashlib.sha256(raw).hexdigest()}


def verified_inventory_digest(inventory, library, library_sha, arch, profile):
    audit = check_abi_inventory(inventory, library, library_sha, arch, profile)
    if audit["status"] != "pass":
        detail = audit.get("detail") or next(iter(audit.get("errors", [])), "")
        raise ValueError(f"{audit['reason']}: {detail}" if detail else audit["reason"])
    return audit["sha256"]


def audit_staged_library(artifact, library_sha, arch, directory, run_cmd, *, profile="standalone-replace"):
    """Audit the staged bytes and return the full inventory to the caller even on drift."""
    audit = run_cmd(["python3", "-B", "scripts/audit_abi_exports.py", "--profile", profile,
                     "--library", str(artifact), "--json-only"], timeout=120)
    kind = "standalone" if profile == "standalone-replace" else profile
    if audit["exit_code"] not in (0, 3) or audit.get("timed_out"):
        return {"status": "fail", "reason": f"{kind}_version_audit_failed", "execution": audit}
    inventory = directory / "abi_audit.json"
    try:
        shutil.copy2(audit["stdout"].strip(), inventory)
        if not matches_digest(digest(artifact), library_sha):
            return {"status": "fail", "reason": f"{kind}_audit_identity_mismatch"}
    except OSError as exc:
        return {"status": "fail", "reason": f"invalid_{kind}_audit", "detail": str(exc)}
    result = check_abi_inventory(inventory, artifact, library_sha, arch, profile)
    if audit["exit_code"] and result["status"] == "pass":
        return {"status": "fail", "reason": f"{kind}_version_audit_failed", "execution": audit}
    return result


def verify_pair(library, loader, receipt_path, identity, architecture="x86_64", *, units=1):
    """Verify against the caller's command, never a profile chosen by the receipt."""
    if not receipt_path.is_file():
        return False, "receipt_missing"
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    except (OSError, ValueError):
        return False, "receipt_invalid"
    return verify_pair_data(library, loader, receipt, identity, architecture, units=units)


def verify_pair_data(library, loader, receipt, identity, architecture, *, units=1):
    if not isinstance(receipt, dict):
        return False, "receipt_invalid"
    if receipt.get("source_commit") != identity["source_commit"]:
        return False, "stale_source_commit"
    if (not library.is_file() or not loader.is_file() or library.samefile(loader)
            or not library.stat().st_size or not loader.stat().st_size):
        return False, "invalid_artifact_pair"
    if architecture not in ("x86_64", "aarch64"):
        return False, "unsupported_architecture"
    command, ld_command = standalone_commands(architecture, units)
    if type(receipt.get("codegen_units")) is not int or receipt["codegen_units"] != units:
        return False, "codegen_units_mismatch"
    expected = {
        "source_hash": identity["source_hash"], "architecture": architecture, "profile": "release",
        "features": FEATURES, "command": command, "loader_command": ld_command,
        "artifact_sha256": digest(library), "ld_so_sha256": digest(loader),
        "build_provenance": {"cargo_profile": "release", "build_command": command,
                             "panic_strategy": "immediate-abort"},
    }
    for key, value in expected.items():
        if receipt.get(key) != value:
            return False, f"{key}_mismatch"
    for key in ("exit_code", "loader_exit_code"):
        if type(receipt.get(key)) is not int or receipt[key] != 0:
            return False, f"invalid_{key}"
    state = receipt.get("artifact_state")
    if (not isinstance(state, dict) or state.get("status") != "current"
            or not matches_digest(state.get("sha256"), expected["artifact_sha256"])
            or not isinstance(state.get("path"), str)
            or (ROOT / state["path"]).resolve() != library.resolve()):
        return False, "artifact_state_mismatch"
    if (not standalone_measurement_ok(receipt)
            or type(receipt.get("artifact_bytes")) is not int
            or receipt["artifact_bytes"] != library.stat().st_size
            or any(not isinstance(receipt.get(k), str) or not receipt[k].strip()
                   for k in ("trace_id", "worker_id"))):
        return False, "invalid_release_measurement"
    try:
        replay_standalone_execution(receipt)
    except ValueError as exc:
        return False, str(exc)
    return True, "ok"


def installed_pair(prefix, library_sha, loader_sha, sonames=PACKAGED_SONAMES):
    """Resolve the actual installed providers before handing them to the probes."""
    library, loader = installed_runtime(prefix / "usr/lib/frankenlibc", sonames)
    for path, expected in ((library, library_sha), (loader, loader_sha)):
        if not path.is_relative_to(prefix.resolve()) or not path.is_file() or not matches_digest(digest(path), expected):
            raise ValueError(f"installed artifact differs from its build receipt: {path}")
    return library, loader


def check_dpkg_ownership(prefix, name, version):
    """Require dpkg to own both binaries and all aliases in this isolated installation."""
    admin = prefix / "var/lib/dpkg"
    status = admin / "status"
    if not status.is_file() or not status.resolve().is_relative_to(prefix.resolve()):
        raise ValueError("missing isolated dpkg database")
    if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]+", name) or not version:
        raise ValueError("invalid Debian package name or version")
    query = subprocess.check_output([
        "dpkg-query", f"--admindir={admin}", "--show", r"--showformat=${Status}\n${Version}\n${db-fsys:Files}", name,
    ], text=True, timeout=30)
    fields = query.splitlines()
    if fields[:2] != ["install ok installed", version]:
        raise ValueError(f"{name} {version} is not installed in {prefix}")
    leaves = ("libfrankenlibc_replace.so", "ld-frankenlibc.so", *PACKAGED_SONAMES)
    expected = {f"/usr/lib/frankenlibc/{leaf}" for leaf in leaves}
    if missing := expected - {line.strip() for line in fields[2:]}:
        raise ValueError(f"runtime files not owned by {name}: {sorted(missing)}")


def installed_dpkg_pair(prefix, package, library_sha, loader_sha):
    name, version = [
        subprocess.check_output(["dpkg-deb", "--field", package, field], text=True, timeout=30).strip()
        for field in ("Package", "Version")
    ]
    check_dpkg_ownership(prefix, name, version)
    return installed_pair(prefix, library_sha, loader_sha)


def stage_runtime(directory, library, loader):
    """Populate an unused Debian payload directory with the two release files and all aliases."""
    directory.mkdir(parents=True, exist_ok=False)
    target = directory / "libfrankenlibc_replace.so"
    shutil.copy2(library, target)
    interpreter = directory / "ld-frankenlibc.so"
    shutil.copy2(loader, interpreter)
    interpreter.chmod(0o755)
    for name in PACKAGED_SONAMES:
        (directory / name).symlink_to(target.name)


def validate_outputs(outputs, inputs):
    """Reject symlink and hardlink collisions before invalidating an old run."""
    seen = []
    for output in outputs:
        for path in (*inputs, *seen):
            if output.resolve() == path.resolve() or (output.exists() and path.exists() and output.samefile(path)):
                if path in seen:
                    raise ValueError("report and log must be distinct")
                raise ValueError(f"output aliases a build input: {output}")
        seen.append(output)


def build_outputs(directory):
    library = directory / "release/libfrankenlibc_replace.so"
    loader = directory / "release/ld-frankenlibc.so"
    probe = directory / "ws8_provider_probe"
    return (library, loader, pathlib.Path(str(library) + ".ws8-build.json"),
            probe, pathlib.Path(str(probe) + ".ws8-build.json"), directory / "abi_audit.json")


def package_inputs(directory, identity):
    """Pin the exact WS8 release bytes and measurement used by the AMD64 package."""
    library, loader, receipt, *_ = build_outputs(directory)
    if any(path.is_symlink() for path in (library.parent, library, loader, receipt)):
        raise ValueError("indirect package input")
    if not receipt.is_file():
        raise ValueError(f"receipt_missing: {receipt}")
    build = worker_record(receipt.read_bytes(), "receipt")
    valid, reason = verify_pair_data(library, loader, build, identity, "x86_64")
    if not valid:
        raise ValueError(reason)
    if not os.access(loader, os.X_OK):
        raise ValueError("release interpreter is not executable")
    return library, loader, build


def check_build_outputs(directory):
    outputs = build_outputs(directory)
    if (directory / "release").is_symlink():
        raise ValueError("symlinked release directory")
    for path in outputs:
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_nlink != 1)):
            raise ValueError(f"unsafe build output: {path}")
    return outputs


def run_cmd(args, cwd=None, env=None, timeout=30):
    """Run a complete command from a WS8 probe or ABI audit."""
    return run_program(args[0], args[1:], cwd=cwd, env=env, timeout=timeout)


def run_program(program, arguments, *, cwd=None, env=None, timeout=30):
    cmd_env = probe_environment()
    if env:
        cmd_env.update(env)
    started = time.monotonic()
    result = {"command": [program, *arguments], "exit_code": None, "stdout": "", "stderr": "", "executed": False}
    try:
        proc = subprocess.Popen([program, *arguments], cwd=cwd or ROOT, env=cmd_env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, start_new_session=True)
        result.update(executed=True, pid=proc.pid)
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            stdout, stderr = proc.communicate()
            result["timed_out"] = True
        result.update(exit_code=proc.returncode, stdout=stdout, stderr=stderr)
    except OSError as exc:
        result["stderr"] = str(exc)
    result["elapsed_seconds"] = time.monotonic() - started
    return result


def build_release_pair(directory, identity, arch, trace_id, *, units=1):
    """Only return success after the measured RCH transfer passes the local ABI audit."""
    command, _ = standalone_commands(arch, units)
    relative = f"target/conformance/ws8-transfer-{secrets.token_hex(16)}"
    transfer = ROOT / relative
    if transfer.exists() or transfer.is_symlink():
        raise ValueError(f"transfer directory in use: {transfer}")
    capacity = release_preflight(arch, trace_id, identity["source_commit"], standalone=True)
    if capacity["status"] != "pass":
        if capacity["reason"] == "dispatcher_disk_check_failed":
            capacity["execution"] = capacity.pop("dispatcher_disk")
        return capacity
    worker_id = capacity["worker_id"]
    worker = run_program("rch", [
        "exec", "--require-remote", "--worker", worker_id, "--job", "--result-dir", relative, "--",
        "env", f"WS8_E2E_OUT_DIR={relative}", "bash", "scripts/check_ws8_e2e_standalone_verification.sh",
        "--worker", json.dumps(identity), arch, worker_id, trace_id, str(units),
    ], env={"RCH_REQUIRE_REMOTE": "1", "RCH_BUILD_TIMEOUT_SEC": "1800"}, timeout=3900)
    if worker["exit_code"] != 0 or worker.get("timed_out"):
        request = dict(identity, worker_id=worker_id, trace_id=trace_id, command=command,
                       codegen_units=units, target=f"{arch}-unknown-linux-gnu")
        metrics = failed_standalone_sample(transfer, request)
        reason = "compiler_rss_limit_exceeded" if "rss_limit_action" in metrics else "remote_build_unsuccessful"
        return {"status": "fail" if worker["exit_code"] == 1 else "blocked",
                "reason": reason, "worker_id": worker_id, "execution": worker, "metrics": metrics}
    metrics = receive_build(directory, transfer, identity, arch, run_cmd,
                            worker_id=worker_id, trace_id=trace_id, units=units)
    return {"status": "pass", "worker_id": worker_id, "trace_id": trace_id, "metrics": metrics}


def failed_standalone_sample(transfer, request):
    """RCH can return a partial result directory. Recover timings only, never a pass or ELF."""
    path = transfer / "library_build.jsonl"
    if not path.is_file():
        return {}
    if path.resolve() != path or path.stat().st_nlink != 1:
        raise ValueError("indirect_worker_measurement")
    sample = worker_record(path.read_bytes(), "worker_measurement")
    for key, value in request.items():
        if type(sample.get(key)) is not type(value) or sample[key] != value:
            raise ValueError("worker_measurement_mismatch")
    metrics = {key: sample[key] for key in STANDALONE_MEASUREMENTS if type(sample.get(key)) is int}
    if "rss_limit_action" in sample or "rss_limit_kib" in sample:
        if (sample.get("rss_limit_action") not in RSS_LIMIT_ACTIONS
                or type(sample.get("rss_limit_kib")) is not int or sample["rss_limit_kib"] != MAX_RELEASE_RSS_KIB
                or metrics.get("peak_rss_kib", 0) <= MAX_RELEASE_RSS_KIB or sample.get("status") != "failed"):
            raise ValueError("invalid_worker_rss_limit")
        metrics.update(rss_limit_kib=MAX_RELEASE_RSS_KIB, rss_limit_action=sample["rss_limit_action"])
    return metrics


def measure_standalone(directory, arch, units=1):
    """Run one isolated experiment without replacing WS8's installed pair or issuing a WS8 pass."""
    command, _ = standalone_commands(arch, units)
    directory = directory.resolve()
    if directory == ROOT or not directory.is_relative_to(ROOT):
        raise ValueError("build output must be a subdirectory of the repository")
    directory.mkdir(parents=True, exist_ok=False)
    trace = secrets.token_hex(16)
    row = dict(event="standalone_build", status="blocked", reason="build_incomplete",
               trace_id=trace, bead_id="bd-reality-202609-lx578q.88", worker_id=None,
               profile="release", features=FEATURES, target=f"{arch}-unknown-linux-gnu",
               codegen_units=units, command=command, peak_rss_kib=None, wall_ms=None, artifact_sha256=None)
    with (directory / "library_build.jsonl").open("x") as telemetry:
        try:
            identity = source_identity()
            row.update(identity)
            result = build_release_pair(directory, identity, arch, trace, units=units)
            row["worker_id"] = result.get("worker_id")
            metrics = result.get("metrics", {})
            row.update({key: metrics[key] for key in (*STANDALONE_MEASUREMENTS, "rss_limit_kib", "rss_limit_action")
                        if key in metrics})
            if result["status"] == "pass":
                row.update({key: metrics[key] for key in ("artifact_sha256", "artifact_bytes", "exit_code",
                                                          "target_dir", "library_execution_sha256")})
                row.update(status="pass", reason="measured_standalone_build")
            else:
                row.update(status=result["status"], reason=result["reason"])
                if "execution" in result:
                    execution = result["execution"]
                    log = execution["stdout"] + "\n" + execution["stderr"]
                    with (directory / "rch_build.log").open("x") as stream:
                        stream.write(log)
                    row.update(exit_code=execution["exit_code"])
        except (KeyError, ValueError, TypeError, OSError, subprocess.SubprocessError) as exc:
            row.update(status="blocked", reason=str(exc))
        finally:
            telemetry.write(json.dumps(row, sort_keys=True) + "\n")
    return row


def check_standalone_metrics(metrics, build, arch, **expected):
    for key in ("worker_id", "trace_id", "source_commit", "source_hash", "profile", "features",
                "command", "codegen_units", *STANDALONE_MEASUREMENTS, "artifact_sha256", "artifact_bytes", "exit_code",
                "library_execution_sha256"):
        expected[key] = build[key]
    expected["target"] = f"{arch}-unknown-linux-gnu"
    expected["target_dir"] = build["library_execution"]["target_dir"]
    if (not standalone_measurement_ok(metrics)
            or any(type(metrics.get(k)) is not type(v) or metrics[k] != v for k, v in expected.items())):
        raise ValueError("worker_measurement_mismatch")


def verify_standalone_build(directory, identity, arch, units):
    """Check a measured run against the requested profile before and after executing probes."""
    library, loader, receipt, _, _, inventory = build_outputs(directory)
    sample = directory / "library_build.jsonl"
    if library.parent.is_symlink() or any(
        p.is_symlink() or not p.is_file() for p in (library, loader, receipt, inventory, sample)
    ):
        raise ValueError("missing or indirect measured standalone input")
    build = worker_record(receipt.read_bytes(), "receipt")
    valid, reason = verify_pair_data(library, loader, build, identity, arch, units=units)
    if not valid:
        raise ValueError(reason)
    metrics = worker_record(sample.read_bytes(), "standalone_measurement")
    check_standalone_metrics(metrics, build, arch, event="standalone_build", status="pass",
                             reason="measured_standalone_build", bead_id="bd-reality-202609-lx578q.88")
    audit_sha = verified_inventory_digest(inventory, library, build["artifact_sha256"], arch, "standalone-replace")
    return dict(measurement=metrics, build=build, abi_audit_sha256=audit_sha)


def verify_standalone_codegen_pair(candidate, baseline, units, identity, arch):
    """Keep the loader fixed while comparing two independent library builds."""
    if units == 1:
        raise ValueError("expected a ThinLTO candidate")
    current = verify_standalone_build(candidate, identity, arch, units)
    previous = verify_standalone_build(baseline, identity, arch, 1)
    left, right = current["build"], previous["build"]
    if left["trace_id"] == right["trace_id"] or matches_digest(left["artifact_sha256"], right["artifact_sha256"]):
        raise ValueError("codegen comparison requires independent builds and distinct libraries")
    if not matches_digest(left["ld_so_sha256"], right["ld_so_sha256"]):
        raise ValueError("standalone comparison requires the same loader")
    for pair in (current, previous):
        pair["elf_sha256"] = pair["build"]["artifact_sha256"]
    return {"candidate": current, "baseline": previous}


def receive_build(directory, transfer, identity, arch, run_cmd, *, worker_id, trace_id, units=1):
    """Validate the transferred pair before publishing it at the caller's runtime paths."""
    library, loader, receipt, *_ = check_build_outputs(directory)
    src, ld, stamp, *_ = build_outputs(transfer)
    for path in (src, ld, stamp):
        if (path.is_symlink() or not path.is_file() or path.resolve().parent != transfer / "release"
                or path.stat().st_nlink != 1):
            raise ValueError(f"missing or indirect worker output: {path}")
    raw = stamp.read_bytes()
    build = worker_record(raw, "receipt")
    if build.get("worker_id") != worker_id or build.get("trace_id") != trace_id:
        raise ValueError("wrong_worker_or_trace")
    valid, reason = verify_pair_data(src, ld, build, identity, arch, units=units)
    if not valid:
        raise ValueError(reason)
    metrics_path = transfer / "library_build.jsonl"
    if metrics_path.is_symlink() or not metrics_path.is_file() or metrics_path.stat().st_nlink != 1:
        raise ValueError("missing_worker_measurement")
    sample = metrics_path.read_bytes()
    metrics = worker_record(sample, "worker_measurement")
    check_standalone_metrics(metrics, build, arch, event="library_build", status="built")
    machine = ELF_MACHINES[arch]
    _, sonames = inspect_interpreter(["readelf"], ld, machine=machine)
    if sonames != ["ld-frankenlibc.so"]:
        raise ValueError("unexpected worker interpreter SONAME")
    if not os.access(ld, os.X_OK):
        raise ValueError("worker interpreter is not executable")
    if "(NEEDED)" in inspect(["readelf"], "-dW", src):
        raise ValueError("worker replacement has dynamic dependencies")
    audit = audit_staged_library(src, build["artifact_sha256"], arch, directory, run_cmd)
    if audit["status"] != "pass":
        raise ValueError(f"received library failed ABI audit: {audit}")
    if (source_identity() != identity or stamp.read_bytes() != raw or metrics_path.read_bytes() != sample
            or not matches_digest(digest(ld), build["ld_so_sha256"])
            or not matches_digest(digest(src), build["artifact_sha256"])):
        raise ValueError("build inputs changed during transfer")
    check_build_outputs(directory)
    library.parent.mkdir(exist_ok=True)
    # Keep the original hashes, build commands and source identity. The
    # artifact's installation path is the only field that changes.
    build["artifact_state"]["path"] = os.path.relpath(library, ROOT)
    new_receipt = transfer / "installed.json"
    with new_receipt.open("x") as handle:
        json.dump(build, handle, indent=2)
        handle.write("\n")
    os.replace(src, library)
    os.replace(ld, loader)
    os.replace(new_receipt, receipt)
    valid, reason = verify_pair(library, loader, receipt, identity, arch, units=units)
    if not valid:
        raise ValueError(reason)
    return metrics


def probe_link(arch, library, loader, *, termios=False):
    """Only the linker search is worker-relative. PT_INTERP and RUNPATH belong to the caller."""
    if library.name != "libfrankenlibc_replace.so" or not library.is_absolute() or not loader.is_absolute():
        raise ValueError("expected absolute standalone runtime paths")
    # RCH recognizes the clang driver for cross compilation. The worker
    # supplies the Linux target headers and binutils, never a target libc.
    cc = {"x86_64": ["gcc"], "aarch64": ["clang", "--target=aarch64-linux-gnu"]}[arch]
    fixtures = ROOT / "tests/integration"
    inputs = {"start.S": ROOT / "tools/crt/start.S", library.name: library}
    if termios:
        inputs["caller.c"] = fixtures / "fixture_termios_versions.c"
        flags = ["-O2", "-fno-builtin"]
    else:
        inputs["caller.c"] = fixtures / "fixture_malloc.c"
        inputs["allocator_provider.h"] = fixtures / "allocator_provider.h"
        flags = ["-O0", "-fno-builtin", "-Wall", "-Wextra"]
    command = pie_command(cc, "start.S", ["caller.c", *flags], loader, [library], [library.parent],
                          "probe", link_dirs=["."])
    return command, inputs


def build_standalone_probe(probe, arch, library, loader, *, termios=False):
    command, inputs = probe_link(arch, library, loader, termios=termios)
    if probe.is_symlink() or any(probe.exists() and probe.samefile(path) for path in (loader, *inputs.values())):
        raise ValueError("unsafe standalone probe output")
    loader_sha = digest(loader)
    link_providers(["readelf"], loader, library, [])
    work = pathlib.Path(tempfile.mkdtemp(prefix="probe-link-", dir=probe.parent))
    result = remote_caller(work, inputs, command)
    binary = work / "caller/probe"
    if not valid_probe_elf(binary, arch, loader, library_dirs=(library.parent,)):
        raise ValueError("wrong standalone probe ELF")
    if (not matches_digest(digest(loader), loader_sha)
            or not matches_digest(digest(binary), result["executable_sha256"])):
        raise ValueError("standalone probe or loader changed during verification")
    os.replace(binary, probe)
    return dict(result, ld_so_sha256=loader_sha, library_sha256=result["input_sha256"][library.name],
                log_path=str(work / "rch.log"), exit_code=0)


def probe_build_matches(receipt, probe, arch, library, loader):
    command, inputs = probe_link(arch, library, loader)
    hashes = receipt.get("input_sha256")
    return (receipt.get("command") == command and valid_caller_job(receipt)
            and matches_digest(receipt.get("executable_sha256"), digest(probe))
            and receipt.get("compiler") == fixture_compiler(probe, command[0])
            and matches_digest(receipt.get("ld_so_sha256"), digest(loader))
            and isinstance(hashes, dict) and hashes.keys() == inputs.keys()
            and all(matches_digest(hashes[name], digest(path)) for name, path in inputs.items()))


def workload_link_inputs(compiler, arguments, runtime, libraries):
    """Resolve the installed providers locally, including indirect DT_NEEDED aliases."""
    runtime = runtime.resolve(strict=True)
    _, loader = installed_runtime(runtime)
    reader = ["readelf"]
    plan = link_providers(reader, loader, runtime / "libc.so.6", libraries, packaged=True)
    inputs = {"start.S": ROOT / "tools/crt/start.S"}
    for name, path in plan.providers.items():
        # -l uses the file name. An indirect DT_NEEDED uses the SONAME.
        for alias in {name, path.name}:
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", alias) or alias in inputs:
                raise ValueError(f"invalid or ambiguous workload provider: {alias}")
            inputs[alias] = path
        # Reuse the exact DT_NEEDED list that passed the provider checks.
        for dependency in plan.abis[name].startup.needed:
            if dependency in PACKAGED_SONAMES and dependency != "libc.so.6":
                indirect = runtime / dependency
            elif dependency in (loader.name, INTERPRETER_ALIASES[plan.target[2]]):
                indirect = loader
            else:
                continue
            if inputs.setdefault(dependency, indirect) != indirect:
                raise ValueError(f"ambiguous indirect workload dependency: {dependency}")
    # GNU ld does not search -L for a DSO's indirect dependencies. Only
    # the worker link needs this override. The PIE inherits the installed RPATH.
    command = pie_command([compiler], "start.S", ["-Wl,-rpath-link,.", *arguments], loader, plan.providers.values(),
                          plan.dirs, "probe", packaged=True, link_dirs=["."] * len(plan.dirs))
    return inputs, command, loader, plan


def build_workload_probe(output, source, *flags, runtime=None, libraries=(), libs=(), object_only=False,
                         link_source=None):
    """Build one WS8 workload on RCH and verify the returned file before publication."""
    if output.exists() or output.is_symlink():
        raise ValueError(f"workload output already exists: {output}")
    # RCH excludes *.o from source sync. Give the immutable input a separate
    # name so both links receive the exact same object under a checked digest.
    name = "input.elf" if source.suffix == ".o" else source.name
    inputs = {name: source} if source.suffix == ".o" else fixture_inputs(source)
    compiler = "g++" if source.suffix == ".cpp" else "gcc"
    if link_source is not None:
        if source.suffix != ".o" or link_source.suffix != ".c" or object_only or runtime is not None:
            raise ValueError("additional C source requires a host object link")
        inputs.update(fixture_inputs(link_source))
        libs = (link_source.name, *libs)
    if runtime is None:
        if libraries:
            raise ValueError("installed workload libraries require a runtime")
        command = [compiler, *flags, *(["-c"] if object_only else []), name, *libs, "-o", "probe"]
    else:
        if object_only or libs:
            raise ValueError("installed workload requires an explicit provider set")
        providers, command, loader, plan = workload_link_inputs(compiler, [*flags, name], runtime, libraries)
        if inputs.keys() & providers.keys():
            raise ValueError("workload source shadows a provider")
        inputs.update(providers)
        loader_hash = digest(loader)
    work = pathlib.Path(tempfile.mkdtemp(prefix=output.name + "-build-", dir=output.parent))
    receipt = remote_caller(work, inputs, command, source_name=name, object_only=object_only)
    binary = work / "caller/probe"
    if runtime is not None:
        if (not matches_digest(digest(loader), loader_hash) or not valid_probe_elf(
                binary, os.uname().machine, loader, packaged=plan)):
            # Report exact requirements only on a failed check.
            table = inspect_startup(["readelf"], binary)
            dynamic(table, binary)
            plan.check_imports(binary, table)
            raise ValueError("wrong installed workload ELF or interpreter")
        receipt["ld_so_sha256"] = loader_hash
    if not matches_digest(digest(binary), receipt["object_sha256" if object_only else "executable_sha256"]):
        raise ValueError("workload output changed during verification")
    with (work / "compile.json").open("x") as stream:
        json.dump(receipt, stream, sort_keys=True)
    os.replace(binary, output)
    return receipt


def build_allocator_signal_probes(source, binary):
    """Time the original object and use the exact same object for the call-count control."""
    obj = binary.with_suffix(".o")
    observer = binary.with_suffix(".observer.c")
    observed = binary.with_suffix(".observed")
    flags = ("-O2", "-pthread", "-fno-builtin-malloc", "-fno-builtin-free")
    wrap = ("-O2", "-pthread", "-Wl,--wrap=malloc,--wrap=free")
    if on_rch_worker():
        # A remote cargo test is already on the worker. Never nest RCH.
        subprocess.run(["gcc", *flags, "-c", source, "-o", obj], check=True, timeout=300)
        obj_sha = digest(obj)
        subprocess.run(["gcc", "-pthread", obj, "-ldl", "-o", binary], check=True, timeout=300)
        subprocess.run(["gcc", *wrap, obj, observer, "-ldl", "-o", observed], check=True, timeout=300)
        if not matches_digest(digest(obj), obj_sha):
            raise ValueError("allocator signal object changed between links")
        return
    compiled = build_workload_probe(obj, source, *flags, object_only=True)
    timed = build_workload_probe(binary, obj, "-pthread", libs=("-ldl",))
    counted = build_workload_probe(observed, obj, *wrap, libs=("-ldl",), link_source=observer)
    if not all(matches_digest(link["source_sha256"], compiled["object_sha256"]) for link in (timed, counted)):
        raise ValueError("allocator signal probes linked against different objects")


def build_workload_pair(source, obj, host, installed, runtime, *flags, libs=()):
    """Keep compiler and object code identical across the two C providers."""
    compiled = build_workload_probe(obj, source, "-O2", "-fPIE", *flags, object_only=True)
    reference = build_workload_probe(host, obj, libs=libs)
    replacement = build_workload_probe(installed, obj, runtime=runtime)
    if not all(matches_digest(link["source_sha256"], compiled["object_sha256"]) for link in (reference, replacement)):
        raise ValueError(f"{source.name}: providers linked against different objects")


def valid_probe_elf(probe, arch, loader, *, dependencies=("libfrankenlibc_replace.so",), library_dirs=None,
                    packaged=None):
    """Check PT_INTERP, library search order and dependencies before execution."""
    machine = ELF_MACHINES[arch]
    if packaged is not None:
        dependencies, library_dirs = packaged.providers, packaged.dirs
    directories = (loader.parent,) if library_dirs is None else library_dirs
    if not directories or any(not directory.is_absolute() or ":" in str(directory) for directory in directories):
        return False
    search_path = ":".join(map(str, directories))
    env = {key: value for key, value in os.environ.items()
           if key not in {"LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"}}
    for is_probe, path in ((True, probe), (False, loader)):
        # Neither file may require a relocation the packaged loader lacks.
        # Check both before allowing the caller to execute the probe.
        try:
            table = inspect_startup(["readelf"], path, env=env)
            needed, sonames = dynamic(table, path)
        except (ValueError, subprocess.SubprocessError):
            return False
        if (not re.search(rf"^\s*Machine:\s+{machine}\s*$", table, re.M)
                or not re.search(r"^\s*Type:\s+DYN\b", table, re.M)
                or not re.search(r"^\s*Class:\s+ELF64\b", table, re.M)
                or not re.search(r"^\s*Data:\s+2's complement, little endian\s*$", table, re.M)
                or not executable_entry(table)):
            return False
        interpreters = re.findall(r"\[Requesting program interpreter: (.*?)\]", table)
        if len(re.findall(r"^\s*INTERP\s", table, re.M)) != int(is_probe):
            return False
        if is_probe:
            if packaged is not None:
                if "(RUNPATH)" in table:
                    return False
                try:
                    packaged.check_imports(path, table)
                except ValueError:
                    return False
            paths = re.findall(r"\((?:RUNPATH|RPATH)\).*?\[(.*)\]$", table, re.M)
            if interpreters != [str(loader)] or needed != list(dependencies) or paths != [search_path]:
                return False
        elif interpreters or needed or sonames != ["ld-frankenlibc.so"]:
            return False
    return True


def probe_invocation(probe, case, library, loader, *, installed=False):
    # A probe linked before extraction has a different absolute PT_INTERP.
    # Exercise kernel boot in the native lane and the extracted loader here.
    command = [str(probe), "--ws8-case", case, str(library)]
    if installed:
        return [str(loader), "--library-path", str(library.parent), *command]
    return command


def verify_termios_imports(probe, arch):
    """Require actual versioned relocations for both generations of the speed ABI."""
    baseline = {"x86_64": "GLIBC_2.2.5", "aarch64": "GLIBC_2.17"}[arch]
    required = {f"{name}@{version}"
                for name in ("cfgetispeed", "cfgetospeed", "cfsetispeed", "cfsetospeed", "cfsetspeed")
                for version in (baseline, "GLIBC_2.42")}
    symbols = inspect(["readelf"], "-W", "--dyn-syms", probe)
    imports = set(re.findall(r"\bGLOBAL\s+DEFAULT\s+UND\s+(\S+)", symbols))
    if required - imports:
        raise ValueError(f"missing termios imports: {sorted(required - imports)}")
    return f"termios {baseline} and GLIBC_2.42 passed\n"


def dependency_issues(result, directory, app_lib):
    """Check direct loader resolutions, including the in-process ld-linux alias."""
    if result["exit_code"] != 0:
        return ["loader_list_failed"]
    issues = []
    seen = set()
    machine = ELF_MACHINES.get(os.uname().machine)
    runtime = (directory / "libfrankenlibc_replace.so").resolve()
    for line in result["stdout"].splitlines():
        name, sep, resolved = line.strip().partition(" => ")
        if not sep or not name or "/" in name or name in seen:
            issues.append(line or "empty_resolution")
            continue
        seen.add(name)
        if name == INTERPRETER_ALIASES.get(machine) and resolved == "ld-frankenlibc.so":
            continue
        path = pathlib.Path(resolved)
        expected = runtime if name in PACKAGED_SONAMES else app_lib / name
        if (not path.is_absolute() or not path.is_file() or path.resolve() != expected
                or (name not in PACKAGED_SONAMES and HOST_LIBRARY.match(name))):
            issues.append(line)
    if not seen.intersection(PACKAGED_SONAMES):
        issues.append("no_runtime_dependency_resolved")
    return issues


def wrong_libm_rejected(listing, directory, app_lib, host_libm, rejected, restored):
    """Only libm may come from the host. Require a working paired control."""
    issues = dependency_issues(listing, directory, app_lib)
    if len(issues) != 1 or not host_libm.is_file():
        return False
    name, _, resolved = issues[0].strip().partition(" => ")
    if (name != "libm.so.6" or not pathlib.Path(resolved).is_absolute()
            or pathlib.Path(resolved).resolve() != host_libm.resolve()
            or host_libm.resolve() == (directory / "libfrankenlibc_replace.so").resolve()
            or not any(line.strip().startswith("libc.so.6 => ") for line in listing["stdout"].splitlines())):
        return False
    # Host libm references both errno@GLIBC_PRIVATE and _rtld_global_ro.
    # A versioned public errno can reject the TLS relocation first.
    return (rejected["exit_code"] == 127 and not rejected["stdout"] and rejected["stderr"].strip() in {
        "ld-frankenlibc: unresolved symbol: _rtld_global_ro",
        "ld-frankenlibc: unresolved TLS symbol",
    } and restored["exit_code"] == 0 and restored["stdout"] == "4.0\n")


class FileMapping(NamedTuple):
    low: int
    high: int
    offset: int
    executable: bool


def runtime_mappings(maps, artifact, loader, *, provider_maps=None, additional=()):
    executable = set()
    host = set()
    required_names = tuple(p.name for p in additional)
    previous_end = 0
    for line in maps.splitlines():
        fields = line.split(maxsplit=5)
        if (len(fields) < 5 or not re.fullmatch(r"[r-][w-][x-][ps]", fields[1])
                or not re.fullmatch(r"[0-9a-fA-F]+-[0-9a-fA-F]+", fields[0])
                or not re.fullmatch(r"[0-9a-fA-F]+", fields[2])
                or not re.fullmatch(r"[0-9a-fA-F]+:[0-9a-fA-F]+", fields[3])
                or not fields[4].isdecimal()):
            raise ValueError("malformed maps row")
        low, high = (int(n, 16) for n in fields[0].split("-"))
        if low < previous_end or low >= high:
            raise ValueError("invalid mapping bounds")
        previous_end = high
        if len(fields) < 6 or not fields[5].startswith("/"):
            continue
        mapped = pathlib.Path(fields[5])
        path = mapped.resolve()
        if loader is not None and path in (artifact, loader, *additional):
            # A pathname can be reused after a build or a package upgrade.
            info = path.stat()
            device = tuple(int(part, 16) for part in fields[3].split(":"))
            if device != (os.major(info.st_dev), os.minor(info.st_dev)) or int(fields[4]) != info.st_ino:
                raise ValueError(f"mapped file identity mismatch: {path}")
            if path == artifact and provider_maps is not None:
                provider_maps.append(FileMapping(low, high, int(fields[2], 16), fields[1][2] == "x"))
        if (HOST_LIBRARY.match(mapped.name) or mapped.name in {"libfrankenlibc_replace.so", "ld-frankenlibc.so"}) \
                and path not in (artifact, loader):
            host.add(str(mapped))
        if path not in additional and any(mapped.name == name or mapped.name.startswith(name + ".")
                                          for name in required_names):
            host.add(str(mapped))
        if fields[1][2] == "x":
            executable.add((low, high, path))
    return executable, sorted(host)


def check_provider_addresses(library, mappings, providers):
    """Match dlsym's default definitions to both virtual addresses and on-disk bytes."""
    if not providers:
        raise ValueError("no function addresses to verify")
    elf = inspect(["readelf"], "-hlW", "--dyn-syms", library)
    addresses = {}
    parse_elf(elf, addresses=addresses)
    executable = []
    headers = []
    for line in elf.splitlines():
        fields = line.split()
        if fields[:1] != ["LOAD"]:
            continue
        if len(fields) < 8:
            raise ValueError("truncated PT_LOAD")
        offset, vaddr, _, filesz, memsz = (int(field, 16) for field in fields[1:6])
        length = min(filesz, memsz)
        if offset == 0 and length >= 64:
            headers.append(vaddr)
        if "E" in "".join(fields[6:-1]):
            executable.append((vaddr, vaddr + length, offset))

    bases = [row.low for row in mappings if row.offset == 0]
    if len(headers) != 1 or len(bases) != 1:
        raise ValueError("missing or ambiguous ELF header mapping")
    bias = bases[0] - headers[0]
    exports = {}
    for symbol, value in addresses.items():
        if symbol.name not in providers or (symbol.version and not symbol.default):
            continue  # dlsym does not request a compatibility alias.
        if (symbol.name in exports or symbol.kind != "FUNC" or symbol.binding not in ("GLOBAL", "WEAK")
                or symbol.visibility not in ("DEFAULT", "PROTECTED")):
            raise ValueError(f"ambiguous or unsupported provider: {symbol.name}")
        exports[symbol.name] = value
    for name, address in providers.items():
        value = exports.get(name)
        if value is None or value + bias != address:
            raise ValueError(f"wrong dynamic symbol address: {name}")
        # ELF p_offset and p_vaddr can differ, especially on AArch64. Avoid
        # assumptions about either the kernel page size or the linker's alignment.
        offsets = [offset + value - start for start, end, offset in executable if start <= value < end]
        actual = [row.offset + address - row.low for row in mappings
                  if row.executable and row.low <= address < row.high]
        if len(offsets) != 1 or actual != offsets:
            raise ValueError(f"wrong executable file offset: {name}")


def mapping_issues(maps, directory, *, additional=()):
    try:
        library = (directory / "libfrankenlibc_replace.so").resolve()
        loader = (directory / "ld-frankenlibc.so").resolve()
        required = tuple(p.resolve() for p in additional)
        executable, host = runtime_mappings(maps, library, loader, additional=required)
    except (ValueError, OSError, RuntimeError):
        return ["malformed_maps"]
    paths = {path for _, _, path in executable}
    return host + [f"missing_mapping:{p.name}" for p in (library, loader, *required) if p not in paths]


def stage_app_libraries(directory, programs):
    """Copy application dependencies of trusted distro binaries, keeping libc in the package."""
    directory.mkdir()
    providers = {}
    for program in programs:
        result = run_cmd(["ldd", str(program)])
        if result["exit_code"] != 0 or result.get("timed_out") or "=> not found" in result["stdout"]:
            raise ValueError(f"cannot resolve application dependencies for {program}")
        for line in result["stdout"].splitlines():
            name, sep, location = line.strip().partition(" => /")
            if not sep or name in PACKAGED_SONAMES or name.startswith("ld-linux"):
                continue
            source = pathlib.Path("/" + location.rsplit(" (", 1)[0])
            if name != source.name or HOST_LIBRARY.match(name):
                raise ValueError(f"unexpected application dependency: {line}")
            if name in providers:
                if not source.samefile(providers[name]):
                    raise ValueError(f"conflicting providers for {name}")
                continue
            providers[name] = source
            shutil.copy2(source, directory / name)


def workload_command(program, work, mode, directory, app_lib):
    """Keep the live host command independent of the installed loader and runtime."""
    env = {"LC_ALL": "C", "HOME": str(work), "TMPDIR": str(work)}
    if mode == "host" and directory is None and app_lib is None:
        return [program], env
    if mode not in ("strict", "hardened") or directory is None or app_lib is None:
        raise ValueError("invalid workload mode or providers")
    directory, app_lib = directory.resolve(strict=True), app_lib.resolve(strict=True)
    _, loader = installed_runtime(directory)
    env["FRANKENLIBC_MODE"] = mode
    command = [loader, "--library-path", f"{directory}:{app_lib}"]
    listing = subprocess.run([*command, "--list", program], env=env, text=True, capture_output=True, timeout=10)
    issues = dependency_issues({"exit_code": listing.returncode, "stdout": listing.stdout}, directory, app_lib)
    if issues:
        raise ValueError(f"{program} {mode} dependencies: {issues}")
    return [*command, program], env


@contextmanager
def workload_process(command, work, env, stdin=subprocess.PIPE):
    with subprocess.Popen(command, cwd=work, env=env, stdin=stdin, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as process:
        try:
            yield process
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()


def workload_maps(process, path, directory, additional, *, timeout=5):
    """Wait for the program's read on the empty input pipe before sampling its mappings."""
    # Popen returns during loader startup. Reading maps across a concurrent
    # mmap/mprotect can splice together rows from different mapping states.
    # We own the write end (or the only upstream producer is also blocked).
    read_number = {"x86_64": "0", "aarch64": "63"}.get(os.uname().machine)
    if read_number is None:
        raise ValueError("unsupported architecture for the stdin readiness check")
    task = pathlib.Path(f"/proc/{process.pid}")
    deadline = time.monotonic() + timeout
    while True:
        if process.poll() is not None:
            raise ValueError(f"{path.stem} exited before mapping inspection: {process.returncode}")
        call = (task / "syscall").read_text().split()
        if len(call) >= 2 and call[0] == read_number and int(call[1], 0) == 0:
            break
        if time.monotonic() >= deadline:
            raise ValueError(f"{path.stem} did not reach a read on stdin")
        time.sleep(0.001)
    snapshot = (task / "maps").read_text()
    issues = mapping_issues(snapshot, directory, additional=additional) if directory else []
    if issues:
        raise ValueError(f"{path.stem} mappings: {issues}")
    path.write_text(snapshot)
    return str(path)


def sqlite_step(process, phase, sql, expected, *, timeout=10):
    """Synchronize on the CLI's actual reply, keeping the connection and transaction open."""
    process.stdin.write((sql + "\n").encode())
    process.stdin.flush()
    deadline = time.monotonic() + timeout
    reply = bytearray()
    while reply.count(b"\n") < expected.count("\n"):
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
            raise ValueError(f"SQLite {phase} timed out after {reply!r}")
        chunk = os.read(process.stdout.fileno(), 4096)
        if not chunk:
            break
        reply.extend(chunk)
    if reply != expected.encode():
        raise ValueError(f"SQLite {phase} expected {expected!r}, got {reply!r}")
    return reply.decode()


def sqlite_wal_workload(work, mode, *, directory=None, app_lib=None):
    """Exercise live WAL snapshots, a rollback, checkpoint and reopen with stock sqlite3."""
    program = pathlib.Path("/usr/bin/sqlite3")
    work = work.resolve()
    command, env = workload_command(program, work, mode, directory, app_lib)
    work.mkdir()
    database = work / "items.db"
    command.extend(["-batch", "-bail", "-init", "/dev/null", database])
    observations = {}
    maps = {}

    @contextmanager
    def connection(role):
        with workload_process(command, work, env) as process:
            yield process
            # Inspect the same process after its final reply but before closing stdin.
            required = (program, app_lib / "libsqlite3.so.0") if app_lib else ()
            maps[role] = workload_maps(process, work / f"{role}.maps", directory, required)
            extra, errors = process.communicate(timeout=10)
            if process.returncode or extra or errors:
                raise ValueError(f"SQLite {role} exit {process.returncode}: {extra!r} {errors!r}")

    query = "SELECT group_concat(x) FROM (SELECT x FROM items ORDER BY x);"
    wal = work / "items.db-wal"
    with connection("writer") as writer:
        observations["uncommitted"] = sqlite_step(writer, "setup",
            "PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE items(x INTEGER);"
            "BEGIN IMMEDIATE; INSERT INTO items VALUES(3),(2),(1); COMMIT;"
            "BEGIN IMMEDIATE; INSERT INTO items VALUES(99);" + query, "wal\n0\n1,2,3,99\n")
        wal_bytes = wal.stat().st_size
        shm_bytes = (work / "items.db-shm").stat().st_size
        if wal_bytes <= 32 or not shm_bytes:
            raise ValueError("SQLite did not create an active WAL and shared index")
        with connection("reader") as reader:
            observations["snapshot"] = sqlite_step(reader, "snapshot",
                "BEGIN; PRAGMA journal_mode;" + query, "wal\n1,2,3\n")
            observations["committed"] = sqlite_step(writer, "commit",
                "ROLLBACK; BEGIN IMMEDIATE; INSERT INTO items VALUES(4); COMMIT;" + query, "1,2,3,4\n")
            observations["refresh"] = sqlite_step(reader, "refresh",
                query + "COMMIT;" + query, "1,2,3\n1,2,3,4\n")
        observations["checkpoint"] = sqlite_step(writer, "checkpoint",
            "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA integrity_check;", "0|0|0\nok\n")
        if wal.stat().st_size != 0:
            raise ValueError("SQLite checkpoint left a nonempty WAL")
    with connection("reopened") as reopened:
        observations["reopened"] = sqlite_step(reopened, "reopen",
            "PRAGMA journal_mode;" + query + "PRAGMA integrity_check;", "wal\n1,2,3,4\nok\n")
    return {"observations": observations, "wal_bytes": wal_bytes, "shm_bytes": shm_bytes, "maps": maps}


def coreutils_program(name, *, require_gnu=False, bindir=pathlib.Path("/usr/bin")):
    """Prefer the separate GNU binary on systems that also ship a multicall implementation."""
    explicit = bindir / ("gnu" + name)
    program = explicit if explicit.is_file() else bindir / name
    if require_gnu:
        version = run_cmd([str(program), "--version"])
        if version["exit_code"] != 0 or not version["stdout"].startswith(f"{name} (GNU coreutils) "):
            raise ValueError(f"expected GNU coreutils {name} at {program}")
    return program


def pipeline_programs():
    return pathlib.Path("/usr/bin/grep"), coreutils_program("sort"), coreutils_program("wc")


def cli_pipeline_workload(work, mode, *, directory=None, app_lib=None):
    """Run grep | sort -u | wc with real kernel pipes, backpressure and per-stage exit checks."""
    work = work.resolve()
    programs = pipeline_programs()
    grep, sort, wc = programs
    work.mkdir()
    # Nonadjacent duplicate matches require sorting. The input exceeds a normal pipe buffer.
    rows = [f"{i:04d} {'MATCH_TARGET' if i % 2 else 'noise'}\n" for i in reversed(range(4000))]
    payload = "".join(rows).encode("ascii") * 4
    maps = {}

    def stage(program, *args, stdin=subprocess.PIPE):
        command, env = workload_command(program, work, mode, directory, app_lib)
        return workload_process([*command, *args], work, env, stdin)

    with (stage(grep, "-F", "MATCH_TARGET") as matches,
          stage(sort, "-u", stdin=matches.stdout) as unique,
          stage(wc, "-lwc", stdin=unique.stdout) as counts):
        # Only the downstream processes should own the read ends.
        matches.stdout.close()
        unique.stdout.close()
        processes = matches, unique, counts
        # All three programs are waiting on input. Do not feed the first stage
        # until the actual processes, including short-lived wc, have been seen.
        for program, process in zip(programs, processes, strict=True):
            maps[program.name] = workload_maps(process, work / f"{program.name}.maps", directory, (program,))
        for index, process in enumerate(processes):
            output, errors = process.communicate(payload if index == 0 else None, timeout=10)
            if process.returncode or errors:
                raise ValueError(f"{programs[index]} exit {process.returncode}: {errors!r}")
    # 2,000 distinct odd-numbered matches, two words and 18 bytes per line.
    if output.split() != [b"2000", b"4000", b"36000"]:
        raise ValueError(f"incorrect pipeline counts: {output!r}")
    return {"observations": {"wc": output.decode()}, "input_bytes": len(payload), "maps": maps,
            "exit_codes": [p.returncode for p in processes]}


def compare_installed_workload(work, directory, app_lib, name):
    """Use separate run directories. Synchronization time is not a benchmark."""
    execute = {"wal": sqlite_wal_workload, "pipeline": cli_pipeline_workload}[name]
    host = execute(work / f"{name}-host", "host")
    for mode in ("strict", "hardened"):
        start = time.monotonic()
        result = execute(work / f"{name}-{mode}", mode, directory=directory, app_lib=app_lib)
        if result["observations"] != host["observations"]:
            raise ValueError(f"{name} {mode} observations differ from the host")
        yield mode, (time.monotonic() - start) * 1000, {"host": host, "installed": result}


def check_workload_maps(name, paths, work, directory, app_lib):
    """Recheck the retained files for each distinct role after the processes exit."""
    if name == "wal":
        required = {role: (pathlib.Path("/usr/bin/sqlite3"), app_lib / "libsqlite3.so.0")
                    for role in ("reader", "writer", "reopened")}
    elif name == "pipeline":
        required = {program.name: (program,) for program in pipeline_programs()}
    else:
        raise ValueError(f"unknown installed workload: {name}")
    if paths.keys() != required.keys():
        raise ValueError(f"incomplete {name} process maps: {sorted(paths)}")
    for role, providers in required.items():
        path = work / f"{role}.maps"
        if pathlib.Path(paths[role]) != path or path.is_symlink():
            raise ValueError(f"unexpected {name} {role} maps path: {paths[role]}")
        if issues := mapping_issues(path.read_text(), directory, additional=providers):
            raise ValueError(f"{name} {role} mappings: {issues}")


def check_installed_dash(directory, loader, work, mode):
    """Use only shell builtins so /proc/self/maps describes dash itself."""
    shell = pathlib.Path("/bin/dash").resolve(strict=True)
    command = [loader, "--library-path", directory]
    env = {"LC_ALL": "C", "FRANKENLIBC_MODE": mode}
    listing = subprocess.run([*command, "--list", shell], env=env, text=True, capture_output=True,
                             timeout=15, check=True)
    issues = dependency_issues({"exit_code": listing.returncode, "stdout": listing.stdout}, directory, directory)
    if issues:
        raise ValueError(f"{mode} loader resolutions: {issues}")
    script = r"""test "$((6 * 7))" = 42 || exit 1
while IFS= read -r line; do printf '%s\n' "$line" || exit 2; done </proc/self/maps"""
    probe = subprocess.run([*command, shell, "-c", script], env=env, text=True, capture_output=True,
                           timeout=15, check=True)
    issues = mapping_issues(probe.stdout, directory, additional=(shell,))
    if issues:
        raise ValueError(f"{mode} dash mappings: {issues}")
    maps = work / f"dash-{mode}.maps"
    maps.write_text(probe.stdout)
    return {"dependencies": listing.stdout.splitlines(), "exit_code": probe.returncode, "maps": str(maps)}


def verify_installed_runtime(prefix, work, library_sha, loader_sha, *, sqlite=True, pipeline=True):
    """Run trusted distro programs against the exact installed pair in both modes."""
    library, loader = installed_pair(prefix, library_sha, loader_sha)
    directory = library.parent
    arch = link_providers(["readelf"], loader, directory / "libc.so.6", [], packaged=True).target
    if arch[2] != ELF_MACHINES.get(os.uname().machine):
        raise ValueError(f"wrong packaged ELF architecture: {arch[2]}")
    for path in (library, loader):
        for flags in ([], ["-D"]):
            undefined = subprocess.check_output(["nm", *flags, "--undefined-only", path], text=True, timeout=30)
            if "GLIBC" in undefined or "posix_spawn_file_actions_addchdir" in undefined:
                raise ValueError(f"{path} has forbidden undefined symbols: {undefined}")
    symbols = subprocess.check_output(["nm", "-D", "--defined-only", library], text=True, timeout=30)
    names = {line.split()[-1].split("@")[0] for line in symbols.splitlines() if line.strip()}
    if missing := REQUIRED_PROVIDERS - names:
        raise ValueError(f"missing runtime exports: {sorted(missing)}")
    work = work.resolve()
    if work.is_relative_to(prefix.resolve()):
        raise ValueError("runtime scratch directory must be outside the installation")
    work.mkdir()
    report = {"dynamic_exports": len(names), "library_sha256": library_sha, "loader_sha256": loader_sha}
    for option, prefix_text in (("--help", "Usage: ld-frankenlibc.so "), ("--version", "ld-frankenlibc ")):
        text = subprocess.check_output([loader, option], env={"LC_ALL": "C"}, text=True, timeout=15)
        if not text.startswith(prefix_text):
            raise ValueError(f"unexpected loader response to {option}: {text!r}")
        report[option[2:]] = text.splitlines()[0]
    report["dash"] = {mode: check_installed_dash(directory, loader, work, mode) for mode in ("strict", "hardened")}
    workloads = {}
    if sqlite:
        workloads["wal"] = ("/usr/bin/sqlite3",)
    if pipeline:
        workloads["pipeline"] = pipeline_programs()
    if workloads:
        app_lib = work / "app_lib"
        stage_app_libraries(app_lib, [p for group in workloads.values() for p in group])
        for name in workloads:
            results = {}
            for mode, _, detail in compare_installed_workload(work, directory, app_lib, name):
                if mode in results:
                    raise ValueError(f"duplicate {name} mode: {mode}")
                check_workload_maps(name, detail["installed"]["maps"], work / f"{name}-{mode}", directory, app_lib)
                results[mode] = detail
            if results.keys() != {"strict", "hardened"}:
                raise ValueError(f"incomplete {name} modes: {sorted(results)}")
            report[name] = results
    if installed_pair(prefix, library_sha, loader_sha) != (library, loader):
        raise ValueError("installed runtime changed during execution")
    return report


def corpus_summary(chunk: str, repetitions: int) -> str:
    """Independent wc, fixed-string grep, byte sort and FNV-1a for the generated ASCII corpus."""
    data = chunk.encode("ascii")
    if not data.endswith(b"\n") or repetitions < 1:
        raise ValueError("expected complete, repeated corpus lines")
    lines = data.splitlines(keepends=True)
    matches = sorted(line for line in lines if b"MATCH_TARGET" in line)
    checksum = 0xcbf29ce484222325
    # Each sorted row occurs once per copy. Only materialize one row at a time.
    for line in matches:
        for byte in line * repetitions:
            checksum = ((checksum ^ byte) * 0x100000001b3) & 0xffffffffffffffff
    return (f"total_lines={len(lines) * repetitions} total_words={len(data.split()) * repetitions} "
            f"total_bytes={len(data) * repetitions} matched={len(matches) * repetitions} fnv={checksum:016x}\n")


def median_sample(samples):
    """Do not let a failed or divergent sample disappear behind the median."""
    if (len(samples) != 3 or any(s["exit_code"] != 0 or s["elapsed_ms"] <= 0 for s in samples)
            or len({s["stdout"] for s in samples}) != 1 or not samples[0]["stdout"].strip()):
        raise ValueError("failed, empty or inconsistent benchmark samples")
    median = sorted(samples, key=lambda s: s["elapsed_ms"])[1]
    return median, median["elapsed_ms"]


def evaluate_probe(run: dict[str, Any], case: str, mode: str, artifact: pathlib.Path,
                   loader: pathlib.Path | None = None) -> dict[str, Any]:
    result = {"execution": run, "status": "fail", "case_id": case, "mode": mode}
    if run["exit_code"] != 0 or not run["executed"] or run.get("timed_out"):
        return dict(result, reason="probe_execution_failed")
    try:
        observed = json.loads(run["stdout"], object_pairs_hook=unique_fields)
        checks = observed["checks"]
        providers = observed["providers"]
        maps = observed["maps"]
        if (observed["case_id"] != case or observed["mode"] != mode or observed["status"] != "pass"
                or not isinstance(checks, list) or not checks
                or type(observed["executed"]) is not int or observed["executed"] != len(checks)
                or not all(isinstance(c, dict) and c.get("passed") is True and c.get("name") for c in checks)
                or not isinstance(providers, list) or not providers or not isinstance(maps, str) or not maps):
            return dict(result, reason="invalid_or_failed_probe_observations", observed=observed)
        expected = REQUIRED_CHECKS[case] | {"runtime_ready", "child_maps_complete"}
        if (set(c["name"] for c in checks) != expected or len(checks) != len(expected)
                or {p["symbol"] for p in providers} != REQUIRED_PROVIDERS
                or len(providers) != len(REQUIRED_PROVIDERS)):
            return dict(result, reason="missing_or_duplicate_workload_evidence", observed=observed)
        provider_path = artifact.resolve()
        provider_maps = []
        executable, host = runtime_mappings(maps, provider_path, loader.resolve() if loader else None,
                                            provider_maps=provider_maps)
        addresses = {p["symbol"]: int(p["address"], 16) for p in providers}
        for address in addresses.values():
            if not any(low <= address < high and path == provider_path for low, high, path in executable):
                return dict(result, reason="wrong_runtime_provider", observed=observed)
        if loader is not None:
            if loader.resolve() not in {path for _, _, path in executable}:
                return dict(result, reason="installed_loader_not_mapped", observed=observed)
            try:
                check_provider_addresses(provider_path, provider_maps, addresses)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                return dict(result, reason="wrong_runtime_provider", detail=str(exc), observed=observed)
        if host:
            return dict(result, status="blocked", reason="host_runtime_mapped", observed=observed,
                        host_mappings=host, supported_abi_execution=True)
        return dict(result, status="pass", observed=observed, supported_abi_execution=True)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as exc:
        return dict(result, reason="malformed_probe_evidence", detail=str(exc))


if __name__ == "__main__":
    print(json.dumps(source_identity(), separators=(",", ":")))
