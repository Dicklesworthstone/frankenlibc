#!/usr/bin/env bash
# check_ws8_e2e_standalone_verification.sh -- End-to-end L3 standalone verification gate (bd-38x82.6)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
MODE="${1:---check}"
default_dir="${ROOT}/target/conformance/ws8_e2e"
if [[ "$MODE" == --build-aarch64 ]]; then default_dir+="_aarch64"; fi
MANIFEST="${WS8_E2E_MANIFEST:-${ROOT}/tests/conformance/ws8_e2e_standalone_verification.v1.json}"
OUT_DIR="${WS8_E2E_OUT_DIR:-${default_dir}}"
REPORT="${WS8_E2E_REPORT:-${OUT_DIR}/ws8_e2e_standalone_verification.report.json}"
LOG="${WS8_E2E_LOG:-${OUT_DIR}/ws8_e2e_standalone_verification.log.jsonl}"

if [[ "${MODE}" == "--help" || "${MODE}" == "-h" ]]; then
    echo "Usage: $0 [--build|--build-aarch64|--check|--json|--preflight|--real-workloads|--help]"
    echo "       $0 --probe-measured x86_64|aarch64 RUN_DIR 1|4|8|16"
    echo "Requires explicit WS8_E2E_X86_ARTIFACT, WS8_E2E_AARCH64_ARTIFACT and matching .ws8-build.json receipts."
    echo "WS8_E2E_X86_PROBE / WS8_E2E_AARCH64_PROBE select provider-aware fixture_malloc executables."
    echo "WS8_E2E_X86_INTERPRETER / WS8_E2E_AARCH64_INTERPRETER / WS8_E2E_INTERPRETER select ld-frankenlibc.so for -nostdlib standalone linking."
    echo "WS8_E2E_PACKAGE selects a trusted amd64 .deb. Its loader must run dash, sqlite3 and grep | sort -u | wc in both modes."
    echo "WS8_E2E_PACKAGE_PROBE optionally selects a second source-bound x86 probe. The extracted loader runs it."
    echo "Cross execution needs WS8_E2E_QEMU_SYSROOT (--build-aarch64 defaults to /usr/aarch64-linux-gnu)."
    echo "--preflight never builds or promotes; --check/--json execute probes and RCH companion tests."
    echo "--build builds the native standalone library and interpreter on RCH. The pair and receipt go in WS8_E2E_OUT_DIR/release (default target/conformance/ws8_e2e/release)."
    echo "--build-aarch64 builds the AArch64 pair under target/conformance/ws8_e2e_aarch64."
    echo "Both link the probes on RCH with the caller's runtime paths and execute them on the caller. Full qualification requires --check."
    echo "--probe-measured exercises a retained --build-standalone run separately. It cannot qualify a release."
    echo "--real-workloads runs the full real-world standalone workload E2E suite (sqlite3, CLI, C++20/dlopen, .deb install, negative controls)."
    exit 0
fi
if [[ "${MODE}" == "--real-workloads" ]]; then
    shift || true
    exec bash "${ROOT}/scripts/check_ws8_real_workloads_e2e.sh" "$@"
fi
args=()
if [[ "$MODE" == "--probe-measured" ]]; then
    [[ $# == 4 && "$2" =~ ^(x86_64|aarch64)$ && -d "$3" && "$4" =~ ^(1|4|8|16)$ ]] || {
        echo "Usage: $0 --probe-measured x86_64|aarch64 RUN_DIR 1|4|8|16" >&2
        exit 2
    }
    args=("$2" "$3" "$4")
    # Never overwrite the measured run or the release gate's reports.
    mkdir -p "$ROOT/target/conformance"
    OUT_DIR="$(mktemp -d "$ROOT/target/conformance/ws8-probe-XXXXXXXX")"
    REPORT="$OUT_DIR/report.json"
    LOG="$OUT_DIR/log.jsonl"
    echo "Measured standalone probe report: $REPORT"
elif [[ "$MODE" == "--worker" ]]; then
    # Claim an unused transfer directory. Never reuse or rotate another
    # worker's results, even if a caller repeats an old invocation.
    [[ "$OUT_DIR" =~ ^target/conformance/ws8-transfer-[0-9a-f]{32}$ ]] || exit 2
    cd "$ROOT" || exit 1
    mkdir -p target/conformance
    mkdir "$OUT_DIR"
    sbh check --need 20G || exit 2
    export WS8_REQUESTED_SOURCE="${2:?missing caller source identity}"
    args=("${3:-}" "${4:-}" "${5:-}" "${6:-1}")
fi
case "${MODE}" in --check|--json|--preflight|--worker|--build|--build-aarch64|--probe-measured) ;; *) echo "Unknown mode: ${MODE}" >&2; exit 1 ;; esac

if [[ "$MODE" != "--worker" ]]; then
    mkdir -p "${OUT_DIR}" "$(dirname "${REPORT}")" "$(dirname "${LOG}")"
fi

python3 -B - "${ROOT}" "${MANIFEST}" "${OUT_DIR}" "${REPORT}" "${LOG}" "${MODE}" "${args[@]}" <<'PY'
from __future__ import annotations

import json
import os
import pathlib
import re
import resource
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = pathlib.Path(sys.argv[1]).resolve()
sys.path.insert(0, str(ROOT / "scripts"))
import ws8_build
from ws8_build import FEATURES, HOST_LIBRARY, REQUIRED_CHECKS, REQUIRED_PROVIDERS, digest, evaluate_probe, run_cmd
MANIFEST_PATH = pathlib.Path(sys.argv[2]).resolve()
OUT_DIR = pathlib.Path(sys.argv[3]).resolve()
REPORT_PATH = pathlib.Path(sys.argv[4]).resolve()
LOG_PATH = pathlib.Path(sys.argv[5]).resolve()
MODE = sys.argv[6]
BUILD = MODE in ("--build", "--build-aarch64")

trace_id = secrets.token_hex(16) if BUILD else f"ws8-e2e-{int(time.time() * 1000)}"
log_entries: list[dict[str, Any]] = []

def emit_log(event: str, scenario_id: str, status: str, details: dict[str, Any]) -> None:
    entry = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "trace_id": trace_id,
        "bead_id": "bd-38x82.6",
        "event": event,
        "scenario_id": scenario_id,
        "status": status,
        "details": details,
    }
    log_entries.append(entry)

def aggregate(rows: list[dict[str, Any]]) -> str:
    if any(row.get("status") == "fail" for row in rows):
        return "fail"
    if not rows or any(row.get("status") != "pass" for row in rows):
        return "blocked"
    return "pass"


def source_identity() -> dict[str, str]:
    requested = json.loads(os.environ["WS8_REQUESTED_SOURCE"]) if MODE == "--worker" else None
    if MODE == "--worker" and not isinstance(requested, dict):
        raise ValueError("invalid requested source identity")
    return ws8_build.source_identity(requested)


def inspect_artifact(path: pathlib.Path, arch: str) -> dict[str, Any]:
    global identity
    if not path.is_file() or path.stat().st_size == 0:
        return {"status": "blocked", "reason": "artifact_missing_or_empty", "artifact": str(path)}
    if identity is None:
        identity = source_identity()
    receipt_path = pathlib.Path(str(path) + ".ws8-build.json")
    try:
        receipt = json.loads(receipt_path.read_text(), object_pairs_hook=ws8_build.unique_fields)
        if (not isinstance(receipt, dict) or any(receipt.get(k) != v for k, v in identity.items())
                or receipt.get("artifact_sha256") != digest(path)
                or receipt.get("features") != FEATURES or receipt.get("profile") != "release"
                or receipt.get("architecture") != arch or type(receipt.get("exit_code")) is not int
                or receipt["exit_code"] != 0
                or not isinstance(receipt.get("command"), list) or not receipt["command"]):
            return {"status": "fail", "reason": "stale_or_wrong_configuration_receipt", "artifact": str(path)}
    except (OSError, ValueError, TypeError) as exc:
        return {"status": "blocked", "reason": "build_receipt_missing_or_invalid", "detail": str(exc), "artifact": str(path)}
    evidence = {"nm": run_cmd(["nm", "-D", "--undefined-only", str(path)]),
                "elf": run_cmd(["readelf", "-h", "-d", "--dyn-syms", "--wide", str(path)])}
    row = {"artifact": str(path), "artifact_sha256": digest(path), "build": receipt, "inspection": evidence}
    if any(e["exit_code"] != 0 or e.get("timed_out") for e in evidence.values()):
        return dict(row, status="fail", reason="artifact_inspection_failed")
    elf = evidence["elf"]["stdout"]
    machine = "Advanced Micro Devices X86-64" if arch == "x86_64" else "AArch64"
    # Empty nm output can mean no undefined symbols; empty ELF inspection cannot.
    if "ELF Header:" not in elf or machine not in elf or "DYN (Shared object file)" not in elf:
        return dict(row, status="fail", reason="missing_or_wrong_elf_identity")
    needed = re.findall(r"\(NEEDED\).*?\[(.*?)\]", elf)
    undefined = evidence["nm"]["stdout"].splitlines()
    defined = {line.split()[-1].split("@")[0] for line in elf.splitlines()
               if len(line.split()) >= 8 and line.split()[0].rstrip(":").isdigit() and line.split()[6] != "UND"}
    if not {"malloc", "free", "strlen", "snprintf"}.issubset(defined):
        return dict(row, status="fail", reason="required_exports_missing")
    if any(HOST_LIBRARY.match(name) for name in needed) or any("GLIBC" in line for line in undefined):
        return dict(row, status="blocked", reason="host_runtime_dependency", needed=needed, undefined=undefined)
    if "(NEEDED)" in elf:
        return dict(row, status="fail", reason="unexpected_runtime_dependency", needed=needed)
    return dict(row, status="pass", reason="inspection_only_not_boot_proof", needed=needed)


def companion_result(run: dict[str, Any], suites: list[str]) -> dict[str, Any]:
    # RCH streams remote cargo test output onto stderr while direct local
    # execution writes it to stdout; inspect both and still reject any FAILED
    # suite banner or mismatched suite count.
    combined = (run.get("stdout") or "") + "\n" + (run.get("stderr") or "")
    counts = re.findall(r"test result: ok\. ([0-9]+) passed; ([0-9]+) failed;", combined)
    passed = sum(int(n) for n, _ in counts)
    valid = (bool(suites) and passed > 0 and run["exit_code"] == 0 and run["executed"] and not run.get("timed_out")
             and "test result: FAILED." not in combined
             and len(counts) == len(suites) and all(int(n) > 0 and int(f) == 0 for n, f in counts))
    return {"status": "pass" if valid else "fail", "reason": "executed_companion_tests" if valid else "companion_tests_failed_or_zero",
            "suites": suites, "passed_tests": passed, "execution": run}

# Workload orchestration helpers; no child runs until the entrypoint below.
CASES = ["string_pipeline", "memory_lifecycle", "format_stdio", "edge_boundary", "error_handling"]
SUITES = ["standalone_replacement_artifact_test", "aarch64_toolchain_test", "aarch64_smoke_runner_test",
          "distribution_packaging_contract_test", "ws8_soak_test", "soak_freshness_test",
          "hardened_mode_2x_bound_contract_test"]


def selected_loader(prefix, artifact):
    override = os.environ.get(prefix + "_INTERPRETER") or os.environ.get("WS8_E2E_INTERPRETER")
    return (pathlib.Path(override) if override else artifact.parent / "ld-frankenlibc.so").resolve()


def run_in_mode(command, mode, runner):
    if runner:
        return run_cmd([*runner, "-E", f"FRANKENLIBC_MODE={mode}", *command])
    return run_cmd(command, env={"FRANKENLIBC_MODE": mode})


def run_termios_versions(arch, artifact, loader, runner):
    # Relink against the exact installed pair. Even a successful link against
    # an unversioned DSO would not prove the actual relocation requirements.
    work = pathlib.Path(tempfile.mkdtemp(prefix="termios-", dir=OUT_DIR))
    binary = work / "termios"
    try:
        build = ws8_build.build_standalone_probe(binary, arch, artifact, loader, termios=True)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return {"status": "fail", "reason": "termios_link_failed", "detail": str(error)}
    try:
        expected = ws8_build.verify_termios_imports(binary, arch)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return {"status": "fail", "reason": "termios_imports_failed", "detail": str(error), "build": build}
    executions = {mode: run_in_mode([str(binary)], mode, runner) for mode in ("strict", "hardened")}
    ok = all(r["executed"] and r["exit_code"] == 0 and not r.get("timed_out") and r["stdout"] == expected
             for r in executions.values())
    sha = digest(binary)
    ok = ok and sha == build["executable_sha256"]
    return {"status": "pass" if ok else "fail", "executions": executions, "probe_sha256": sha, "build": build}


def run_architecture(arch: str, installed_prefix: pathlib.Path | None = None, *, units=1) -> dict[str, Any]:
    prefix = "WS8_E2E_X86" if arch == "x86_64" else "WS8_E2E_AARCH64"
    selected = os.environ.get(prefix + "_ARTIFACT")
    if not selected:
        return {"status": "blocked", "reason": "explicit_artifact_required", "cases": {}}
    artifact = pathlib.Path(selected).resolve()
    inspection = inspect_artifact(artifact, arch)
    row = {"status": inspection["status"], "inspection": inspection, "cases": {}}
    if inspection["status"] != "pass":
        return row
    probe_name = os.environ.get(prefix + "_PROBE")
    if installed_prefix is not None:
        probe_name = os.environ.get("WS8_E2E_PACKAGE_PROBE") or probe_name
    if not probe_name or not pathlib.Path(probe_name).is_file():
        return dict(row, status="blocked", reason="provider_probe_missing")
    probe = pathlib.Path(probe_name).resolve()
    # Receipts bind the executable too; an old probe cannot certify current work.
    try:
        probe_receipt = pathlib.Path(str(probe) + ".ws8-build.json")
        probe_receipt_bytes = probe_receipt.read_bytes()
        receipt = json.loads(probe_receipt_bytes, object_pairs_hook=ws8_build.unique_fields)
        if (not isinstance(receipt, dict) or any(receipt.get(k) != v for k, v in identity.items())
                or receipt.get("artifact_sha256") != digest(probe)
                or receipt.get("architecture") != arch or type(receipt.get("exit_code")) is not int
                or receipt["exit_code"] != 0 or not isinstance(receipt.get("command"), list) or not receipt["command"]):
            return dict(row, status="fail", reason="stale_or_wrong_probe_receipt")
    except (OSError, ValueError, AttributeError) as exc:
        return dict(row, status="blocked", reason="probe_receipt_missing_or_invalid", detail=str(exc))
    runner = []
    if os.uname().machine != arch:
        executable = shutil.which("qemu-aarch64" if arch == "aarch64" else "qemu-x86_64")
        sysroot = os.environ.get("WS8_E2E_QEMU_SYSROOT")
        if not executable or not sysroot or not pathlib.Path(sysroot).is_dir():
            return dict(row, status="blocked", reason="cross_runner_or_sysroot_missing")
        # A runner is only transport. The child still has to report its own
        # mappings and provider addresses, and they must independently agree.
        runner = [executable, "-L", str(pathlib.Path(sysroot).resolve())]
    loader = selected_loader(prefix, artifact)
    pair_receipt = pathlib.Path(str(artifact) + ".ws8-build.json")
    valid, reason = ws8_build.verify_pair(artifact, loader, pair_receipt, identity, arch, units=units)
    if not valid:
        return dict(row, status="fail", reason=reason)
    build = inspection["build"]
    if (not ws8_build.probe_build_matches(receipt, probe, arch, artifact, loader)
            or receipt.get("library_sha256") != build["artifact_sha256"]
            or receipt.get("ld_so_sha256") != build["ld_so_sha256"]):
        return dict(row, status="fail", reason="wrong_probe_build_inputs")
    if not ws8_build.valid_probe_elf(probe, arch, loader, library_dirs=(artifact.parent,)):
        return dict(row, status="fail", reason="wrong_probe_elf")
    if installed_prefix is not None:
        artifact, loader = ws8_build.installed_pair(installed_prefix, build["artifact_sha256"], build["ld_so_sha256"])
    row.update(library=str(artifact), interpreter=str(loader), interpreter_sha256=build["ld_so_sha256"])
    if MODE == "--preflight":
        return dict(row, status="blocked", reason="preflight_does_not_execute")
    for case in CASES:
        modes = ["hardened"] if case == "error_handling" else ["strict", "hardened"]
        for mode in modes:
            cmd = ws8_build.probe_invocation(probe, case, artifact, loader, installed=installed_prefix is not None)
            execution = run_in_mode(cmd, mode, runner)
            row["cases"][case + ":" + mode] = evaluate_probe(execution, case, mode, artifact, loader)
    row["termios_versions"] = run_termios_versions(arch, artifact, loader, runner)
    row.update(status=aggregate([inspection, row["termios_versions"], *row["cases"].values()]),
               probe_sha256=digest(probe), probe_build=receipt)
    if (digest(probe) != receipt["artifact_sha256"] or probe_receipt.read_bytes() != probe_receipt_bytes
            or digest(artifact) != inspection["artifact_sha256"] or digest(loader) != build["ld_so_sha256"]
            or json.loads(pair_receipt.read_bytes(), object_pairs_hook=ws8_build.unique_fields) != build
            or (installed_prefix is not None and ws8_build.installed_pair(
                installed_prefix, build["artifact_sha256"], build["ld_so_sha256"]) != (artifact, loader))):
        row.update(status="fail", reason="artifact_changed_during_execution")
    return row


def package_result() -> dict[str, Any]:
    package = os.environ.get("WS8_E2E_PACKAGE")
    if not package or not pathlib.Path(package).is_file():
        return {"status": "blocked", "reason": "package_missing"}
    if MODE == "--preflight":
        return {"status": "blocked", "reason": "preflight_does_not_execute"}
    if os.uname().machine != "x86_64":
        return {"status": "blocked", "reason": "native_amd64_package_host_required"}
    package_hash = digest(pathlib.Path(package))
    architecture = run_cmd(["dpkg-deb", "--field", str(pathlib.Path(package).resolve()), "Architecture"])
    if architecture["exit_code"] != 0 or architecture.get("timed_out") or architecture["stdout"].strip() != "amd64":
        return {"status": "fail", "reason": "invalid_package_architecture", "execution": architecture}
    work = pathlib.Path(tempfile.mkdtemp(prefix="package-", dir=OUT_DIR))
    prefix = work / "root"
    extract = run_cmd(["dpkg-deb", "--extract", str(pathlib.Path(package).resolve()), str(prefix)])
    if extract["exit_code"] != 0 or extract.get("timed_out"):
        return {"status": "fail", "reason": "package_extraction_failed", "execution": extract}
    for name in ("libfrankenlibc_replace.so", "ld-frankenlibc.so"):
        candidates = list(prefix.rglob(name))
        if len(candidates) != 1 or not candidates[0].resolve().is_relative_to(prefix):
            return {"status": "fail", "reason": "package_artifact_missing_ambiguous_or_external", "prefix": str(prefix)}
    row = {"package_sha256": package_hash, "prefix": str(prefix), "extraction": extract}
    try:
        execution = run_architecture("x86_64", installed_prefix=prefix)
        row["installed_execution"] = execution
        if execution["status"] == "pass":
            build = execution["inspection"]["build"]
            row["workloads"] = ws8_build.verify_installed_runtime(
                prefix, work / "runtime", build["artifact_sha256"], build["ld_so_sha256"]
            )
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        return dict(row, status="fail", reason="installed_execution_failed", detail=str(exc))
    if digest(pathlib.Path(package)) != package_hash:
        return dict(row, status="fail", reason="package_changed_during_execution")
    return dict(row, status=execution["status"])


def compile_provider_probe(artifact, loader, probe, arch):
    try:
        compilation = ws8_build.build_standalone_probe(probe, arch, artifact, loader)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        return {"status": "fail", "reason": "probe_compilation_failed", "detail": str(error)}
    if source_identity() != identity:
        return {"status": "fail", "reason": "source_changed_during_build"}
    receipt = dict(identity, **compilation, artifact_sha256=compilation["executable_sha256"], architecture=arch)
    pathlib.Path(str(probe) + ".ws8-build.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return {"status": "pass", "execution": compilation}


def build_standalone(arch) -> dict[str, Any]:
    if arch not in ("x86_64", "aarch64"):
        return {"status": "blocked", "reason": "unsupported_build_architecture"}
    worker_trace = sys.argv[9]
    if not re.fullmatch(r"[a-f0-9]{32}", worker_trace):
        return {"status": "blocked", "reason": "invalid_build_trace"}
    units = int(sys.argv[10])
    library_command, loader_command = ws8_build.standalone_commands(arch, units)
    if arch == "aarch64" and shutil.which("aarch64-linux-gnu-gcc") is None:
        return {"status": "blocked", "reason": "missing_aarch64_linker"}
    # Never issue a receipt for a cached output of some previous job. Use the
    # same freestanding std/panic configuration as the standalone artifact gate.
    base = pathlib.Path(os.environ.get("RCH_TARGET_BASE") or "/data/tmp")
    available = ws8_build.worker_available_kib()
    if not ws8_build.worker_capacity_ok(base, available):
        return {"status": "blocked", "reason": "worker_capacity_changed", "available_kib": available}
    target = pathlib.Path(tempfile.mkdtemp(prefix=f"ws8-{arch}-", dir=base))
    env = {"CARGO_TARGET_DIR": str(target)}
    if arch == "aarch64":
        env.update(CC_aarch64_unknown_linux_gnu="aarch64-linux-gnu-gcc", AR_aarch64_unknown_linux_gnu="aarch64-linux-gnu-ar")
        target = target / ws8_build.ARM_TARGET
    # Scope the wrapper to the library. It rechecks worker capacity after
    # dependencies finish, immediately before running the ABI compiler.
    build = run_cmd(library_command, timeout=1800, env={
        **env, "CARGO_PROFILE_RELEASE_PANIC": "immediate-abort",
        "RUSTC_WRAPPER": str(ROOT / ws8_build.RUSTC_WRAPPER), "FLC_RELEASE_TRACE": worker_trace,
        "FLC_RELEASE_UNITS": str(units),
    })
    cargo_peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    compiled = target / "release/libfrankenlibc_abi.so"
    execution = ws8_build.standalone_execution(build, cargo_peak, sys.argv[8], env["CARGO_TARGET_DIR"])
    metrics = {
        "event": "library_build", "trace_id": worker_trace, "worker_id": sys.argv[8],
        "bead_id": "bd-reality-202609-lx578q.88", **identity, "profile": "release",
        "command": build["command"], "codegen_units": units,
        "target": f"{arch}-unknown-linux-gnu", "features": FEATURES, "target_dir": env["CARGO_TARGET_DIR"],
        **ws8_build.standalone_build_metrics(build, compiled, worker_trace, cargo_peak, units=units),
    }
    if metrics["status"] == "built":
        metrics["library_execution_sha256"] = ws8_build.execution_digest(execution)
    with (OUT_DIR / "library_build.jsonl").open("x") as stream:
        stream.write(json.dumps(metrics, sort_keys=True) + "\n")
    if metrics["status"] == "failed":
        return {"status": "blocked", "reason": "standalone_build_did_not_succeed", "execution": build}
    if metrics["status"] != "built":
        return metrics
    space = run_cmd(["sbh", "check", "--need", "20G"])
    if space["exit_code"] != 0:
        return {"status": "blocked", "reason": "loader_disk_preflight_failed", "execution": space}
    loader_build = run_cmd(loader_command, timeout=1800, env=env)
    if loader_build["exit_code"] != 0 or loader_build.get("timed_out"):
        return {"status": "blocked", "reason": "loader_build_did_not_succeed", "execution": loader_build}
    if source_identity() != identity:
        return {"status": "fail", "reason": "source_changed_during_build"}
    # RCH retrieves the result directory, not the worker's Cargo target tree.
    release = OUT_DIR / "release"
    release.mkdir(exist_ok=True)
    artifact = release / "libfrankenlibc_replace.so"
    loader = release / "ld-frankenlibc.so"
    shutil.copy2(compiled, artifact)
    shutil.copy2(target / "release/libld_frankenlibc.so", loader)
    library_sha = digest(artifact)
    if library_sha != metrics["artifact_sha256"]:
        return {"status": "fail", "reason": "library_changed_after_build"}
    if arch == "aarch64":
        from link_standalone import check_arm_loader
        check_arm_loader(["readelf"], loader)
    audit = ws8_build.audit_staged_library(artifact, library_sha, arch, OUT_DIR, run_cmd)
    if audit["status"] != "pass":
        return audit
    receipt = dict(identity, artifact_sha256=library_sha, architecture=arch, features=FEATURES,
                   trace_id=metrics["trace_id"], worker_id=metrics["worker_id"],
                   library_execution=execution, library_execution_sha256=metrics["library_execution_sha256"],
                   **{key: metrics[key] for key in ws8_build.STANDALONE_MEASUREMENTS},
                   artifact_bytes=metrics["artifact_bytes"], codegen_units=units,
                   profile="release", command=build["command"], exit_code=build["exit_code"],
                   ld_so_sha256=digest(loader), loader_command=loader_build["command"],
                   loader_exit_code=loader_build["exit_code"],
                   timestamp_utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   artifact_state={"path": os.path.relpath(artifact, ROOT), "sha256": library_sha,
                                   "status": "current"},
                   build_provenance={"cargo_profile": "release", "build_command": build["command"],
                                     "panic_strategy": "immediate-abort"})
    ws8_build.replay_standalone_execution(receipt)
    pathlib.Path(str(artifact) + ".ws8-build.json").write_text(json.dumps(receipt, indent=2) + "\n")
    return {"status": "pass", "reason": "worker_pair_built", "execution": build, "loader_build": loader_build}


def probe_pair(directory, arch, units):
    # Only the final installation determines the absolute PT_INTERP and RUNPATH.
    artifact, loader, *_ = ws8_build.build_outputs(directory)
    probe = ws8_build.build_outputs(OUT_DIR)[3]
    compile_probe = compile_provider_probe(artifact, loader, probe, arch)
    if compile_probe["status"] != "pass":
        return compile_probe
    if source_identity() != identity:
        return {"status": "fail", "reason": "source_changed_during_build"}
    prefix = "WS8_E2E_X86" if arch == "x86_64" else "WS8_E2E_AARCH64"
    os.environ[prefix + "_ARTIFACT"] = str(artifact)
    os.environ[prefix + "_INTERPRETER"] = str(loader)
    os.environ[prefix + "_PROBE"] = str(probe)
    if arch == "aarch64":
        os.environ.setdefault("WS8_E2E_QEMU_SYSROOT", "/usr/aarch64-linux-gnu")
    return run_architecture(arch, units=units)


def build_and_probe(arch):
    pair = ws8_build.build_release_pair(OUT_DIR, identity, arch, trace_id)
    if pair["status"] != "pass":
        return pair
    return probe_pair(OUT_DIR, arch, 1)


def probe_measured(arch, directory, units):
    before = ws8_build.verify_standalone_build(directory, identity, arch, units)
    library = ws8_build.build_outputs(directory)[0]
    audit = ws8_build.audit_staged_library(library, before["build"]["artifact_sha256"], arch, OUT_DIR, run_cmd)
    if audit["status"] != "pass":
        return audit
    result = probe_pair(directory, arch, units)
    if ws8_build.verify_standalone_build(directory, identity, arch, units) != before:
        raise ValueError("measured standalone build changed during execution")
    return dict(result, retained=before, replay_audit=audit)


# Execution entrypoint. Unit tests load only the helpers above this boundary.
inputs = [MANIFEST_PATH, ROOT / "target/conformance/standalone_replacement_artifact.report.json"]
for key in ("WS8_E2E_PACKAGE", "WS8_E2E_PACKAGE_PROBE", "WS8_E2E_INTERPRETER"):
    if os.environ.get(key):
        inputs.append(pathlib.Path(os.environ[key]).resolve())
for prefix in ("WS8_E2E_X86", "WS8_E2E_AARCH64"):
    for suffix in ("_ARTIFACT", "_PROBE", "_INTERPRETER"):
        if value := os.environ.get(prefix + suffix):
            inputs.append(pathlib.Path(value).resolve())
            if suffix == "_ARTIFACT":
                inputs.append(selected_loader(prefix, inputs[-1]))
outputs = [] if MODE == "--worker" else [REPORT_PATH, LOG_PATH]
try:
    if BUILD or MODE == "--worker":
        if OUT_DIR == ROOT or not OUT_DIR.is_relative_to(ROOT):
            raise ValueError("build output must be a subdirectory of the repository")
        outputs.extend(ws8_build.check_build_outputs(OUT_DIR))
    ws8_build.validate_outputs(outputs, inputs + [pathlib.Path(str(p) + ".ws8-build.json") for p in inputs])
except (OSError, ValueError) as exc:
    sys.exit(f"FAIL: {exc}")

# Invalidate prior promotion evidence before any potentially long-running child.
if MODE != "--worker":
    REPORT_PATH.write_text(json.dumps({"status": "blocked", "phase": "running", "trace_id": trace_id}) + "\n")
    LOG_PATH.write_text(json.dumps({"status": "blocked", "event": "run_started", "trace_id": trace_id}) + "\n")
manifest = {}
scenarios = {}
architectures = {}
try:
    manifest = json.loads(MANIFEST_PATH.read_text())
    if not isinstance(manifest, dict) or manifest.get("manifest_id") != "ws8-e2e-standalone-verification":
        raise ValueError("invalid WS8 manifest")
    # A missing-input preflight cannot execute anything. Defer the full
    # source check until there is an actual receipt to inspect.
    identity = None if MODE == "--preflight" else source_identity()
    if MODE == "--worker":
        build = build_standalone(sys.argv[7])
        if build["status"] != "pass":
            print(json.dumps(build), file=sys.stderr)
        sys.exit({"pass": 0, "fail": 1, "blocked": 2}[build["status"]])
    if BUILD or MODE == "--probe-measured":
        if BUILD:
            arch = "aarch64" if MODE == "--build-aarch64" else os.uname().machine
            if arch not in ("x86_64", "aarch64"):
                raise ValueError(f"unsupported build architecture: {arch}")
            result = build_and_probe(arch)
        else:
            arch, directory, units = sys.argv[7:10]
            result = probe_measured(arch, pathlib.Path(directory).resolve(strict=True), int(units))
        if source_identity() != identity:
            result.update(status="fail", source_changed=True)
        # A successful single-architecture build can be consumed by --check.
        # It cannot issue an overall WS8 pass or inherit an earlier pass.
        REPORT_PATH.write_text(json.dumps({"status": "blocked", "mode": MODE, "trace_id": trace_id, "source": identity,
                                           "reason": "full_verification_required", "build": result}, indent=2) + "\n")
        emit_log("build", arch, result["status"], result)
        LOG_PATH.write_text(json.dumps(log_entries[-1]) + "\n")
        print(f"WS-8 {arch} {MODE}: {result['status'].upper()} (report: {REPORT_PATH})")
        sys.exit({"pass": 0, "fail": 1, "blocked": 2}[result["status"]])
    architectures = {arch: run_architecture(arch) for arch in ("x86_64", "aarch64")}
    scenarios["standalone_boot_isolation"] = architectures["x86_64"]
    scenarios["aarch64_cross_smoke_execution"] = architectures["aarch64"]
    scenarios["distro_package_prefix_inspection"] = package_result()
    for case in ("edge_boundary", "error_handling"):
        rows = [row for arch in architectures.values() for key, row in arch["cases"].items() if key.startswith(case + ":")]
        # Each required architecture must actually execute its entire battery.
        scenarios["curated_workload_" + case] = {"status": aggregate(list(architectures.values()) + rows), "executions": rows}
    if MODE == "--preflight":
        scenarios["companion_unit_tests_pass"] = {"status": "blocked", "reason": "preflight_does_not_execute", "passed_tests": 0}
    else:
        command = ["rch", "exec", "--require-remote", "--", "cargo", "test", "-Z", "checksum-freshness", "-p", "frankenlibc-harness", "--no-default-features", "--no-fail-fast"]
        for suite in SUITES:
            command.extend(["--test", suite])
        command.extend(["--", "--nocapture"])
        scenarios["companion_unit_tests_pass"] = companion_result(run_cmd(command, env={"RCH_REQUIRE_REMOTE": "1"}, timeout=1800), SUITES)
    # Reject edits during the run instead of publishing a mixed-revision receipt.
    if identity is not None and source_identity() != identity:
        scenarios["source_freshness"] = {"status": "fail", "reason": "source_changed_during_execution"}
except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
    if MODE == "--worker":
        sys.exit(f"FAIL: {exc}")
    scenarios["input_validation"] = {"status": "fail", "reason": str(exc)}

overall = aggregate(list(scenarios.values()))
for name, row in scenarios.items():
    emit_log("scenario_executed" if row.get("cases") or row.get("executions") else "scenario_evaluated", name, row["status"], row)
report = {
    "schema_version": "v1", "manifest_id": "ws8-e2e-standalone-verification",
    "bead_id": "bd-38x82.6", "repair_bead": "bd-reality-202609-lx578q.1", "parent_bead": "bd-38x82",
    "status": overall, "trace_id": trace_id, "mode": MODE,
    "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "source": globals().get("identity"), "architectures": architectures, "scenarios": scenarios,
    "companion_beads": {"bd-38x82.1": architectures.get("x86_64", {}).get("status", "blocked"),
                        "bd-38x82.2": architectures.get("aarch64", {}).get("status", "blocked"),
                        "bd-38x82.3": scenarios.get("distro_package_prefix_inspection", {}).get("status", "blocked"),
                        "bd-38x82.4": "not_assessed", "bd-38x82.5": "not_assessed"},
    "distro_package": scenarios.get("distro_package_prefix_inspection", {"status": "blocked"}),
    "workload_battery": {case: {"status": aggregate(list(architectures.values())),
                               "executions": [row for arch in architectures.values() for key, row in arch.get("cases", {}).items() if key.startswith(case + ":")]}
                         for case in CASES},
    "summary": {"scenarios_evaluated": len(scenarios),
                "workload_processes_executed": sum(bool(row.get("execution", {}).get("executed"))
                    for arch in architectures.values() for row in arch.get("cases", {}).values()),
                "companion_tests_passed": scenarios.get("companion_unit_tests_pass", {}).get("passed_tests", 0),
                "scenarios_passed": sum(row["status"] == "pass" for row in scenarios.values()),
                "scenarios_failed": sum(row["status"] == "fail" for row in scenarios.values()),
                "scenarios_blocked": sum(row["status"] == "blocked" for row in scenarios.values()),
                "overall_status": overall},
}
REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n")
LOG_PATH.write_text("".join(json.dumps(entry) + "\n" for entry in log_entries))
if MODE in ("--json", "--preflight"):
    print(json.dumps(report, indent=2))
else:
    print(f"WS-8 standalone E2E: {overall.upper()} (report: {REPORT_PATH}; log: {LOG_PATH})")
sys.exit({"pass": 0, "fail": 1, "blocked": 2}[overall])
PY
