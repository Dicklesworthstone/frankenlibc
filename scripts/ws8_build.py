"""Build identity and provider checks shared by the standalone WS8 runners."""

import hashlib
import hmac
import json
import os
import pathlib
import re
import shutil
import subprocess
from typing import Any

from link_standalone import executable_entry

ROOT = pathlib.Path(__file__).resolve().parents[1]
HOST_LIBRARY = re.compile(r"^(?:lib(?:c|pthread|dl|m|rt|gcc_s|crypt|mvec)[.-]|ld-linux|ld-musl)")
PACKAGED_SONAMES = ("libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2", "librt.so.1",
                    "libgcc_s.so.1", "libcrypt.so.1", "libmvec.so.1")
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
    "cargo", "build", "-Z", "checksum-freshness", "-Z", "build-std=std,panic_abort",
    "--config", 'target.x86_64-unknown-linux-gnu.linker="scripts/link_replacement.py"',
    "-p", "frankenlibc-abi", "--lib", "--release", "--features", ",".join(FEATURES),
]
LOADER_COMMAND = [
    "cargo", "build", "-Z", "checksum-freshness", "--release", "--manifest-path",
    "tools/ld_frankenlibc/Cargo.toml",
]
ARM_TARGET = "aarch64-unknown-linux-gnu"
ARM_LIBRARY_COMMAND = [
    "cargo", "build", "-Z", "checksum-freshness", "-Z", "build-std=std,panic_abort",
    "--target", ARM_TARGET, "--config", f'target.{ARM_TARGET}.linker="scripts/link_replacement.py"',
    "--config", f'target.{ARM_TARGET}.rustflags=["-Z","threads=4","-Cllvm-args=-enable-tlsdesc",'
    '"-Z","unstable-options","-C","linker-features=+lld","-Clink-arg=--frankenlibc-aarch64"]',
    "-p", "frankenlibc-abi", "--lib", "--release", "--features", ",".join(FEATURES),
]
ARM_LOADER_COMMAND = [
    *LOADER_COMMAND, "--target", ARM_TARGET, "--config", f'target.{ARM_TARGET}.linker="aarch64-linux-gnu-gcc"',
]
INPUTS = [
    "Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain.toml", "support_matrix.json",
    "packaging_spec.json", ".cargo", "crates", "tools", "tests/conformance",
    "tests/integration/fixture_malloc.c", "tests/integration/fixture_cxx_runtime.cpp",
    "tests/integration/fixture_cancel_forced_unwind.cpp", "tests/integration/ws8_maps.hpp",
    "scripts/generate_host_delegation_census.py", "scripts/check_distribution_packaging_contract.sh",
    "scripts/check_soak_artifact_freshness.sh", "scripts/check_ws8_e2e_standalone_verification.sh",
    "scripts/check_ws8_real_workloads_e2e.sh", "scripts/ws8_build.py", "scripts/link_standalone.py",
    "scripts/link_replacement.py", "scripts/audit_abi_exports.py",
    "scripts/generate_runtime_env_inventory.py", "scripts/generate_support_matrix_maintenance.py",
]


def source_identity(requested=None):
    """Workers may have a different Git HEAD. Check transferred bytes against the caller."""
    if requested is not None and not isinstance(requested, dict):
        raise ValueError("invalid requested source identity")

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT, timeout=60, text=True)

    try:
        commit = requested["source_commit"] if requested else git("rev-parse", "HEAD").strip()
        names = git("ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *INPUTS)
    except subprocess.SubprocessError as exc:
        raise ValueError(f"source_identity_unavailable: {exc}") from exc
    if not isinstance(commit, str) or not re.fullmatch(r"[a-f0-9]{40}(?:[a-f0-9]{24})?", commit) or not names:
        raise ValueError("source_identity_unavailable")
    hasher = hashlib.sha256()
    for name in sorted(filter(None, names.split("\0"))):
        hasher.update(name.encode() + b"\0")
        with (ROOT / name).open("rb") as handle:
            for block in iter(lambda: handle.read(1024 * 1024), b""):
                hasher.update(block)
        hasher.update(b"\0")
    result = {"source_commit": commit, "source_hash": hasher.hexdigest()}
    if requested is not None and requested != result:
        raise ValueError("worker_source_mismatch")
    return result


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def matches_digest(value, expected):
    return isinstance(value, str) and value.isascii() and hmac.compare_digest(value, expected)


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


def audit_staged_library(artifact, library_sha, arch, directory, run_cmd):
    """Audit the staged bytes and return the full inventory to the caller even on drift."""
    audit = run_cmd(["python3", "-B", "scripts/audit_abi_exports.py", "--profile", "standalone-replace",
                     "--library", str(artifact), "--json-only"], timeout=120)
    if audit["exit_code"] not in (0, 3) or audit.get("timed_out"):
        return {"status": "fail", "reason": "standalone_version_audit_failed", "execution": audit}
    inventory = directory / "abi_audit.json"
    try:
        shutil.copy2(audit["stdout"].strip(), inventory)
        with inventory.open() as handle:
            report = json.load(handle, object_pairs_hook=unique_fields)
        if (report["schema_version"] != "abi_audit.v1"
                or report["profile"] != f"standalone-replace-release-linux-{arch}"
                or not matches_digest(report["library_sha256"], library_sha)
                or report["arch"] != arch or not matches_digest(digest(artifact), library_sha)):
            return {"status": "fail", "reason": "standalone_audit_identity_mismatch"}
        errors = report["summary"]["errors"]
    except (OSError, ValueError, TypeError, KeyError) as exc:
        return {"status": "fail", "reason": "invalid_standalone_audit", "detail": str(exc)}
    if type(errors) is not int:
        return {"status": "fail", "reason": "invalid_standalone_audit"}
    if audit["exit_code"] or errors:
        return {"status": "fail", "reason": "standalone_version_audit_failed", "summary": report["summary"]}
    return {"status": "pass", "summary": report["summary"]}


def verify_pair(library, loader, receipt_path, identity, architecture="x86_64"):
    """Only a successful build of these two specific outputs can authorize packaging."""
    if not receipt_path.is_file():
        return False, "receipt_missing"
    try:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    except (OSError, ValueError):
        return False, "receipt_invalid"
    if not isinstance(receipt, dict):
        return False, "receipt_invalid"
    if receipt.get("source_commit") != identity["source_commit"]:
        return False, "stale_source_commit"
    if (not library.is_file() or not loader.is_file() or library.samefile(loader)
            or not library.stat().st_size or not loader.stat().st_size):
        return False, "invalid_artifact_pair"
    if architecture not in ("x86_64", "aarch64"):
        return False, "unsupported_architecture"
    command, ld_command = ((ARM_LIBRARY_COMMAND, ARM_LOADER_COMMAND) if architecture == "aarch64"
                           else (LIBRARY_COMMAND, LOADER_COMMAND))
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
    return True, "ok"


def installed_pair(prefix, library_sha, loader_sha, sonames=PACKAGED_SONAMES):
    """Resolve the actual installed providers before handing them to the probes."""
    directory = prefix / "usr/lib/frankenlibc"
    library = (directory / "libfrankenlibc_replace.so").resolve()
    loader = (directory / "ld-frankenlibc.so").resolve()
    for path, expected in ((library, library_sha), (loader, loader_sha)):
        if not path.is_relative_to(prefix.resolve()) or not path.is_file() or not matches_digest(digest(path), expected):
            raise ValueError(f"installed artifact differs from its build receipt: {path}")
    wrong = [name for name in sonames if (directory / name).resolve() != library]
    if wrong:
        raise ValueError(f"missing or incorrect packaged SONAME links: {wrong}")
    return library, loader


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


def probe_command(probe, library, loader):
    return [
        "python3", str(ROOT / "scripts/link_standalone.py"), "--interpreter", str(loader),
        "--libc", str(library), "-o", str(probe), "--", "tests/integration/fixture_malloc.c",
        "-O0", "-fno-builtin", "-Wall", "-Wextra",
    ]


def valid_probe_elf(probe, arch, loader, *, dependencies=("libfrankenlibc_replace.so",)):
    """Check PT_INTERP before execution. Mapping the right library alone is insufficient."""
    machine = {"x86_64": "Advanced Micro Devices X86-64", "aarch64": "AArch64"}[arch]
    env = {key: value for key, value in os.environ.items()
           if key not in {"LD_LIBRARY_PATH", "LD_PRELOAD", "LD_AUDIT"}}
    for is_probe, path in ((True, probe), (False, loader)):
        run = subprocess.run(["readelf", "-hldW", str(path)], text=True, capture_output=True,
                             env={**env, "LC_ALL": "C"}, timeout=30, check=False)
        if (run.returncode or not re.search(rf"^\s*Machine:\s+{machine}\s*$", run.stdout, re.M)
                or not re.search(r"^\s*Type:\s+DYN\b", run.stdout, re.M)
                or not re.search(r"^\s*Class:\s+ELF64\b", run.stdout, re.M)
                or not executable_entry(run.stdout)):
            return False
        interpreters = re.findall(r"\[Requesting program interpreter: (.*?)\]", run.stdout)
        needed = re.findall(r"\(NEEDED\).*?\[(.*?)\]", run.stdout)
        if is_probe:
            if interpreters != [str(loader)] or needed != list(dependencies):
                return False
        elif interpreters or needed or re.findall(r"\(SONAME\).*?\[(.*?)\]", run.stdout) != ["ld-frankenlibc.so"]:
            return False
    return True


def probe_invocation(probe, case, library, loader, *, installed=False):
    # A probe linked before extraction has a different absolute PT_INTERP.
    # Exercise kernel boot in the native lane and the extracted loader here.
    command = [str(probe), "--ws8-case", case, str(library)]
    if installed:
        return [str(loader), "--library-path", str(library.parent), *command]
    return command


def dependency_issues(result, directory, app_lib):
    """Check direct loader resolutions, including the in-process ld-linux alias."""
    if result["exit_code"] != 0:
        return ["loader_list_failed"]
    issues = []
    seen = set()
    runtime = (directory / "libfrankenlibc_replace.so").resolve()
    for line in result["stdout"].splitlines():
        name, sep, resolved = line.strip().partition(" => ")
        if not sep or not name or "/" in name or name in seen:
            issues.append(line or "empty_resolution")
            continue
        seen.add(name)
        if name.startswith("ld-linux") and resolved == "ld-frankenlibc.so":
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


def runtime_mappings(maps, artifact, loader):
    executable = set()
    host = set()
    for line in maps.splitlines():
        fields = line.split(maxsplit=5)
        if len(fields) < 5 or not re.fullmatch(r"[r-][w-][x-][ps]", fields[1]):
            raise ValueError("malformed maps row")
        low, high = (int(n, 16) for n in fields[0].split("-"))
        if low >= high:
            raise ValueError("invalid mapping bounds")
        if len(fields) < 6 or not fields[5].startswith("/"):
            continue
        mapped = pathlib.Path(fields[5])
        path = mapped.resolve()
        if (HOST_LIBRARY.match(mapped.name) or mapped.name in {"libfrankenlibc_replace.so", "ld-frankenlibc.so"}) \
                and path not in (artifact, loader):
            host.add(str(mapped))
        if fields[1][2] == "x":
            executable.add((low, high, path))
    return executable, sorted(host)


def mapping_issues(maps, directory, *, additional=()):
    library = (directory / "libfrankenlibc_replace.so").resolve()
    loader = (directory / "ld-frankenlibc.so").resolve()
    try:
        executable, host = runtime_mappings(maps, library, loader)
    except (ValueError, OSError):
        return ["malformed_maps"]
    paths = {path for _, _, path in executable}
    return host + [f"missing_mapping:{p.name}" for p in (library, loader, *additional) if p.resolve() not in paths]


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
        executable, host = runtime_mappings(maps, provider_path, loader.resolve() if loader else None)
        for provider in providers:
            address = int(provider["address"], 16)
            if not any(low <= address < high and path == provider_path for low, high, path in executable):
                return dict(result, reason="wrong_runtime_provider", observed=observed)
        if loader is not None and loader.resolve() not in {path for _, _, path in executable}:
            return dict(result, reason="installed_loader_not_mapped", observed=observed)
        if host:
            return dict(result, status="blocked", reason="host_runtime_mapped", observed=observed,
                        host_mappings=host, supported_abi_execution=True)
        return dict(result, status="pass", observed=observed, supported_abi_execution=True)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return dict(result, reason="malformed_probe_evidence", detail=str(exc))


if __name__ == "__main__":
    print(json.dumps(source_identity(), separators=(",", ":")))
