"""Build identity and provider checks shared by the standalone WS8 runners."""

import hashlib
import hmac
import json
import pathlib
import re
import subprocess
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
HOST_LIBRARY = re.compile(r"^(?:libc[.-]|libpthread[.-]|libdl[.-]|libm[.-]|librt[.-]|libgcc_s[.-]|ld-linux|ld-musl)")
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
    "-p", "frankenlibc-abi", "--lib", "--release", "--features", ",".join(FEATURES),
]
LOADER_COMMAND = [
    "cargo", "build", "-Z", "checksum-freshness", "--release", "--manifest-path",
    "tools/ld_frankenlibc/Cargo.toml",
]
INPUTS = [
    "Cargo.toml", "Cargo.lock", "build.rs", "rust-toolchain.toml", "support_matrix.json",
    "packaging_spec.json", ".cargo", "crates", "tools", "tests/conformance",
    "tests/integration/fixture_malloc.c", "scripts/check_ws8_e2e_standalone_verification.sh",
    "scripts/check_ws8_real_workloads_e2e.sh", "scripts/ws8_build.py", "scripts/link_standalone.py",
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
        raise ValueError("duplicate receipt field")
    return fields


def verify_pair(library, loader, receipt_path, identity):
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
    expected = {
        "source_hash": identity["source_hash"], "architecture": "x86_64", "profile": "release",
        "features": FEATURES, "command": LIBRARY_COMMAND, "loader_command": LOADER_COMMAND,
        "artifact_sha256": digest(library), "ld_so_sha256": digest(loader),
        "build_provenance": {"cargo_profile": "release", "build_command": LIBRARY_COMMAND,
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


def installed_pair(prefix, library_sha, loader_sha, sonames):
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
        mappings = []
        executable = set()
        for line in maps.splitlines():
            fields = line.split(maxsplit=5)
            if len(fields) < 5:
                raise ValueError("malformed maps row")
            low, high = (int(n, 16) for n in fields[0].split("-"))
            if low >= high:
                raise ValueError("invalid mapping bounds")
            name = fields[5] if len(fields) == 6 else ""
            mappings.append(name)
            if "x" in fields[1] and name.startswith("/"):
                executable.add((low, high, pathlib.Path(name).resolve()))
        provider_path = artifact.resolve()
        for provider in providers:
            address = int(provider["address"], 16)
            if not any(low <= address < high and path == provider_path for low, high, path in executable):
                return dict(result, reason="wrong_runtime_provider", observed=observed)
        host = [name for name in mappings if HOST_LIBRARY.match(pathlib.Path(name).name)]
        if host:
            return dict(result, status="blocked", reason="host_runtime_mapped", observed=observed,
                        host_mappings=sorted(set(host)), supported_abi_execution=True)
        if loader is not None and loader.resolve() not in {path for _, _, path in executable}:
            return dict(result, reason="installed_loader_not_mapped", observed=observed)
        return dict(result, status="pass", observed=observed, supported_abi_execution=True)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return dict(result, reason="malformed_probe_evidence", detail=str(exc))


if __name__ == "__main__":
    print(json.dumps(source_identity(), separators=(",", ":")))
