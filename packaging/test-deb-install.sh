#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
exec python3 -B - "$PROJECT_ROOT" "$@" <<'PY'
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(sys.argv.pop(1)).resolve()
sys.path.insert(0, str(root / "scripts"))
import ws8_build as ws8
from link_standalone import installed_runtime, link_providers

parser = argparse.ArgumentParser(prog="test-deb-install.sh", description="Extract and run a trusted FrankenLibC package.")
parser.add_argument("package", nargs="?", type=Path, default=root / "target/libfrankenlibc_0.1.0-1_amd64.deb")
parser.add_argument("--from-build", type=Path, help="Require a byte match with a current WS8 build")
parser.add_argument("--sqlite", action="store_true", help="Test live WAL transactions with /usr/bin/sqlite3")
parser.add_argument("--pipeline", action="store_true", help="Run grep, sort -u and wc over kernel pipes")
args = parser.parse_args()


def main():
    package = args.package.resolve(strict=True)
    sha = ws8.digest(package)
    arch = subprocess.check_output(["dpkg-deb", "--field", package, "Architecture"], text=True, timeout=30)
    if arch.strip() != "amd64" or os.uname().machine != "x86_64":
        raise ValueError("the installation test requires an AMD64 package and an x86-64 host")
    if args.from_build:
        identity = ws8.source_identity()
        build = args.from_build.resolve(strict=True)
        _, _, receipt = ws8.package_inputs(build, identity)
        hashes = receipt["artifact_sha256"], receipt["ld_so_sha256"]
    (root / "target").mkdir(exist_ok=True)
    prefix = Path(tempfile.mkdtemp(prefix="deb-install-", dir=root / "target"))
    print(f"Extracting {package} to {prefix}", flush=True)
    subprocess.run(["dpkg-deb", "--extract", package, prefix], timeout=60, check=True)
    directory = prefix / "usr/lib/frankenlibc"
    if not args.from_build:
        hashes = tuple(ws8.digest(path) for path in installed_runtime(directory))
    library, loader = ws8.installed_pair(prefix, *hashes)
    arch, _, _ = link_providers(["readelf"], loader, directory / "libc.so.6", [], packaged=True)
    if arch[2] != "Advanced Micro Devices X86-64":
        raise ValueError(f"wrong packaged ELF architecture: {arch[2]}")
    for path in (library, loader):
        for flags in ([], ["-D"]):
            undefined = subprocess.check_output(["nm", *flags, "--undefined-only", path], text=True, timeout=30)
            if "GLIBC" in undefined or "posix_spawn_file_actions_addchdir" in undefined:
                raise ValueError(f"{path} has forbidden undefined symbols: {undefined}")
    symbols = subprocess.check_output(["nm", "-D", "--defined-only", library], text=True, timeout=30)
    names = {line.split()[-1].split("@")[0] for line in symbols.splitlines() if line.strip()}
    if missing := ws8.REQUIRED_PROVIDERS - names:
        raise ValueError(f"missing runtime exports: {sorted(missing)}")
    print(f"{len(names)} dynamic exports")

    # Use shell builtins throughout. Reading another process's maps would
    # say nothing about the libraries executing the shell itself.
    shell = Path("/bin/dash").resolve(strict=True)
    command = [loader, "--library-path", directory]
    for option, prefix_text in (("--help", "Usage: ld-frankenlibc.so "), ("--version", "ld-frankenlibc ")):
        text = subprocess.check_output([loader, option], env={"LC_ALL": "C"}, text=True, timeout=15)
        if not text.startswith(prefix_text):
            raise ValueError(f"unexpected loader response to {option}: {text!r}")
    script = r"""test "$((6 * 7))" = 42 || exit 1
while IFS= read -r line; do printf '%s\n' "$line" || exit 2; done </proc/self/maps"""
    for mode in ("strict", "hardened"):
        env = {"LC_ALL": "C", "FRANKENLIBC_MODE": mode}
        listing = subprocess.run([*command, "--list", shell], env=env, text=True, capture_output=True,
                                 timeout=15, check=True)
        issues = ws8.dependency_issues({"exit_code": listing.returncode, "stdout": listing.stdout}, directory, directory)
        if issues:
            raise ValueError(f"{mode} loader resolutions: {issues}")
        probe = subprocess.run([*command, shell, "-c", script], env=env, text=True, capture_output=True,
                               timeout=15, check=True)
        issues = ws8.mapping_issues(probe.stdout, directory, additional=(shell,))
        if issues:
            raise ValueError(f"{mode} runtime mappings: {issues}")
        print(f"{mode} dash passed with the installed interpreter and library")
    if args.sqlite or args.pipeline:
        app_lib = prefix / "app_lib"
        workloads = {}
        if args.sqlite:
            workloads["wal"] = ("/usr/bin/sqlite3",)
        if args.pipeline:
            workloads["pipeline"] = ws8.pipeline_programs()
        ws8.stage_app_libraries(app_lib, [p for group in workloads.values() for p in group])
        for name in workloads:
            for mode, _, detail in ws8.compare_installed_workload(prefix, directory, app_lib, name):
                result = detail["installed"]
                label = (f"SQLite WAL ({result['wal_bytes']} bytes before checkpoint)" if name == "wal"
                         else f"grep | sort -u | wc ({result['observations']['wc'].strip()})")
                print(f"{mode} {label} passed, maps in {prefix / (name + '-' + mode)}")
    if ws8.digest(package) != sha or ws8.installed_pair(prefix, *hashes) != (library, loader):
        raise ValueError("package or installed runtime changed during execution")
    if args.from_build and (ws8.source_identity() != identity or ws8.package_inputs(build, identity)[2] != receipt):
        raise ValueError("source or measured build changed during execution")
    print(f"Installation smoke passed (sha256 {sha})")


try:
    main()
except (OSError, ValueError, subprocess.SubprocessError) as error:
    sys.exit(f"Debian installation failed: {error}")
PY
