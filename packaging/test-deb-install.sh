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
from link_standalone import installed_runtime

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
    run = Path(tempfile.mkdtemp(prefix="deb-install-", dir=root / "target"))
    prefix = run / "root"
    print(f"Extracting {package} to {prefix}", flush=True)
    subprocess.run(["dpkg-deb", "--extract", package, prefix], timeout=60, check=True)
    directory = prefix / "usr/lib/frankenlibc"
    if not args.from_build:
        hashes = tuple(ws8.digest(path) for path in installed_runtime(directory))
    work = run / "runtime"
    report = ws8.verify_installed_runtime(prefix, work, *hashes, sqlite=args.sqlite, pipeline=args.pipeline)
    if ws8.digest(package) != sha:
        raise ValueError("package changed during execution")
    if args.from_build and (ws8.source_identity() != identity or ws8.package_inputs(build, identity)[2] != receipt):
        raise ValueError("source or measured build changed during execution")
    print(f"{report['dynamic_exports']} dynamic exports")
    for mode in report["dash"]:
        print(f"{mode} dash passed with the installed interpreter and library")
    for name in ("wal", "pipeline"):
        for mode, detail in report.get(name, {}).items():
            result = detail["installed"]
            label = (f"SQLite WAL ({result['wal_bytes']} bytes before checkpoint)" if name == "wal"
                     else f"grep | sort -u | wc ({result['observations']['wc'].strip()})")
            print(f"{mode} {label} passed, maps in {work / (name + '-' + mode)}")
    print(f"Installation smoke passed (sha256 {sha})")


try:
    main()
except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
    sys.exit(f"Debian installation failed: {error}")
PY
