#!/bin/bash
set -euo pipefail
umask 022

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
exec python3 -B - "$PROJECT_ROOT" "$@" <<'PY'
import argparse
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

root = Path(sys.argv.pop(1)).resolve()
sys.path.insert(0, str(root / "scripts"))
import ws8_build as ws8

parser = argparse.ArgumentParser(prog="build-deb.sh", description="Package a measured standalone AMD64 release.")
parser.add_argument("--from-build", type=Path, help="Reuse a current WS8 output directory instead of building on RCH")
parser.add_argument("-o", "--output", type=Path, default=root / "target/libfrankenlibc_0.1.0-1_amd64.deb",
                    help="New .deb path (default: target/libfrankenlibc_0.1.0-1_amd64.deb)")
args = parser.parse_args()


def main():
    if os.uname().machine != "x86_64":
        raise ValueError("the AMD64 installation test requires an x86-64 host")
    output = args.output.absolute()
    if output.exists() or output.is_symlink():
        raise ValueError(f"{output} already exists, choose another --output")
    identity = ws8.source_identity()
    if args.from_build:
        build = args.from_build.resolve(strict=True)
    else:
        (root / "target").mkdir(exist_ok=True)
        build = Path(tempfile.mkdtemp(prefix="debian-build-", dir=root / "target"))
        print(f"WS8 build directory: {build}", flush=True)
        result = ws8.build_release_pair(build, identity, "x86_64", secrets.token_hex(16))
        if result["status"] != "pass":
            print(f"RCH build {result['status']}: {result['reason']}", file=sys.stderr)
            print(result.get("execution", {}).get("stderr", ""), file=sys.stderr)
            return 2 if result["status"] == "blocked" else 1
    library, loader, receipt = ws8.package_inputs(build, identity)
    output.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="deb-", dir=output.parent))
    if args.from_build:
        # A cached audit file alone cannot qualify a reused library.
        audit = ws8.audit_staged_library(library, receipt["artifact_sha256"], "x86_64", work, ws8.run_cmd)
        if audit["status"] != "pass":
            raise ValueError(f"release ABI audit failed: {audit['reason']}")
    package = work / "root"
    ws8.stage_runtime(package / "usr/lib/frankenlibc", library, loader)
    ws8.installed_pair(package, receipt["artifact_sha256"], receipt["ld_so_sha256"])
    control = package / "DEBIAN/control"
    control.parent.mkdir()
    control.write_text("""Package: libfrankenlibc
Version: 0.1.0-1
Section: libs
Priority: optional
Architecture: amd64
Maintainer: FrankenLibC Maintainers <noreply@example.com>
Description: Experimental FrankenLibC standalone runtime and ELF interpreter
 Installs under /usr/lib/frankenlibc without changing system libc links.
""")
    candidate = work / "package.deb"
    subprocess.run(["dpkg-deb", "--root-owner-group", "--build", package, candidate], check=True, timeout=120)
    sha = ws8.digest(candidate)
    subprocess.run(["dpkg-deb", "--info", candidate], check=True, timeout=30)
    subprocess.run(["dpkg-deb", "--contents", candidate], check=True, timeout=30)
    subprocess.run([root / "packaging/test-deb-install.sh", "--from-build", build, candidate],
                   check=True, timeout=180)
    if (ws8.source_identity() != identity or ws8.digest(candidate) != sha
            or ws8.package_inputs(build, identity)[2] != receipt):
        raise ValueError("source, package or release pair changed during packaging")
    # Publish only the tested bytes, without clobbering another builder's output.
    os.link(candidate, output)
    print(f"Package built and tested: {output} (sha256 {sha})")
    return 0


try:
    sys.exit(main())
except (OSError, ValueError, subprocess.SubprocessError) as error:
    sys.exit(f"Debian build failed: {error}")
PY
