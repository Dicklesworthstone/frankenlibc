#!/usr/bin/env python3
"""Execute freestanding ELF search and mapping cases with GNU and FrankenLibC.

No host libc is linked into any fixture. The independent GNU interpreter
establishes the selected provider or required startup failure for each case.
The candidate must reproduce that result through its own PT_INTERP entry.
Generated fixtures and a machine-readable report are retained for diagnosis.

Contract: https://man7.org/linux/man-pages/man8/ld.so.8.html
Alignment contract: https://gabi.xinuos.com/elf/07-pheader.html
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "tests/integration/fixture_program_interpreter_search.c"


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--interpreter", type=Path, required=True)
    parser.add_argument("--oracle-interpreter", type=Path)
    parser.add_argument("--cc", default=os.environ.get("CC", "cc"))
    parser.add_argument("--readelf", default=os.environ.get("READELF", "readelf"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    interpreter = args.interpreter.resolve(strict=True)
    output = (
        args.output.resolve()
        if args.output
        else Path(tempfile.mkdtemp(prefix="frankenlibc-interpreter-search-"))
    )
    output.mkdir(parents=True, exist_ok=True)
    cc = shlex.split(args.cc)
    readelf = shlex.split(args.readelf)
    report: dict = {"schema_version": 1, "source_sha256": sha256(SOURCE), "cases": []}
    builds: list[dict] = []
    report["builds"] = builds

    def command(argv: list[str], *, cwd: Path | None = None) -> str:
        result = subprocess.run(argv, cwd=cwd, text=True, capture_output=True, timeout=30)
        builds.append({"command": argv, "returncode": result.returncode})
        if result.returncode:
            raise RuntimeError(f"command failed: {shlex.join(argv)}\n{result.stderr}")
        return result.stdout

    def dynamic(path: Path) -> str:
        return command([*readelf, "-Wd", str(path)])

    def needed(path: Path) -> list[str]:
        return re.findall(r"\(NEEDED\).*\[(.*?)\]", dynamic(path))

    def recorded_interpreter(path: Path) -> Path:
        headers = command([*readelf, "-Wl", str(path)])
        match = re.search(r"Requesting program interpreter: ([^\]]+)", headers)
        if not match:
            raise RuntimeError(f"missing PT_INTERP: {path}")
        return Path(match.group(1)).resolve(strict=True)

    try:
        oracle = (
            args.oracle_interpreter.resolve(strict=True)
            if args.oracle_interpreter
            else recorded_interpreter(Path(sys.executable).resolve())
        )
        if oracle == interpreter:
            raise RuntimeError("the independent GNU oracle cannot be the candidate interpreter")
        oracle_version = command([str(oracle), "--version"])
        if not any(marker in oracle_version for marker in ("GLIBC", "GNU libc", "GNU C Library")):
            raise RuntimeError("--oracle-interpreter must identify the independent GNU loader")
        if needed(interpreter):
            raise RuntimeError("the freestanding interpreter must not have DT_NEEDED dependencies")
        report["interpreter"] = {"path": str(interpreter), "sha256": sha256(interpreter)}
        report["oracle"] = {
            "path": str(oracle),
            "sha256": sha256(oracle),
            "version": oracle_version.splitlines()[0],
        }
        common = ["-O2", "-nostdlib", "-fno-stack-protector", "-Wall", "-Wextra", "-Werror"]

        def dso(
            path: Path,
            *,
            symbol: str,
            value: int = 41,
            soname: str | None = None,
            dependency: str | None = None,
            libraries: tuple[Path, ...] = (),
            search: str | None = None,
            old_dtags: bool = False,
            alignment: int | None = None,
        ) -> Path:
            path.parent.mkdir(parents=True, exist_ok=True)
            flags = [f"-DFIXTURE_SYMBOL={symbol}"]
            if dependency:
                flags += ["-DFIXTURE_ROLE=2", f"-DFIXTURE_DEPENDENCY={dependency}"]
            else:
                flags += ["-DFIXTURE_ROLE=1", f"-DFIXTURE_VALUE={value}"]
            if soname is not None:
                flags += [f"-Wl,-soname,{soname}"]
            if search is not None:
                flags += ["-Wl,--disable-new-dtags" if old_dtags else "-Wl,--enable-new-dtags"]
                flags += [f"-Wl,-rpath,{search}"]
            if alignment is not None:
                flags += [f"-DFIXTURE_ALIGNMENT={alignment}", f"-Wl,-z,max-page-size={alignment}"]
            command([
                *cc, *common, "-shared", "-fPIC", "-Wl,--no-undefined", *flags,
                str(SOURCE), "-Wl,--no-as-needed", *(str(p) for p in libraries),
                "-o", str(path),
            ])
            for name in needed(path):
                if name.startswith(("libc.so", "libgcc_s.so", "ld-linux")):
                    raise RuntimeError(f"unexpected host runtime dependency {name}: {path}")
            if alignment is not None:
                headers = command([*readelf, "-Wl", str(path)])
                observed = [
                    int(value, 16)
                    for value in re.findall(r"^\s*LOAD\s+.*\s(0x[0-9a-fA-F]+)\s*$", headers, re.MULTILINE)
                ]
                if not observed or max(observed) != alignment:
                    raise RuntimeError(f"linker did not preserve PT_LOAD alignment {alignment}: {observed}")
                report.setdefault("load_alignment_fixtures", []).append({
                    "path": str(path), "sha256": sha256(path),
                    "requested_alignment": alignment, "segment_alignments": observed,
                })
            return path

        def case(
            name: str,
            directory: Path,
            libraries: tuple[Path, ...],
            *,
            expected: int = 41,
            symbol: str = "search_probe",
            second: str | None = None,
            search: str | None = None,
            old_dtags: bool = False,
            library_path: str | None = None,
            cwd: Path | None = None,
            repetitions: int = 1,
        ) -> None:
            directory.mkdir(parents=True, exist_ok=True)
            environment = {key: value for key, value in os.environ.items() if not key.startswith("LD_")}
            environment["LC_ALL"] = "C"
            if library_path is not None:
                environment["LD_LIBRARY_PATH"] = library_path
            row: dict = {"name": name, "expected_exit": expected, "runs": []}
            report["cases"].append(row)
            for label, loader in (("gnu", oracle), ("candidate", interpreter)):
                program = directory / f"program-{label}"
                flags = [f"-DFIXTURE_SYMBOL={symbol}"]
                if second:
                    flags += [f"-DFIXTURE_SECOND={second}"]
                if search is not None:
                    flags += ["-Wl,--disable-new-dtags" if old_dtags else "-Wl,--enable-new-dtags"]
                    flags += [f"-Wl,-rpath,{search}"]
                command([
                    *cc, *common, "-fPIE", "-pie", "-Wl,-e,_start",
                    f"-Wl,--dynamic-linker,{loader}", "-Wl,--allow-shlib-undefined",
                    *flags, str(SOURCE), "-Wl,--no-as-needed",
                    *(str(p) for p in libraries), "-o", str(program),
                ])
                if recorded_interpreter(program) != loader:
                    raise RuntimeError(f"wrong PT_INTERP for {program}")
                dependencies = needed(program)
                if any(item.startswith(("libc.so", "libgcc_s.so", "ld-linux")) for item in dependencies):
                    raise RuntimeError(f"fixture unexpectedly depends on host runtime: {dependencies}")
                for attempt in range(repetitions):
                    result = subprocess.run(
                        [str(program)], cwd=cwd or directory, env=environment,
                        text=True, capture_output=True, timeout=5,
                    )
                    valid = result.returncode == expected and (expected != 127 or bool(result.stderr))
                    row["runs"].append({
                        "provider": label,
                        "attempt": attempt,
                        "program_sha256": sha256(program),
                        "needed": dependencies,
                        "returncode": result.returncode,
                        "stdout": result.stdout,
                        "stderr": result.stderr,
                        "pass": valid,
                    })
                    if label == "gnu" and not valid:
                        raise RuntimeError(f"independent GNU oracle disagrees with {name}: {result.returncode}")
            row["pass"] = all(run["pass"] for run in row["runs"])
            print(f"{'PASS' if row['pass'] else 'FAIL'} {name}")

        for token, suffix in (("$ORIGIN", "plain"), ("${ORIGIN}", "braced")):
            directory = output / f"nested-{suffix}"
            leaf = dso(directory / "lib/private/libleaf.so", symbol="search_leaf", soname="libleaf.so")
            parent = dso(
                directory / "lib/libparent.so", symbol="search_probe", soname="libparent.so",
                dependency="search_leaf", libraries=(leaf,), search=f"{token}/private",
            )
            case(f"nested-dso-origin-{suffix}", directory, (parent,), search="$ORIGIN/lib")

        directory = output / "env-origin"
        leaf = dso(directory / "lib/private/libleaf.so", symbol="search_leaf", soname="libleaf.so")
        dso(directory / "env/libleaf.so", symbol="search_leaf", soname="libleaf.so", value=73)
        parent = dso(
            directory / "lib/libparent.so", symbol="search_probe", soname="libparent.so",
            dependency="search_leaf", libraries=(leaf,), search="$ORIGIN/private",
        )
        case(
            "environment-origin-is-main", directory, (parent,), search="$ORIGIN/lib",
            library_path="$ORIGIN/env", expected=73,
        )

        directory = output / "inheritance"
        leaf = dso(directory / "lib/libleaf.so", symbol="search_leaf", soname="libleaf.so")
        parent = dso(
            directory / "lib/libparent.so", symbol="search_probe", soname="libparent.so",
            dependency="search_leaf", libraries=(leaf,),
        )
        case("inherited-rpath", directory / "old", (parent,), search="$ORIGIN/../lib", old_dtags=True)
        case("runpath-is-not-inherited", directory / "new", (parent,), search="$ORIGIN/../lib", expected=127)

        directory = output / "child-runpath"
        leaf = dso(directory / "lib/libleaf.so", symbol="search_leaf", soname="libleaf.so")
        dso(directory / "lib/private/libleaf.so", symbol="search_leaf", soname="libleaf.so", value=73)
        parent = dso(
            directory / "lib/libparent.so", symbol="search_probe", soname="libparent.so",
            dependency="search_leaf", libraries=(leaf,), search="$ORIGIN/private",
        )
        case("child-runpath-suppresses-ancestor-rpath", directory, (parent,), search="$ORIGIN/lib", old_dtags=True, expected=73)

        directory = output / "empty-runpath"
        leaf = dso(directory / "lib/libleaf.so", symbol="search_leaf", soname="libleaf.so")
        parent = dso(
            directory / "lib/libparent.so", symbol="search_probe", soname="libparent.so",
            dependency="search_leaf", libraries=(leaf,), search="",
        )
        if not re.search(r"\(RUNPATH\).*\[\]", dynamic(parent)):
            raise RuntimeError("the linker did not emit the requested empty RUNPATH tag")
        case("empty-child-runpath-suppresses-ancestor-rpath", directory, (parent,), search="$ORIGIN/lib", old_dtags=True, expected=127)

        directory = output / "precedence"
        leaf = dso(directory / "lib/libprobe.so", symbol="search_probe", soname="libprobe.so")
        dso(directory / "env/libprobe.so", symbol="search_probe", soname="libprobe.so", value=73)
        case("rpath-before-environment", directory / "old", (leaf,), search="$ORIGIN/../lib", old_dtags=True, library_path=str(directory / "env"))
        case("environment-before-runpath", directory / "new", (leaf,), search="$ORIGIN/../lib", library_path=str(directory / "env"), expected=73)

        for token, suffix in (("$ORIGIN", "plain"), ("${ORIGIN}", "braced")):
            directory = output / f"needed-token-{suffix}"
            leaf = dso(
                directory / "private/libprobe.so", symbol="search_probe",
                soname=f"{token}/private/libprobe.so",
            )
            case(f"needed-origin-{suffix}", directory, (leaf,))

        directory = output / "missing-absolute"
        leaf = dso(
            directory / "build/libprobe.so", symbol="search_probe",
            soname=str(directory / "missing/libprobe.so"),
        )
        dso(directory / "decoy/libprobe.so", symbol="search_probe", soname="libprobe.so", value=73)
        case("missing-slash-name-cannot-use-environment-basename", directory, (leaf,), library_path=str(directory / "decoy"), expected=127)
        case("missing-slash-name-cannot-use-runpath-basename", directory / "runpath", (leaf,), search=str(directory / "decoy"), expected=127)

        directory = output / "already-loaded-basename"
        first = dso(directory / "lib/libprobe.so", symbol="search_probe", soname="libprobe.so")
        missing = dso(
            directory / "build/libprobe.so", symbol="unused_probe",
            soname=str(directory / "missing/libprobe.so"),
        )
        case("missing-slash-name-cannot-reuse-loaded-basename", directory, (first, missing), search="$ORIGIN/lib", expected=127)

        directory = output / "explicit-distinct"
        first_path = directory / "first/libsame.so"
        second_path = directory / "second/libsame.so"
        first = dso(first_path, symbol="first_probe", soname=str(first_path), value=41)
        second = dso(second_path, symbol="second_probe", soname=str(second_path), value=2)
        case("distinct-explicit-paths-with-same-basename", directory, (first, second), symbol="first_probe", second="second_probe", expected=43)

        directory = output / "relative-needed"
        leaf = dso(directory / "relative/libprobe.so", symbol="search_probe", soname="relative/libprobe.so")
        dso(directory / "decoy/libprobe.so", symbol="search_probe", soname="libprobe.so", value=73)
        case("relative-needed-is-relative-to-cwd", directory, (leaf,), library_path=str(directory / "decoy"))

        directory = output / "prefix-token"
        leaf = dso(output / "prefix-token_SUFFIX/libprobe.so", symbol="search_probe", soname="libprobe.so", value=73)
        case("origin-prefix-is-not-a-token", directory, (leaf,), search="$ORIGIN_SUFFIX", expected=127)

        directory = output / "empty-entry"
        leaf = dso(directory / "libprobe.so", symbol="search_probe", soname="libprobe.so")
        case("empty-environment-entry-is-cwd", directory / "bin", (leaf,), library_path=":/frankenlibc-no-such-directory", cwd=directory)

        directory = output / "semicolon"
        leaf = dso(directory / "env/libprobe.so", symbol="search_probe", soname="libprobe.so", value=73)
        case("semicolon-environment-separator", directory, (leaf,), library_path=f"/frankenlibc-no-such-directory;{directory / 'env'}", expected=73)

        for alignment in (65536, 2097152):
            directory = output / f"aligned-{alignment}"
            leaf = dso(
                directory / "libprobe.so", symbol="search_probe", soname="libprobe.so",
                alignment=alignment,
            )
            # Both the constructor and exported function inspect the live address.
            # Repetition prevents accidental page placement from hiding a loader
            # that ignores the DSO's stronger-than-system-page alignment.
            case(
                f"pt-load-alignment-{alignment}", directory, (leaf,),
                search="$ORIGIN", repetitions=8,
            )

        report["passed"] = sum(row["pass"] for row in report["cases"])
        report["failed"] = len(report["cases"]) - report["passed"]
        report["executed_processes"] = sum(len(row["runs"]) for row in report["cases"])
        print(f"{report['passed']}/{len(report['cases'])} cases passed; {report['executed_processes']} processes executed")
        return int(report["failed"] != 0)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
        report["error"] = str(error)
        print(f"FAIL: {error}", file=sys.stderr)
        return 1
    finally:
        report_path = output / "report.json"
        report_path.write_text(json.dumps(report, indent=2) + "\n")
        print(f"report: {report_path}")


if __name__ == "__main__":
    raise SystemExit(main())
