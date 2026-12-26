#!/usr/bin/env python3
"""Run Gentoo package test suites baseline vs FrankenLibC instrumented."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import subprocess
import sys
import time
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sanitize(atom: str) -> str:
    return atom.replace("/", "__")


@dataclass
class ModeResult:
    total_tests: int
    passed: int
    failed: int
    skipped: int
    duration_seconds: float
    failed_tests: List[str]
    log_file: str
    frankenlibc_log: str = ""
    healing_actions: int = 0
    healing_breakdown: Dict[str, int] | None = None
    observations: list[dict] = field(default_factory=list)
    exit_code: int | None = None
    timed_out: bool = False
    signal: int | None = None
    reasons: list[str] = field(default_factory=list)
    log_sha256: str = ""
    phase: dict = field(default_factory=dict)
    command: list[str] = field(default_factory=list)
    dry_run: bool = False
    healing_parse_errors: int = 0


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key}")
        result[key] = value
    return result


def phase_witness(package: str, version: str, use: str, ebuild: str) -> None:
    """Run in a fresh test-phase child. Report the actual memcpy provider."""
    import ctypes

    address = ctypes.cast(ctypes.CDLL(None).memcpy, ctypes.c_void_p).value
    library = Path(os.environ["FRANKENLIBC_LIB"])
    candidate = library.stat()
    mapped = False
    provider = ""
    for row in Path("/proc/self/maps").read_text().splitlines():
        span, _, _, dev, inode, *paths = row.split(maxsplit=5)
        major, minor = (int(value, 16) for value in dev.split(":"))
        mapped |= (os.makedev(major, minor), int(inode)) == (candidate.st_dev, candidate.st_ino)
        start, end = (int(value, 16) for value in span.split("-"))
        if start <= address < end:
            provider = paths[0]
    print("FLC_TEST_BEGIN " + json.dumps({
        "package": package, "version": version, "use": sorted(use.split()),
        "ebuild_sha256": digest(Path(ebuild)), "build_sha256": digest(library),
        "provider": provider, "provider_sha256": digest(Path(provider)), "mapped": mapped,
        "mode": os.environ["FRANKENLIBC_MODE"], "enabled": os.environ["FRANKENLIBC_PORTAGE_ENABLE"],
        "run_id": os.environ["FRANKENLIBC_TEST_RUN"], "image": os.environ["FRANKENLIBC_TEST_IMAGE"],
    }, sort_keys=True))


def parse_test_log(log_path: Path, exit_code: int, duration_seconds: float) -> ModeResult:
    result = ModeResult(0, 0, 0, 0, duration_seconds, [], str(log_path), exit_code=exit_code)
    if exit_code == 124:
        result.timed_out = True
        result.reasons.append("timeout")
    elif exit_code < 0 or 129 <= exit_code <= 192:
        result.signal = -exit_code if exit_code < 0 else exit_code - 128
        result.reasons.append(f"signal:{result.signal}")
    elif exit_code:
        result.reasons.append(f"exit:{exit_code}")
    try:
        if not log_path.is_file():
            result.reasons.append("unreadable:missing_or_not_regular")
            return result
        raw = log_path.read_bytes()
    except OSError as exc:
        result.reasons.append(f"unreadable:{exc.errno}")
        return result
    result.log_sha256 = hashlib.sha256(raw).hexdigest()
    if not raw:
        result.reasons.append("empty")
        return result
    if not raw.endswith(b"\n"):
        result.reasons.append("truncated")
    lines = raw.decode("utf-8", errors="replace").splitlines()
    if any("\ufffd" in line for line in lines):
        result.reasons.append("invalid_encoding")
    # Never attribute unrelated dependency, build or post-install output to a
    # witnessed test phase. Standalone logs still expose their observations.
    starts = [i for i, line in enumerate(lines) if line.startswith("FLC_TEST_BEGIN ")]
    ends = [i for i, line in enumerate(lines) if line.startswith("FLC_TEST_END ")]
    if starts or ends:
        if len(starts) != 1 or len(ends) != 1 or ends[0] <= starts[0]:
            result.reasons.append("incomplete_phase")
        if starts:
            try:
                phase = json.loads(lines[starts[0]].split(" ", 1)[1], object_pairs_hook=unique_fields)
                if not isinstance(phase, dict):
                    raise ValueError
                result.phase = phase
            except json.JSONDecodeError:
                result.reasons.append("invalid_phase")
            except ValueError as exc:
                result.reasons.append("invalid_phase")
                if str(exc):
                    result.reasons.append(str(exc))
            if ends and lines[ends[0]] != f"FLC_TEST_END {result.phase.get('run_id')}":
                result.reasons.append("wrong_phase_end")
            lines = lines[starts[0]+1:ends[0] if ends else None]
    occurrences = Counter()
    counts = Counter()
    for line in lines:
        status, sep, name = line.strip().partition(":")
        if not sep or status not in {"PASS", "FAIL", "SKIP", "XFAIL", "XPASS", "ERROR", "UNRESOLVED"}:
            continue
        name = name.strip()
        if not name or status not in {"PASS", "FAIL", "SKIP"}:
            result.reasons.append(f"unparsed:{line.strip()}")
            continue
        occurrences[name] += 1
        counts[status] += 1
        result.observations.append({"name": name, "occurrence": occurrences[name], "status": status})
        if status == "FAIL":
            result.failed_tests.append(line.strip())
    result.total_tests = len(result.observations)
    result.passed, result.failed, result.skipped = counts["PASS"], counts["FAIL"], counts["SKIP"]
    if not result.total_tests:
        result.reasons.append("unrecognized")
    elif result.total_tests == result.skipped:
        result.reasons.append("all_skipped")
    return result


def comparison_exit(verdict: str) -> int:
    if verdict == "REGRESSION":
        return 1
    return 0 if verdict in {"IMPROVEMENT", "NEUTRAL"} else 2


def compare_mode_results(baseline: ModeResult, instrumented: ModeResult) -> Dict[str, object]:
    reasons = []
    records = []
    for label, lane, enabled in (("baseline", baseline, "0"), ("instrumented", instrumented, "1")):
        reasons.extend(f"{label}:{reason}" for reason in lane.reasons)
        records.append({(r["name"], r["occurrence"]): r["status"] for r in lane.observations})
        if lane.dry_run:
            continue
        if not lane.phase:
            reasons.append(f"{label}:missing_phase")
            continue
        if lane.exit_code != 0 or lane.timed_out or lane.signal:
            reasons.append(f"{label}:process_incomplete")
        if (type(lane.duration_seconds) not in (int, float)
                or not math.isfinite(lane.duration_seconds) or lane.duration_seconds <= 0):
            reasons.append(f"{label}:invalid_duration")
        phase = lane.phase
        for field_name in ("package", "version", "image", "run_id", "provider", "mode"):
            if not isinstance(phase.get(field_name), str) or not phase[field_name].strip():
                reasons.append(f"{label}:missing_{field_name}")
        for key in ("build_sha256", "ebuild_sha256", "provider_sha256"):
            if not re.fullmatch("[0-9a-f]{64}", str(phase.get(key))):
                reasons.append(f"{label}:invalid_{key}")
        if not re.fullmatch("sha256:[0-9a-f]{64}", str(phase.get("image"))):
            reasons.append(f"{label}:invalid_image")
        if not isinstance(phase.get("use"), list) or not all(isinstance(v, str) for v in phase["use"]):
            reasons.append(f"{label}:missing_use")
        if phase.get("mode") not in ("strict", "hardened") or phase.get("enabled") != enabled:
            reasons.append(f"{label}:wrong_mode")
        candidate = phase.get("provider_sha256") == phase.get("build_sha256")
        if phase.get("mapped") is not (enabled == "1") or candidate != (enabled == "1"):
            reasons.append(f"{label}:wrong_provider")
        if enabled == "0" and Path(str(phase.get("provider"))).name != "libc.so.6":
            reasons.append("baseline:unexpected_libc")
        if not lane.log_sha256 or not lane.observations:
            reasons.append(f"{label}:missing_evidence")
        if (not isinstance(lane.command, list) or not lane.command
                or not all(isinstance(arg, str) for arg in lane.command)
                or lane.command[-1] != phase.get("package")):
            reasons.append(f"{label}:wrong_command")
    for key in ("package", "version", "use", "image", "build_sha256", "ebuild_sha256", "mode", "run_id"):
        if baseline.phase.get(key) != instrumented.phase.get(key):
            reasons.append(f"mismatch:{key}")
    base, inst = records
    unresolved, failures, passes = [], [], []
    for name, occurrence in sorted(base.keys() | inst.keys()):
        key = (name, occurrence)
        pair = (base.get(key), inst.get(key))
        entry = {"name": name, "occurrence": occurrence, "baseline": pair[0], "instrumented": pair[1]}
        if None in pair or ("SKIP" in pair and pair[0] != pair[1]):
            unresolved.append(entry)
        elif pair == ("PASS", "FAIL"):
            failures.append(entry)
        elif pair == ("FAIL", "PASS"):
            passes.append(entry)
    if unresolved:
        reasons.append("unequal_tests")
    overhead = None
    if not reasons and not (baseline.dry_run or instrumented.dry_run):
        delta = 100 * (instrumented.duration_seconds / baseline.duration_seconds - 1)
        if math.isfinite(delta):
            overhead = round(delta, 2)
        else:
            reasons.append("invalid_overhead")
    if baseline.dry_run or instrumented.dry_run:
        verdict = "SIMULATED"
    elif reasons:
        verdict = "INCOMPLETE"
    else:
        verdict = "REGRESSION" if failures else "IMPROVEMENT" if passes else "NEUTRAL"
    valid = verdict not in {"SIMULATED", "INCOMPLETE"}
    return {
        "verdict": verdict, "reasons": reasons, "unresolved": unresolved,
        "new_failures": [f"FAIL: {r['name']}" for r in failures] if valid else [],
        "new_passes": [f"FAIL: {r['name']}" for r in passes] if valid else [],
        "changes": failures + passes if valid else [],
        "overhead_percent": overhead,
    }


def same_evidence(saved, observed) -> bool:
    """Compare JSON values without treating true, 1 and 1.0 as the same occurrence."""
    if type(saved) is not type(observed):
        return False
    if isinstance(saved, dict):
        return saved.keys() == observed.keys() and all(
            same_evidence(value, observed[key]) for key, value in saved.items()
        )
    if isinstance(saved, list):
        return len(saved) == len(observed) and all(
            same_evidence(a, b) for a, b in zip(saved, observed)
        )
    return saved == observed


def read_lane(data: dict) -> ModeResult:
    """Reconstruct observations from the original bytes before trusting saved counts."""
    if not isinstance(data, dict):
        raise ValueError("expected a lane object")
    saved = ModeResult(**data)
    if saved.dry_run:
        return ModeResult(0, 0, 0, 0, 0, [], "", dry_run=True, reasons=["dry_run"])
    if saved.exit_code is None and saved.reasons == ["image_or_library_unavailable"]:
        return ModeResult(0, 0, 0, 0, 0, [], "", reasons=saved.reasons)
    if type(saved.exit_code) is not int:
        raise ValueError("missing process exit")
    parsed = parse_test_log(Path(saved.log_file), saved.exit_code, saved.duration_seconds)
    for key in ("log_sha256", "observations", "phase", "total_tests", "passed", "failed", "skipped",
                "failed_tests", "timed_out", "signal"):
        if not same_evidence(getattr(saved, key), getattr(parsed, key)):
            parsed.reasons.append(f"inconsistent:{key}")
    parsed.command = saved.command
    parsed.reasons.extend(reason for reason in saved.reasons if reason not in parsed.reasons)
    return parsed


def collect_healing(result: ModeResult, log_files: list[Path]) -> None:
    actions = Counter()
    for path in log_files:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                payload = json.loads(line)
                if not isinstance(payload, dict):
                    raise ValueError
                if payload.get("action"):
                    actions[str(payload["action"])] += 1
            except ValueError:
                result.healing_parse_errors += 1
    result.healing_breakdown = dict(actions)
    result.healing_actions = sum(actions.values())


def package_command(image: str, package: str, mode: str, out_dir: Path, timeout_seconds: int,
                    franken_mode: str, library: Path, run_id: str) -> list[str]:
    """Construct the exact per-attempt command for capture and read-only release replay."""
    enabled = {"baseline": "0", "instrumented": "1"}[mode]
    logs = out_dir / mode
    installed = "/opt/frankenlibc/lib/libfrankenlibc_abi.so"
    return [
        "docker", "run", "--pull=never", "--rm",
        "--mount", f"type=bind,src={logs.resolve()},dst=/var/log/frankenlibc",
        "--mount", f"type=bind,src={library.resolve()},dst={installed},readonly",
        "--mount", f"type=bind,src={Path(__file__).resolve()},dst=/opt/frankenlibc/test-runner.py,readonly",
        "-e", f"FRANKENLIBC_PORTAGE_ENABLE={enabled}", "-e", f"FRANKENLIBC_MODE={franken_mode}",
        "-e", f"FRANKENLIBC_TEST_RUN={run_id}", "-e", f"FRANKENLIBC_TEST_IMAGE={image}",
        "-e", "FEATURES=test", "-e", "NOCOLOR=true",
        image, "timeout", "--signal=TERM", "--kill-after=30", str(timeout_seconds),
        "emerge", "--oneshot", "--nodeps", "--usepkg=n", "--quiet-build=n", package,
    ]


def run_mode(
    image: str,
    package: str,
    mode: str,
    out_dir: Path,
    timeout_seconds: int,
    franken_mode: str,
    dry_run: bool,
    library: Path,
    run_id: str,
) -> ModeResult:
    log_file = out_dir / f"{mode}.log"
    if dry_run:
        return ModeResult(0, 0, 0, 0, 0, [], str(log_file), dry_run=True, reasons=["dry_run"],
                          frankenlibc_log=str(out_dir / "frankenlibc.jsonl") if mode == "instrumented" else "")
    logs = out_dir / mode
    logs.mkdir()
    if not library.is_file() or not image.startswith("sha256:"):
        return ModeResult(0, 0, 0, 0, 0, [], str(log_file), reasons=["image_or_library_unavailable"])
    cmd = package_command(image, package, mode, out_dir, timeout_seconds, franken_mode, library, run_id)
    started = time.monotonic()
    with log_file.open("xb") as stream:
        try:
            code = subprocess.run(cmd, stdout=stream, stderr=subprocess.STDOUT, check=False,
                                  timeout=timeout_seconds + 60).returncode
        except subprocess.TimeoutExpired:
            code = 124
    parsed = parse_test_log(log_file, code, time.monotonic() - started)
    parsed.command = cmd
    for key, value in (("run_id", run_id), ("package", package), ("image", image),
                       ("build_sha256", digest(library)), ("mode", franken_mode)):
        if parsed.phase.get(key) != value:
            parsed.reasons.append(f"unexpected:{key}")
    if mode == "instrumented":
        runtime_logs = sorted((logs / "portage").glob("*/*.jsonl"))
        parsed.frankenlibc_log = str(runtime_logs[0]) if runtime_logs else ""
        collect_healing(parsed, runtime_logs)
    return parsed


def run_package(
    image: str,
    package: str,
    output_root: Path,
    timeout_seconds: int,
    franken_mode: str,
    dry_run: bool,
    library: Path,
    campaign: dict,
) -> Dict[str, object]:
    run_id = uuid.uuid4().hex
    package_dir = output_root / sanitize(package)
    attempt = package_dir / run_id
    attempt.mkdir(parents=True)
    baseline = run_mode(image, package, "baseline", attempt, timeout_seconds, franken_mode, dry_run, library, run_id)
    instrumented = run_mode(image, package, "instrumented", attempt, timeout_seconds, franken_mode, dry_run, library, run_id)
    for name, lane in (("baseline", baseline), ("instrumented", instrumented)):
        (attempt / f"{name}.json").write_text(json.dumps(asdict(lane), indent=2) + "\n", encoding="utf-8")
    comparison = compare_mode_results(baseline, instrumented)
    telemetry = {
        "schema_version": "gentoo_test_execution_telemetry.v1",
        "package": package,
        "frankenlibc_mode": franken_mode,
        "baseline_log": baseline.log_file,
        "instrumented_log": instrumented.log_file,
        "frankenlibc_log": instrumented.frankenlibc_log,
        "healing_actions": instrumented.healing_actions,
        "healing_parse_errors": instrumented.healing_parse_errors,
        "reasons": comparison["reasons"],
        "unresolved": comparison["unresolved"],
        "healing_breakdown": instrumented.healing_breakdown or {},
        "new_failures": comparison["new_failures"],
        "new_passes": comparison["new_passes"],
        "overhead_percent": comparison["overhead_percent"],
        "verdict": comparison["verdict"],
    }

    result = {
        "campaign": campaign,
        "package": package,
        "version": baseline.phase.get("version"),
        "run_id": run_id,
        "dry_run": dry_run,
        "baseline": asdict(baseline),
        "instrumented": asdict(instrumented),
        "comparison": comparison,
        "telemetry": telemetry,
        "timestamp": utc_now(),
    }
    (package_dir / "result.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def write_campaign_reports(root: Path, campaign: dict, results: list[dict]) -> None:
    """Keep the original timing pairs and individual regression IDs for replay."""
    header = {"schema_version": "v1", "campaign": campaign, "dry_run": False, "total_packages": len(results)}
    timings, regressions = [], []
    for row in results:
        identity = {"package": row["package"], "run_id": row["run_id"]}
        timings.append({
            **identity, "dry_run": False,
            "build_time_baseline_s": row["baseline"]["duration_seconds"],
            "build_time_instrumented_s": row["instrumented"]["duration_seconds"],
        })
        regressions.extend({**identity, "test": change["name"], "occurrence": change["occurrence"]}
                           for change in row["comparison"]["changes"] if change["instrumented"] == "FAIL")
    perf = root / "perf-results" / "perf_benchmark_results.v1.json"
    perf.parent.mkdir(exist_ok=True)
    perf.write_text(json.dumps({**header, "packages": timings}, indent=2) + "\n")
    (root / "regression_report.v1.json").write_text(json.dumps({
        **header, "regressions": regressions, "total_regressions": len(regressions),
    }, indent=2) + "\n")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run Gentoo package test baseline vs FrankenLibC instrumented.")
    parser.add_argument("--image", default="frankenlibc/gentoo-frankenlibc:latest")
    parser.add_argument("--package", action="append", default=[])
    parser.add_argument("--package-file", default="data/gentoo/build-order.txt")
    parser.add_argument("--output")
    parser.add_argument("--baseline-dir", default="data/gentoo/test-baselines")
    parser.add_argument("--timeout-seconds", type=int, default=1800)
    parser.add_argument("--frankenlibc-mode", default="hardened", choices=("strict", "hardened"))
    parser.add_argument("--library", type=Path, default=Path("target/release/libfrankenlibc_abi.so"))
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--release", action="store_true", help="Capture a fresh release campaign in an empty directory")
    parser.add_argument("--write-baseline", action="store_true")
    args = parser.parse_args()
    if args.timeout_seconds <= 0 or ((args.write_baseline or args.release) and args.dry_run):
        parser.error("require a positive timeout and real execution for release or baseline capture")
    return args


def main() -> int:
    args = parse_args()
    default_dir = "artifacts/gentoo-tests-simulated" if args.dry_run else "artifacts/gentoo-tests"
    output_root = Path(args.output or default_dir).resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    if any(output_root.iterdir()):
        if args.release:
            print("release capture requires a fresh directory", file=sys.stderr)
            return 2
        previous = output_root / "summary.json"
        try:
            summary = json.loads(previous.read_bytes())
        except (OSError, ValueError) as exc:
            print(f"cannot verify previous output directory: {exc}", file=sys.stderr)
            return 2
        if not isinstance(summary, dict) or summary.get("campaign") or summary.get("dry_run") is not args.dry_run:
            print("use a separate output directory for simulated and real runs", file=sys.stderr)
            return 2

    if args.package:
        packages = args.package
    else:
        package_lines = Path(args.package_file).read_text(encoding="utf-8").splitlines()
        packages = [line.strip() for line in package_lines if line.strip() and not line.strip().startswith("#")]

    if not packages or len({sanitize(package) for package in packages}) != len(packages) or any(
        not re.fullmatch(r"[a-zA-Z0-9][\w+.-]*/[a-zA-Z0-9][\w+.-]*", pkg) for pkg in packages
    ):
        print("expected a nonempty selection of distinct category/package names", file=sys.stderr)
        return 2
    image = args.image
    if not args.dry_run:
        try:
            image = subprocess.check_output(
                ["docker", "image", "inspect", "--format", "{{.Id}}", "--", args.image], text=True, timeout=30,
            ).strip()
        except (OSError, subprocess.SubprocessError) as exc:
            print(f"image unavailable: {exc}", file=sys.stderr)
            image = ""
    campaign = {}
    if args.release:
        campaign = {
            "id": uuid.uuid4().hex,
            "source": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True, timeout=10,
                                              cwd=Path(__file__).resolve().parents[2]).strip(),
            "image": image,
            "build_sha256": digest(args.library) if args.library.is_file() else "",
            "runner_sha256": digest(Path(__file__)),
            "timeout_seconds": args.timeout_seconds,
            "mode": args.frankenlibc_mode,
        }
    all_results = []
    for package in packages:
        result = run_package(
            image=image,
            package=package,
            output_root=output_root,
            timeout_seconds=args.timeout_seconds,
            franken_mode=args.frankenlibc_mode,
            dry_run=args.dry_run,
            library=args.library,
            campaign=campaign,
        )
        all_results.append(result)

        if args.write_baseline and result["comparison"]["verdict"] != "INCOMPLETE":
            baseline_dir = Path(args.baseline_dir).resolve()
            baseline_dir.mkdir(parents=True, exist_ok=True)
            baseline_path = baseline_dir / f"{sanitize(package)}.json"
            baseline_path.write_text(json.dumps(result["baseline"], indent=2, sort_keys=True) + "\n", encoding="utf-8")

    summary = {
        "campaign": campaign,
        "timestamp": utc_now(),
        "package_count": len(all_results),
        "dry_run": args.dry_run,
        "incomplete": sum(item["comparison"]["verdict"] == "INCOMPLETE" for item in all_results),
        "regressions": sum(1 for item in all_results if item["comparison"]["verdict"] == "REGRESSION"),
        "improvements": sum(1 for item in all_results if item["comparison"]["verdict"] == "IMPROVEMENT"),
        "neutral_or_pass": sum(1 for item in all_results if item["comparison"]["verdict"] in {"PASS", "NEUTRAL"}),
        "telemetry": {
            "schema_version": "gentoo_test_execution_summary_telemetry.v1",
            "packages": [
                {
                    "package": item["package"],
                    "frankenlibc_mode": item["telemetry"]["frankenlibc_mode"],
                    "verdict": item["telemetry"]["verdict"],
                    "baseline_total_tests": item["baseline"]["total_tests"],
                    "baseline_observations": item["baseline"]["observations"],
                    "instrumented_total_tests": item["instrumented"]["total_tests"],
                    "new_failures": item["telemetry"]["new_failures"],
                    "new_passes": item["telemetry"]["new_passes"],
                    "run_id": item["run_id"],
                    "unresolved": item["comparison"]["unresolved"],
                    "reasons": item["comparison"]["reasons"],
                    "healing_actions": item["telemetry"]["healing_actions"],
                    "frankenlibc_log": item["telemetry"]["frankenlibc_log"],
                }
                for item in all_results
            ],
        },
    }
    if args.release:
        write_campaign_reports(output_root, campaign, all_results)
    (output_root / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    if args.dry_run:
        return 0  # Successful preview only. Replaying a simulated pair never qualifies.
    return max(comparison_exit(item["comparison"]["verdict"]) for item in all_results)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--phase-witness"]:
        phase_witness(*sys.argv[2:])
        raise SystemExit(0)
    raise SystemExit(main())
