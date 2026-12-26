#!/usr/bin/env python3
"""Release qualification gate for Gentoo ecosystem validation (bd-2icq.17).

Checks validation results against tiered release gate thresholds.
Three gate levels: tier1 (all releases), top20 (minor), top100 (major).

Usage:
    python3 scripts/gentoo/release_gate.py --dry-run
    python3 scripts/gentoo/release_gate.py --level tier1 --data-dir data/gentoo
    python3 scripts/gentoo/release_gate.py --level all --output release-report.json
"""
from __future__ import annotations

import argparse
import hmac
import json
import math
import re
import runpy
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

REPO_ROOT = Path(__file__).resolve().parents[2]
CONFIGS_DIR = REPO_ROOT / "configs" / "gentoo"
DATA_DIR = REPO_ROOT / "data" / "gentoo"
RUNNER_PATH = Path(__file__).with_name("test-runner.py")
RUNNER = runpy.run_path(str(RUNNER_PATH))
LEVELS = {"tier1": "tier1-core-infrastructure", "top20": "tier2-security-critical", "top100": "all tiers"}


def source_commit() -> str:
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=REPO_ROOT, text=True, timeout=10,
    ).strip()


def check_candidate(library: Path) -> None:
    """Check a candidate without loading code from the release directory."""
    with library.open("rb") as stream:
        header = stream.read(18)
    if header[:6] != b"\x7fELF\x02\x01" or header[16:18] != b"\x03\x00":
        raise ValueError(f"{library}: expected a little-endian ELF64 shared object")
    symbols = subprocess.check_output(
        ["readelf", "--wide", "--dyn-syms", "--", str(library)], text=True, timeout=15,
    )
    defined = {parts[7].split("@")[0] for line in symbols.splitlines()
               if len(parts := line.split()) >= 8 and parts[3:6] == ["FUNC", "GLOBAL", "DEFAULT"]
               and parts[6] != "UND"}
    missing = {"__frankenlibc_is_runtime_ready", "memcpy"} - defined
    if missing:
        raise ValueError(f"{library}: missing FrankenLibC exports {sorted(missing)}")


def read_object(path: Path) -> dict:
    try:
        data = json.loads(path.read_bytes(), object_pairs_hook=RUNNER["unique_fields"])
    except ValueError as exc:
        raise ValueError(f"{path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected an object")
    return data


def cohort(level: str) -> tuple[set[str], dict]:
    tiers = read_object(CONFIGS_DIR / "package-tiers.json")["tiers"]
    exclusion_file = read_object(CONFIGS_DIR / "exclusions.json")
    atoms = [atom for tier in tiers for atom in tier["packages"]]
    excluded = {entry["package"]: entry["reason"] for entry in exclusion_file["exclusions"]}
    if len(atoms) != 100 or len(set(atoms)) != 100:
        raise ValueError("expected 100 distinct configured packages")
    cap = exclusion_file["policy"]["max_exclusion_rate_percent"]
    if (len(excluded) != len(exclusion_file["exclusions"]) or not excluded.keys() <= set(atoms)
            or not len(excluded) <= cap <= 10 or len(excluded) != exclusion_file["statistics"]["excluded_total"]):
        raise ValueError("invalid exclusions or cap above ten percent")
    selected = set(atoms) if level == "top100" else {
        atom for tier in tiers if tier["id"] == LEVELS[level] for atom in tier["packages"]
    }
    if len(selected) != (100 if level == "top100" else 20):
        raise ValueError(f"{level}: invalid cohort size")
    return selected - excluded.keys(), {atom: excluded[atom] for atom in selected & excluded.keys()}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class GateThresholds:
    """Thresholds for a single release gate level."""
    build_success_rate_pct: float = 100.0
    test_pass_rate_pct: float = 95.0
    max_new_regressions: int = 0
    max_overhead_pct: float = 15.0

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> GateThresholds:
        return cls(
            build_success_rate_pct=d.get("build_success_rate_pct", 100.0),
            test_pass_rate_pct=d.get("test_pass_rate_pct", 95.0),
            max_new_regressions=d.get("max_new_regressions", 0),
            max_overhead_pct=d.get("max_overhead_pct", 15.0),
        )


@dataclass
class GateConfig:
    """Configuration for a release gate level."""
    name: str
    level: str
    required_for: str
    package_count: int
    thresholds: GateThresholds

    @classmethod
    def from_dict(cls, level: str, d: Dict[str, Any]) -> GateConfig:
        return cls(
            name=d.get("name", level),
            level=level,
            required_for=d.get("required_for", "unknown"),
            package_count=d.get("package_count", 0),
            thresholds=GateThresholds.from_dict(d.get("thresholds", {})),
        )


@dataclass
class ValidationResults:
    """Validation results to check against a gate."""
    build_total: int = 0
    build_success: int = 0
    test_total: int = 0
    test_pass: int = 0
    new_regressions: int = 0
    avg_overhead_pct: float = 0.0
    packages: List[Dict[str, Any]] = field(default_factory=list)
    baseline_pass: int = 0
    unresolved: int = 0
    evidence_errors: List[str] = field(default_factory=list)
    campaign: dict = field(default_factory=dict)

    @property
    def build_success_rate(self) -> float:
        if self.build_total == 0:
            return 0.0
        return round(self.build_success / self.build_total * 100, 1)

    @property
    def test_pass_rate(self) -> float:
        if self.test_total == 0:
            return 0.0
        return round(self.test_pass / self.test_total * 100, 1)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "build_total": self.build_total,
            "build_success": self.build_success,
            "build_success_rate_pct": self.build_success_rate,
            "test_total": self.test_total,
            "test_pass": self.test_pass,
            "test_pass_rate_pct": self.test_pass_rate,
            "new_regressions": self.new_regressions,
            "avg_overhead_pct": self.avg_overhead_pct,
            "baseline_pass": self.baseline_pass,
            "unresolved": self.unresolved,
            "test_pass_range_pct": [self.test_pass * 100 / self.test_total,
                                    (self.test_pass + self.unresolved) * 100 / self.test_total]
            if self.test_total else None,
            "campaign": self.campaign,
            "packages": self.packages,
        }


@dataclass
class GateIssue:
    """A specific gate check failure."""
    check: str
    actual: float
    threshold: float
    message: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "check": self.check,
            "actual": self.actual,
            "threshold": self.threshold,
            "message": self.message,
        }


@dataclass
class GateResult:
    """Result of checking validation results against a gate."""
    gate_name: str
    gate_level: str
    passed: bool
    issues: List[GateIssue] = field(default_factory=list)
    results: Optional[ValidationResults] = None

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {
            "gate_name": self.gate_name,
            "gate_level": self.gate_level,
            "passed": self.passed,
            "issue_count": len(self.issues),
            "issues": [i.to_dict() for i in self.issues],
        }
        if self.results:
            d["results"] = self.results.to_dict()
        return d


def check_release_gate(results: ValidationResults, config: GateConfig) -> GateResult:
    """Check if validation results meet release gate criteria."""
    issues: List[GateIssue] = []
    thresh = config.thresholds

    for reason in results.evidence_errors:
        issues.append(GateIssue("evidence", 0, 1, reason))
    if results.unresolved:
        issues.append(GateIssue("unresolved", results.unresolved, 0, "Eligible observations missing"))
    if (any(type(n) is not int or n < 0 for n in (results.build_total, results.build_success,
            results.test_total, results.test_pass, results.new_regressions, results.unresolved))
            or not 0 <= results.build_success <= results.build_total
            or results.test_pass + results.unresolved > results.test_total
            or not math.isfinite(results.avg_overhead_pct) or results.avg_overhead_pct < -100):
        issues.append(GateIssue("invalid_data", 0, 1, "Invalid counts or nonfinite overhead"))
        return GateResult(config.name, config.level, False, issues)

    # Build success rate
    build_rate = results.build_success_rate
    if not results.build_total or results.build_success * 100 < results.build_total * thresh.build_success_rate_pct:
        issues.append(GateIssue(
            check="build_success_rate",
            actual=build_rate,
            threshold=thresh.build_success_rate_pct,
            message=f"Builds {results.build_success}/{results.build_total}, required {thresh.build_success_rate_pct}%",
        ))

    # Test pass rate
    test_rate = results.test_pass_rate
    if not results.test_total or results.test_pass * 100 < results.test_total * thresh.test_pass_rate_pct:
        issues.append(GateIssue(
            check="test_pass_rate",
            actual=test_rate,
            threshold=thresh.test_pass_rate_pct,
            message=f"Observed passes {results.test_pass}/{results.test_total}, required {thresh.test_pass_rate_pct}%",
        ))

    # New regressions
    if results.new_regressions > thresh.max_new_regressions:
        issues.append(GateIssue(
            check="new_regressions",
            actual=float(results.new_regressions),
            threshold=float(thresh.max_new_regressions),
            message=f"New regressions {results.new_regressions} > max {thresh.max_new_regressions}",
        ))

    # Performance overhead
    if results.avg_overhead_pct > thresh.max_overhead_pct:
        issues.append(GateIssue(
            check="overhead",
            actual=results.avg_overhead_pct,
            threshold=thresh.max_overhead_pct,
            message=f"Overhead {results.avg_overhead_pct:.1f}% > max {thresh.max_overhead_pct}%",
        ))

    return GateResult(
        gate_name=config.name,
        gate_level=config.level,
        passed=len(issues) == 0,
        issues=issues,
        results=results,
    )


def load_gate_configs(config_path: Optional[Path] = None) -> Dict[str, GateConfig]:
    """Load gate configurations from JSON."""
    path = config_path or (CONFIGS_DIR / "release-gates.json")
    data = read_object(path)
    gates = data.get("gates")
    if data.get("schema_version") != "v1" or not isinstance(gates, dict) or set(gates) != LEVELS.keys():
        raise ValueError(f"{path}: require v1 tier1, top20 and top100 gates")
    limits = {"tier1": (100, 95, 0, 15), "top20": (95, 90, 2, 12), "top100": (90, 85, 5, 10)}
    for level, cfg in gates.items():
        expected = 100 if level == "top100" else 20
        if cfg["package_count"] != expected or cfg["package_source"] != LEVELS[level]:
            raise ValueError(f"{level}: wrong package source or count")
        thresholds = cfg["thresholds"]
        keys = tuple(GateThresholds.__dataclass_fields__)
        if set(thresholds) != set(keys):
            raise ValueError(f"{level}: incorrect threshold keys")
        for i, key in enumerate(keys):
            value = thresholds[key]
            limit = limits[level][i]
            if (type(value) not in (int, float) or not math.isfinite(value)
                    or (i < 2 and not limit <= value <= 100) or (i >= 2 and not 0 <= value <= limit)
                    or (i == 2 and type(value) is not int)):
                raise ValueError(f"{level}: invalid or weakened {key}")
    return {level: GateConfig.from_dict(level, cfg) for level, cfg in gates.items()}


def index_packages(rows: list, expected: set[str]) -> dict:
    indexed = {row["package"]: row for row in rows}
    if len(indexed) != len(rows):
        raise ValueError("duplicate package")
    if indexed.keys() != expected:
        raise ValueError(f"wrong cohort, missing {sorted(expected - indexed.keys())}, "
                         f"unexpected {sorted(indexed.keys() - expected)}")
    run_ids = {row["run_id"] for row in rows}
    if len(run_ids) != len(rows) or not all(re.fullmatch("[0-9a-f]{32}", key) for key in run_ids):
        raise ValueError("invalid or duplicate package run ID")
    return indexed


def replay_lane(attempt: Path, name: str, package: str, campaign: dict, library: Path):
    """Read the per-attempt record before consulting the package comparison."""
    snapshot = attempt / f"{name}.json"
    log = attempt / f"{name}.log"
    for path in (snapshot, log, attempt / name):
        if path.resolve() != path:
            raise ValueError(f"indirect {name} evidence: {path}")
    saved = read_object(snapshot)
    if saved["log_file"] != str(log) or saved["dry_run"] is not False:
        raise ValueError(f"wrong {name} log or simulation")
    lane = RUNNER["read_lane"](saved)
    phase = lane.phase
    if (phase.get("package") != package or phase.get("run_id") != attempt.name
            or any(phase.get(k) != campaign[k] for k in ("mode", "image", "build_sha256"))):
        raise ValueError(f"{name} phase does not match campaign in {log}: {lane.reasons}")
    expected = RUNNER["package_command"](campaign["image"], package, name, attempt,
                                         campaign["timeout_seconds"], campaign["mode"], library, attempt.name)
    if lane.command != expected:
        if not isinstance(lane.command, list):
            raise ValueError(f"{name}:wrong_command (expected argument list)")
        index = next((i for i, pair in enumerate(zip(lane.command, expected)) if pair[0] != pair[1]),
                     min(len(lane.command), len(expected)))
        raise ValueError(f"{name}:wrong_command at argv[{index}] in {snapshot}")
    return lane, saved


def compare_capture(name: str, captured: dict, reported: dict, lane) -> None:
    """A package summary must agree with the original capture, including value types."""
    if not isinstance(reported, dict):
        raise ValueError(f"missing {name} trial")
    for field in sorted(captured.keys() | reported.keys()):
        if (field not in captured or field not in reported
                or not RUNNER["same_evidence"](captured[field], reported[field])):
            reason = f"inconsistent:{field}"
            if reason not in lane.reasons:
                lane.reasons.append(reason)


def baseline_inventory(records) -> dict:
    """Keep the original test identities even if either raw log later disappears."""
    if not isinstance(records, list):
        raise ValueError("missing baseline_observations")
    expected = {}
    counts = {}
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("invalid baseline observation")
        name, occurrence, status = record["name"], record["occurrence"], record["status"]
        if (not isinstance(name, str) or not name.strip() or type(occurrence) is not int
                or occurrence != counts.get(name, 0) + 1 or status not in ("PASS", "FAIL", "SKIP")):
            raise ValueError(f"invalid baseline observation {name!r} occurrence {occurrence}")
        counts[name] = occurrence
        if status != "SKIP":
            expected[name, occurrence] = status
    return expected


def load_validation_results(data_dir: Path, level: str, library: Path,
                            selection: set[str]) -> ValidationResults:
    """Replay the requested campaign. Fast summaries never establish executed tests."""
    data_dir = data_dir.resolve()
    eligible, exclusions = cohort(level)
    result = ValidationResults(build_total=len(eligible))
    for package, reason in sorted(exclusions.items()):
        result.packages.append({"package": package, "status": "excluded", "reason": reason})
    summary = read_object(data_dir / "summary.json")
    if summary.get("dry_run") is not False:
        raise ValueError("missing real campaign or simulated summary")
    campaign = summary["campaign"]
    if (not re.fullmatch("[0-9a-f]{32}", campaign["id"]) or campaign["source"] != source_commit()
            or campaign["mode"] not in ("strict", "hardened")
            or not re.fullmatch("sha256:[0-9a-f]{64}", campaign["image"])):
        raise ValueError("invalid or stale campaign identity")
    if campaign["build_sha256"] != RUNNER["digest"](library):
        raise ValueError("campaign library changed")
    runner_digest = campaign.get("runner_sha256")
    if (not isinstance(runner_digest, str) or not runner_digest.isascii()
            or not hmac.compare_digest(runner_digest, RUNNER["digest"](RUNNER_PATH))):
        raise ValueError("missing or changed campaign test runner")
    if type(campaign.get("timeout_seconds")) is not int or campaign["timeout_seconds"] <= 0:
        raise ValueError("invalid campaign timeout")
    result.campaign = campaign
    if type(summary["package_count"]) is not int or summary["package_count"] != len(selection):
        raise ValueError("wrong campaign size")
    rows = index_packages(summary["telemetry"]["packages"], selection)
    perf = read_object(data_dir / "perf-results" / "perf_benchmark_results.v1.json")
    regression = read_object(data_dir / "regression_report.v1.json")
    for report in (perf, regression):
        if (report["schema_version"] != "v1" or not RUNNER["same_evidence"](report["campaign"], campaign)
                or report["dry_run"] is not False or type(report["total_packages"]) is not int
                or report["total_packages"] != len(selection)):
            raise ValueError("inconsistent regression or performance evidence")
    timings = index_packages(perf["packages"], selection)
    reported = regression["regressions"]
    if (type(regression["total_regressions"]) is not int or len(reported) != regression["total_regressions"]
            or any(r["package"] not in selection or r["run_id"] != rows[r["package"]]["run_id"]
                   or type(r["occurrence"]) is not int or r["occurrence"] < 1 for r in reported)):
        raise ValueError("inconsistent regression count or run")

    overheads = []
    for package in sorted(eligible):
        row = rows[package]
        run_id = row["run_id"]
        directory = data_dir / RUNNER["sanitize"](package)
        attempt = directory / run_id
        entry = {"package": package, "run_id": run_id, "status": "incomplete", "attempt": str(attempt)}
        result.packages.append(entry)
        try:
            # The inventory sets the denominator only. A pass requires both original logs.
            inventory_error = None
            try:
                required = baseline_inventory(row.get("baseline_observations"))
            except (KeyError, ValueError) as exc:
                inventory_error = f"invalid baseline_observations: {exc}"
                required = {}
            result.test_total += len(required)
            result.unresolved += len(required)
            entry.update(tests=len(required), unresolved=[
                dict(name=name, occurrence=occurrence, baseline=status, instrumented=None)
                for (name, occurrence), status in required.items()
            ])
            base, original_base = replay_lane(attempt, "baseline", package, campaign, library)
            # A shortened summary must not erase tests still in the raw baseline either.
            for key, status in baseline_inventory(base.observations).items():
                if key not in required:
                    required[key] = status
                    result.test_total += 1
                    result.unresolved += 1
                    entry["tests"] += 1
                    entry["unresolved"].append(dict(name=key[0], occurrence=key[1], baseline=status,
                                                    instrumented=None))
            result.baseline_pass += base.passed
            entry.update(baseline_pass=base.passed, skipped=base.skipped)
            inst, original_inst = replay_lane(attempt, "instrumented", package, campaign, library)
            trial = read_object(directory / "result.json")
            if (not RUNNER["same_evidence"](trial["campaign"], campaign) or trial["run_id"] != run_id
                    or trial["package"] != package or trial["version"] != base.phase["version"]
                    or trial["dry_run"] is not False):
                raise ValueError("wrong trial identity")
            compare_capture("baseline", original_base, trial.get("baseline"), base)
            compare_capture("instrumented", original_inst, trial.get("instrumented"), inst)
            comparison = RUNNER["compare_mode_results"](base, inst)
            entry.update(logs=[base.log_file, inst.log_file], digests=[base.log_sha256, inst.log_sha256],
                         commands=[base.command, inst.command], exit_codes=[base.exit_code, inst.exit_code],
                         version=base.phase["version"], providers=[base.phase["provider"], inst.phase["provider"]],
                         reasons=comparison["reasons"])
            baseline = {(r["name"], r["occurrence"]): r["status"] for r in base.observations}
            observed = {(r["name"], r["occurrence"]): r["status"] for r in inst.observations}
            unresolved = {(r["name"], r["occurrence"]): r for r in comparison["unresolved"]}
            entry["cases"] = []
            for key, expected_status in required.items():
                status = observed.get(key)
                case = dict(name=key[0], occurrence=key[1], baseline=baseline.get(key), instrumented=status)
                entry["cases"].append(case)
                if baseline.get(key) != expected_status or status not in ("PASS", "FAIL"):
                    unresolved[key] = case
                else:
                    result.test_pass += int(status == "PASS")
                    result.unresolved -= 1
            entry["unresolved"] = list(unresolved.values())
            if inventory_error:
                raise ValueError(inventory_error)
            if not RUNNER["same_evidence"](row["baseline_observations"], base.observations):
                raise ValueError("baseline_observations disagree with replay")
            if (not RUNNER["same_evidence"](comparison, trial["comparison"])
                    or row["verdict"] != comparison["verdict"]
                    or not RUNNER["same_evidence"](row["unresolved"], comparison["unresolved"])
                    or comparison["verdict"] in {"SIMULATED", "INCOMPLETE"}):
                raise ValueError(f"incomplete or inconsistent test results {comparison['reasons']}")
            for field, value in (("frankenlibc_mode", campaign["mode"]), ("baseline_total_tests", base.total_tests),
                                 ("instrumented_total_tests", inst.total_tests),
                                 ("new_failures", comparison["new_failures"]), ("new_passes", comparison["new_passes"]),
                                 ("reasons", comparison["reasons"])):
                if not RUNNER["same_evidence"](row.get(field), value):
                    raise ValueError(f"package summary {field} disagrees with replay")
            timing = timings[package]
            if (timing["run_id"] != run_id or timing["dry_run"] is not False
                    or type(timing["build_time_baseline_s"]) not in (int, float)
                    or type(timing["build_time_instrumented_s"]) not in (int, float)
                    or timing["build_time_baseline_s"] != base.duration_seconds
                    or timing["build_time_instrumented_s"] != inst.duration_seconds):
                raise ValueError("inconsistent performance pair")
            failures = [(r["name"], r["occurrence"]) for r in comparison["changes"] if r["instrumented"] == "FAIL"]
            if sorted(failures) != sorted((r["test"], r["occurrence"]) for r in reported if r["package"] == package):
                raise ValueError("regression IDs disagree with executed tests")
            result.new_regressions += len(failures)
            result.build_success += 1
            overheads.append(100 * (inst.duration_seconds - base.duration_seconds) / base.duration_seconds)
            entry.update(status=comparison["verdict"], test_pass=inst.passed, overhead_pct=overheads[-1])
        except (OSError, ValueError, TypeError, KeyError, OverflowError) as exc:
            entry["error"] = str(exc)
            detail = f"{package}: {exc}"
            if entry.get("unresolved"):
                first = entry["unresolved"][0]
                detail += f" — unresolved {first['name']!r} occurrence {first['occurrence']} in {attempt}"
            result.evidence_errors.append(detail)
    if overheads:
        result.avg_overhead_pct = math.fsum(overheads) / len(overheads)
    else:
        result.evidence_errors.append("no paired durations")
    return result


def generate_dry_run_results(level: str) -> ValidationResults:
    """Generate synthetic results for dry-run testing."""
    import random
    random.seed(17)

    configs = {
        "tier1": (20, 100.0, 97.0, 0, 4.2),
        "top20": (20, 95.0, 92.0, 1, 5.1),
        "top100": (100, 92.0, 88.0, 3, 6.8),
    }
    pkg_count, build_rate, test_rate, regressions, overhead = configs.get(
        level, (20, 100.0, 97.0, 0, 4.2)
    )

    build_success = int(pkg_count * build_rate / 100)
    test_pass = int(pkg_count * test_rate / 100)

    packages = []
    for i in range(pkg_count):
        status = "success" if i < build_success else "failed"
        packages.append({
            "name": f"category-{i // 20}/pkg-{i}",
            "build_status": status,
            "test_status": "pass" if i < test_pass else "fail",
            "overhead_pct": round(random.uniform(1, 12), 1),
        })

    return ValidationResults(
        build_total=pkg_count,
        build_success=build_success,
        test_total=pkg_count,
        test_pass=test_pass,
        new_regressions=regressions,
        avg_overhead_pct=overhead,
        packages=packages,
    )


@dataclass
class ReleaseReport:
    """Complete release qualification report."""
    gates: List[GateResult] = field(default_factory=list)
    timestamp: str = ""
    dry_run: bool = False
    release_blocked: bool = False
    blocking_gates: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        blocked = self.release_blocked or not self.gates or any(not gate.passed for gate in self.gates)
        return {
            "schema_version": "v1",
            "bead": "bd-2icq.17",
            "timestamp": self.timestamp or utc_now(),
            "dry_run": self.dry_run,
            "release_blocked": self.dry_run or blocked,
            "qualification": "BLOCKED" if blocked else "SIMULATED" if self.dry_run else "PASS",
            "blocking_gates": self.blocking_gates,
            "gate_count": len(self.gates),
            "gates_passed": sum(1 for g in self.gates if g.passed),
            "gates_failed": sum(1 for g in self.gates if not g.passed),
            "gates": [g.to_dict() for g in self.gates],
        }

    def to_markdown(self) -> str:
        status = self.to_dict()["qualification"]
        lines = [
            "# FrankenLibC Release Qualification Report",
            "",
            f"**Status:** {status}",
            f"**Updated:** {self.timestamp or utc_now()}",
            f"**Dry run:** {self.dry_run}",
            "",
        ]

        if self.release_blocked:
            lines.append("## Blocking Gates")
            lines.append("")
            for gate_name in self.blocking_gates:
                lines.append(f"- {gate_name}")
            lines.append("")

        for gate in self.gates:
            icon = "SIMULATED" if self.dry_run else "PASS" if gate.passed else "FAIL"
            lines.append(f"## {icon} {gate.gate_name} ({gate.gate_level})")
            lines.append("")
            if gate.results:
                r = gate.results
                lines.extend([
                    f"- Build: {r.build_success}/{r.build_total} ({r.build_success_rate:.1f}%)",
                    f"- Tests: {r.test_pass}/{r.test_total} ({r.test_pass_rate:.1f}%)",
                    f"- Regressions: {r.new_regressions}",
                    f"- Overhead: {r.avg_overhead_pct:.1f}%",
                    "",
                ])
            if gate.issues:
                lines.append("### Issues")
                for issue in gate.issues:
                    lines.append(f"- {issue.message}")
                lines.append("")

        return "\n".join(lines)


def run_gate_check(
    levels: List[str],
    data_dir: Path,
    dry_run: bool = False,
    config_path: Optional[Path] = None,
    library: Path = REPO_ROOT / "target/release/libfrankenlibc_abi.so",
) -> ReleaseReport:
    """Run release gate checks for specified levels."""
    report = ReleaseReport(timestamp=utc_now(), dry_run=dry_run)
    if not levels or len(set(levels)) != len(levels):
        raise ValueError("expected distinct release levels")
    invalid = (OSError, KeyError, ValueError, TypeError, OverflowError, subprocess.SubprocessError)
    try:
        gate_configs = load_gate_configs(config_path)
        selection = set().union(*(cohort(level)[0] for level in levels))
    except invalid as exc:
        report.release_blocked = True
        for level in levels:
            report.gates.append(GateResult(level, level, False, [GateIssue("config", 0, 1, str(exc))]))
            report.blocking_gates.append(level)
        return report

    candidate_error = None
    if not dry_run:
        try:
            check_candidate(library)
        except invalid as exc:
            candidate_error = str(exc)
    for level in levels:
        config = gate_configs[level]
        try:
            results = (generate_dry_run_results(level) if dry_run
                       else load_validation_results(data_dir, level, library, selection))
            gate_result = check_release_gate(results, config)
        except invalid as exc:
            gate_result = GateResult(config.name, level, False, [GateIssue("evidence", 0, 1, f"{data_dir}: {exc}")])
        if candidate_error:
            gate_result.issues.append(GateIssue("candidate", 0, 1, candidate_error))
            gate_result.passed = False
        report.gates.append(gate_result)

        if not gate_result.passed:
            report.release_blocked = True
            report.blocking_gates.append(f"{gate_result.gate_name} ({level})")

    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Release qualification gate")
    parser.add_argument("--level", default="all",
                        choices=["tier1", "top20", "top100", "all"])
    parser.add_argument("--data-dir", type=Path, default=DATA_DIR)
    parser.add_argument("--library", type=Path, default=REPO_ROOT / "target/release/libfrankenlibc_abi.so")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=None)
    parser.add_argument("--format", choices=["json", "markdown", "both", "terminal"],
                        default="terminal")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    if args.level == "all":
        levels = ["tier1", "top20", "top100"]
    else:
        levels = [args.level]

    report = run_gate_check(levels, args.data_dir, dry_run=args.dry_run,
                            config_path=args.config, library=args.library)

    # Terminal output
    if args.format in ("terminal", "markdown", "both"):
        print(report.to_markdown())

    # JSON output
    if args.format in ("json", "both") or args.output:
        json_path = args.output or (args.data_dir / "release_gate_report.v1.json")
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(json.dumps(report.to_dict(), indent=2, allow_nan=False) + "\n")
        print(f"\nJSON report written to {json_path}")

    # Markdown output
    if args.format == "both" and args.output:
        md_path = args.output.with_suffix(".md")
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(report.to_markdown())

    # Summary
    print(f"\n=== Release Gate Summary ===")
    status = report.to_dict()["qualification"]
    print(f"Overall: {status}")
    for g in report.gates:
        outcome = "SIMULATED" if args.dry_run and g.passed else "PASS" if g.passed else "FAIL"
        print(f"  {g.gate_name}: {outcome}")
        for issue in g.issues:
            print(f"      - {issue.message}")

    return 1 if report.release_blocked else 0


if __name__ == "__main__":
    sys.exit(main())
