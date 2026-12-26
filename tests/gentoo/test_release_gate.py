#!/usr/bin/env python3
"""Tests for release qualification gate (bd-2icq.17).

Validates:
- GateThresholds and GateConfig models
- ValidationResults rate calculations
- Gate check logic (pass/fail for each criterion)
- Dry-run report generation
- Release report schema
- CLI execution
"""
from __future__ import annotations

import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from dataclasses import asdict
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE_SCRIPT = REPO_ROOT / "scripts" / "gentoo" / "release_gate.py"

spec = importlib.util.spec_from_file_location("release_gate", str(GATE_SCRIPT))
rg_mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
sys.modules["release_gate"] = rg_mod
spec.loader.exec_module(rg_mod)  # type: ignore[union-attr]

GateThresholds = rg_mod.GateThresholds
GateConfig = rg_mod.GateConfig
ValidationResults = rg_mod.ValidationResults
GateIssue = rg_mod.GateIssue
GateResult = rg_mod.GateResult
ReleaseReport = rg_mod.ReleaseReport
check_release_gate = rg_mod.check_release_gate
load_gate_configs = rg_mod.load_gate_configs
generate_dry_run_results = rg_mod.generate_dry_run_results
run_gate_check = rg_mod.run_gate_check


class TestRepositoryRelease(unittest.TestCase):
    checks = [
        "check_closure_gate.sh",
        "check_evidence_ledger.sh",
        "check_provenance_dag.py",
        "check_claim_reconciliation.sh target/conformance/release_claims.json --advancement",
        "check_packaging.sh",
        "check_docs_semantic_claims.sh",
        "check_host_delegation_census.sh",
        "check_support_matrix_maintenance.sh --strict",
        "check_stub_todo_debt_census.sh",
        "check_runtime_env_inventory.sh",
        "check_semantic_contract_drift.sh",
        "check_replacement_levels.sh --release-library /candidate dir/lib.so",
        "check_replacement_guard.sh interpose",
        "check_replacement_guard.sh replacement",
    ]

    def run_checks(self, *failures):
        # Inject child exit codes without recursively running this test suite.
        return subprocess.run(
            ["bash", "-euc", r"""
                source scripts/check_release_gate.sh
                rejected=("$@")
                python3() {
                    [[ "$1" == scripts/check_provenance_dag.py ]] || return 2
                    bash "$@"
                }
                bash() {
                    local check="${1#scripts/}${2:+ $2}${3:+ $3}" failed
                    echo "called $check"
                    if [[ "$1" == scripts/check_replacement_guard.sh ]]; then
                        echo "report $FRANKENLIBC_REPLACEMENT_GUARD_REPORT"
                        echo "log $FRANKENLIBC_REPLACEMENT_GUARD_LOG"
                    fi
                    for failed in "${rejected[@]}"; do
                        if [[ "$check" == "$failed" ]]; then return 77; fi
                    done
                    return 0
                }
                check_repository_release "$PWD" "/candidate dir/lib.so"
            """, "release-test", *failures],
            cwd=REPO_ROOT, capture_output=True, text=True, check=False, timeout=15,
        )

    def test_requires_both_profiles_and_strict_maintenance(self):
        result = self.run_checks()
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = [s[7:] for s in result.stdout.splitlines() if s.startswith("called ")]
        self.assertCountEqual(calls, self.checks)
        for mode in ("interpose", "replacement"):
            self.assertIn(f"replacement_guard.{mode}.report.json", result.stdout)
            self.assertIn(f"replacement_guard.{mode}.log.jsonl", result.stdout)

    def test_each_nonzero_child_blocks_release_even_for_skip(self):
        for check in self.checks:
            with self.subTest(check=check):
                result = self.run_checks(check)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(f"{check} (exit 77)", result.stderr)

    def test_reports_all_failures_together(self):
        result = self.run_checks(self.checks[0], self.checks[-1])
        self.assertEqual(result.returncode, 1)
        self.assertIn(self.checks[0], result.stderr)
        self.assertIn(self.checks[-1], result.stderr)


class TestGateThresholds(unittest.TestCase):
    def test_defaults(self) -> None:
        t = GateThresholds()
        self.assertEqual(t.build_success_rate_pct, 100.0)
        self.assertEqual(t.test_pass_rate_pct, 95.0)
        self.assertEqual(t.max_new_regressions, 0)
        self.assertEqual(t.max_overhead_pct, 15.0)

    def test_from_dict(self) -> None:
        t = GateThresholds.from_dict({
            "build_success_rate_pct": 90,
            "test_pass_rate_pct": 85,
            "max_new_regressions": 5,
            "max_overhead_pct": 10,
        })
        self.assertEqual(t.build_success_rate_pct, 90)
        self.assertEqual(t.max_new_regressions, 5)

    def test_from_empty_dict(self) -> None:
        t = GateThresholds.from_dict({})
        self.assertEqual(t.build_success_rate_pct, 100.0)


class TestGateConfig(unittest.TestCase):
    def test_from_dict(self) -> None:
        cfg = GateConfig.from_dict("tier1", {
            "name": "Tier 1",
            "required_for": "all releases",
            "package_count": 20,
            "thresholds": {"build_success_rate_pct": 100},
        })
        self.assertEqual(cfg.level, "tier1")
        self.assertEqual(cfg.name, "Tier 1")
        self.assertEqual(cfg.package_count, 20)
        self.assertEqual(cfg.thresholds.build_success_rate_pct, 100)


class TestValidationResults(unittest.TestCase):
    def test_rates(self) -> None:
        r = ValidationResults(
            build_total=20, build_success=18,
            test_total=20, test_pass=17,
        )
        self.assertAlmostEqual(r.build_success_rate, 90.0)
        self.assertAlmostEqual(r.test_pass_rate, 85.0)

    def test_zero_total(self) -> None:
        r = ValidationResults()
        self.assertEqual(r.build_success_rate, 0.0)
        self.assertEqual(r.test_pass_rate, 0.0)

    def test_perfect_rates(self) -> None:
        r = ValidationResults(
            build_total=10, build_success=10,
            test_total=10, test_pass=10,
        )
        self.assertAlmostEqual(r.build_success_rate, 100.0)
        self.assertAlmostEqual(r.test_pass_rate, 100.0)

    def test_to_dict(self) -> None:
        r = ValidationResults(
            build_total=20, build_success=18,
            test_total=20, test_pass=17,
            new_regressions=2, avg_overhead_pct=5.5,
        )
        d = r.to_dict()
        self.assertEqual(d["build_total"], 20)
        self.assertIn("build_success_rate_pct", d)
        self.assertIn("test_pass_rate_pct", d)


class TestCheckReleaseGate(unittest.TestCase):
    def _make_config(self, **kwargs: Any) -> GateConfig:
        thresholds = GateThresholds(
            build_success_rate_pct=kwargs.get("build_rate", 100),
            test_pass_rate_pct=kwargs.get("test_rate", 95),
            max_new_regressions=kwargs.get("max_reg", 0),
            max_overhead_pct=kwargs.get("max_overhead", 15),
        )
        return GateConfig(
            name="Test Gate", level="tier1",
            required_for="all", package_count=20,
            thresholds=thresholds,
        )

    def test_all_pass(self) -> None:
        results = ValidationResults(
            build_total=20, build_success=20,
            test_total=20, test_pass=20,
            new_regressions=0, avg_overhead_pct=5.0,
        )
        gate = check_release_gate(results, self._make_config())
        self.assertTrue(gate.passed)
        self.assertEqual(len(gate.issues), 0)

    def test_build_failure(self) -> None:
        results = ValidationResults(
            build_total=20, build_success=18,
            test_total=20, test_pass=20,
        )
        gate = check_release_gate(results, self._make_config(build_rate=100))
        self.assertFalse(gate.passed)
        self.assertEqual(len(gate.issues), 1)
        self.assertEqual(gate.issues[0].check, "build_success_rate")

    def test_test_failure(self) -> None:
        results = ValidationResults(
            build_total=20, build_success=20,
            test_total=20, test_pass=18,
        )
        gate = check_release_gate(results, self._make_config(test_rate=95))
        self.assertFalse(gate.passed)
        self.assertEqual(gate.issues[0].check, "test_pass_rate")

    def test_regression_failure(self) -> None:
        results = ValidationResults(
            build_total=20, build_success=20,
            test_total=20, test_pass=20,
            new_regressions=3,
        )
        gate = check_release_gate(results, self._make_config(max_reg=0))
        self.assertFalse(gate.passed)
        self.assertEqual(gate.issues[0].check, "new_regressions")

    def test_overhead_failure(self) -> None:
        results = ValidationResults(
            build_total=20, build_success=20,
            test_total=20, test_pass=20,
            avg_overhead_pct=20.0,
        )
        gate = check_release_gate(results, self._make_config(max_overhead=15))
        self.assertFalse(gate.passed)
        self.assertEqual(gate.issues[0].check, "overhead")

    def test_multiple_failures(self) -> None:
        results = ValidationResults(
            build_total=20, build_success=15,
            test_total=20, test_pass=15,
            new_regressions=5, avg_overhead_pct=25.0,
        )
        gate = check_release_gate(results, self._make_config())
        self.assertFalse(gate.passed)
        self.assertEqual(len(gate.issues), 4)

    def test_exactly_at_threshold(self) -> None:
        results = ValidationResults(
            build_total=20, build_success=20,
            test_total=20, test_pass=19,
            new_regressions=0, avg_overhead_pct=15.0,
        )
        gate = check_release_gate(results, self._make_config())
        self.assertTrue(gate.passed)

    def test_rounding_cannot_cross_threshold(self):
        for level, config in load_gate_configs().items():
            thresholds = config.thresholds
            with self.subTest(level=level):
                counts = ValidationResults(10000, 100 * thresholds.build_success_rate_pct,
                                           10000, 100 * thresholds.test_pass_rate_pct,
                                           thresholds.max_new_regressions, thresholds.max_overhead_pct)
                self.assertTrue(check_release_gate(counts, config).passed)
                counts.test_pass -= 1
                counts.build_success -= 1
                counts.new_regressions += 1
                counts.avg_overhead_pct += 0.001
                self.assertEqual(len(check_release_gate(counts, config).issues), 4)

    def test_unknowns_and_invalid_counts(self):
        for overhead in (float("inf"), float("nan"), -101):
            self.assertFalse(check_release_gate(
                ValidationResults(20, 20, 20, 20, 0, overhead), self._make_config()).passed)
        for result in (ValidationResults(), ValidationResults(20, 21, 20, 20),
                       ValidationResults(20, 20, 20, 21), ValidationResults(20, 20, 20, 20, -1),
                       ValidationResults(20, 20, 100, 99, unresolved=1)):
            self.assertFalse(check_release_gate(result, self._make_config()).passed)

    def test_gate_result_to_dict(self) -> None:
        results = ValidationResults(build_total=10, build_success=10,
                                    test_total=10, test_pass=10)
        gate = check_release_gate(results, self._make_config())
        d = gate.to_dict()
        self.assertIn("gate_name", d)
        self.assertIn("passed", d)
        self.assertIn("issues", d)
        self.assertIn("results", d)


class TestDryRunResults(unittest.TestCase):
    def test_tier1(self) -> None:
        r = generate_dry_run_results("tier1")
        self.assertEqual(r.build_total, 20)
        self.assertGreater(r.build_success, 0)

    def test_top20(self) -> None:
        r = generate_dry_run_results("top20")
        self.assertEqual(r.build_total, 20)

    def test_top100(self) -> None:
        r = generate_dry_run_results("top100")
        self.assertEqual(r.build_total, 100)

    def test_deterministic(self) -> None:
        r1 = generate_dry_run_results("tier1")
        r2 = generate_dry_run_results("tier1")
        self.assertEqual(r1.build_success, r2.build_success)
        self.assertEqual(r1.test_pass, r2.test_pass)

    def test_has_packages(self) -> None:
        r = generate_dry_run_results("tier1")
        self.assertEqual(len(r.packages), 20)


class TestLoadGateConfigs(unittest.TestCase):
    def test_from_repo(self) -> None:
        configs = load_gate_configs()
        self.assertIn("tier1", configs)
        self.assertIn("top20", configs)
        self.assertIn("top100", configs)

    def test_tier1_thresholds(self) -> None:
        configs = load_gate_configs()
        t1 = configs["tier1"]
        self.assertEqual(t1.thresholds.build_success_rate_pct, 100)
        self.assertEqual(t1.thresholds.max_new_regressions, 0)

    def test_missing_file(self) -> None:
        with self.assertRaises(FileNotFoundError):
            load_gate_configs(Path("/nonexistent/config.json"))

    def test_weak_or_incomplete_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "gates.json"
            for key, value in (("test_pass_rate_pct", 94), ("max_new_regressions", 1),
                               ("max_overhead_pct", float("nan")), ("build_success_rate_pct", True)):
                data = rg_mod.read_object(rg_mod.CONFIGS_DIR / "release-gates.json")
                data["gates"]["tier1"]["thresholds"][key] = value
                path.write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError, key):
                    load_gate_configs(path)
            path.write_text('{"gates": {}, "gates": {}}')
            with self.assertRaisesRegex(ValueError, "duplicate"):
                load_gate_configs(path)


class TestReleaseReport(unittest.TestCase):
    def test_schema(self) -> None:
        report = ReleaseReport(timestamp="2025-01-01T00:00:00Z")
        d = report.to_dict()
        self.assertEqual(d["schema_version"], "v1")
        self.assertEqual(d["bead"], "bd-2icq.17")
        self.assertIn("release_blocked", d)
        self.assertIn("gates", d)

    def test_blocked_report(self) -> None:
        report = ReleaseReport(
            release_blocked=True,
            blocking_gates=["Tier 1 (tier1)"],
        )
        d = report.to_dict()
        self.assertTrue(d["release_blocked"])
        self.assertEqual(len(d["blocking_gates"]), 1)

    def test_markdown(self) -> None:
        report = ReleaseReport(timestamp="2025-01-01T00:00:00Z")
        report.gates.append(GateResult(
            gate_name="Tier 1", gate_level="tier1", passed=True,
            results=ValidationResults(
                build_total=20, build_success=20,
                test_total=20, test_pass=20,
            ),
        ))
        md = report.to_markdown()
        self.assertIn("Release Qualification Report", md)
        self.assertIn("PASS", md)
        self.assertIn("Tier 1", md)

    def test_markdown_blocked(self) -> None:
        report = ReleaseReport(
            timestamp="2025-01-01T00:00:00Z",
            release_blocked=True,
            blocking_gates=["Tier 1 (tier1)"],
        )
        md = report.to_markdown()
        self.assertIn("BLOCKED", md)
        self.assertIn("Blocking Gates", md)


class TestRunGateCheck(unittest.TestCase):
    def test_dry_run_all(self) -> None:
        report = run_gate_check(["tier1", "top20", "top100"], DATA_DIR, dry_run=True)
        self.assertTrue(report.dry_run)
        self.assertEqual(len(report.gates), 3)

    def test_dry_run_single(self) -> None:
        report = run_gate_check(["tier1"], DATA_DIR, dry_run=True)
        self.assertEqual(len(report.gates), 1)
        self.assertEqual(report.gates[0].gate_level, "tier1")


class TestCampaignReplay(unittest.TestCase):
    """Synthetic parser controls only. Never publish these as a live campaign."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.library = self.root / "control-input"
        self.library.write_bytes(b"synthetic release control")
        self.campaign = {"id": "1"*32, "image": "sha256:" + "2"*64, "mode": "hardened",
                         "runner_sha256": rg_mod.RUNNER["digest"](GATE_SCRIPT.with_name("test-runner.py")),
                         "timeout_seconds": 1800,
                         "source": rg_mod.source_commit(), "build_sha256": rg_mod.RUNNER["digest"](self.library)}

    def prepare(self, level="tier1"):
        expected, _ = rg_mod.cohort(level)
        rows, results = [], []
        for i, atom in enumerate(sorted(expected)):
            run_id = f"{i:032x}"
            directory = self.root / rg_mod.RUNNER["sanitize"](atom)
            attempt = directory / run_id
            attempt.mkdir(parents=True)
            trial = {"campaign": self.campaign, "package": atom, "version": "unit-1",
                     "run_id": run_id, "dry_run": False}
            lanes = []
            for label in ("baseline", "instrumented"):
                active = label == "instrumented"
                phase = {"run_id": run_id, "package": atom, "version": "unit-1", "use": ["test"],
                         "enabled": str(int(active)), "mode": "hardened", "image": self.campaign["image"],
                         "mapped": active, "provider": "candidate.so" if active else "libc.so.6",
                         "provider_sha256": self.campaign["build_sha256"] if active else "3"*64,
                         "build_sha256": self.campaign["build_sha256"], "ebuild_sha256": "4"*64}
                path = attempt / f"{label}.log"
                path.write_text("FLC_TEST_BEGIN " + json.dumps(phase) +
                                "\nPASS: first\nPASS: second\nSKIP: optional\nFLC_TEST_END " + run_id + "\n")
                lane = rg_mod.RUNNER["parse_test_log"](path, 0, 115 if active else 100)
                # Construct argv independently. Reusing the production command builder
                # here would hide a missing mount or a swapped enable switch.
                runner = GATE_SCRIPT.with_name("test-runner.py")
                image = self.campaign["image"]
                lane.command = [
                    "docker", "run", "--pull=never", "--rm",
                    "--mount", f"type=bind,src={attempt / label},dst=/var/log/frankenlibc",
                    "--mount", f"type=bind,src={self.library},dst=/opt/frankenlibc/lib/libfrankenlibc_abi.so,readonly",
                    "--mount", f"type=bind,src={runner},dst=/opt/frankenlibc/test-runner.py,readonly",
                    "-e", f"FRANKENLIBC_PORTAGE_ENABLE={int(active)}", "-e", "FRANKENLIBC_MODE=hardened",
                    "-e", f"FRANKENLIBC_TEST_RUN={run_id}", "-e", f"FRANKENLIBC_TEST_IMAGE={image}",
                    "-e", "FEATURES=test", "-e", "NOCOLOR=true",
                    image, "timeout", "--signal=TERM", "--kill-after=30", "1800",
                    "emerge", "--oneshot", "--nodeps", "--usepkg=n", "--quiet-build=n", atom,
                ]
                trial[label] = asdict(lane)
                (attempt / f"{label}.json").write_text(json.dumps(trial[label]))
                lanes.append(lane)
            trial["comparison"] = rg_mod.RUNNER["compare_mode_results"](*lanes)
            (directory / "result.json").write_text(json.dumps(trial))
            results.append(trial)
            rows.append({"package": atom, "run_id": run_id, "verdict": "NEUTRAL", "unresolved": [],
                         "frankenlibc_mode": "hardened", "baseline_observations": trial["baseline"]["observations"],
                         "baseline_total_tests": 3, "instrumented_total_tests": 3,
                         "new_failures": [], "new_passes": [], "reasons": []})
        self.summary = {"campaign": self.campaign, "dry_run": False, "package_count": len(expected),
                        "telemetry": {"packages": rows}}
        (self.root / "summary.json").write_text(json.dumps(self.summary))
        rg_mod.RUNNER["write_campaign_reports"](self.root, self.campaign, results)
        return results

    def check_cli(self, level, code, *extra):
        output = self.root / "report.json"
        proc = subprocess.run([sys.executable, GATE_SCRIPT, "--level", level, "--data-dir", self.root,
                               "--library", self.library, "--output", output, *extra],
                              text=True, capture_output=True, timeout=30, check=False)
        self.assertEqual(proc.returncode, code, proc.stdout + proc.stderr)
        report = rg_mod.read_object(output)
        self.assertEqual(report["release_blocked"], code != 0)
        self.assertIn(f"Overall: {report['qualification']}", proc.stdout)
        return report["gates"]

    def test_empty_and_zero_config(self):
        config = self.root / "empty.json"
        config.write_text('{"schema_version":"v1","gates":{}}')
        for args in ([], ["--config", config]):
            gates = self.check_cli("all", 1, *args)
            self.assertEqual([g["gate_level"] for g in gates], ["tier1", "top20", "top100"])
            self.assertTrue(all(g["issues"] and not g["passed"] for g in gates))

    def test_all_levels_distinct_and_thresholds(self):
        self.prepare("top100")
        gates = self.check_cli("all", 1)
        self.assertTrue(all(any(i["check"] == "candidate" for i in g["issues"]) for g in gates))
        # 15% overhead meets only tier1. Reject the two tighter budgets independently.
        self.assertEqual([i["check"] for i in gates[0]["issues"]], ["candidate"])
        self.assertEqual([g["results"]["build_total"] for g in gates], [19, 18, 94])
        self.assertEqual([len(g["results"]["packages"]) for g in gates], [20, 20, 100])
        self.assertEqual([g["results"]["test_total"] for g in gates], [38, 36, 188])
        self.assertEqual([g["issues"][0]["check"] for g in gates[1:]], ["overhead", "overhead"])

    def test_omitted_observation_retains_denominator(self):
        results = self.prepare()
        self.assertEqual([i["check"] for i in self.check_cli("tier1", 1)[0]["issues"]], ["candidate"])
        lane = results[0]["instrumented"]
        log = Path(lane["log_file"])
        log.write_text(log.read_text().replace("PASS: second\n", ""))
        gate = self.check_cli("tier1", 1)[0]
        self.assertEqual(gate["results"]["test_total"], 38)
        self.assertEqual(gate["results"]["test_pass"], 37)
        self.assertEqual(gate["results"]["unresolved"], 1)
        self.assertEqual(gate["results"]["test_pass_range_pct"], [3700/38, 100])
        missing = [row for row in gate["results"]["packages"] if row["status"] == "incomplete"]
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0]["unresolved"][0]["name"], "second")

    def test_command_changes_in_both_records_are_rejected(self):
        trial = self.prepare()[0]
        control = self.check_cli("tier1", 1)[0]
        self.assertEqual([issue["check"] for issue in control["issues"]], ["candidate"])
        observed = {p["package"]: p for p in control["results"]["packages"]}
        for label in ("baseline", "instrumented"):
            attempt = Path(trial[label]["log_file"]).parent
            capture = attempt / f"{label}.json"
            saved = attempt.parent / "result.json"
            command = trial[label]["command"]
            original = saved.read_bytes()
            other = "instrumented" if label == "baseline" else "baseline"
            mutations = [
                ["true", trial["package"]], trial[other]["command"], command[:-2] + command[-1:],
                command[:-1] + ["--pretend", trial["package"]],
            ]
            # Keep the trailing package unchanged. In particular test both image references,
            # both mounts of executable inputs, and the switch independently of the witness.
            for index in (5, 7, 9, 11, 13, 15, 17, 19, 22, 26, 27):
                mutations.append([*command[:index], "changed", *command[index+1:]])
            for changed in mutations:
                with self.subTest(lane=label, args=changed):
                    broken = copy.deepcopy(trial)
                    broken[label]["command"] = changed
                    saved.write_text(json.dumps(broken))
                    capture.write_text(json.dumps(broken[label]))
                    gate = self.check_cli("tier1", 1)[0]
                    self.assertEqual(gate["results"]["test_total"], 38)
                    self.assertEqual(gate["results"]["test_pass"], 36)
                    self.assertEqual(gate["results"]["unresolved"], 2)
                    affected = [row for row in gate["results"]["packages"] if observed[row["package"]] != row]
                    self.assertEqual([r["package"] for r in affected], [trial["package"]])
                    self.assertEqual(affected[0]["status"], "incomplete")
                    self.assertIn(f"{label}:wrong_command at argv[", affected[0]["error"])
                    self.assertIn(str(capture), affected[0]["error"])
            saved.write_bytes(original)
            capture.write_text(json.dumps(trial[label]))
        self.assertEqual(self.check_cli("tier1", 1)[0], control)

    def test_lost_trial_or_paired_observations_cannot_reduce_the_baseline(self):
        trial = self.prepare()[0]
        directory = Path(trial["baseline"]["log_file"]).parents[1]
        saved = directory / "result.json"
        for label in ("baseline", "instrumented"):
            broken = copy.deepcopy(trial)
            broken.pop(label)
            saved.write_text(json.dumps(broken))
            result = self.check_cli("tier1", 1)[0]["results"]
            self.assertEqual((result["test_total"], result["test_pass"], result["unresolved"]), (38, 36, 2))
            lost, = [r for r in result["packages"] if r["status"] == "incomplete"]
            self.assertEqual(lost["error"], f"missing {label} trial")
            self.assertEqual([r["name"] for r in lost["unresolved"]], ["first", "second"])
        # Even two agreeing, rehashed logs with matching sidecars must be compared
        # against the eligible test identities collected with the campaign.
        shortened = copy.deepcopy(trial)
        for label in ("baseline", "instrumented"):
            path = Path(trial[label]["log_file"])
            path.write_text(path.read_text().replace("PASS: second\n", ""))
            lane = rg_mod.RUNNER["parse_test_log"](path, 0, trial[label]["duration_seconds"])
            lane.command = trial[label]["command"]
            shortened[label] = asdict(lane)
            path.with_suffix(".json").write_text(json.dumps(shortened[label]))
        saved.write_text(json.dumps(shortened))
        gate = self.check_cli("tier1", 1)[0]
        result = gate["results"]
        self.assertEqual((result["test_total"], result["test_pass"], result["unresolved"]), (38, 37, 1))
        lost, = [r for r in result["packages"] if r["status"] == "incomplete"]
        self.assertIn("baseline_observations", lost["error"])
        self.assertEqual(lost["unresolved"], [
            {"name": "second", "occurrence": 1, "baseline": None, "instrumented": None},
        ])
        self.assertIn("unresolved 'second' occurrence 1", gate["issues"][0]["message"])

    def test_summary_cannot_discard_observed_baseline_tests(self):
        trial = self.prepare()[0]
        for records in (None, [], trial["baseline"]["observations"][:1],
                        [dict(name="first", occurrence=True, status="PASS")]):
            with self.subTest(records=records):
                summary = copy.deepcopy(self.summary)
                summary["telemetry"]["packages"][0]["baseline_observations"] = records
                (self.root / "summary.json").write_text(json.dumps(summary))
                gate = self.check_cli("tier1", 1)[0]
                self.assertIn("baseline_observations", gate["issues"][0]["message"])
                self.assertEqual(gate["results"]["test_total"], 38)
                self.assertEqual(gate["results"]["build_success"], 18)

    def test_capture_is_required_and_package_summary_is_checked(self):
        trial = self.prepare()[0]
        capture = Path(trial["instrumented"]["log_file"]).with_suffix(".json")
        original = capture.read_bytes()
        capture.write_text(json.dumps(dict(trial["instrumented"], exit_code=124)))
        failed = self.check_cli("tier1", 1)[0]
        self.assertIn("instrumented:inconsistent:exit_code", failed["issues"][0]["message"])
        capture.write_bytes(original)
        summary = self.root / "summary.json"
        for key, bad in (("frankenlibc_mode", "strict"), ("baseline_total_tests", 3.0),
                         ("instrumented_total_tests", 2), ("reasons", ["timeout"]),
                         ("new_failures", ["FAIL: second"]), ("new_passes", ["FAIL: first"])):
            with self.subTest(field=key):
                changed = copy.deepcopy(self.summary)
                changed["telemetry"]["packages"][0][key] = bad
                summary.write_text(json.dumps(changed))
                failed = self.check_cli("tier1", 1)[0]
                self.assertIn(f"package summary {key}", failed["issues"][0]["message"])
        for key, value, reason in (("timeout_seconds", True, "timeout"), ("timeout_seconds", 0, "timeout"),
                                   ("runner_sha256", "0" * 64, "test runner")):
            with self.subTest(field=key):
                changed = copy.deepcopy(self.summary)
                changed["campaign"][key] = value
                summary.write_text(json.dumps(changed))
                self.assertIn(reason, self.check_cli("tier1", 1)[0]["issues"][0]["message"])

    def test_one_field_package_identity_challenges_keep_counts(self):
        trial = self.prepare()[0]
        lane = trial["instrumented"]
        log = Path(lane["log_file"])
        saved = log.parents[1] / "result.json"
        original = saved.read_bytes()
        control = self.check_cli("tier1", 1)[0]
        # This synthetic parser control must always fail candidate qualification.
        # Only the evidence decision for the selected package should change.
        self.assertEqual([i["check"] for i in control["issues"]], ["candidate"])
        packages = {p["package"]: p for p in control["results"]["packages"]}
        self.assertEqual(packages[trial["package"]]["status"], "NEUTRAL")
        for field, value in (("name", "renamed"), ("occurrence", 2),
                             ("occurrence", True), ("occurrence", 1.0)):
            with self.subTest(field=field, value=value):
                changed = copy.deepcopy(trial)
                changed["instrumented"]["observations"][0][field] = value
                saved.write_text(json.dumps(changed))
                gate = self.check_cli("tier1", 1)[0]
                self.assertEqual(rg_mod.RUNNER["digest"](log), lane["log_sha256"])
                for count in ("test_total", "test_pass", "unresolved"):
                    self.assertEqual(gate["results"][count], control["results"][count])
                affected = [row for row in gate["results"]["packages"]
                            if row != packages[row["package"]]]
                self.assertEqual([row["package"] for row in affected], [trial["package"]])
                self.assertEqual(affected[0]["reasons"], ["instrumented:inconsistent:observations"])
                self.assertEqual(affected[0]["status"], "incomplete")
                self.assertTrue(any(i["check"] == "evidence" and "inconsistent:observations" in i["message"]
                                    for i in gate["issues"]))
        saved.write_bytes(original)
        self.assertEqual(self.check_cli("tier1", 1)[0], control)

    def test_no_swapped_or_stale_inputs(self):
        self.prepare()
        for key, value in (("dry_run", True), ("package_count", 5),
                           ("package_count", float(self.summary["package_count"]))):
            (self.root / "summary.json").write_text(json.dumps({**self.summary, key: value}))
            gate = self.check_cli("tier1", 1)[0]
            reason = "simulated summary" if key == "dry_run" else "wrong campaign size"
            self.assertIn(reason, gate["issues"][0]["message"])
        rows = self.summary["telemetry"]["packages"]
        saved = rows[0]["package"]
        for wrong in ("sys-libs/glibc", "net-misc/curl", rows[1]["package"]):
            rows[0]["package"] = wrong
            (self.root / "summary.json").write_text(json.dumps(self.summary))
            self.check_cli("tier1", 1)
        rows[0]["package"] = saved
        (self.root / "summary.json").write_text(json.dumps(self.summary))
        self.library.write_bytes(b"changed")
        self.assertIn("library changed", self.check_cli("tier1", 1)[0]["issues"][0]["message"])

    def test_inconsistent_regression_or_perf_input(self):
        self.prepare()
        reg = self.root / "regression_report.v1.json"
        report = rg_mod.read_object(reg)
        for count in (99, False, 0.0):
            reg.write_text(json.dumps({**report, "total_regressions": count}))
            self.assertIn("regression count", self.check_cli("tier1", 1)[0]["issues"][0]["message"])
        first = self.summary["telemetry"]["packages"][0]
        regression = dict(package=first["package"], run_id=first["run_id"], test="second", occurrence=True)
        reg.write_text(json.dumps({**report, "total_regressions": 1, "regressions": [regression]}))
        self.assertIn("regression count", self.check_cli("tier1", 1)[0]["issues"][0]["message"])
        reg.write_text(json.dumps(report))
        perf = self.root / "perf-results/perf_benchmark_results.v1.json"
        data = rg_mod.read_object(perf)
        data["packages"][0]["dry_run"] = True
        perf.write_text(json.dumps(data))
        self.assertIn("performance pair", self.check_cli("tier1", 1)[0]["issues"][0]["message"])


class TestCLI(unittest.TestCase):
    def test_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "report.json"
            result = subprocess.run(
                [sys.executable, str(GATE_SCRIPT),
                 "--dry-run", "--format", "json", "--output", str(output)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0, f"stderr: {result.stderr[-300:]}")
            self.assertTrue(output.exists())
            data = rg_mod.read_object(output)
            self.assertEqual(data["schema_version"], "v1")
            self.assertEqual(data["bead"], "bd-2icq.17")
            self.assertTrue(data["dry_run"])
            self.assertTrue(data["release_blocked"])
            self.assertEqual(data["qualification"], "SIMULATED")
            self.assertIn("gates", data)
            self.assertEqual(len(data["gates"]), 3)

    def test_single_level(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "report.json"
            result = subprocess.run(
                [sys.executable, str(GATE_SCRIPT),
                 "--dry-run", "--level", "tier1",
                 "--format", "json", "--output", str(output)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(result.returncode, 0)
            data = rg_mod.read_object(output)
            self.assertEqual(len(data["gates"]), 1)

    def test_terminal_mode(self) -> None:
        result = subprocess.run(
            [sys.executable, str(GATE_SCRIPT),
             "--dry-run", "--format", "terminal"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("Release Qualification", result.stdout)
        self.assertIn("Release Gate Summary", result.stdout)


DATA_DIR = REPO_ROOT / "data" / "gentoo"


if __name__ == "__main__":
    unittest.main()
