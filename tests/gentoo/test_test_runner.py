#!/usr/bin/env python3
"""Tests for Gentoo test runner (baseline vs instrumented comparison)."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from dataclasses import asdict


def load_test_runner_module(repo_root: Path):
    """Load test-runner.py as a module."""
    script_path = repo_root / "scripts/gentoo/test-runner.py"
    spec = importlib.util.spec_from_file_location("test_runner_module", script_path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def cli_result(proc: subprocess.CompletedProcess) -> dict:
    """Keep the CLI status and diagnostics visible when a child emits malformed output."""
    try:
        return json.loads(proc.stdout)
    except ValueError as exc:
        raise AssertionError(f"invalid JSON at exit {proc.returncode}: {proc.stderr[-300:]}") from exc


class TestModeResultComparison(unittest.TestCase):
    """Tests for baseline vs instrumented comparison."""

    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parents[2]
        self.module = load_test_runner_module(self.repo_root)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def lane(self, name, text, duration=60, exit_code=0, **changes):
        active = name == "instrumented"
        phase = {
            "package": "sys-apps/coreutils", "version": "9.9", "use": ["test"],
            "build_sha256": "a" * 64, "ebuild_sha256": "b" * 64, "image": "sha256:" + "c" * 64,
            "provider": "/opt/frankenlibc/lib/libfrankenlibc_abi.so" if active else "/lib/libc.so.6",
            "provider_sha256": ("a" if active else "d") * 64,
            "run_id": "trial", "mode": "hardened", "enabled": str(int(active)), "mapped": active,
        }
        phase.update(changes)
        path = self.root / f"{name}.log"
        path.write_text("PASS: unrelated\nFLC_TEST_BEGIN " + json.dumps(phase) + "\n" +
                        text + f"FLC_TEST_END {phase['run_id']}\n", encoding="utf-8")
        lane = self.module.parse_test_log(path, exit_code, duration)
        lane.command = ["emerge", phase["package"]]
        self.assertNotIn("unrelated", [r["name"] for r in lane.observations])
        return lane

    def compare(self, baseline, instrumented, expected_exit):
        result = self.module.compare_mode_results(baseline, instrumented)
        files = []
        for label, lane in (("baseline", baseline), ("instrumented", instrumented)):
            path = self.root / f"{label}.json"
            path.write_text(json.dumps(asdict(lane)))
            files.append(path)
        proc = subprocess.run([sys.executable, self.repo_root / "scripts/gentoo/compare-results.py", *files],
                              text=True, capture_output=True, timeout=10, check=False)
        self.assertEqual(proc.returncode, expected_exit, proc.stdout + proc.stderr)
        self.assertEqual(cli_result(proc), result)
        return result

    def test_regression_detection(self) -> None:
        """New failures should be marked as regression."""
        baseline = self.lane("baseline", "FAIL: test_old\nPASS: test_new\n")
        instrumented = self.lane("instrumented", "FAIL: test_old\nFAIL: test_new\n")
        result = self.compare(baseline, instrumented, 1)

        self.assertEqual(result["verdict"], "REGRESSION")
        self.assertEqual(result["new_failures"], ["FAIL: test_new"])
        self.assertEqual(result["new_passes"], [])

    def test_improvement_detection(self) -> None:
        """Fewer failures should be marked as improvement."""
        baseline = self.lane("baseline", "FAIL: test_a\nFAIL: test_b\n")
        instrumented = self.lane("instrumented", "FAIL: test_a\nPASS: test_b\n")
        result = self.compare(baseline, instrumented, 0)

        self.assertEqual(result["verdict"], "IMPROVEMENT")
        self.assertEqual(result["new_failures"], [])
        self.assertEqual(result["new_passes"], ["FAIL: test_b"])

    def test_neutral_verdict(self) -> None:
        """Same failures should be marked as neutral."""
        baseline = self.lane("baseline", "FAIL: test_a\nFAIL: test_b\n")
        instrumented = self.lane("instrumented", "FAIL: test_b\nFAIL: test_a\n")
        result = self.compare(baseline, instrumented, 0)

        self.assertEqual(result["verdict"], "NEUTRAL")
        self.assertEqual(result["new_failures"], [])
        self.assertEqual(result["new_passes"], [])

    def test_pass_verdict(self) -> None:
        """Both with no failures should be NEUTRAL (same results)."""
        baseline = self.lane("baseline", "PASS: test\n")
        instrumented = self.lane("instrumented", "PASS: test\n")
        result = self.compare(baseline, instrumented, 0)

        # When both have no failures and same results, it's NEUTRAL
        self.assertEqual(result["verdict"], "NEUTRAL")

    def test_performance_overhead_calculation(self) -> None:
        """Overhead should be calculated correctly."""
        baseline = self.lane("baseline", "PASS: test\n", duration=100)
        instrumented = self.lane("instrumented", "PASS: test\n", duration=110)
        result = self.compare(baseline, instrumented, 0)

        self.assertEqual(result["overhead_percent"], 10.0)

    def test_zero_baseline_duration(self) -> None:
        """Zero baseline duration should not cause division error."""
        baseline = self.lane("baseline", "PASS: test\n", duration=0)
        instrumented = self.lane("instrumented", "PASS: test\n")
        result = self.compare(baseline, instrumented, 2)
        self.assertIsNone(result["overhead_percent"])
        self.assertIn("baseline:invalid_duration", result["reasons"])

    def test_exact_missing_occurrence(self):
        base = self.lane("baseline", "PASS: one\nFAIL: one\nPASS: two\n")
        for text in ("PASS: one\nPASS: two\n", "PASS: one\nSKIP: one\nPASS: two\n"):
            result = self.compare(base, self.lane("instrumented", text), 2)
            self.assertEqual(result["verdict"], "INCOMPLETE")
            self.assertEqual(result["new_passes"], [])
            self.assertEqual(len(result["unresolved"]), 1)
            self.assertEqual(result["unresolved"][0]["occurrence"], 2)
            self.assertEqual(result["unresolved"][0]["name"], "one")

    def test_reject_unequal_work(self):
        base = self.lane("baseline", "FAIL: one\n")
        for key, value in (("package", "other/atom"), ("version", "1.1"), ("use", []),
                           ("image", "sha256:" + "f"*64), ("mode", "strict"), ("run_id", "other"),
                           ("build_sha256", "d"*64), ("ebuild_sha256", ""), ("mapped", False),
                           ("provider_sha256", "d"*64), ("enabled", "0")):
            with self.subTest(key=key):
                inst = self.lane("instrumented", "PASS: one\n", **{key: value})
                result = self.compare(base, inst, 2)
                self.assertEqual(result["new_passes"], [])
                self.assertIsNone(result["overhead_percent"])

    def test_exit_and_skip_prevent_comparison(self):
        base = self.lane("baseline", "PASS: one\n")
        for status, code in (("SKIP", 0), ("PASS", 124), ("PASS", 1), ("PASS", -9), ("PASS", 137)):
            inst = self.lane("instrumented", f"{status}: one\n", exit_code=code)
            self.assertEqual(self.compare(base, inst, 2)["verdict"], "INCOMPLETE")

    def test_replay_checks_bytes_and_observations(self):
        inst = self.lane("instrumented", "PASS: test\n")
        saved = asdict(inst)
        saved["observations"] = []
        self.assertIn("inconsistent:observations", self.module.read_lane(saved).reasons)
        with Path(inst.log_file).open("a") as stream:
            stream.write("changed\n")
        self.assertIn("inconsistent:log_sha256", self.module.read_lane(asdict(inst)).reasons)

    def test_conflicting_controls_do_not_use_the_last_value(self):
        baseline = self.lane("baseline", "PASS: one\n")
        instrumented = self.lane("instrumented", "PASS: one\n")
        self.assertEqual(self.compare(baseline, instrumented, 0)["verdict"], "NEUTRAL")
        path = self.root / "baseline.json"
        path.write_text('{"exit_code":124,' + path.read_text()[1:])
        proc = subprocess.run([sys.executable, self.repo_root / "scripts/gentoo/compare-results.py",
                               path, self.root / "instrumented.json"], text=True, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(cli_result(proc), {"verdict": "INVALID", "reasons": ["duplicate JSON key exit_code"]})

        log = Path(instrumented.log_file)
        log.write_text(log.read_text().replace("FLC_TEST_BEGIN {", 'FLC_TEST_BEGIN {"enabled":"0",', 1))
        observed = self.module.parse_test_log(log, 0, 60)
        observed.command = instrumented.command
        result = self.compare(baseline, observed, 2)
        self.assertIn("instrumented:duplicate JSON key enabled", result["reasons"])
        self.assertEqual(result["verdict"], "INCOMPLETE")


class TestLogParsing(unittest.TestCase):
    """Tests for test log parsing."""

    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parents[2]
        self.module = load_test_runner_module(self.repo_root)
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_parse_standard_log(self) -> None:
        """Standard PASS/FAIL/SKIP format should be parsed."""
        log_file = self.tmp_path / "test.log"
        log_file.write_text(
            "PASS: test_one\nPASS: test_two\nFAIL: test_three\nSKIP: test_four\n",
            encoding="utf-8",
        )

        result = self.module.parse_test_log(log_file, 0, 30.0)

        self.assertEqual(result.total_tests, 4)
        self.assertEqual(result.passed, 2)
        self.assertEqual(result.failed, 1)
        self.assertEqual(result.skipped, 1)
        self.assertEqual(result.failed_tests, ["FAIL: test_three"])

    def test_parse_empty_log_success(self) -> None:
        """A successful process can have zero observations."""
        log_file = self.tmp_path / "test.log"
        log_file.write_text("", encoding="utf-8")

        result = self.module.parse_test_log(log_file, 0, 30.0)

        self.assertEqual(result.total_tests, 0)
        self.assertEqual(result.passed, 0)
        self.assertEqual(result.exit_code, 0)
        self.assertIn("empty", result.reasons)
        self.assertEqual(result.failed_tests, [])

    def test_parse_empty_log_failure(self) -> None:
        """A failed process need not have failed an assertion."""
        log_file = self.tmp_path / "test.log"
        log_file.write_text("", encoding="utf-8")

        result = self.module.parse_test_log(log_file, 1, 30.0)

        self.assertEqual(result.total_tests, 0)
        self.assertEqual(result.failed, 0)
        self.assertEqual(result.exit_code, 1)
        self.assertEqual(result.failed_tests, [])

    def test_parse_missing_log(self) -> None:
        """Neither command status creates observations for a missing log."""
        log_file = self.tmp_path / "nonexistent.log"

        for code in (0, 1):
            result = self.module.parse_test_log(log_file, code, 30.0)
            self.assertEqual(result.total_tests, 0)
            self.assertEqual(result.exit_code, code)
            self.assertTrue(any(reason.startswith("unreadable:") for reason in result.reasons))

    def test_partial_and_unknown_output(self):
        log_file = self.tmp_path / "test.log"
        for content, reason in (("completed\n", "unrecognized"), ("SKIP: one\n", "all_skipped"),
                                ("FLC_TEST_BEGIN {}\nPASS: test\n", "incomplete_phase"),
                                ("PASS: one", "truncated"), ("PASS: a\nERROR: b\n", "unparsed:ERROR: b")):
            log_file.write_text(content)
            result = self.module.parse_test_log(log_file, 0, 30.0)
            self.assertIn(reason, result.reasons)

    def test_preview_isolated_and_ineligible(self):
        cmd = [sys.executable, self.repo_root / "scripts/gentoo/test-runner.py",
               "--package", "sys-apps/coreutils", "--output", self.tmp_path]
        preview = subprocess.run([*cmd, "--dry-run"], capture_output=True, text=True, timeout=10, check=True)
        summary = cli_result(preview)
        self.assertTrue(summary["dry_run"])
        self.assertEqual(summary["neutral_or_pass"], 0)
        row = summary["telemetry"]["packages"][0]
        self.assertEqual(row["verdict"], "SIMULATED")
        self.assertEqual(row["baseline_total_tests"], 0)
        self.assertEqual(row["instrumented_total_tests"], 0)
        directory = self.tmp_path / "sys-apps__coreutils" / row["run_id"]
        replay = subprocess.run([sys.executable, self.repo_root / "scripts/gentoo/compare-results.py",
                                 directory / "baseline.json", directory / "instrumented.json"],
                                capture_output=True, text=True, timeout=10, check=False)
        self.assertEqual(replay.returncode, 2)
        self.assertEqual(cli_result(replay)["verdict"], "SIMULATED")
        for extra in ([], ["--dry-run", "--write-baseline"]):
            rejected = subprocess.run([*cmd, *extra], capture_output=True, timeout=10, check=False)
            self.assertEqual(rejected.returncode, 2)


class TestHealingActionParsing(unittest.TestCase):
    """Tests for healing action extraction from logs."""

    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parents[2]
        self.module = load_test_runner_module(self.repo_root)
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_healing_action_parsing(self) -> None:
        """Healing actions should be extracted from JSONL log."""
        log_file = self.tmp_path / "frankenlibc.jsonl"
        log_file.write_text(
            '{"action": "ClampSize", "call": "memcpy"}\n'
            '{"action": "ClampSize", "call": "memmove"}\n'
            '{"action": "IgnoreDoubleFree", "call": "free"}\n',
            encoding="utf-8",
        )

        result = self.module.ModeResult(0, 0, 0, 0, 0, [], "")
        self.module.collect_healing(result, [log_file])
        actions = result.healing_breakdown

        self.assertEqual(actions["ClampSize"], 2)
        self.assertEqual(actions["IgnoreDoubleFree"], 1)
        self.assertEqual(sum(actions.values()), 3)

    def test_invalid_json_handling(self) -> None:
        """Invalid JSON lines should not crash parsing."""
        log_file = self.tmp_path / "frankenlibc.jsonl"
        log_file.write_text(
            '{"action": "ClampSize"}\n' "not valid json\n" '{"action": "Free"}\n',
            encoding="utf-8",
        )

        result = self.module.ModeResult(0, 0, 0, 0, 0, [], "")
        self.module.collect_healing(result, [log_file])
        self.assertEqual(result.healing_parse_errors, 1)
        self.assertEqual(result.healing_actions, 2)
        self.assertEqual(len(result.healing_breakdown), 2)


class TestCrashHandling(unittest.TestCase):
    """Tests for crash and error handling."""

    def setUp(self) -> None:
        self.repo_root = Path(__file__).resolve().parents[2]
        self.module = load_test_runner_module(self.repo_root)

    def test_timeout_exit_code(self) -> None:
        """Exit code 124 should indicate timeout."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "partial.log"
            path.write_text("PASS: before_timeout\n")
            result = self.module.parse_test_log(path, 124, 600)
        self.assertTrue(result.timed_out)
        self.assertEqual(result.passed, 1)
        self.assertEqual(result.failed, 0)
        self.assertIn("timeout", result.reasons)

    def test_oom_detection(self) -> None:
        """SIGKILL is evidence of interruption, its cause remains unknown."""
        for code in (137, -9):
            result = self.module.parse_test_log(Path(__file__), code, 300.0)
            self.assertEqual(result.signal, 9)
            self.assertEqual(result.failed, 0)
            self.assertIn("signal:9", result.reasons)


if __name__ == "__main__":
    unittest.main()
