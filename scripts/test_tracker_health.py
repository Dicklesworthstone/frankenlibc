"""Live JSONL and boundary tests for check_tracker_health.py."""

import json
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from check_tracker_health import ROOT, audit


NOW = datetime(2026, 12, 14, tzinfo=timezone.utc)


def issue(bid, status="open", age=0, **extra):
    return {
        "id": bid, "status": status, "title": bid, "issue_type": "task", "priority": 1,
        "created_at": (NOW - timedelta(days=40)).isoformat(),
        "updated_at": (NOW - timedelta(days=age)).isoformat(), **extra,
    }


def check(rows, ready=(), cycles=()):
    return audit(rows, [{"id": name} for name in ready],
                 {"count": len(cycles), "cycles": list(cycles)}, NOW)


class TrackerHealth(unittest.TestCase):
    def test_ready_queue_and_no_remaining_work(self):
        self.assertEqual(check([issue("bd-aaa")], ["bd-aaa"])["status"], "pass")
        self.assertEqual(check([issue("bd-aaa", "closed")])["status"], "pass")

    def test_lease_boundary_and_explicit_exemptions(self):
        rows = [issue("bd-aaa", "in_progress", 14), issue("bd-bbb", "in_progress", 30),
                issue("bd-ccc", "in_progress", 30, labels=["standing_warning"]),
                issue("bd-ddd", "in_progress", 30, labels=["external_blocker"])]
        result = check(rows)
        self.assertEqual(result["errors"], ["stale_in_progress"])
        self.assertEqual([row["id"] for row in result["stale_in_progress"]], ["bd-bbb"])

    def test_dependency_cycle_even_with_unrelated_ready_work(self):
        result = check([issue("bd-aaa"), issue("bd-bbb"), issue("bd-ccc")],
                       ["bd-ccc"], [["bd-aaa", "bd-bbb", "bd-aaa"]])
        self.assertEqual(result["errors"], ["dependency_cycle"])
        self.assertEqual(result["cycle_count"], 1)

    def test_review_historical_claims_without_closing_any_issue(self):
        comments = [{"id": 8, "text": "Verified at HEAD abcdef"},
                    {"id": 9, "text": "Do not close until the next test."},
                    {"id": 11, "text": "Refreshed and qualified upstream v1.2.3 at fresh HEAD abcdef"}]
        rows = [issue("bd-aaa", comments=comments), issue("bd-bbb", "closed", comments=comments),
                issue("bd-ccc", comments=[{"id": 10, "text": "Not verified at HEAD."}])]
        result = check(rows, ["bd-aaa"])
        self.assertEqual(result["errors"], ["open_with_verification_comment"])
        self.assertEqual([item["comment_id"] for item in result["open_with_verification_comment"]], [8, 11])
        self.assertEqual(rows[0]["status"], "open")

    def test_rejects_empty_duplicate_and_mismatched_tracker_views(self):
        for rows, ready in [([], []), ([issue("bd-aaa")] * 2, []),
                            ([issue("bd-aaa", "closed")], ["bd-aaa"])]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                check(rows, ready)

    def run_tracker(self, rows):
        # Keep the tiny fixture and report available for inspection.
        out = ROOT / "target/conformance"
        out.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="tracker-test-", dir=out))
        source = root / ".beads/issues.jsonl"
        source.parent.mkdir()
        raw = "".join(json.dumps(row) + "\n" for row in rows)
        source.write_text(raw, encoding="utf-8")
        result = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check_tracker_health.py"), "--root", str(root)],
            text=True, capture_output=True, check=False, timeout=260,
        )
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        report = json.loads((root / "target/conformance/tracker_health.report.json").read_text())
        self.assertEqual(source.read_text(), raw)
        return report

    def test_starvation_in_real_br_jsonl_read(self):
        dependency = {"issue_id": "bd-aaa", "depends_on_id": "bd-bbb", "type": "blocks",
                      "created_by": "test", "created_at": NOW.isoformat()}
        report = self.run_tracker([issue("bd-aaa", dependencies=[dependency]), issue("bd-bbb", "in_progress")])
        self.assertIn("queue_starvation_deadlock", report["errors"])
        self.assertEqual(report["ready_count"], 0)

    def test_real_br_reports_cycle_with_nonzero_exit(self):
        rows = []
        for bid, dep in (("bd-aaa", "bd-bbb"), ("bd-bbb", "bd-aaa")):
            edge = {"issue_id": bid, "depends_on_id": dep, "type": "blocks",
                    "created_by": "test", "created_at": NOW.isoformat()}
            rows.append(issue(bid, dependencies=[edge]))
        report = self.run_tracker(rows)
        self.assertIn("dependency_cycle", report["errors"])
        self.assertEqual(report["cycle_count"], 1)
        self.assertEqual(set(report["cycles"][0]), {"bd-aaa", "bd-bbb"})


if __name__ == "__main__":
    unittest.main()
