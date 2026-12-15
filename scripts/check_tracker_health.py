#!/usr/bin/env python3
"""Audit the live Beads JSONL without changing issue state (bd-reality-202609-lx578q.98)."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LEASE = timedelta(days=14)
EXEMPT = {"standing_warning", "external_blocker"}
# Report a claim for review even if a later comment disputes it. Never treat
# prose as a result or a reason to change a bead's status.
CLAIM = re.compile(
    r"^(?:verified|closed|completed(?!/)|ready (?:for closure|to close))\b"
    r"|\b(?:implementation verified|(?<!not )verified at (?:head|commit)|pending close"
    r"|qualified [^\n]{1,200} at (?:fresh )?head"
    r"|all checks passed|test result: ok\. [1-9]\d* passed)\b",
    re.IGNORECASE,
)


def br(root, *args):
    env = os.environ.copy()
    for key in ("BEADS_DB", "BEADS_DIR", "BR_DB", "BR_WORKSPACE"):
        env.pop(key, None)
    result = subprocess.run(
        ["br", "--no-db", "--no-auto-flush", *args, "--json"],
        cwd=root, env=env, text=True, capture_output=True, timeout=120, check=False,
    )
    # br returns the full cycle list with exit 5 when it finds a cycle.
    # A missing or empty result on that exit code remains a tool failure.
    if result.returncode == 5 and args == ("dep", "cycles"):
        data = json.loads(result.stdout)
        if data.get("cycles"):
            return data
    if result.returncode:
        raise ValueError(f"br {' '.join(args)} exited {result.returncode} {result.stderr[:500]}")
    return json.loads(result.stdout)


def audit(rows, ready, cycles, now):
    issues = {}
    stale = []
    claims = []
    for row in rows:
        bid = row["id"]
        if not isinstance(bid, str) or not bid or bid in issues:
            raise ValueError(f"missing or duplicate issue ID {bid!r}")
        issues[bid] = row["status"]
        if row["status"] == "in_progress" and EXEMPT.isdisjoint(row.get("labels") or []):
            updated = datetime.fromisoformat(row["updated_at"].replace("Z", "+00:00"))
            if now - updated > LEASE:
                stale.append({"id": bid, "assignee": row.get("assignee"),
                              "updated_at": row["updated_at"], "age_days": (now - updated).days})
        if row["status"] == "open":
            for comment in row.get("comments") or []:
                text = comment["text"].strip()
                if CLAIM.search(text):
                    claims.append({"id": bid, "comment_id": comment.get("id"), "excerpt": text[:180]})

    if not issues or not isinstance(ready, list):
        raise ValueError("empty tracker or malformed br ready output")
    ready_ids = [r["id"] for r in ready]
    if len(set(ready_ids)) != len(ready_ids) or any(issues.get(i) != "open" for i in ready_ids):
        raise ValueError("br ready disagrees with the open JSONL issues")
    if not isinstance(cycles["cycles"], list) or cycles["count"] != len(cycles["cycles"]):
        raise ValueError("inconsistent br dep cycles output")
    open_count = sum(status == "open" for status in issues.values())
    errors = []
    if open_count and not ready_ids:
        errors.append("queue_starvation_deadlock")
    if cycles["count"]:
        errors.append("dependency_cycle")
    if stale:
        errors.append("stale_in_progress")
    if claims:
        errors.append("open_with_verification_comment")
    return {
        "status": "fail" if errors else "pass",
        "errors": errors,
        "open_count": open_count,
        "ready_count": len(ready_ids),
        "ready_ids": sorted(ready_ids),
        "cycle_count": cycles["count"],
        "cycles": cycles["cycles"],
        "stale_in_progress": stale,
        "open_with_verification_comment": claims,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="checkout containing .beads/issues.jsonl")
    args = parser.parse_args()
    root = args.root.resolve()
    source = root / ".beads/issues.jsonl"
    report = root / "target/conformance/tracker_health.report.json"
    now = datetime.now(timezone.utc)
    result = {"checked_at": now.isoformat(), "source": str(source)}
    try:
        raw = source.read_bytes()
        result["source_sha256"] = hashlib.sha256(raw).hexdigest()
        rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
        ready = br(root, "ready", "--limit", "0", "--brief")
        cycles = br(root, "dep", "cycles")
        if source.read_bytes() != raw:
            raise ValueError("issues.jsonl changed during the audit")
        result.update(audit(rows, ready, cycles, now))
    except (OSError, KeyError, TypeError, ValueError, AttributeError, subprocess.SubprocessError) as exc:
        result.update(status="error", errors=["tracker_read_failed"], diagnostic=str(exc))
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(result, sort_keys=True))
    return {"pass": 0, "fail": 1, "error": 2}[result["status"]]


if __name__ == "__main__":
    sys.exit(main())
