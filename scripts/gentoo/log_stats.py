#!/usr/bin/env python3
"""Statistics aggregation for FrankenLibC log entries."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Dict, Iterable, Set

try:
    from log_parser import ACTION_COUNTERS, COUNTER_FIELDS, LogEntry, local_counters
except ImportError:  # pragma: no cover
    from .log_parser import ACTION_COUNTERS, COUNTER_FIELDS, LogEntry, local_counters  # type: ignore


DIAGNOSTICS = ("runtime_math_upgrade_to_safe_variant", "quarantine_depth_transition")
DISPOSITIONS = {"heal": "repair", "escalate": "repair", "deny": "deny", "log_only": "observe"}


@dataclass
class _Process:
    summary: dict | None = None
    seen: set[int] = field(default_factory=set)
    observed: Counter = field(default_factory=Counter)
    issues: set[str] = field(default_factory=set)

    def record(self, entry: LogEntry) -> None:
        row = entry.raw
        seq = row["seq"]
        if seq in self.seen:
            self.issues.add("duplicate_sequence")
        self.seen.add(seq)
        if entry.event == "exit_summary":
            if self.summary is not None:
                self.issues.add("duplicate_summary")
            self.summary = row
        elif entry.event == "repair":
            policy = row.get("action_policy")
            outcome = row.get("outcome")
            if (entry.action not in ACTION_COUNTERS or not isinstance(policy, str)
                    or policy not in DISPOSITIONS or DISPOSITIONS[policy] != outcome):
                self.issues.add("unknown_repair_disposition")
                return
            self.observed[ACTION_COUNTERS[entry.action]] += 1
            self.observed["total_heals"] += 1
            self.observed[outcome] += 1
        elif entry.event == "deny":
            if row.get("outcome") != "deny":
                self.issues.add("unknown_denial_disposition")
            self.observed["denials"] += 1

    def report(self) -> dict:
        issues = self.issues.copy()
        row = self.summary
        local = None
        if row is None:
            issues.add("missing_summary")
        elif "duplicate_summary" not in issues:
            local = local_counters(row)
            if local is None:
                issues.add("unattributed" if "counter_scope" in row else "legacy_summary")
            else:
                for loss in ("runtime_log_dropped_records", "runtime_log_open_failures",
                             "healing_log_reentry_drops"):
                    if local[loss]:
                        issues.add(loss)
                if (len(self.seen) != local["seq"] or max(self.seen) != row["seq"]
                        or min(self.seen) <= row["counter_baseline"]["seq"]):
                    issues.add("sequence_gap")
                if len(self.seen) - 1 != local["runtime_log_written_records"]:
                    issues.add("written_count_mismatch")
                for name in ("total_heals", "denials", *ACTION_COUNTERS.values()):
                    if local[name] != self.observed[name]:
                        issues.add(f"{name}_mismatch")
        return {
            "scope": row.get("counter_scope") if row else None,
            "parent_pid": row.get("counter_parent_pid") if row else None,
            "local": local,
            "observed": dict(self.observed),
            "issues": sorted(issues),
        }


@dataclass
class RuntimeAccounting:
    """Reconcile a single private fork tree against an independent PID inventory."""

    processes: dict[int, _Process] = field(default_factory=lambda: defaultdict(_Process))
    modes: set[str] = field(default_factory=set)
    issues: set[str] = field(default_factory=set)

    def record(self, entry: LogEntry) -> None:
        if entry.event in DIAGNOSTICS:
            seq = entry.raw.get("seq")
            if (type(entry.raw.get("pid")) is not int or not 0 < entry.pid < 2**31
                    or type(seq) is not int or not 0 < seq < 2**64 or entry.schema_version != "1.0"
                    or entry.runtime_mode not in ("strict", "hardened", "off")):
                self.issues.add("unattributed_diagnostic")
                return
        elif entry.event not in ("repair", "deny", "exit_summary"):
            self.issues.add("unexpected_record")
            return
        self.modes.add(entry.runtime_mode)
        self.processes[entry.pid].record(entry)

    def report(self, expected_pids: list[int] | None = None) -> dict:
        issues = self.issues.copy()
        expected = set(expected_pids or [])
        if not expected:
            issues.add("expected_pids_required")
        elif (len(expected) != len(expected_pids)
              or any(type(pid) is not int or not 0 < pid < 2**31 for pid in expected)):
            issues.add("invalid_pid_inventory")
        if self.processes.keys() - expected:
            issues.add("unexpected_pid")
        if len(self.modes) > 1:
            issues.add("mixed_runtime_modes")
        reports = {pid: self.processes.get(pid, _Process()).report()
                   for pid in sorted(expected | self.processes.keys())}
        roots = []
        children = {}
        for pid, report in reports.items():
            if report["issues"]:
                issues.add("incomplete_process")
            if report["local"] is None:
                continue
            parent = report["parent_pid"]
            if parent == 0:
                roots.append(pid)
                continue
            if parent not in reports or reports[parent]["local"] is None:
                issues.add("missing_parent")
                continue
            children.setdefault(parent, []).append(pid)
            start = self.processes[pid].summary["counter_baseline"]
            source = self.processes[parent].summary
            if any(not source["counter_baseline"][key] <= start[key] <= source[key]
                   for key in COUNTER_FIELDS) or start["seq"] >= source["seq"]:
                issues.add("impossible_parent_prefix")
        # A second image root (including exec), cycle or disconnected subtree
        # cannot establish one continuous lifetime for every requested PID.
        reached = set()
        pending = roots.copy()
        while pending:
            pid = pending.pop()
            reached.add(pid)
            pending.extend(children.get(pid, ()))
        if len(roots) != 1 or reached != reports.keys():
            issues.add("incomplete_tree")
        exact = None
        if not issues:
            totals = Counter()
            for process in self.processes.values():
                totals.update(process.observed)
            exact = {
                "healing_attempts": totals["total_heals"],
                "repair_decisions": totals["repair"],
                "policy_denials": totals["deny"],
                "observations": totals["observe"],
                "abi_denials": totals["denials"],
            }
        return {"complete": not issues, "issues": sorted(issues),
                "processes": reports, "exact": exact}


@dataclass
class LogStats:
    total_entries: int = 0
    by_call: Dict[str, int] = field(default_factory=dict)
    by_action: Dict[str, int] = field(default_factory=dict)
    by_event: Dict[str, int] = field(default_factory=dict)
    by_mode: Dict[str, int] = field(default_factory=dict)
    latency_sum_ns: int = 0
    latency_max_ns: int = 0
    unique_pids: Set[int] = field(default_factory=set)

    def record(self, entry: LogEntry) -> None:
        self.total_entries += 1
        self.by_call[entry.call] = self.by_call.get(entry.call, 0) + 1
        if entry.action:
            self.by_action[entry.action] = self.by_action.get(entry.action, 0) + 1
        if entry.event:
            self.by_event[entry.event] = self.by_event.get(entry.event, 0) + 1
        if entry.runtime_mode:
            self.by_mode[entry.runtime_mode] = self.by_mode.get(entry.runtime_mode, 0) + 1
        self.latency_sum_ns += entry.latency_ns
        self.latency_max_ns = max(self.latency_max_ns, entry.latency_ns)
        if entry.pid is not None:
            self.unique_pids.add(entry.pid)

    def extend(self, entries: Iterable[LogEntry]) -> None:
        for entry in entries:
            self.record(entry)

    @property
    def latency_avg_ns(self) -> float:
        if self.total_entries == 0:
            return 0.0
        return self.latency_sum_ns / self.total_entries

    def to_dict(self) -> Dict[str, object]:
        return {
            "total_entries": self.total_entries,
            "by_call": dict(self.by_call),
            "by_action": dict(self.by_action),
            "by_event": dict(self.by_event),
            "by_mode": dict(self.by_mode),
            "latency_avg_ns": round(self.latency_avg_ns, 2),
            "latency_max_ns": self.latency_max_ns,
            "unique_pids": sorted(self.unique_pids),
            "unique_pid_count": len(self.unique_pids),
        }
