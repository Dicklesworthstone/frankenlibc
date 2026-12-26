#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)  # type: ignore[attr-defined]
    return module


class LogParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        repo = Path(__file__).resolve().parents[2]
        scripts = repo / "scripts/gentoo"
        cls.log_parser = load_module("log_parser", scripts / "log_parser.py")
        cls.log_stats = load_module("log_stats", scripts / "log_stats.py")
        cls.log_validator = load_module("log_validator", scripts / "log_validator.py")
        cls.fixtures = repo / "tests/gentoo/fixtures/sample_logs"

    def test_parse_valid_runtime_log(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        entries = list(parser.parse_file(self.fixtures / "valid_runtime.jsonl"))
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].call, "malloc")
        self.assertEqual(entries[0].action, "ClampSize")
        self.assertEqual(entries[0].latency_ns, 185)

    def test_parse_valid_hook_log(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        entries = list(parser.parse_file(self.fixtures / "valid_hook.jsonl"))
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].call, "__hook_event__")
        self.assertEqual(entries[0].action, "hook_enable")

    def test_parse_deployed_runtime_sink_rows(self) -> None:
        rows = [
            {
                "schema_version": "1.0",
                "event": "repair",
                "seq": 1,
                "trace_id": "membrane::heal::0000000000000001",
                "decision_id": 1,
                "pid": 12345,
                "runtime_mode": "hardened",
                "api_family": "string_memory",
                "symbol": "memcpy",
                "action": "Repair",
                "outcome": "repair",
                "healing_action": "ClampSize",
                "errno": 0,
                "address": "0x1234",
                "signal_context": False,
                "signal_context_known": True,
                "details": {"requested": 32, "clamped": 8},
            },
            {
                "schema_version": "1.0",
                "event": "deny",
                "seq": 2,
                "pid": 12345,
                "runtime_mode": "hardened",
                "api_family": "Signal",
                "symbol": "kill",
                "action": "Deny",
                "outcome": "deny",
                "reason": "invalid_signal_number",
                "errno": 22,
                "policy_id": 0,
                "risk_upper_bound_ppm": 0,
                "evidence_seqno": 0,
                "addr_hint": "0xffffffffffffffff",
                "requested_bytes": 0,
                "is_write": False,
                "signal_context": False,
                "signal_context_known": True,
            },
            {
                "schema_version": "1.0",
                "event": "exit_summary",
                "seq": 3,
                "pid": 12345,
                "runtime_mode": "hardened",
                "symbol": "process",
                "denials": 1,
                "total_heals": 1,
                "runtime_log_written_records": 2,
                "runtime_log_dropped_records": 0,
                "runtime_log_rate_limited_records": 0,
                "runtime_log_admission_clock_failures": 0,
                "runtime_log_short_writes": 0,
                "runtime_log_open_failures": 0,
            },
        ]
        parser = self.log_parser.LogParser(strict=True)
        entries = [
            parser.parse_line(json.dumps(row), index)
            for index, row in enumerate(rows, 1)
        ]

        self.assertEqual(
            [entry.event for entry in entries], ["repair", "deny", "exit_summary"]
        )
        self.assertEqual(
            [entry.call for entry in entries],
            ["memcpy", "kill", "__exit_summary__"],
        )
        self.assertEqual([entry.action for entry in entries], ["ClampSize", "Deny", None])
        self.assertEqual(entries[0].raw["errno"], 0)
        self.assertEqual(entries[0].raw["address"], "0x1234")
        self.assertTrue(all(entry.timestamp is None for entry in entries))
        self.assertEqual(self.log_validator.LogValidator().validate(entries), [])
        validator = self.log_validator.LogValidator()
        self.assertEqual(validator.validate(entries, expected_mode="hardened"), [])
        mismatches = validator.validate(entries, expected_mode="strict")
        self.assertEqual([issue.line for issue in mismatches], [1, 2, 3])
        for issue in mismatches:
            self.assertEqual(issue.severity, "error")
            self.assertIn("expected strict, observed hardened", issue.message)

        # A matching repair and denial must not excuse a stale exit summary.
        for observed in ("strict", "off"):
            summary = parser.parse_line(json.dumps(dict(rows[-1], runtime_mode=observed)), 3)
            mixed = validator.validate([*entries[:2], summary], expected_mode="hardened")
            self.assertEqual([issue.line for issue in mixed], [3])
            self.assertIn(f"pid 12345: expected hardened, observed {observed}", mixed[0].message)

        stats = self.log_stats.LogStats()
        stats.extend(entries)
        snapshot = stats.to_dict()
        self.assertEqual(
            snapshot["by_event"], {"repair": 1, "deny": 1, "exit_summary": 1}
        )
        self.assertEqual(snapshot["by_mode"], {"hardened": 3})

    def summary(self, pid=10, parent=0, prefix=None, **increments):
        baseline = dict.fromkeys(self.log_parser.COUNTER_FIELDS, 0)
        baseline.update(prefix or {})
        increments.setdefault("seq", 1)
        return {
            "schema_version": "1.0", "runtime_mode": "hardened", "symbol": "process",
            "pid": pid, "event": "exit_summary", "counter_parent_pid": parent,
            "counter_scope": "fork" if parent else "image", "counter_baseline": baseline,
            **{name: start + increments.get(name, 0) for name, start in baseline.items()},
        }

    @staticmethod
    def repair(pid=10, seq=1, **overrides):
        return {
            "schema_version": "1.0", "runtime_mode": "hardened", "symbol": "memcpy",
            "pid": pid, "seq": seq, "event": "repair", "outcome": "repair",
            "api_family": "string_memory", "action_policy": "heal",
            "healing_action": "ClampSize", "errno": 0, "details": {},
            "signal_context": False, "signal_context_known": True, **overrides,
        }

    def account(self, rows, expected):
        parser = self.log_parser.LogParser()
        accounting = self.log_stats.RuntimeAccounting()
        for index, row in enumerate(rows, 1):
            accounting.record(parser.parse_line(json.dumps(row), index))
        return accounting.report(expected)

    def test_fork_tree_counts_each_decision_once_across_rotated_streams(self):
        prefix = dict(seq=1, total_heals=1, size_clamps=1, runtime_log_written_records=1)
        parent = self.summary(seq=2, total_heals=1, size_clamps=1, runtime_log_written_records=1)
        child = self.summary(11, 10, prefix, seq=4, total_heals=2, size_clamps=2,
                             denials=1, runtime_log_written_records=3)
        grandchild = self.summary(12, 11, prefix)
        denial = self.repair(11, 4, event="deny", outcome="deny", policy_id=0, reason="test")
        rows = [grandchild, denial, self.repair(11, 3, outcome="observe", action_policy="log_only"),
                self.repair(11, 2, outcome="deny", action_policy="deny"), child, self.repair(), parent]
        result = self.account(rows, [10, 11, 12])
        self.assertTrue(result["complete"], result)
        self.assertEqual(result["processes"][12]["local"]["total_heals"], 0)
        self.assertEqual(result["exact"], dict(healing_attempts=3, repair_decisions=1,
                                              observations=1, policy_denials=1, abi_denials=1))
        self.assertIsNone(self.account(rows, [10, 11])["exact"])
        self.assertIsNone(self.account(rows[1:], [10, 11, 12])["exact"])

    def test_fork_while_parent_is_recording_subtracts_partial_prefix(self):
        parent = self.summary(seq=2, total_heals=1, size_clamps=1, runtime_log_written_records=1)
        child = self.summary(11, 10, {"total_heals": 1})
        report = self.account([self.repair(), child, parent], [10, 11])
        self.assertTrue(report["complete"], report)
        self.assertEqual(report["exact"]["repair_decisions"], 1)
        child["counter_baseline"]["total_heals"] = child["total_heals"] = 2
        self.assertIn("impossible_parent_prefix",
                      self.account([self.repair(), child, parent], [10, 11])["issues"])

    def test_unknown_lifetime_cannot_look_clean(self):
        clean = self.summary()
        self.assertEqual(self.account([clean], [10])["exact"]["healing_attempts"], 0)
        legacy = {key: value for key, value in clean.items() if not key.startswith("counter_")}
        for rows, inventory in [
            ([clean], None), ([clean], [10, 10]), ([clean], [10, 11]), ([], [10]),
            ([legacy], [10]), ([dict(legacy, counter_scope="unattributed")], [10]),
            ([clean, clean], [10]), ([clean, self.summary(11)], [10, 11]),
            ([self.summary(10, 11), self.summary(11, 10)], [10, 11]),
            ([self.summary(10, 99)], [10]), ([self.summary(seq=2)], [10]),
            ([self.summary(runtime_log_written_records=1)], [10]),
            ([self.summary(denials=1)], [10]), ([self.summary(total_heals=1)], [10]),
        ]:
            with self.subTest(rows=rows, inventory=inventory):
                result = self.account(rows, inventory)
                self.assertFalse(result["complete"])
                self.assertIsNone(result["exact"])
        absent = self.account([clean], [10, 11])["processes"][11]
        self.assertIsNone(absent["local"])
        self.assertEqual(absent["issues"], ["missing_summary"])

    def test_duplicate_fields_cannot_mask_loss(self):
        parser = self.log_parser.LogParser()
        line = json.dumps(self.summary())
        for field in ('"denials": 0', '"runtime_log_dropped_records": 0'):
            # The first occurrence is in the inherited prefix, the last in the totals.
            for index in (line.index(field), line.rindex(field)):
                ambiguous = line[:index] + field[:-1] + "1, " + line[index:]
                with self.assertRaisesRegex(self.log_parser.ParseError, "duplicate JSON field"):
                    parser.parse_line(ambiguous)

    def test_loss_subsets_are_never_added_twice(self):
        losses = self.summary(runtime_log_dropped_records=4, runtime_log_rate_limited_records=1,
                              runtime_log_admission_clock_failures=1, runtime_log_write_failures=2,
                              runtime_log_short_writes=1)
        result = self.account([losses], [10])
        self.assertIsNone(result["exact"])
        self.assertEqual(result["processes"][10]["local"]["runtime_log_dropped_records"], 4)
        for key in ("runtime_log_open_failures", "healing_log_reentry_drops",
                    "runtime_log_dropped_records"):
            self.assertIsNone(self.account([self.summary(**{key: 1})], [10])["exact"])
        for change in (dict(runtime_log_short_writes=3), dict(runtime_log_dropped_records=3)):
            with self.assertRaises(self.log_parser.ParseError):
                self.account([dict(losses, **change)], [10])

    def test_rejects_invalid_origins_and_counter_types(self):
        row = self.summary(11, 10)
        for change in [
            dict(counter_scope="unknown"), dict(counter_parent_pid=11), dict(counter_parent_pid=False),
            dict(counter_baseline={}), dict(counter_baseline=dict(row["counter_baseline"], denials=1)),
            dict(total_heals=2**64), dict(size_clamps=True), dict(runtime_log_write_failures=-1),
            dict(pid="11"), dict(seq=2**64), dict(counter_scope="image"),
        ]:
            with self.subTest(change=change), self.assertRaises(self.log_parser.ParseError):
                self.account([dict(row, **change)], [11])
        with self.assertRaises(self.log_parser.ParseError):
            self.account([self.summary(prefix={"total_heals": 1})], [10])

    def test_runtime_evidence_must_match_local_counts_and_sequence(self):
        end = self.summary(seq=2, total_heals=1, size_clamps=1, runtime_log_written_records=1)
        row = self.repair()
        for rows in ([row, row, end], [dict(row, seq=3), end], [dict(row, action_policy="deny"), end],
                     [dict(row, runtime_mode="strict"), end], [dict(row, healing_action="unknown"), end],
                     [row, dict(end, size_clamps=0, double_frees=1)]):
            self.assertIsNone(self.account(rows, [10])["exact"])

    def test_diagnostics_need_the_same_mode_but_never_count_as_repairs(self):
        end = self.summary(seq=2, runtime_log_written_records=1)
        for event in ("quarantine_depth_transition", "runtime_math_upgrade_to_safe_variant"):
            diagnostic = dict(event=event, pid=10, seq=1, schema_version="1.0",
                              timestamp="1970-01-01T00:00:00Z")
            complete = dict(diagnostic, runtime_mode="hardened")
            result = self.account([complete, end], [10])
            self.assertTrue(result["complete"], result)
            self.assertEqual(result["exact"]["repair_decisions"], 0)
            for fields, reason in [
                ({}, "unattributed_diagnostic"),
                ({"runtime_mode": "unknown"}, "unattributed_diagnostic"),
                ({"runtime_mode": "strict"}, "mixed_runtime_modes"),
            ]:
                with self.subTest(event=event, fields=fields):
                    result = self.account([dict(diagnostic, **fields), end], [10])
                    self.assertIsNone(result["exact"])
                    self.assertIn(reason, result["issues"])

    def test_deployed_runtime_sink_rejects_missing_deny_symbol(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        row = {
            "schema_version": "1.0",
            "event": "deny",
            "seq": 1,
            "pid": 12345,
            "runtime_mode": "hardened",
            "api_family": "Signal",
            "reason": "invalid_signal_number",
            "errno": 22,
            "policy_id": 0,
            "signal_context": False,
            "signal_context_known": True,
        }
        with self.assertRaises(self.log_parser.ParseError) as error:
            parser.parse_line(json.dumps(row))
        self.assertIn("deny row missing required field(s): symbol", str(error.exception))

    def test_deployed_runtime_sink_rejects_missing_repair_symbol(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        row = {
            "schema_version": "1.0",
            "event": "repair",
            "seq": 1,
            "pid": 12345,
            "runtime_mode": "hardened",
            "api_family": "string_memory",
            "healing_action": "ClampSize",
            "errno": 0,
            "signal_context": False,
            "signal_context_known": True,
            "details": {"requested": 32, "clamped": 8},
        }
        with self.assertRaises(self.log_parser.ParseError) as error:
            parser.parse_line(json.dumps(row))
        self.assertIn("repair row missing required field(s): symbol", str(error.exception))

    def test_deployed_runtime_sink_rejects_blank_or_unknown_repair_symbol(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        row = {
            "schema_version": "1.0",
            "event": "repair",
            "seq": 1,
            "pid": 12345,
            "runtime_mode": "hardened",
            "api_family": "string_memory",
            "healing_action": "ClampSize",
            "errno": 0,
            "signal_context": False,
            "signal_context_known": True,
            "details": {"requested": 32, "clamped": 8},
        }
        for symbol in ("", "   ", "unknown", "UNKNOWN", "UnKnOwN"):
            with self.subTest(symbol=symbol):
                with self.assertRaises(self.log_parser.ParseError):
                    parser.parse_line(json.dumps({**row, "symbol": symbol}))

    def test_deployed_runtime_sink_rejects_missing_or_invalid_repair_errno(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        row = {
            "schema_version": "1.0",
            "event": "repair",
            "seq": 1,
            "pid": 12345,
            "runtime_mode": "hardened",
            "api_family": "string_memory",
            "symbol": "memcpy",
            "healing_action": "ClampSize",
            "signal_context": False,
            "signal_context_known": True,
            "details": {"requested": 32, "clamped": 8},
        }
        with self.assertRaises(self.log_parser.ParseError) as error:
            parser.parse_line(json.dumps(row))
        self.assertIn("repair row missing required field(s): errno", str(error.exception))
        for value in (False, True, 1.5, "0", -(2**31) - 1, 2**31, None):
            with self.subTest(value=value):
                with self.assertRaises(self.log_parser.ParseError):
                    parser.parse_line(json.dumps({**row, "errno": value}))
        entry = parser.parse_line(json.dumps({**row, "errno": 0}))
        self.assertEqual(entry.raw["errno"], 0)

    def test_deployed_runtime_sink_validates_signal_context_certainty(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        row = {
            "schema_version": "1.0",
            "event": "deny",
            "seq": 1,
            "pid": 12345,
            "runtime_mode": "hardened",
            "api_family": "Signal",
            "symbol": "kill",
            "reason": "invalid_signal_number",
            "errno": 22,
            "policy_id": 0,
        }
        with self.assertRaises(self.log_parser.ParseError):
            parser.parse_line(json.dumps(row))
        for field in ("signal_context", "signal_context_known"):
            for value in (0, 1, "false", None):
                with self.subTest(field=field, value=value):
                    with self.assertRaises(self.log_parser.ParseError):
                        parser.parse_line(
                            json.dumps(
                                {
                                    **row,
                                    "signal_context": False,
                                    "signal_context_known": True,
                                    field: value,
                                }
                            )
                        )
        for field in ("signal_context", "signal_context_known"):
            with self.subTest(missing=field):
                candidate = {
                    **row,
                    "signal_context": False,
                    "signal_context_known": True,
                }
                del candidate[field]
                with self.assertRaises(self.log_parser.ParseError):
                    parser.parse_line(json.dumps(candidate))
        with self.assertRaises(self.log_parser.ParseError) as error:
            parser.parse_line(
                json.dumps(
                    {
                        **row,
                        "signal_context": True,
                        "signal_context_known": False,
                    }
                )
            )
        self.assertIn(
            "signal_context=true requires signal_context_known=true",
            str(error.exception),
        )
        unknown = parser.parse_line(
            json.dumps(
                {
                    **row,
                    "signal_context": False,
                    "signal_context_known": False,
                }
            )
        )
        self.assertFalse(unknown.raw["signal_context_known"])

    def test_deployed_runtime_sink_rejects_missing_or_invalid_sequence(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        row = {
            "schema_version": "1.0",
            "event": "exit_summary",
            "pid": 12345,
            "runtime_mode": "hardened",
            "symbol": "process",
            "denials": 0,
            "runtime_log_written_records": 0,
            "runtime_log_dropped_records": 0,
            "runtime_log_rate_limited_records": 0,
            "runtime_log_admission_clock_failures": 0,
        }
        with self.assertRaises(self.log_parser.ParseError):
            parser.parse_line(json.dumps(row))
        for value in (0, -1, True, 1.5, "1", None):
            with self.subTest(value=value):
                with self.assertRaises(self.log_parser.ParseError):
                    parser.parse_line(json.dumps({**row, "seq": value}))

    def test_deployed_runtime_sink_accepts_out_of_append_order_sequences(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        row = {
            "schema_version": "1.0",
            "event": "exit_summary",
            "pid": 12345,
            "runtime_mode": "hardened",
            "symbol": "process",
            "denials": 0,
            "runtime_log_written_records": 0,
            "runtime_log_dropped_records": 0,
            "runtime_log_rate_limited_records": 0,
            "runtime_log_admission_clock_failures": 0,
        }
        entries = [
            parser.parse_line(json.dumps({**row, "seq": seq}), line)
            for line, seq in enumerate((2, 1), 1)
        ]
        self.assertEqual([entry.raw["seq"] for entry in entries], [2, 1])

    def test_deployed_runtime_sink_validates_rate_limit_summary_counters(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        row = {
            "schema_version": "1.0",
            "event": "exit_summary",
            "seq": 1,
            "pid": 12345,
            "runtime_mode": "hardened",
            "symbol": "process",
            "denials": 0,
            "runtime_log_written_records": 1024,
            "runtime_log_dropped_records": 3,
            "runtime_log_rate_limited_records": 3,
            "runtime_log_admission_clock_failures": 0,
        }
        entry = parser.parse_line(json.dumps(row))
        self.assertEqual(entry.raw["runtime_log_rate_limited_records"], 3)
        for field in (
            "runtime_log_dropped_records",
            "runtime_log_rate_limited_records",
            "runtime_log_admission_clock_failures",
        ):
            with self.subTest(field=field):
                with self.assertRaises(self.log_parser.ParseError):
                    parser.parse_line(json.dumps({**row, field: True}))
                with self.assertRaises(self.log_parser.ParseError):
                    parser.parse_line(json.dumps({**row, field: -1}))
        with self.assertRaises(self.log_parser.ParseError):
            parser.parse_line(
                json.dumps(
                    {
                        **row,
                        "runtime_log_dropped_records": 2,
                        "runtime_log_rate_limited_records": 3,
                    }
                )
            )
        with self.assertRaises(self.log_parser.ParseError):
            parser.parse_line(
                json.dumps(
                    {
                        **row,
                        "runtime_log_dropped_records": 3,
                        "runtime_log_rate_limited_records": 2,
                        "runtime_log_admission_clock_failures": 2,
                    }
                )
            )

    def test_deployed_runtime_sink_restricts_address_fields_to_hardened(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        row = {
            "schema_version": "1.0",
            "event": "deny",
            "seq": 1,
            "pid": 12345,
            "api_family": "Signal",
            "symbol": "kill",
            "reason": "invalid_signal_number",
            "errno": 22,
            "policy_id": 0,
            "signal_context": False,
            "signal_context_known": True,
        }
        for mode in ("strict", "off"):
            with self.subTest(mode=mode):
                with self.assertRaises(self.log_parser.ParseError):
                    parser.parse_line(
                        json.dumps({**row, "runtime_mode": mode, "addr_hint": "0x0"})
                    )
        for value in (0, "0", "0x", "0xgg", None):
            with self.subTest(value=value):
                with self.assertRaises(self.log_parser.ParseError):
                    parser.parse_line(
                        json.dumps(
                            {**row, "runtime_mode": "hardened", "addr_hint": value}
                        )
                    )
        entry = parser.parse_line(
            json.dumps({**row, "runtime_mode": "hardened", "addr_hint": "0xdeadBEEF"})
        )
        self.assertEqual(entry.raw["addr_hint"], "0xdeadBEEF")

    def test_invalid_json_raises_in_strict_mode(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        with self.assertRaises(self.log_parser.ParseError):
            list(parser.parse_file(self.fixtures / "invalid_json.jsonl"))

    def test_invalid_line_collected_in_non_strict_mode(self) -> None:
        parser = self.log_parser.LogParser(strict=False)
        entries = list(parser.parse_file(self.fixtures / "invalid_missing_field.jsonl"))
        self.assertEqual(entries, [])
        self.assertEqual(len(parser.errors), 1)
        self.assertIn("missing required field", str(parser.errors[0]))

    def test_stats_and_validator(self) -> None:
        parser = self.log_parser.LogParser(strict=True)
        entries = list(parser.parse_file(self.fixtures / "valid_runtime.jsonl"))

        stats = self.log_stats.LogStats()
        stats.extend(entries)
        snapshot = stats.to_dict()
        self.assertEqual(snapshot["total_entries"], 2)
        self.assertIn("malloc", snapshot["by_call"])

        validator = self.log_validator.LogValidator()
        issues = validator.validate(entries)
        self.assertEqual(issues, [])


if __name__ == "__main__":
    unittest.main()
