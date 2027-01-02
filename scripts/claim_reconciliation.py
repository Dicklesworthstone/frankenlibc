#!/usr/bin/env python3
"""Claim Reconciliation Engine for FrankenLibC (bd-w2c3.10.1).

Cross-checks count/status summaries and blocker statements across
canonical artifacts to detect contradictions.

Canonical sources:
  - support_matrix.json            (symbol-level ground truth)
  - tests/conformance/reality_report.v1.json  (aggregate counts)
  - tests/conformance/replacement_levels.json (level claims + current_state)
  - tests/conformance/ld_preload_smoke_summary.v1.json (checked smoke status claims)
  - tests/conformance/hard_parts_truth_table.v1.json (subsystem statuses)
  - FEATURE_PARITY.md              (human-readable parity dashboard)
  - README.md                      (public-facing claims)

The default emits the deterministic consistency snapshot. Explicit bounded
scope lists exclusions. Full scope also replays release evidence and reports
independent goals whose execution cannot yet be verified.
To run the native controller trials during a full check, explicitly set
FLC_GENTOO_RELEASE_LIBRARY to the interposer and FLC_CLAIM_RECON_ROUTING_FIXTURES
to the directory containing the RCH build of fixture_routing_influence.
With that explicit library, FLC_CLAIM_RECON_STARTUP=1 also runs the paired
startup gates in private directories. Set FLC_CLAIM_RECON_ISA_FIXTURES to
the existing RCH fixture directory for the baseline CPU replay. Set
FLC_CLAIM_RECON_STEADY_FIXTURES to the build directory produced by
scripts/rch_build_preflight.sh --fixture-binary fixture_membrane_access DIR
to measure warmed calls. These checks never build libraries or missing callers.
Exit codes: 0 = accepted, 1 = blocked, 2 = missing critical snapshot input.
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

def env_path(env_name, default):
    return Path(os.environ.get(env_name, str(default)))


SUPPORT_MATRIX = env_path("FLC_CLAIM_RECON_SUPPORT_MATRIX", REPO_ROOT / "support_matrix.json")
REALITY_REPORT = env_path(
    "FLC_CLAIM_RECON_REALITY_REPORT",
    REPO_ROOT / "tests" / "conformance" / "reality_report.v1.json",
)
REPLACEMENT_LEVELS = env_path(
    "FLC_CLAIM_RECON_REPLACEMENT_LEVELS",
    REPO_ROOT / "tests" / "conformance" / "replacement_levels.json",
)
SMOKE_SUMMARY = env_path(
    "FLC_CLAIM_RECON_SMOKE_SUMMARY",
    REPO_ROOT / "tests" / "conformance" / "ld_preload_smoke_summary.v1.json",
)
HARD_PARTS = env_path(
    "FLC_CLAIM_RECON_HARD_PARTS",
    REPO_ROOT / "tests" / "conformance" / "hard_parts_truth_table.v1.json",
)
FEATURE_PARITY = env_path("FLC_CLAIM_RECON_FEATURE_PARITY", REPO_ROOT / "FEATURE_PARITY.md")
README = env_path("FLC_CLAIM_RECON_README", REPO_ROOT / "README.md")
REPORT_ARTIFACT = env_path(
    "FLC_CLAIM_RECON_CANONICAL_REPORT",
    REPO_ROOT / "tests" / "conformance" / "claim_reconciliation_report.v1.json",
)

SOURCE_OWNER_MAP = {
    "support_matrix.json": "bd-w2c3.10.1",
    "tests/conformance/reality_report.v1.json": "bd-w2c3.10.1",
    "replacement_levels.json": "bd-w2c3.2.3",
    "tests/conformance/ld_preload_smoke_summary.v1.json": "bd-3rw.5.1",
    "FEATURE_PARITY.md": "bd-w2c3.10",
    "README.md": "bd-w2c3.10",
    "hard_parts_truth_table.v1.json": "bd-1j4.5",
}

CATEGORY_OWNER_MAP = {
    "full_claim": "bd-reality-202609-lx578q.121",
    "subsystem_advancement": "bd-reality-202609-lx578q.116",
    "hard_parts_symbol_missing": "bd-1j4.5",
    "hard_parts_symbol_status": "bd-1j4.5",
    "replacement_smoke_claim_contradiction": "bd-w2c3.2.3",
    "smoke_summary_claim_malformed": "bd-3rw.5.1",
    "smoke_summary_claim_stale": "bd-3rw.5.1",
}

SOURCE_REMEDIATION_MAP = {
    "support_matrix.json": "Regenerate or correct support-matrix-backed claim counts before release gating.",
    "tests/conformance/reality_report.v1.json": "Regenerate reality_report.v1.json from the current support matrix and fixture-backed evidence.",
    "replacement_levels.json": "Refresh replacement_levels.json current_state percentages and blocker lists from support_matrix.json.",
    "tests/conformance/ld_preload_smoke_summary.v1.json": "Refresh the checked-in smoke summary from a known-good ld_preload_smoke run before updating README smoke claims.",
    "FEATURE_PARITY.md": "Update FEATURE_PARITY.md so every count and status claim matches machine-generated reports.",
    "README.md": "Refresh README.md public claims from canonical machine-generated artifacts.",
    "hard_parts_truth_table.v1.json": "Align hard-parts truth-table symbol expectations with support_matrix.json before claiming closure.",
}

CATEGORY_REMEDIATION_MAP = {
    "subsystem_advancement": "Check the family and profile in subsystem_advancement.records and supply the missing candidate evidence before marking DONE.",
    "replacement_smoke_claim_contradiction": "Align README smoke-readiness prose with replacement_levels.json blockers and current smoke evidence before advancing the replacement-level claim.",
    "smoke_summary_claim_malformed": "Keep the README smoke-status sentence in the canonical checked-artifact format so counts, date, and per-mode status remain machine-checkable.",
    "smoke_summary_claim_stale": "Refresh the README checked-smoke sentence so its run id, absolute date, and per-mode pass/fail/skip counts match tests/conformance/ld_preload_smoke_summary.v1.json.",
}

CATEGORY_ARTIFACT_REFS = {
    "replacement_smoke_claim_contradiction": [
        "tests/conformance/replacement_levels.json",
        "tests/conformance/ld_preload_smoke_summary.v1.json",
        "README.md",
    ],
    "smoke_summary_claim_malformed": [
        "tests/conformance/ld_preload_smoke_summary.v1.json",
        "README.md",
    ],
    "smoke_summary_claim_stale": [
        "tests/conformance/ld_preload_smoke_summary.v1.json",
        "README.md",
    ],
    "replacement_level_smoke_evidence_stale": [
        "tests/conformance/replacement_levels.json",
        "tests/conformance/ld_preload_smoke_summary.v1.json",
    ],
}

SMOKE_SUMMARY_CLAIM_RE = re.compile(
    r"Canonical checked smoke artifact:\s*"
    r"`tests/conformance/ld_preload_smoke_summary\.v1\.json`\s*"
    r"\(run `(?P<run_id>[^`]+)`, checked (?P<checked_date>[^)]+)\)\s*"
    r"reports (?P<overall_passes>\d+) passes / (?P<overall_fails>\d+) fails / "
    r"(?P<overall_skips>\d+) skips overall, with strict "
    r"(?P<strict_passes>\d+)/(?P<strict_fails>\d+)/(?P<strict_skips>\d+) and "
    r"hardened (?P<hardened_passes>\d+)/(?P<hardened_fails>\d+)/"
    r"(?P<hardened_skips>\d+) across the curated preload smoke battery\.",
    re.MULTILINE,
)

COUNT_PATTERN = r"(\d[\d,]*)"
SUPPORT_STATUSES = ("Implemented", "RawSyscall", "WrapsHostLibc", "GlibcCallThrough", "Stub")


def parse_count_token(token):
    """Parse a README/FEATURE_PARITY count token that may use thousands separators."""
    return int(token.replace(",", ""))


def load_json(path):
    """Load JSON file, returning None if missing or unreadable."""
    if not path.exists():
        return None
    try:
        with path.open(encoding="utf-8") as f:
            return json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"[claim_reconciliation] failed to parse {path}: {exc}", file=sys.stderr)
        return None


def repo_relative(path):
    """Render a stable repo-relative path when possible."""
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def normalize_source_name(source):
    if source.startswith("replacement_levels.json"):
        return "replacement_levels.json"
    if source.startswith("tests/conformance/ld_preload_smoke_summary.v1.json"):
        return "tests/conformance/ld_preload_smoke_summary.v1.json"
    if source.startswith("ld_preload_smoke_summary.v1.json"):
        return "tests/conformance/ld_preload_smoke_summary.v1.json"
    if source.startswith("hard_parts"):
        return "hard_parts_truth_table.v1.json"
    if source.startswith("FEATURE_PARITY.md"):
        return "FEATURE_PARITY.md"
    if source.startswith("README.md"):
        return "README.md"
    if source.startswith("support_matrix.json"):
        return "support_matrix.json"
    if source.startswith("reality_report"):
        return "tests/conformance/reality_report.v1.json"
    return source


def enrich_findings(findings):
    """Attach deterministic remediation ownership metadata to every finding."""
    for finding in findings:
        source_key = normalize_source_name(finding.get("source", "unknown"))
        category = finding.get("category", "unknown")
        owner_bead = CATEGORY_OWNER_MAP.get(category, SOURCE_OWNER_MAP.get(source_key, "bd-w2c3.10.1"))
        remediation = CATEGORY_REMEDIATION_MAP.get(
            category,
            SOURCE_REMEDIATION_MAP.get(source_key, "Investigate the contradictory claim and regenerate the canonical artifact."),
        )

        artifact_refs = ["support_matrix.json"]
        if source_key == "tests/conformance/reality_report.v1.json":
            artifact_refs.append("tests/conformance/reality_report.v1.json")
        elif source_key == "replacement_levels.json":
            artifact_refs.append("tests/conformance/replacement_levels.json")
        elif source_key == "tests/conformance/ld_preload_smoke_summary.v1.json":
            artifact_refs.append("tests/conformance/ld_preload_smoke_summary.v1.json")
        elif source_key == "FEATURE_PARITY.md":
            artifact_refs.append("FEATURE_PARITY.md")
        elif source_key == "README.md":
            artifact_refs.append("README.md")
        elif source_key == "hard_parts_truth_table.v1.json":
            artifact_refs.append("tests/conformance/hard_parts_truth_table.v1.json")
        else:
            artifact_refs.append(source_key)
        artifact_refs.extend(CATEGORY_ARTIFACT_REFS.get(category, []))

        deduped_refs = []
        for ref in artifact_refs:
            if ref not in deduped_refs:
                deduped_refs.append(ref)

        finding["owner_bead"] = owner_bead
        finding["remediation"] = remediation
        finding["artifact_refs"] = deduped_refs

    return findings


def build_owner_summary(findings):
    """Summarize remediation ownership for deterministic triage."""
    owners = defaultdict(lambda: {
        "owner_bead": "",
        "finding_count": 0,
        "error_count": 0,
        "warning_count": 0,
        "critical_count": 0,
        "categories": set(),
        "sources": set(),
    })

    for finding in findings:
        owner_bead = finding.get("owner_bead", "bd-w2c3.10.1")
        row = owners[owner_bead]
        row["owner_bead"] = owner_bead
        row["finding_count"] += 1
        severity = finding.get("severity", "")
        if severity == "error":
            row["error_count"] += 1
        elif severity == "warning":
            row["warning_count"] += 1
        elif severity == "critical":
            row["critical_count"] += 1
        row["categories"].add(finding.get("category", "unknown"))
        row["sources"].add(finding.get("source", "unknown"))

    return [
        {
            **row,
            "categories": sorted(row["categories"]),
            "sources": sorted(row["sources"]),
        }
        for _, row in sorted(owners.items())
    ]


def extract_md_counts(text, label):
    """Extract taxonomy counts from markdown tables in FEATURE_PARITY or README."""
    counts = {}
    # Pattern: | `Implemented` | 118 | or | `Implemented`: 118 |
    # Also matches: - `Implemented`: 118
    for status in SUPPORT_STATUSES:
        # Table row: | `Status` | NNN |
        m = re.search(
            rf"[`\"]?{status}[`\"]?\s*[|:]\s*\*{{0,2}}{COUNT_PATTERN}\*{{0,2}}",
            text,
        )
        if m:
            counts[status] = parse_count_token(m.group(1))
    # Also extract total
    m = re.search(rf"total[_ ]exported\s*[=:]\s*{COUNT_PATTERN}", text, re.IGNORECASE)
    if m:
        counts["total"] = parse_count_token(m.group(1))
    else:
        m = re.search(rf"\*\*\s*{COUNT_PATTERN}\s+(?:exported\s+)?symbols?\s*\*\*", text)
        if m:
            counts["total"] = parse_count_token(m.group(1))
        else:
            m = re.search(rf"{COUNT_PATTERN}\s+(?:exported\s+)?symbols", text)
            if m:
                counts["total"] = parse_count_token(m.group(1))
    return counts


def check_count_consistency(findings, matrix_counts, reality, replacement, fp_counts, readme_counts):
    """Cross-check aggregate counts across all sources."""
    # Ground truth from support_matrix
    gt = matrix_counts
    unclassified = gt["total"] - sum(gt.get(status, 0) for status in SUPPORT_STATUSES)
    if unclassified:
        findings.append({
            "severity": "error",
            "category": "count_mismatch",
            "source": "support_matrix.json",
            "field": "status",
            "message": f"{unclassified} symbols lack a recognized support status",
        })
    sources = {
        "support_matrix.json": gt,
        "reality_report.v1.json": reality.get("counts", {}) if reality else {},
        "replacement_levels.json": replacement.get("current_assessment", {}) if replacement else {},
        "FEATURE_PARITY.md": fp_counts,
        "README.md": readme_counts,
    }

    # Normalize key names
    key_map = {
        "implemented": "Implemented",
        "raw_syscall": "RawSyscall",
        "wraps_host_libc": "WrapsHostLibc",
        "glibc_call_through": "GlibcCallThrough",
        "stub": "Stub",
        "total_symbols": "total",
    }

    for source_name, counts in sources.items():
        if not counts:
            findings.append({
                "severity": "warning",
                "category": "missing_counts",
                "source": source_name,
                "message": f"No taxonomy counts found in {source_name}",
            })
            continue

        # Normalize keys
        normalized = {}
        for k, v in counts.items():
            norm_key = key_map.get(k, k)
            normalized[norm_key] = v

        for status in SUPPORT_STATUSES:
            gt_val = gt.get(status, 0)
            src_val = normalized.get(status)
            required = source_name in ("reality_report.v1.json", "replacement_levels.json")
            if gt_val != src_val and (required or src_val is not None):
                findings.append({
                    "severity": "error",
                    "category": "count_mismatch",
                    "source": source_name,
                    "field": status,
                    "expected": gt_val,
                    "actual": src_val,
                    "message": (
                        f"{source_name} claims {status}={src_val} but "
                        f"support_matrix.json has {status}={gt_val}"
                    ),
                })

        # Check total
        gt_total = gt.get("total")
        src_total = normalized.get("total")
        if gt_total is not None and src_total is not None and gt_total != src_total:
            findings.append({
                "severity": "error",
                "category": "total_mismatch",
                "source": source_name,
                "expected": gt_total,
                "actual": src_total,
                "message": (
                    f"{source_name} claims total={src_total} but "
                    f"support_matrix.json has total={gt_total}"
                ),
            })


def check_replacement_levels(findings, matrix_counts, replacement):
    """Check replacement_levels.json current_state against support_matrix."""
    if not replacement:
        findings.append({
            "severity": "warning",
            "category": "missing_artifact",
            "source": "replacement_levels.json",
            "message": "replacement_levels.json not found",
        })
        return

    gt = matrix_counts
    total = gt["total"]
    host_count = gt.get("WrapsHostLibc", 0) + gt.get("GlibcCallThrough", 0)
    host_pct = round(host_count / total * 100) if total else 0
    for level_obj in replacement.get("levels", []):
        if level_obj.get("level") != "L1":
            continue
        gate = level_obj.get("objective_gate", {})
        for obligation in gate.get("obligations", []):
            if obligation.get("id") != "callthrough_pct_within_l1_bound":
                continue
            reported = obligation.get("actual", {}).get("callthrough_pct")
            if reported != host_pct:
                findings.append({
                    "severity": "error",
                    "category": "replacement_level_stale",
                    "source": "replacement_levels.json (level L1)",
                    "field": "callthrough_pct",
                    "expected": host_pct,
                    "actual": reported,
                    "message": f"L1 must count all {host_count} host-backed symbols ({host_pct}%)",
                })
    for level_obj in replacement.get("levels", []):
        level = level_obj.get("level", "?")
        cs = level_obj.get("current_state", {})
        if not cs:
            continue

        # Check stub claims
        stub_pct = cs.get("stub_pct", 0)
        stub_modules = cs.get("stub_modules", [])
        gt_stub = gt.get("Stub", 0)
        gt_total = gt.get("total", 1)
        actual_stub_pct = round(gt_stub / gt_total * 100) if gt_total else 0

        if stub_pct != actual_stub_pct:
            findings.append({
                "severity": "error",
                "category": "replacement_level_stale",
                "source": f"replacement_levels.json (level {level})",
                "field": "stub_pct",
                "expected": actual_stub_pct,
                "actual": stub_pct,
                "message": (
                    f"Level {level} current_state.stub_pct={stub_pct}% but "
                    f"support_matrix says stub={gt_stub}/{gt_total} ({actual_stub_pct}%)"
                ),
            })

        if gt_stub == 0 and stub_modules:
            findings.append({
                "severity": "error",
                "category": "replacement_level_stale",
                "source": f"replacement_levels.json (level {level})",
                "field": "stub_modules",
                "expected": [],
                "actual": stub_modules,
                "message": (
                    f"Level {level} lists stub_modules={stub_modules} but "
                    f"support_matrix has 0 stubs"
                ),
            })

        # Check implemented_pct
        impl_pct = cs.get("implemented_pct", 0)
        actual_impl_pct = round(gt.get("Implemented", 0) / gt_total * 100) if gt_total else 0
        if abs(impl_pct - actual_impl_pct) > 2:  # Allow 2% rounding tolerance
            findings.append({
                "severity": "error",
                "category": "replacement_level_stale",
                "source": f"replacement_levels.json (level {level})",
                "field": "implemented_pct",
                "expected": actual_impl_pct,
                "actual": impl_pct,
                "message": (
                    f"Level {level} current_state.implemented_pct={impl_pct}% but "
                    f"support_matrix says {gt.get('Implemented', 0)}/{gt_total} ({actual_impl_pct}%)"
                ),
            })

        # Check callthrough_pct
        ct_pct = cs.get("callthrough_pct", 0)
        if ct_pct != host_pct:
            findings.append({
                "severity": "error",
                "category": "replacement_level_stale",
                "source": f"replacement_levels.json (level {level})",
                "field": "callthrough_pct",
                "expected": host_pct,
                "actual": ct_pct,
                "message": (
                    f"Level {level} current_state.callthrough_pct={ct_pct}% but "
                    f"support_matrix says {host_count}/{gt_total} ({host_pct}%)"
                ),
            })


def lookup_replacement_module(text, module_statuses):
    """Find the most specific module token mentioned in replacement-level text."""
    lower = text.lower()
    candidates = sorted(module_statuses.keys(), key=len, reverse=True)
    for module in candidates:
        if re.search(rf"\b{re.escape(module.lower())}\b", lower):
            return module
    return None


def check_replacement_level_text_consistency(findings, replacement, matrix):
    """Verify blocker and transition text do not contradict support-matrix reality."""
    if not replacement or not matrix:
        return

    module_statuses = defaultdict(Counter)
    for sym in matrix.get("symbols", []):
        module = sym.get("module", "unknown")
        status = sym.get("status", "unknown")
        module_statuses[module][status] += 1

    total_stub = sum(counter.get("Stub", 0) for counter in module_statuses.values())
    host_modules = sorted(
        name for name, counts in module_statuses.items()
        if counts["WrapsHostLibc"] or counts["GlibcCallThrough"]
    )
    for level in replacement.get("levels", []):
        state = level.get("current_state", {})
        if "callthrough_modules" in state and sorted(state["callthrough_modules"]) != host_modules:
            findings.append({
                "severity": "error",
                "category": "replacement_level_stale",
                "source": f"replacement_levels.json (level {level.get('level')})",
                "field": "callthrough_modules",
                "expected": host_modules,
                "actual": state["callthrough_modules"],
                "message": "Host-backed module inventory disagrees with support_matrix.json",
            })
    total_callthrough = sum(
        counter.get("GlibcCallThrough", 0) for counter in module_statuses.values()
    )
    outstanding_pattern = re.compile(
        r"\b(need|needs|not yet|eliminate|elimination|migrate|migration|before|remain|requires?|pending)\b"
    )

    def append_count_drift(level_label, entry_kind, text, actual, claimed, metric, module=None):
        source = f"replacement_levels.json ({level_label})"
        module_suffix = f" for {module}" if module else ""
        findings.append(
            {
                "severity": "error",
                "category": f"replacement_level_{entry_kind}_stale",
                "source": source,
                "field": metric,
                "expected": actual,
                "actual": claimed,
                "message": (
                    f"{level_label} {entry_kind} text claims {metric}={claimed}{module_suffix} "
                    f"but support_matrix.json says {actual}: {text}"
                ),
            }
        )

    def append_resolved_blocker(level_label, metric, text, module=None):
        source = f"replacement_levels.json ({level_label})"
        module_suffix = f" for {module}" if module else ""
        findings.append(
            {
                "severity": "error",
                "category": "replacement_level_blocker_resolved",
                "source": source,
                "field": metric,
                "expected": 0,
                "actual": 0,
                "message": (
                    f"{level_label} blocker still describes unresolved {metric}{module_suffix}, "
                    f"but support_matrix.json already shows 0 remaining: {text}"
                ),
            }
        )

    def check_text(level_label, entry_kind, text):
        lower = text.lower()
        module = lookup_replacement_module(text, module_statuses)
        module_stub = module_statuses[module].get("Stub", 0) if module else total_stub
        module_callthrough = (
            module_statuses[module].get("GlibcCallThrough", 0) if module else total_callthrough
        )
        matched_numeric_claim = False

        for match in re.finditer(r"\b(\d+)\s+stub(?:\s+symbols?)?\b", lower):
            claimed = int(match.group(1))
            matched_numeric_claim = True
            if claimed != module_stub:
                append_count_drift(
                    level_label,
                    entry_kind,
                    text,
                    module_stub,
                    claimed,
                    "stub_count",
                    module,
                )

        callthrough_patterns = [
            r"\b(\d+)\s+call[- ]through(?:s|\s+symbols?)?\b",
            r"call[- ]throughs?\s*\((\d+)\s+symbols?\)",
        ]
        for pattern in callthrough_patterns:
            for match in re.finditer(pattern, lower):
                claimed = int(match.group(1))
                matched_numeric_claim = True
                if claimed != module_callthrough:
                    append_count_drift(
                        level_label,
                        entry_kind,
                        text,
                        module_callthrough,
                        claimed,
                        "callthrough_count",
                        module,
                    )

        if entry_kind != "blocker" or matched_numeric_claim or not outstanding_pattern.search(lower):
            return

        if "stub" in lower and module_stub == 0:
            append_resolved_blocker(level_label, "stub_count", text, module)
        if ("call-through" in lower or "callthrough" in lower) and module_callthrough == 0:
            append_resolved_blocker(level_label, "callthrough_count", text, module)

    for level_obj in replacement.get("levels", []):
        level = level_obj.get("level", "?")
        for blocker in level_obj.get("blockers", []):
            check_text(f"level {level}", "blocker", blocker)

    for transition_name, requirements in replacement.get("transition_requirements", {}).items():
        for requirement in requirements:
            check_text(f"transition {transition_name}", "transition_requirement", requirement)


def check_replacement_level_smoke_obligations(findings, replacement, smoke_summary):
    """Verify replacement-level smoke obligations consume the current smoke artifact."""
    if not replacement or not smoke_summary:
        return

    levels = replacement.get("levels", [])
    l1 = next((entry for entry in levels if entry.get("level") == "L1"), None)
    if not isinstance(l1, dict):
        return

    objective_gate = l1.get("objective_gate", {})
    if not isinstance(objective_gate, dict):
        return

    obligations = objective_gate.get("obligations", [])
    if not isinstance(obligations, list):
        return

    smoke_obligation = next(
        (
            obligation
            for obligation in obligations
            if isinstance(obligation, dict)
            and obligation.get("id") == "hardened_smoke_battery"
        ),
        None,
    )
    if not isinstance(smoke_obligation, dict):
        return

    summary = smoke_summary.get("summary", {})
    modes = smoke_summary.get("modes", {})
    current = {
        "run_id": smoke_summary.get("run_id"),
        "enforce_perf_modes": smoke_summary.get("enforce_perf_modes"),
        "source_report_sha256": smoke_summary.get("source_report_sha256"),
        "lib_sha256": smoke_summary.get("lib_sha256"),
        "overall_failed": summary.get("overall_failed"),
        "strict_status": modes.get("strict", {}).get("status"),
        "hardened_status": modes.get("hardened", {}).get("status"),
        "perf_failures": summary.get("perf_failures"),
        "signature_guard_failures": summary.get("signature_guard_failures"),
        "xfails": summary.get("xfails", 0),
    }

    actual = smoke_obligation.get("actual", {})
    expected = smoke_obligation.get("expected", {})
    source = "replacement_levels.json (level L1 objective_gate hardened_smoke_battery)"
    for field, expected_value in current.items():
        if actual.get(field) != expected_value:
            findings.append({
                "severity": "error",
                "category": "replacement_level_smoke_evidence_stale",
                "source": source,
                "field": field,
                "expected": expected_value,
                "actual": actual.get(field),
                "message": (
                    "replacement_levels.json L1 smoke obligation actual "
                    f"{field}={actual.get(field)!r} but "
                    "tests/conformance/ld_preload_smoke_summary.v1.json has "
                    f"{expected_value!r}"
                ),
            })

    if expected.get("enforce_perf_modes") != ["strict", "hardened"]:
        findings.append({
            "severity": "error",
            "category": "replacement_level_smoke_evidence_stale",
            "source": source,
            "field": "expected.enforce_perf_modes",
            "message": "L1 smoke must enforce startup timing in strict and hardened modes.",
        })
    expected_outcome = "pass"
    for field, expected_value in expected.items():
        if field == "enforce_perf_modes" and current[field] == ["hardened", "strict"]:
            continue
        if current.get(field) != expected_value:
            expected_outcome = "blocked"
            break
    actual_outcome = smoke_obligation.get("outcome")
    if actual_outcome != expected_outcome:
        findings.append({
            "severity": "error",
            "category": "replacement_level_smoke_evidence_stale",
            "source": source,
            "field": "hardened_smoke_battery.outcome",
            "expected": expected_outcome,
            "actual": actual_outcome,
            "message": (
                "replacement_levels.json L1 smoke obligation outcome must be "
                f"{expected_outcome!r} for the current smoke artifact"
            ),
        })

    blocked_obligations = [
        obligation.get("id", "<missing>")
        for obligation in obligations
        if isinstance(obligation, dict) and obligation.get("outcome") == "blocked"
    ]
    expected_gate_status = "blocked" if blocked_obligations else "pass"
    if objective_gate.get("status") != expected_gate_status:
        findings.append({
            "severity": "error",
            "category": "replacement_level_smoke_evidence_stale",
            "source": "replacement_levels.json (level L1 objective_gate)",
            "field": "objective_gate.status",
            "expected": expected_gate_status,
            "actual": objective_gate.get("status"),
            "message": (
                "replacement_levels.json L1 objective_gate.status must reflect "
                f"blocked obligations {blocked_obligations}"
            ),
        })


def check_module_taxonomy(findings, matrix):
    """Verify module-level taxonomy claims in FEATURE_PARITY against support_matrix."""
    if not matrix:
        return

    # Build actual module->status mapping from support_matrix
    module_statuses = {}
    for sym in matrix.get("symbols", []):
        mod = sym.get("module", "unknown")
        status = sym.get("status", "unknown")
        if mod not in module_statuses:
            module_statuses[mod] = Counter()
        module_statuses[mod][status] += 1

    # Verify that modules claimed as certain taxonomy actually match
    # The FEATURE_PARITY.md taxonomy table claims which modules belong to which status
    fp_text = FEATURE_PARITY.read_text() if FEATURE_PARITY.exists() else ""

    taxonomy_claims = {}
    for status in SUPPORT_STATUSES:
        pattern = rf"`{status}`\s*\|\s*`([^`]+)`"
        m = re.search(pattern, fp_text)
        if m:
            modules_str = m.group(1)
            # Split on `, ` and backtick boundaries
            modules = [s.strip().strip("`") for s in re.split(r"`,\s*`", modules_str)]
            taxonomy_claims[status] = modules

    # Check: modules claimed as a taxonomy should actually have symbols of that status
    for claimed_status, claimed_modules in taxonomy_claims.items():
        for mod in claimed_modules:
            actual = module_statuses.get(mod, Counter())
            if actual and actual.get(claimed_status, 0) == 0:
                findings.append({
                    "severity": "warning",
                    "category": "module_taxonomy_mismatch",
                    "source": "FEATURE_PARITY.md",
                    "field": f"module {mod}",
                    "claimed_status": claimed_status,
                    "actual_statuses": dict(actual),
                    "message": (
                        f"FEATURE_PARITY.md lists {mod} under {claimed_status} "
                        f"but support_matrix shows {dict(actual)}"
                    ),
                })


def check_hard_parts(findings, hard_parts, matrix):
    """Check hard_parts_truth_table claims against support_matrix symbols."""
    if not hard_parts:
        findings.append({
            "severity": "warning",
            "category": "missing_artifact",
            "source": "hard_parts_truth_table.v1.json",
            "message": "hard_parts_truth_table.v1.json not found",
        })
        return

    # Build symbol status lookup from matrix
    symbol_status = {}
    if matrix:
        for sym in matrix.get("symbols", []):
            symbol_status[sym["symbol"]] = sym["status"]

    for subsystem in hard_parts.get("subsystems", []):
        sub_id = subsystem.get("id", "?")
        expectations = subsystem.get("support_expectations", {})

        # Check required_symbols
        for req in expectations.get("required_symbols", []):
            sym_name = req.get("symbol", "")
            expected_status = req.get("status", "")
            actual_status = symbol_status.get(sym_name)

            if actual_status is None:
                findings.append({
                    "severity": "error",
                    "category": "hard_parts_symbol_missing",
                    "source": f"hard_parts ({sub_id})",
                    "field": sym_name,
                    "expected": expected_status,
                    "message": (
                        f"Hard-parts subsystem '{sub_id}' requires symbol "
                        f"'{sym_name}' as {expected_status} but symbol not found "
                        f"in support_matrix"
                    ),
                })
            elif actual_status != expected_status:
                findings.append({
                    "severity": "error",
                    "category": "hard_parts_symbol_status",
                    "source": f"hard_parts ({sub_id})",
                    "field": sym_name,
                    "expected": expected_status,
                    "actual": actual_status,
                    "message": (
                        f"Hard-parts subsystem '{sub_id}' requires "
                        f"'{sym_name}' as {expected_status} but support_matrix "
                        f"says {actual_status}"
                    ),
                })


def check_timestamp_consistency(findings, reality, matrix, hard_parts, replacement):
    """Detect stale timestamps - artifacts should be from similar time windows."""
    timestamps = {}
    if reality and "generated_at_utc" in reality:
        timestamps["reality_report"] = reality["generated_at_utc"]
    if matrix and "generated_at_utc" in matrix:
        timestamps["support_matrix"] = matrix["generated_at_utc"]
    if hard_parts and "generated_at" in hard_parts:
        timestamps["hard_parts"] = hard_parts["generated_at"]

    # Check that reality_report and support_matrix are from the same generation
    r_ts = timestamps.get("reality_report")
    m_ts = timestamps.get("support_matrix")
    if r_ts and m_ts and r_ts != m_ts:
        findings.append({
            "severity": "warning",
            "category": "timestamp_drift",
            "source": "reality_report vs support_matrix",
            "expected": m_ts,
            "actual": r_ts,
            "message": (
                f"reality_report generated at {r_ts} but "
                f"support_matrix generated at {m_ts} — potential drift"
            ),
        })


def check_readme_claims(findings, readme_text, matrix_counts):
    """Check that README.md public-facing claims match reality."""
    if not readme_text:
        return

    # Check total count claim
    m = re.search(r"total_exported=(\d+)", readme_text)
    if m:
        readme_total = int(m.group(1))
        actual_total = matrix_counts.get("total", 0)
        if readme_total != actual_total:
            findings.append({
                "severity": "error",
                "category": "readme_stale",
                "source": "README.md",
                "field": "total_exported",
                "expected": actual_total,
                "actual": readme_total,
                "message": f"README.md claims total_exported={readme_total} but support_matrix has {actual_total}",
            })

    # Check individual counts in README
    for status, key in [("implemented", "Implemented"), ("raw_syscall", "RawSyscall"),
                         ("wraps_host_libc", "WrapsHostLibc"),
                         ("glibc_call_through", "GlibcCallThrough"), ("stub", "Stub")]:
        m = re.search(rf"{status}=(\d+)", readme_text)
        if m:
            readme_val = int(m.group(1))
            actual_val = matrix_counts.get(key, 0)
            if readme_val != actual_val:
                findings.append({
                    "severity": "error",
                    "category": "readme_stale",
                    "source": "README.md",
                    "field": status,
                    "expected": actual_val,
                    "actual": readme_val,
                    "message": f"README.md claims {status}={readme_val} but support_matrix has {actual_val}",
                })

    # Check percentage claims
    m_share = re.findall(r"\|\s*`?(\w+)`?\s*\|\s*(\d+)\s*\|\s*(\d+)%", readme_text)
    for status_name, count_str, pct_str in m_share:
        if status_name in SUPPORT_STATUSES:
            actual = matrix_counts.get(status_name, 0)
            claimed = int(count_str)
            if claimed != actual:
                findings.append({
                    "severity": "error",
                    "category": "readme_stale",
                    "source": "README.md (table)",
                    "field": status_name,
                    "expected": actual,
                    "actual": claimed,
                    "message": f"README table claims {status_name}={claimed} but support_matrix has {actual}",
                })


def check_readme_replacement_smoke_claims(findings, readme_text, replacement, smoke_summary):
    """Reject README smoke-readiness prose that outruns replacement-level evidence."""
    if not readme_text or not replacement:
        return

    readme_lower = readme_text.lower()
    levels = replacement.get("levels", [])
    l1 = next((entry for entry in levels if entry.get("level") == "L1"), None)
    if not l1:
        return

    blockers = " ".join(
        blocker for blocker in l1.get("blockers", []) if isinstance(blocker, str)
    ).lower()
    hardened_smoke_incomplete = (
        "hardened-mode e2e smoke" in blockers and "incomplete" in blockers
    )

    summary = smoke_summary.get("summary", {}) if smoke_summary else {}
    modes = smoke_summary.get("modes", {}) if smoke_summary else {}
    smoke_modes_green = (
        summary.get("fails", 0) == 0
        and modes.get("strict", {}).get("status") == "green"
        and modes.get("hardened", {}).get("status") == "green"
    )
    curated_green_phrase = (
        "curated preload smoke battery is green in both strict and hardened modes"
    )
    curated_green_hit = curated_green_phrase in readme_lower
    curated_green_skip_qualified = (
        curated_green_hit
        and "optional skips" in readme_lower
        and "tracked separately from failures" in readme_lower
    )

    positive_hits = []
    if "latest broad preload smoke run is **fully green**" in readme_lower:
        positive_hits.append("broad smoke marked fully green")
    if "both strict and hardened modes pass all workloads" in readme_lower:
        positive_hits.append("paired strict+hardened smoke marked complete")
    if "green strict + hardened smoke runs" in readme_lower:
        positive_hits.append("strict+hardened smoke marked green")
    if curated_green_hit and (not smoke_modes_green or not curated_green_skip_qualified):
        positive_hits.append("curated strict+hardened smoke marked green")

    negative_hits = []
    if "broad preload smoke is still unstable" in readme_lower:
        negative_hits.append("broad smoke marked unstable")
    if "run was not green" in readme_lower:
        negative_hits.append("latest smoke described as not green")
    if "paired strict+hardened preload smoke closure is still in progress" in readme_lower:
        negative_hits.append("paired strict+hardened closure marked in progress")

    if hardened_smoke_incomplete and positive_hits:
        findings.append({
            "severity": "error",
            "category": "replacement_smoke_claim_contradiction",
            "source": "README.md",
            "message": (
                "README overclaims hardened smoke readiness while "
                "tests/conformance/replacement_levels.json still records the L1 blocker "
                "\"Hardened-mode E2E smoke battery remains incomplete\": "
                + ", ".join(positive_hits)
            ),
        })

    if positive_hits and smoke_summary:
        total_cases = summary.get("total_cases", 0)
        passes = summary.get("passes", 0)
        fails = summary.get("fails", 0)
        skips = summary.get("skips", 0)
        fully_green = fails == 0 and skips == 0 and passes == total_cases
        if not fully_green:
            findings.append({
                "severity": "error",
                "category": "replacement_smoke_claim_contradiction",
                "source": "README.md",
                "message": (
                    "README overclaims smoke readiness while "
                    "tests/conformance/ld_preload_smoke_summary.v1.json reports "
                    f"{passes} passes / {fails} fails / {skips} skips "
                    f"(total_cases={total_cases}): "
                    + ", ".join(positive_hits)
                ),
            })

    if positive_hits and negative_hits:
        findings.append({
            "severity": "error",
            "category": "replacement_smoke_claim_contradiction",
            "source": "README.md",
            "message": (
                "README contains contradictory broad-smoke status claims: positive="
                + ", ".join(positive_hits)
                + "; negative="
                + ", ".join(negative_hits)
            ),
        })


def check_readme_smoke_summary_claims(findings, readme_text, smoke_summary):
    """Check that README checked-smoke claims match the canonical smoke summary artifact."""
    if not readme_text or not smoke_summary:
        return

    match = SMOKE_SUMMARY_CLAIM_RE.search(readme_text)
    if "Canonical checked smoke artifact:" in readme_text and not match:
        findings.append({
            "severity": "error",
            "category": "smoke_summary_claim_malformed",
            "source": "README.md",
            "message": (
                "README smoke status claim must use the canonical checked-artifact "
                "format so run id, absolute date, and per-mode counts remain "
                "machine-checkable."
            ),
        })
        return

    if not match:
        return

    expected = {
        "run_id": smoke_summary.get("run_id"),
        "checked_date_display": smoke_summary.get("checked_date_display"),
        "summary.passes": smoke_summary.get("summary", {}).get("passes"),
        "summary.fails": smoke_summary.get("summary", {}).get("fails"),
        "summary.skips": smoke_summary.get("summary", {}).get("skips"),
        "modes.strict.passes": smoke_summary.get("modes", {}).get("strict", {}).get("passes"),
        "modes.strict.fails": smoke_summary.get("modes", {}).get("strict", {}).get("fails"),
        "modes.strict.skips": smoke_summary.get("modes", {}).get("strict", {}).get("skips"),
        "modes.hardened.passes": smoke_summary.get("modes", {}).get("hardened", {}).get("passes"),
        "modes.hardened.fails": smoke_summary.get("modes", {}).get("hardened", {}).get("fails"),
        "modes.hardened.skips": smoke_summary.get("modes", {}).get("hardened", {}).get("skips"),
    }
    actual = {
        "run_id": match.group("run_id"),
        "checked_date_display": match.group("checked_date"),
        "summary.passes": int(match.group("overall_passes")),
        "summary.fails": int(match.group("overall_fails")),
        "summary.skips": int(match.group("overall_skips")),
        "modes.strict.passes": int(match.group("strict_passes")),
        "modes.strict.fails": int(match.group("strict_fails")),
        "modes.strict.skips": int(match.group("strict_skips")),
        "modes.hardened.passes": int(match.group("hardened_passes")),
        "modes.hardened.fails": int(match.group("hardened_fails")),
        "modes.hardened.skips": int(match.group("hardened_skips")),
    }

    for field, expected_value in expected.items():
        actual_value = actual[field]
        if expected_value != actual_value:
            findings.append({
                "severity": "error",
                "category": "smoke_summary_claim_stale",
                "source": "README.md",
                "field": field,
                "expected": expected_value,
                "actual": actual_value,
                "message": (
                    "README checked smoke claim reports "
                    f"{field}={actual_value} but "
                    "tests/conformance/ld_preload_smoke_summary.v1.json has "
                    f"{expected_value}"
                ),
            })


def check_feature_parity_done_claims(findings, fp_text, matrix, *, detailed=False, candidate=None):
    """The staged parity dashboard describes the interpose profile only."""
    import subsystem_advancement as phase4

    def reject(field, message):
        findings.append(dict(severity="error", category="subsystem_advancement",
                             source="FEATURE_PARITY.md", field=field, message=message))

    sections = re.findall(r"^## Mode-Specific Parity Matrix[ \t]*\n(.*?)(?=^## |\Z)",
                          fp_text, re.M | re.S)
    if len(sections) != 1:
        reject("matrix", "Missing or duplicate mode-specific parity matrix")
        return
    claims = {}
    for line in sections[0].splitlines():
        if "|" not in line:
            continue
        cells = [s.strip().strip("*\x60") for s in line.strip().strip("|").split("|")]
        if cells[0] == "Family" or set(cells[0]) <= set("-:"):
            continue
        if len(cells) != 4 or cells[3] not in {"DONE", "IN_PROGRESS", "PLANNED"}:
            reject(cells[0], f"Malformed mode-specific parity row {line}")
            continue
        label = " ".join(cells[0].lower().split())
        owner = phase4.LABELS.get(label, label)
        if owner in claims:
            reject(owner, f"Duplicate mode-specific family {owner}")
        claims[owner] = cells[3]
    if not claims:
        reject("matrix", "Empty mode-specific parity matrix")
    done = [name for name, status in claims.items() if status == "DONE"]
    if not done and not detailed:
        return
    try:
        report = phase4.decisions(REPO_ROOT, matrix, candidate)
    except phase4.INPUT_ERRORS as exc:
        reject("evidence", f"Cannot establish Phase 4 evidence: {exc}")
        return
    if report["evidence_error"] is not None:
        reject("evidence", f"Cannot establish Phase 4 evidence: {report['evidence_error']}")
    current = {r["family"]: r for r in report["records"]
               if r["profile"] == phase4.census.PROFILE_INTERPOSE}
    for owner in done:
        row = current.get(owner)
        if row is None:
            reject(owner, f"Unknown family {owner} marked DONE")
        elif row["status"] != "eligible":
            reject(owner, f"{owner} marked DONE with {len(row['failures'])} of "
                   f"{row['denominator']} interpose bindings unqualified and "
                   f"{len(row['inventory_errors'])} inventory errors")
    if detailed and not any(f["severity"] in {"critical", "error"} for f in findings):
        try:
            phase4.retain_qualified(REPO_ROOT, report)
        except phase4.INPUT_ERRORS as exc:
            reject("retention", f"Could not retain qualification: {exc}")
    return report


def proof_requirements(inventory):
    """Use the independent inventory for identity only. Its validity flags are not proofs."""
    required = {row["obligation_id"]: (row["statement"], row["category"]) for row in inventory}
    if len(required) != len(inventory) or not {f"PO-{n:02}" for n in range(1, 25)} <= required.keys():
        raise ValueError("missing or duplicate proof inventory IDs")
    return required


def proof_differences(required, binder):
    """Join on stable ID and statement. A campaign never changes theorem status."""
    import check_provenance_dag as dag
    from ws8_build import matches_digest

    counts = Counter(row["id"] for row in binder)
    conflicts = {key for key, n in counts.items() if n != 1}
    deferred, queries = {}, {}
    for row in binder:
        key = row["id"]
        if key not in required or key in conflicts:
            continue
        if (row["statement"], row["category"]) != required[key] or not row.get("scope"):
            conflicts.add(key)
        elif row["status"] == "deferred":
            deferred[key] = row["deferred_reason"]
        elif row["status"] == "discharged":
            proof = row.get("mechanized_proof", {})
            try:
                artifacts = proof["artifacts"]
                query, = [a for a in artifacts if a["path"].endswith(".smt2")]
                for artifact in artifacts:
                    path = (REPO_ROOT / artifact["path"]).resolve(strict=True)
                    if not path.is_relative_to(REPO_ROOT) or not matches_digest(artifact["sha256"], dag.digest(path)):
                        raise ValueError("unbound proof artifact")
                # The worker compresses all-unsat sequences in JSONL. Mixed
                # sequences preserve the order of the counterexample queries.
                lines = (REPO_ROOT / query["path"]).read_text(encoding="utf-8").splitlines()
                verdicts = []
                for line in lines:
                    if re.search(r"\(\s*check-sat\s*\)", line):
                        expected = re.search(r";\s*expected:\s*(unsat|sat)\b", line)
                        verdicts.append(expected.group(1) if expected else "unsat")
                if "unsat" not in verdicts:
                    raise ValueError("no proof query")
                queries[key] = dict(path=query["path"], sha256=query["sha256"], verdicts=verdicts)
            except (KeyError, TypeError, ValueError, OSError):
                conflicts.add(key)
        else:
            conflicts.add(key)
    return dict(expected=sorted(required), missing=sorted(required.keys() - counts.keys()),
                unexpected=sorted(counts.keys() - required.keys()), conflicts=sorted(conflicts),
                deferred=deferred, queries=queries)


def solver_result_matches(query, detail, record):
    """Require the full sequence from the verifier and its exact summary from the same run."""
    from ws8_build import matches_digest

    verdicts = query["verdicts"]
    summary = "unsat" if set(verdicts) == {"unsat"} else ",".join(verdicts)
    return (matches_digest(detail["sha256"], query["sha256"])
            and matches_digest(record["query_sha256"], query["sha256"])
            and detail["solver_name"] == record["solver_name"] == "z3"
            and detail["solver_version"] == record["solver_version"]
            and type(detail["solver_exit_code"]) is int and detail["solver_exit_code"] == 0
            and type(detail["check_sat_count"]) is int and detail["check_sat_count"] == len(verdicts)
            and detail["solver_results"] == verdicts
            and detail["solver_result"] == record["solver_result"] == summary)


def query_observation(smt, execution):
    """Keep the replay command relative to the reviewed checkout."""
    return dict(
        smt, solver_invocation=[execution["solver_path"], smt["path"]],
        solver_sha256=execution["solver_sha256"],
        verifier_sha256=execution["verifier_sha256"], verifier_version=execution["verifier_version"],
    )


def solver_observation(record, detail, execution):
    """Keep the solver's counters separate from production model checking."""
    result = dict(
        query_observation(detail["smt2_artifact"], execution), trace_id=record["trace_id"],
        assertion_count=detail["assertion_count"], status=detail["status"],
    )
    if record["obligation_id"] == "PO-09":
        # Only independent production Loom execution can supply measured counts.
        result["measured_schedules"] = None
    return result


def sublemma_observations(obligations, execution, execution_sha):
    """Project replayed queries onto deferred parents without granting a discharge."""
    details = {row["obligation_id"]: row for row in execution["sublemmas"]}
    # The verifier reports the stdio query separately from the mode lemma.
    # Follow the reviewed artifact list without adding to the lemma's assertion count.
    artifacts = [row["smt2_artifact"] for row in details.values()]
    artifacts.append(execution["stdio_tables_smt"])
    queries = {(q["path"], q["sha256"]): query_observation(q, execution) for q in artifacts}
    results = {}
    for parent in obligations:
        lemma = parent.get("partial_sublemma")
        if not lemma:
            continue
        key = parent["id"]
        detail = details[lemma["id"]]
        if (parent["status"] != "deferred" or detail["parent_obligation_id"] != key
                or detail["scope_class"] != lemma["scope_class"]):
            raise ValueError(f"{key} sublemma parent or scope mismatch")
        results[key] = dict(
            id=lemma["id"], scope_class=lemma["scope_class"], families=lemma["families"],
            method=detail["method"], status=detail["status"], assertion_count=detail["assertion_count"],
            execution_sha256=execution_sha,
            queries=[queries[a["path"], a["sha256"]] for a in lemma["artifacts"]],
        )
    return results


def replay_proofs():
    """Execute the pinned verifier without writing to the three retained evidence files."""
    import check_provenance_dag as dag

    env = os.environ.copy()
    env.pop("FRANKENLIBC_PROOF_BINDER", None)
    run = subprocess.run(["bash", "scripts/check_proof_obligations.sh", "--replay-json"],
                         cwd=REPO_ROOT, env=env, capture_output=True, timeout=120)
    if run.returncode:
        detail = run.stderr.decode(errors="replace").strip()
        if run.returncode == 2:
            issue = dag.parse(run.stderr)
            if issue["status"] == "skipped_missing_solver":
                raise FileNotFoundError(issue["error"])
        raise ValueError(f"proof replay exited {run.returncode} — {detail[-600:]}")
    return dag.parse(run.stdout)


def verify_proof_replay(execution, execution_sha, events, solver, replay, commit):
    """Match all obligations, controls and witnesses. Durations vary, query order matters."""
    import check_provenance_dag as dag
    from ws8_build import matches_digest

    def keyed(rows, field):
        indexed = {row[field]: row for row in rows}
        dag.require(len(indexed) == len(rows), f"duplicate proof {field}")
        return indexed

    def compare(saved, current, path):
        if isinstance(current, dict) and isinstance(saved, dict):
            omitted = sorted(current.keys() - saved.keys())
            extra = sorted(saved.keys() - current.keys())
            dag.require(not omitted and not extra, f"{path} missing {omitted}, unexpected {extra}")
            for key, value in current.items():
                if key != "elapsed_ms":
                    compare(saved[key], value, f"{path}.{key}")
        else:
            # Boolean and floating-point substitutions for counts must fail.
            dag.require(json.dumps(saved, sort_keys=True, allow_nan=False)
                        == json.dumps(current, sort_keys=True, allow_nan=False), f"proof replay mismatch in {path}")

    def indexed_report(report):
        controls = report["negative_mutants"]
        return dict(report, obligations=keyed(report["obligations"], "obligation_id"),
                    sublemmas=keyed(report["sublemmas"], "obligation_id"),
                    negative_mutants=dict(controls, mutants=keyed(controls["mutants"], "mutant_id")))

    def by_trace(records):
        return {trace: {k: v for k, v in row.items() if k not in ("timestamp", "execution_sha256")}
                for trace, row in keyed(records, "trace_id").items()}

    dag.require(commit and commit != "unknown", "missing proof source revision")
    compare(indexed_report(execution), indexed_report(replay["execution"]), "verifier")
    timestamps = set()
    for label, rows in (("events", events), ("solver", solver)):
        for row in rows:
            trace = row["trace_id"]
            dag.require(row["source_commit"] == commit and matches_digest(row["execution_sha256"], execution_sha),
                        f"{trace} stale source or different proof execution")
            timestamps.add(row["timestamp"])

        compare(by_trace(rows), by_trace(replay[label]), label)
    dag.require(len(timestamps) == 1 and all(timestamps), "mixed or missing proof timestamps")


def proof_check(commit):
    import check_provenance_dag as dag
    from ws8_build import matches_digest

    folder = REPO_ROOT / "tests/conformance"
    inventory = dag.parse((folder / "proof_binder_validation.v1.json").read_bytes())
    required = proof_requirements(inventory["obligations"])
    binder = dag.parse((folder / "proof_obligations_binder.v1.json").read_bytes())
    result = proof_differences(required, binder["obligations"])
    log = REPO_ROOT / "target/conformance/mechanized_solver_proofs.log.jsonl"
    errors = []
    blocked = False
    verified = {}
    observations = {}
    sublemmas = {}
    challenges = defaultdict(list)
    seen = set()
    try:
        verifier = dag.digest(REPO_ROOT / "docs/proofs/mechanized/verify_core_proofs.py")
        raw = (log.parent / "proof_obligations_execution.report.json").read_bytes()
        execution = dag.parse(raw)
        dag.require(matches_digest(execution["verifier_sha256"], verifier) and execution["status"] == "pass",
                    "missing or changed proof verifier")
        details = {row["obligation_id"]: row for row in execution["obligations"]}
        dag.require(len(details) == len(execution["obligations"]) and details.keys() == result["queries"].keys(),
                    "duplicate or mismatched proof executions")
        with (log.parent / "proof_obligations_execution.log.jsonl").open("rb") as stream:
            events = list(map(dag.parse, stream))
        with log.open("rb") as stream:
            solver = list(map(dag.parse, stream))
        execution_sha = hashlib.sha256(raw).hexdigest()
        verify_proof_replay(execution, execution_sha, events, solver, replay_proofs(), commit)
        summary, = (row for row in events if row["event"] == "proof_obligations_gate_summary")
        result["source_files_sha256"] = summary["source_files_sha256"]
        sublemmas = sublemma_observations(binder["obligations"], execution, execution_sha)
        for row in solver:
            key = row["obligation_id"]
            if key == "STDIO-TABLES":
                continue
            mutant = row["mutant_id"]
            if (not row["trace_id"] or row["trace_id"] in seen or key not in required
                    or row["source_commit"] != commit or row["status"] != "pass"):
                errors.append(f"{key} duplicate, stale or conflicting solver record")
                continue
            seen.add(row["trace_id"])
            if mutant != "none":
                if not mutant or mutant in challenges[key] or not matches_digest(row["verifier_sha256"], verifier):
                    errors.append(f"{key} invalid negative control")
                else:
                    challenges[key].append(mutant)
            elif (key in verified or key not in result["queries"]
                  or details[key]["status"] != "proved"
                  or details[key]["smt2_artifact"]["path"] != result["queries"][key]["path"]
                  or type(details[key]["assertion_count"]) is not int or details[key]["assertion_count"] <= 0
                  or not solver_result_matches(result["queries"][key], details[key]["smt2_artifact"], row)):
                errors.append(f"{key} duplicate, stale or conflicting solver record")
            else:
                verified[key] = row["trace_id"]
                observations[key] = dict(solver_observation(row, details[key], execution),
                                         execution_sha256=execution_sha)
    except (OSError, subprocess.SubprocessError) as exc:
        blocked = True
        errors.append(str(exc))
    except (KeyError, ValueError, TypeError) as exc:
        errors.append(str(exc))
    missing = sorted(result["queries"].keys() - verified.keys())
    reasons = [f"{name} {', '.join(result[name])}" for name in ("missing", "unexpected", "conflicts", "deferred")
               if result[name]]
    if missing:
        reasons.append(f"missing executions {', '.join(missing)}")
    unchallenged = sorted(key for key in verified if not challenges.get(key))
    if unchallenged:
        reasons.append(f"missing negative controls {', '.join(unchallenged)}")
    if "PO-09" in observations and not observations["PO-09"]["measured_schedules"]:
        reasons.append("PO-09 missing source-bound production Loom schedule counts")
    status = "incomplete" if reasons else "passed"
    if errors:
        status = "blocked" if blocked else "failed"
    if errors or missing or unchallenged:
        observations = {}
        sublemmas = {}
    return dict(result, status=status, reason=". ".join(errors + reasons),
                source_commit=commit, observations=observations, sublemmas=sublemmas,
                observed=verified, challenges=challenges, missing_executions=missing, log=repo_relative(log))


def campaign_observations(gates, cohorts):
    """Count each run once, even when it contributes to both a tier and the top 100."""
    from gentoo import release_gate

    same = release_gate.RUNNER["same_evidence"]
    campaign = None
    missing, packages, conflicts = {}, {}, []
    for gate in gates:
        level = gate["gate_level"]
        results = gate.get("results", {})
        if level in missing or level not in cohorts:
            raise ValueError(f"duplicate or unexpected Gentoo gate {level}")
        if results:
            if campaign is None:
                campaign = results["campaign"]
            if not campaign or not same(campaign, results["campaign"]):
                conflicts.append(f"{level} changed package campaign")
        eligible, exclusions = cohorts[level]
        remaining, seen = set(eligible), set()
        for row in results.get("packages", []):
            atom = row["package"]
            if atom in seen:
                conflicts.append(f"{level} duplicate package {atom}")
            seen.add(atom)
            if atom in exclusions and row["status"] == "excluded" and row.get("reason") == exclusions[atom]:
                continue
            if atom not in eligible:
                conflicts.append(f"{level} unexpected package {atom}")
                continue
            if not same(packages.setdefault(atom, row), row):
                conflicts.append(f"{level} {atom} differs across tiers")
            if row["status"] == "incomplete":
                continue
            cases = row.get("cases", [])
            ids = {(case["name"], case["occurrence"]) for case in cases}
            if (not row.get("run_id") or row["status"] not in ("NEUTRAL", "REGRESSION", "IMPROVEMENT")
                    or not cases or len(ids) != len(cases) or len(ids) != row["tests"] or row["unresolved"]
                    or any(case[lane] not in ("PASS", "FAIL") for case in cases for lane in ("baseline", "instrumented"))
                    or row["test_pass"] != sum(case["instrumented"] == "PASS" for case in cases)):
                conflicts.append(f"{level} {atom} inconsistent package test observations")
                continue
            remaining.discard(atom)
        missing[level] = sorted(remaining)
    if set(missing) != set(cohorts):
        raise ValueError("missing or duplicated Gentoo gate")
    return missing, conflicts


def campaign_check(data_dir, candidate):
    """Re-read raw baseline and instrumented trials, including failed and excluded packages."""
    from gentoo import release_gate

    levels = list(release_gate.LEVELS)
    cohorts = {level: release_gate.cohort(level) for level in levels}
    expected = {level: sorted(pair[0]) for level, pair in cohorts.items()}
    excluded = {level: pair[1] for level, pair in cohorts.items()}
    replay = release_gate.run_gate_check(levels, data_dir, library=candidate).to_dict()
    missing, conflicts = campaign_observations(replay["gates"], cohorts)
    errors = conflicts + [issue["message"] for gate in replay["gates"] for issue in gate["issues"]]
    if any(missing.values()):
        errors.append("missing complete package trials")
    status = "failed" if replay["release_blocked"] or conflicts else "passed"
    if any(missing.values()) and not conflicts:
        status = "blocked"
    return dict(status=status, reason=". ".join(dict.fromkeys(errors)), expected=expected,
                excluded=excluded, missing=missing, conflicts=conflicts, gates=replay["gates"])


# The completion contract names the required IDs. Pin their meaning separately:
# neither changing a scenario nor exchanging two negative tests changes the set of IDs.
STANDALONE_SCENARIOS = {
    "loader_startup": ("L2", "standalone-loader-startup-direct-link"),
    "crt_objects": ("L2", "standalone-crt-object-set"),
    "tls": ("L2", "standalone-process-thread-tls"),
    "init_fini": ("L2", "standalone-init-fini-arrays"),
    "destructors": ("L2", "standalone-destructor-order"),
    "secure_execution_mode": ("L2", "standalone-secure-exec-auxv"),
    "symbol_version_nodes": ("L2", "standalone-versioned-symbol-exports"),
    "relocation_dlfcn_behavior": ("L3", "standalone-relocation-dlfcn"),
    "syscall_coverage": ("L3", "standalone-syscall-subset"),
    "arch_specific_obligations": ("L3", "standalone-cross-architecture"),
    "host_glibc_free_execution": ("L3", "standalone-zero-host-glibc"),
    "diagnostics": ("L2", "standalone-failure-diagnostics"),
    "real_program_standalone_smoke": ("L2", "standalone-real-program-smoke"),
    "cross_environment_evidence": ("L3", "standalone-cross-environment-matrix"),
}
STANDALONE_CONTROLS = {
    "l2-subset-manifest": "neg-l2-without-subset-manifest",
    "l2-versioned-symbol-subset": "neg-l2-symbol-count-only",
    "l2-host-dependency-allowlist": "neg-l2-unapproved-host-dependency",
    "l2-direct-link-smoke": "neg-l2-interpose-smoke-only",
    "l2-mode-perf-budget": "neg-l2-without-budget",
    "l2-diagnostics-claim-gate": "neg-l2-missing-diagnostics",
    "l3-crt-startup-tls-secure": "neg-l3-without-crt",
    "l3-rtld-symbol-relocation": "neg-l3-without-rtld",
    "l3-zero-host-glibc": "neg-l3-host-glibc-present",
    "l3-syscall-arch-matrix": "neg-l3-without-arch-matrix",
    "l3-native-hard-parts": "neg-l3-hard-parts-incomplete",
    "l3-workload-release-gate": "neg-l3-release-overclaim",
}


def replay_readiness(path):
    """Run the same readiness gate as the standalone completion contract, without replacing its logs."""
    import check_provenance_dag as dag

    env = dict(os.environ, FLC_STANDALONE_READINESS_MATRIX=str(path),
               FLC_STANDALONE_READINESS_LEVELS=str(REPLACEMENT_LEVELS))
    run = subprocess.run(["bash", "scripts/check_standalone_readiness_matrix.sh", "--replay-json"],
                         cwd=REPO_ROOT, env=env, capture_output=True, timeout=30)
    if run.returncode not in (0, 1) or not run.stdout:
        detail = run.stderr.decode(errors="replace").strip()
        raise ValueError(f"standalone readiness replay exited {run.returncode} — {detail[-300:]}")
    replay = dag.parse(run.stdout)
    dag.require(replay["status"] == ("fail" if run.returncode else "pass"),
                "standalone readiness exit disagrees with report")
    return replay


def standalone_readiness(commit, replacement):
    """Reconcile the v1 blocker inventory. Its declarations cannot certify a live run."""
    import check_provenance_dag as dag
    from ws8_build import matches_digest

    folder = REPO_ROOT / "tests/conformance"
    contract = folder / "standalone_readiness_matrix_completion_contract.v1.json"
    path = env_path("FLC_STANDALONE_READINESS_MATRIX", folder / "standalone_readiness_proof_matrix.v1.json")
    conflicts = []
    digests = {}

    def load(source, name):
        try:
            raw = source.read_bytes()
            digests[name] = hashlib.sha256(raw).hexdigest()
            return dag.parse(raw)
        except (OSError, ValueError) as exc:
            conflicts.append(f"{source.name} unreadable ({exc})")
            return {}

    def compare(label, ids, expected):
        if not isinstance(ids, list) or not all(isinstance(key, str) for key in ids):
            conflicts.append(f"invalid {label} IDs")
            return
        counts = Counter(ids)
        for key in sorted(expected - counts.keys()):
            conflicts.append(f"missing {label} {key}")
        for key, count in sorted(counts.items()):
            if count > 1:
                conflicts.append(f"duplicate {label} {key}")
            if key not in expected:
                conflicts.append(f"unexpected {label} {key}")

    def records(data, field, key, label, wanted):
        rows = data.get(field, [])
        if not isinstance(rows, list):
            conflicts.append(f"invalid {field}")
            rows = []
        valid = [row for row in rows if isinstance(row, dict) and isinstance(row.get(key), str)]
        if len(valid) != len(rows):
            conflicts.append(f"invalid {field} {key}")
        compare(label, [row[key] for row in valid], wanted)
        return valid

    required = load(contract, "contract").get("completion_debt_evidence", {}).get("required_matrix_contract", {})
    expected = set(STANDALONE_SCENARIOS)
    obligations = set(STANDALONE_CONTROLS)
    compare("contract proof", required.get("required_proof_row_ids", []), expected)
    compare("contract obligation", required.get("required_obligation_ids", []), obligations)
    inventory = load(path, "matrix")
    if load(REPLACEMENT_LEVELS, "levels") != replacement:
        conflicts.append("replacement levels changed before standalone replay")
    source = inventory.get("source_commit")
    if not commit or source not in ("current", commit):
        conflicts.append(f"stale standalone matrix source {source}, expected {commit}")
    if not required or any(inventory.get(k) != required.get(k) for k in ("schema_version", "bead")):
        conflicts.append("wrong standalone matrix schema or bead")
    policy = required.get("claim_policy_must_block")
    if not policy or inventory.get("claim_policy") != policy:
        conflicts.append("standalone claim_policy disagrees with completion contract")
    records(inventory, "readiness_levels", "level", "readiness level", {"L2", "L3"})
    compare("declared proof", inventory.get("required_proof_surfaces", []), expected)
    rows = records(inventory, "proof_rows", "proof_row_id", "proof", expected)
    blocked = {}
    for row in rows:
        key = row["proof_row_id"]
        if key not in expected:
            continue
        level, scenario = STANDALONE_SCENARIOS[key]
        for field, value in (("surface", key), ("scenario_id", scenario), ("replacement_level", level),
                             ("runtime_mode", "strict+hardened")):
            if row.get(field) != value:
                conflicts.append(f"{key} {field} must be {value}")
        missing = row.get("missing_evidence")
        if not isinstance(missing, list) or not all(isinstance(s, str) and s.strip() for s in missing):
            conflicts.append(f"{key} lacks explicit missing_evidence")
        elif missing:
            blocked[key] = missing

    entries = records(inventory, "obligations", "id", "obligation", obligations)
    pending = {}
    for row in entries:
        key = row["id"]
        if key not in obligations:
            continue
        if row.get("level") != key[:2].upper():
            conflicts.append(f"{key} wrong replacement level")
        records(row, "negative_claim_tests", "id", f"{key} negative control", {STANDALONE_CONTROLS[key]})
        if row.get("current_state") == "blocked":
            pending[key] = row.get("blocker_reason")
            if not isinstance(pending[key], str) or not pending[key].strip():
                conflicts.append(f"{key} lacks a blocker_reason")

    # A pass here confirms the inventory is consistent, even when all claims are blocked.
    replay = {}
    try:
        replay = replay_readiness(path)
        if replay["source_commit"] != commit:
            conflicts.append("standalone readiness replay source changed")
        for name in ("matrix", "levels"):
            if name not in digests or not matches_digest(replay["input_sha256"].get(name), digests[name]):
                conflicts.append(f"standalone readiness replay {name} changed or missing")
        for name in required.get("required_gate_checks", []):
            if replay["checks"].get(name) != "pass":
                conflicts.append(f"standalone readiness check {name} did not pass")
        conflicts.extend(replay["errors"])
        if replay["status"] != "pass" and not conflicts:
            conflicts.append("standalone readiness replay failed")
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        conflicts.append(f"cannot replay standalone readiness — {exc}")

    return dict(expected=sorted(expected), missing=sorted(expected - {r["proof_row_id"] for r in rows}),
                blocked=blocked, expected_obligations=sorted(obligations), blocked_obligations=pending,
                missing_obligations=sorted(obligations - {r["id"] for r in entries}),
                required_controls=STANDALONE_CONTROLS, conflicts=conflicts, matrix_source=source,
                contract=repo_relative(contract), evidence=repo_relative(path), input_sha256=digests,
                readiness=replay)


def replacement_check(matrix, replacement, commit):
    """A rounded zero percent can still conceal individual host-bound symbols."""
    inventory = standalone_readiness(commit, replacement)
    reasons = list(inventory["conflicts"])
    levels = [level for level in (replacement or {}).get("levels", []) if level["level"] == "L3"]
    full = levels[0] if len(levels) == 1 else {}
    hosted = sorted(row["symbol"] for row in (matrix or {}).get("symbols", [])
                    if row["status"] not in ("Implemented", "RawSyscall"))
    if not full:
        reasons.append("missing or duplicate L3 replacement level")
    elif (replacement["current_level"] != "L3" or replacement["release_tag_policy"]["current_release_level"] != "L3"
            or full["status"] != "achieved" or full.get("blockers")):
        reasons.append(f"L3 {full['status']}, current level {replacement['current_level']}")
    if not matrix or not matrix.get("symbols"):
        reasons.append("missing support_matrix.json symbols")
    elif hosted:
        reasons.append(f"{len(hosted)} non-native symbols including {hosted[0]}")
    if blocked := inventory["blocked"]:
        first = min(blocked)
        reasons.append(f"missing standalone evidence for {', '.join(sorted(blocked))}. {first} needs {blocked[first][0]}")
    if pending := inventory["blocked_obligations"]:
        reasons.append(f"blocked obligations {', '.join(sorted(pending))}")
    status = "blocked" if reasons else "passed"
    if inventory["conflicts"] and len(inventory["input_sha256"]) == 3:
        status = "failed"
    return dict(status=status, reason=". ".join(reasons), hosted=hosted, blockers=full.get("blockers", []),
                **inventory)


def binding_check(advancement):
    """Freeze the per-profile obligations before inspecting Phase 4 results."""
    import subsystem_advancement as phase4

    required = advancement["required"]
    remaining = {p.name: {} for p in phase4.census.CFG_PROFILES}
    for key, work in required.items():
        # A declaration with no qualified profile is unresolved on every target.
        membership = work["profiles"]
        if not isinstance(membership, dict) or membership.keys() - remaining.keys():
            raise ValueError(f"invalid binding profiles for {key}")
        for profile in membership or remaining:
            remaining[profile][key] = work["family"]
    profiles = {name: dict(required=len(keys), failed=0) for name, keys in remaining.items()}
    first_failures = {}
    reasons = []
    if advancement.get("evidence_error"):
        reasons.append(advancement["evidence_error"])
    seen = set()
    groups = set()
    for row in advancement["records"]:
        profile, family = row["profile"], row["family"]
        if (profile, family) in groups:
            raise ValueError(f"duplicate binding family {profile} {family}")
        groups.add((profile, family))
        if (profile not in profiles or not isinstance(row["expected"], list) or not row["expected"]
                or (row["observed"].keys() | row["failures"].keys()) - set(row["expected"])):
            raise ValueError(f"empty or unexpected binding set for {profile}")
        if type(row["denominator"]) is not int or row["denominator"] != len(row["expected"]):
            raise ValueError(f"wrong binding count for {profile} {family}")
        for key in row["expected"]:
            identity = (profile, key)
            if identity in seen:
                raise ValueError(f"duplicate binding {identity}")
            seen.add(identity)
            if key not in remaining[profile] or remaining[profile].pop(key) != family:
                raise ValueError(f"unexpected binding {identity} in {family}")
            if key in row["failures"]:
                reasons_for_key = row["failures"][key]
                if not reasons_for_key:
                    raise ValueError(f"empty failure record for {identity}")
                first_failures.setdefault(profile, f"{key} — {', '.join(reasons_for_key)}")
            else:
                work = required[key]
                if work["profiles"].get(profile, {}).get("kind") != "FUNC" or work.get("missing"):
                    raise ValueError(f"unresolved binding reported as qualified for {identity}")
                modes = row["observed"].get(key, {})
                if modes.keys() != set(phase4.dag.MODES) or any(
                    not arm["trace_id"] or not arm["cases"] or not arm["benchmarks"] or arm["failures"]
                    for arm in modes.values()
                ):
                    raise ValueError(f"missing or failed mode evidence for {identity}")
        profiles[profile]["failed"] += len(row["failures"])
        reasons.extend(row["inventory_errors"])
    for profile, counts in profiles.items():
        missing = remaining[profile]
        if missing:
            counts["missing"] = sorted(missing)
            counts["failed"] += len(missing)
            key = counts["missing"][0]
            first_failures.setdefault(profile, f"missing {key} in {missing[key]}")
        if not counts["required"] or counts["failed"]:
            first = first_failures.get(profile, "missing profile inventory")
            reasons.append(f"{profile} {counts['failed']}/{counts['required']} bindings unqualified. {first}")
    return dict(status="incomplete" if reasons else "passed", reason=". ".join(dict.fromkeys(reasons)),
                profiles=profiles, detail="subsystem_advancement.records")


def release_abi(library, arch, profile, artifact_sha, audit_sha):
    """A worker's self-consistent symbol list need not match the current version scripts."""
    from audit_abi_exports import library_report, library_report_bytes
    from ws8_build import matches_digest

    report = library_report(library, profile)
    if report["arch"] != arch or not matches_digest(artifact_sha, report["library_sha256"]):
        raise ValueError("release ELF identity changed during ABI replay")
    if errors := report["errors"]:
        raise ValueError(f"{len(errors)} release ABI errors, first was {errors[0]}")
    if not matches_digest(audit_sha, hashlib.sha256(library_report_bytes(report)).hexdigest()):
        raise ValueError("retained ABI audit differs from current source and ELF")
    return dict(profile=report["profile"], audit_sha256=audit_sha, **report["summary"])


def release_inputs(candidate):
    return (
        ("interpose", "x86_64", candidate),
        ("standalone", "x86_64", os.environ.get("WS8_E2E_X86_ARTIFACT")),
        ("standalone", "aarch64", os.environ.get("WS8_E2E_AARCH64_ARTIFACT")),
    )


def release_builds(candidate):
    """Replay the measured one-unit runs selected by the release and WS8 callers."""
    import ws8_build
    from subsystem_advancement import INPUT_ERRORS

    identity = None
    runs = {}
    seen = set()
    errors = []
    for flavor, arch, path in release_inputs(candidate):
        key = f"{flavor}-{arch}"
        run = runs[key] = dict(target=f"{arch}-unknown-linux-gnu", profile="release",
                               artifact=str(path) if path else None, status="blocked")
        try:
            if not path:
                variable = "X86" if arch == "x86_64" else "AARCH64"
                raise ValueError(f"missing WS8_E2E_{variable}_ARTIFACT")
            library = Path(path).resolve(strict=True)
            directory = library.parent.parent
            if flavor == "interpose":
                directory = directory.parent
                if library != directory / "cargo-target/release" / ws8_build.INTERPOSE_LIB:
                    raise ValueError("select the interpose library from a measured run")
                row = ws8_build.verify_interpose_build(directory)
                profile, audit_sha = "interpose", row["abi_audit_sha256"]
            else:
                if library != ws8_build.build_outputs(directory)[0]:
                    raise ValueError("select the standalone library from a measured run")
                if identity is None:
                    identity = ws8_build.source_identity()
                verified = ws8_build.verify_standalone_build(directory, identity, arch, 1)
                row = verified["measurement"]
                profile, audit_sha = "standalone-replace", verified["abi_audit_sha256"]
            if row["trace_id"] in seen:
                raise ValueError("reused build trace")
            run["abi"] = release_abi(library, arch, profile, row["artifact_sha256"], audit_sha)
            seen.add(row["trace_id"])
            run.update(status="passed", receipt=repo_relative(directory / "library_build.jsonl"),
                       **{field: row[field] for field in ("source_commit", "worker_id", "trace_id",
                                                        "peak_rss_kib", "wall_ms", "artifact_sha256")})
        except INPUT_ERRORS as exc:
            run["reason"] = str(exc)
            errors.append(f"{key} {exc}")
    return dict(status="blocked" if errors else "passed", reason=". ".join(errors), runs=runs)


# These guarantees have separate owners and execution paths. They cannot be
# inferred from the package campaign, a closed issue or a Phase 4 family.
INDEPENDENT_GOALS = {
    "interposition_and_startup": (31, 48, 49),
    "owned_services": (5, 6), "installed_workloads": (1, 9),
    "security": (46, 47), "soak_86400s": (100, 101),
    "controller_influence": (4, 106, 107), "fuzz_execution": (104, 105),
    "cli": (62, 63), "terminal": (64, 65), "unsafe_boundaries": (66, 67),
    "release_provenance": (68, 69), "theorem_scope_receipts": (114, 115),
    "portage_controls": (118, 119), "package_tests": (120, 123, 124),
    "comparison_sensitivity": (135, 136), "runtime_modes": (137, 138),
}
FULL_CHECKS = ("replacement", "release_builds", "bindings", "proofs", "theorem_scope", "gentoo", "steady_state",
               *INDEPENDENT_GOALS)


def independent_goals(commit):
    """Report what each retained receipt actually covers, independent of tracker status."""
    import check_provenance_dag as dag

    goals = {name: [f"bd-reality-202609-lx578q.{n}" for n in ids]
             for name, ids in INDEPENDENT_GOALS.items()}
    wanted = {key for ids in goals.values() for key in ids}
    tracker = {}
    with (REPO_ROOT / ".beads/issues.jsonl").open("rb") as stream:
        for line in stream:
            if b"bd-reality-202609-lx578q." not in line:
                continue
            row = dag.parse(line)
            key = row["id"]
            if key in wanted:
                dag.require(key not in tracker, f"duplicate tracker ID {key}")
                tracker[key] = dict(title=row["title"], status=row["status"])
    matrix = dag.parse((REPO_ROOT / "tests/conformance/verification_matrix.json").read_bytes())
    contracts = {}
    for entry in matrix["entries"]:
        key = entry["bead_id"]
        if key in wanted:
            dag.require(key not in contracts, f"duplicate verification entry {key}")
            contracts[key] = entry["row"]
    results = {}
    for name, ids in goals.items():
        rows = {}
        for key in ids:
            entry = contracts.get(key, {})
            contract = entry.get("closure_evidence", {})
            refs = entry.get("result_receipts", [])
            source = contract.get("source", {}).get("commit")
            kind = contract.get("evidence_class")
            # Closure receipts can establish unit execution. No supported closure
            # class by itself proves an installed or deployed release behavior.
            if key not in tracker:
                reason = "missing tracker requirement"
            elif not refs:
                reason = "missing execution receipt"
            elif source != commit:
                reason = f"receipt for {source} does not match {commit}"
            else:
                reason = f"{kind} receipt lacks independent release replay"
            rows[key] = dict(tracker=tracker.get(key), source_commit=source, evidence_class=kind,
                             receipts=refs, reason=reason,
                             replay_command=f"bash scripts/check_closure_gate.sh --admit {key}")
        results[name] = rows
    return results


STEADY_POLICY = "tests/conformance/perf_budget_policy.json"


def steady_requirements():
    """Derive coverage from the tracked symbol inventory, independently of captured rows."""
    import check_membrane_access as bench
    import check_provenance_dag as dag

    matrix = REPO_ROOT / "support_matrix.json"
    policy = REPO_ROOT / STEADY_POLICY
    baseline = REPO_ROOT / "tests/conformance/symbol_latency_baseline.v1.json"
    rows = dag.parse(matrix.read_bytes())["symbols"]
    classes = {row["symbol"]: row.get("perf_class") for row in rows}
    symbols = bench.STEADY_MEMORY + bench.STEADY_SCALARS
    dag.require(len(classes) == len(rows) and len(set(symbols)) == len(symbols)
                and all(classes.get(s) == "strict_hotpath" for s in symbols),
                "duplicate symbols or missing steady-state hot paths")
    hot = {s: c for s, c in classes.items() if c in ("strict_hotpath", "hardened_hotpath")}
    inventory = dag.parse(baseline.read_bytes())["symbols"]
    captured = {row["symbol"]: row["perf_class"] for row in inventory}
    dag.require(len(captured) == len(inventory) and captured.keys() == classes.keys()
                and hot == {s: c for s, c in captured.items() if c in ("strict_hotpath", "hardened_hotpath")},
                "steady-state support matrix and latency inventory disagree")
    required = sorted(hot)
    rules = dag.parse(policy.read_bytes())
    budgets = {mode: rules["budgets"]["strict_hotpath"][mode + "_mode_ns"] for mode in ("strict", "hardened")}
    guard = rules["variance_guardrails"]
    dag.require(budgets == {"strict": 20, "hardened": 200} and guard["max_repeat_runs"] == 10
                and guard["max_coefficient_of_variation_pct"] == 15 and guard["load_guard"]["enabled"] is True
                and guard["load_guard"]["max_load_factor"] == 0.85, "unexpected steady-state budget policy")
    buffers = [f"{symbol}-{kind}" for symbol in bench.STEADY_MEMORY for kind in ("stack", "heap")]
    return dict(required=required, uncovered=sorted(set(required) - set(symbols)),
                operations=buffers + list(bench.STEADY_SCALARS),
                lengths=list(bench.SHORT_LENGTHS), iterations=200_000, warmups=2, samples=guard["max_repeat_runs"],
                budgets=budgets, max_cv_pct=guard["max_coefficient_of_variation_pct"],
                max_load_factor=guard["load_guard"]["max_load_factor"], policy_sha256=dag.digest(policy),
                matrix_sha256=dag.digest(matrix), inventory_sha256=dag.digest(baseline),
                runner_sha256=dag.digest(Path(bench.__file__)))


def steady_plan(fixtures):
    import check_membrane_access as bench
    import check_provenance_dag as dag
    import ws8_build
    from startup_workload import host_libc

    name = "fixture_membrane_access"
    source, command = ws8_build.runtime_fixtures(fixtures)[name]
    probe, _, build = ws8_build.prepare_fixture(fixtures, source, name, command, reuse_only=True)
    host = host_libc().resolve(strict=True)
    return dict(steady_requirements(), probe=str(probe), caller=build, host=str(host),
                host_sha256=dag.digest(host), cpus=bench.steady_cpus())


def steady_scalar_reference(operation, iterations):
    """Derive GNU C-locale results independently of both loaded libraries."""
    import socket

    if operation in ("__errno_location", "__h_errno_location"):
        return [117, 239], iterations

    def value(c):
        byte = bytes([c & 255])
        if operation in ("btowc", "wctob"):
            return c if c < 128 else -1
        if operation in ("tolower", "__ctype_tolower_loc"):
            return -1 if c == -1 else byte.lower()[0]
        if operation in ("toupper", "__ctype_toupper_loc"):
            return -1 if c == -1 else byte.upper()[0]
        # GNU stores the twelve classification bits in network byte order.
        graph = 33 <= c <= 126
        tests = dict(isupper=byte.isupper(), islower=byte.islower(), isalpha=byte.isalpha(),
                     isdigit=byte.isdigit(), isxdigit=byte in b"0123456789ABCDEFabcdef",
                     isspace=byte.isspace(), isprint=32 <= c <= 126, isgraph=graph,
                     isblank=c in (9, 32), iscntrl=0 <= c < 32 or c == 127,
                     ispunct=graph and not byte.isalnum(), isalnum=byte.isalnum())
        if operation != "__ctype_b_loc" and operation not in tests:
            raise ValueError(f"unknown steady-state scalar {operation}")
        return socket.htons(sum(1 << bit for bit, (name, matches) in enumerate(tests.items())
                                if matches and operation in (name, "__ctype_b_loc")))

    if operation.startswith("__ctype_"):
        return [value(c) for c in range(-128, 256)], iterations
    values = [value(c) for c in range(-1, 256)]
    # The timed loop cycles through unsigned bytes only, casting WEOF/EOF to uint32_t.
    cycle = [v & 0xFFFFFFFF for v in values[1:]]
    rounds, tail = divmod(iterations, 256)
    return values, rounds * sum(cycle) + sum(cycle[:tail])


def steady_byte_reference(symbol, n):
    """Two call results, then the source and destination including all untouched bytes."""
    pattern = b"ad" * 32
    body = pattern[:n - 1] + b"B" if n else b""
    src = body + b"\0" + pattern[n + 1:]
    written = b""
    if symbol in ("argz_count", "argz_next"):
        if n > 1:
            src = src[:n // 2] + b"\0" + src[n // 2 + 1:]
        entries = src[:n + 1].split(b"\0")[:-1]
        results = [len(entries)] * 2 if symbol == "argz_count" else [0, len(entries[0]) + 1 if n > 1 else -1]
    elif symbol in ("memchr", "strchr", "index", "strpbrk", "strcasestr"):
        results = [body.find(b"B"), -1]
    elif symbol == "strchrnul":
        results = [src.index(b"B") if n else 0, n]
    elif symbol in ("memrchr", "strrchr", "rindex"):
        results = [body.rfind(b"a"), -1]
    elif symbol in ("memmem", "strstr"):
        results = [body.find(body[-2:] or b"B"), -1]
    elif symbol in ("strspn", "strcspn"):
        results = [len(body.rstrip(b"B")), n]
    elif symbol in ("bcmp", "strncmp", "strcoll", "strcasecmp", "strncasecmp"):
        other = body[:-1] + b"C" if n else b""
        if symbol in ("strcasecmp", "strncasecmp"):
            other = other.swapcase()
        written = other + b"\0"
        results = [int(n > 0), 0] if symbol == "bcmp" else ([-1, 1] if n else [0, 0])
    elif symbol in ("mempcpy", "memccpy", "strncpy", "stpncpy", "bcopy"):
        written = body
        end = -1 if symbol == "memccpy" and not n else n
        results = [0 if symbol == "strncpy" else end] * 2
    elif symbol in ("strcpy", "stpcpy", "strcat", "strncat", "strxfrm"):
        written = body + b"\0"
        results = [n if symbol in ("stpcpy", "strxfrm") else 0] * 2
    elif symbol in ("bzero", "explicit_bzero"):
        written = bytes(n)
    elif symbol == "swab":
        written = b"".join(bytes((b, a)) for a, b in zip(body[::2], body[1::2]))
    else:
        raise ValueError(f"unknown steady-state byte operation {symbol}")
    dst = written.ljust(64, b"g")
    if symbol in ("bcopy", "bzero", "explicit_bzero", "swab"):
        results = [dst[0]] * 2
    return [*results, *src, *dst]


def steady_wide_reference(symbol, n, iterations):
    """Model wchar_t element counts, returned offsets and every trailing element."""
    pattern = [0x03a9, 0x1f642] * 32
    if symbol == "wcswidth":
        pattern = [ord("a")] * 64  # Printable in the C locale.
    body = pattern[:n]
    if body:
        body[-1] = ord("B") if symbol == "wcswidth" else 0x4e2d
    src = body + [0] + pattern[n + 1:]
    dst = [0x25a1] * 64
    results = [0, 0]
    if symbol == "wcslen":
        results = [n, n]
    elif symbol in ("wcsnlen", "wcswidth"):
        results = [n, max(0, n - 1)]
    elif symbol in ("wcschr", "wmemchr"):
        results = [n - 1, -1]
    elif symbol == "wcsrchr":
        results = [max((j for j, c in enumerate(body) if c == 0x03a9), default=-1), -1]
    elif symbol == "wcsstr":
        results = [max(0, n - 2) if n else -1, -1]
    elif symbol in ("wcscmp", "wcsncmp", "wmemcmp"):
        dst[:n + 1] = body + [0]
        if n:
            dst[n - 1] += 1
            results = [-1, 0 if symbol == "wcsncmp" else 1]
    elif symbol in ("wcscat", "wcscpy"):
        dst[:n + 1] = body + [0]
    elif symbol == "wcsncpy":
        dst[:n] = body
        if n <= 62:
            dst[n:n + 2] = [0, 0]
    elif symbol == "wmemcpy":
        dst[:n] = body
    elif symbol == "wmemset":
        dst[:n] = [0x1f642] * n
    elif symbol == "wmemmove":
        # Right then left restores the first n elements. The last written
        # element at offset n retains the original value at n-1.
        dst = [0x1f642, 0x03a9] * 32
        dst[1:n + 1] = dst[:n]
        if iterations % 2 == 0:
            dst[:n] = dst[1:n + 1]
        results = [1, 0]
    else:
        raise ValueError(f"unknown steady-state wide operation {symbol}")
    return [*results, *src, *dst]


class SteadyLogError(ValueError):
    """Keep complete diagnostic observations without admitting an invalid run."""

    def __init__(self, observations):
        self.observations = observations
        errors = observations["rejected_logs"]
        first = errors[0]
        super().__init__(f"{len(errors)} rejected runtime logs, first {first['trial']} "
                         f"{first['case']}: {first['reason']}")


def steady_evidence(directory, plan, library, run_id):
    """Replay the ordered raw batches, including warmups and the launcher's PID for each log."""
    import check_membrane_access as bench
    import check_provenance_dag as dag
    import ws8_build

    raw = (directory / "samples.jsonl").read_bytes()
    lines = raw.splitlines()
    expected = list(bench.steady_trials(plan))
    dag.require(len(lines) == len(expected), f"steady-state expected {len(expected)} trials, got {len(lines)}")
    count = plan["iterations"]
    scalars = {op: steady_scalar_reference(op, count) for op in plan["operations"] if op in bench.STEADY_SCALARS}
    buffers = {(symbol, n): steady_byte_reference(symbol, n)
               for symbol in bench.STEADY_BYTE_VECTORS for n in plan["lengths"]}
    buffers.update({(symbol, n): steady_wide_reference(symbol, n, count)
                    for symbol in bench.STEADY_WIDE_VECTORS for n in plan["lengths"]})
    samples = defaultdict(list)
    logs = set()
    rejected = []
    for number, (index, operation, length, arm) in enumerate(expected):
        trial = f"{run_id}-{number}"
        row = dag.parse(lines[number])
        cmd = bench.steady_command(plan, library, operation, length, arm)
        pid = row["pid"]
        dag.require(row["trial"] == trial and row["command"] == cmd and row["arm"] == arm
                    and type(row["round"]) is int and row["round"] == index
                    and type(pid) is int and 0 < pid < 2**31 and type(row["exit_code"]) is int
                    and row["exit_code"] == 0 and row["stderr"] == "", f"steady-state launch mismatch {trial}")
        data = dag.parse(row["stdout"])
        checksum = count
        values = buffers.get((operation.partition("-")[0], length))
        if operation in scalars:
            values, checksum = scalars[operation]
        if values is not None:
            actual = data.get("values")
            label = f"steady-state values {trial} {arm}/{operation}"
            dag.require(isinstance(actual, list) and len(actual) == len(values), f"{label} missing or wrong length")
            for position, (got, want) in enumerate(zip(actual, values, strict=True)):
                if type(got) is not int or got != want:
                    if len(values) == 130:
                        section, offset = (("return", position) if position < 2 else
                                           ("source", position - 2) if position < 66 else ("destination", position - 66))
                        raise ValueError(f"{label} length {length} {section}[{offset}] expected {want}, got {got!r}")
                    first = {257: -1, 384: -128}.get(len(values), 0)
                    raise ValueError(f"{label} index {first + position} expected {want}, got {got!r}")
        else:
            checksum = bench.short_checksum(operation, length, count)
        provider = Path(plan["host"]) if arm == "host" else library
        dag.require(data["trial"] == trial and data["operation"] == operation
                    and all(type(data[k]) is int for k in ("length", "iterations", "checksum", "elapsed_ns",
                                                           "cpu", "pid", "math"))
                    and data["length"] == length and data["iterations"] == count and data["checksum"] == checksum
                    and data["elapsed_ns"] > 0 and data["cpu"] == bench.steady_cpu(plan, operation, length)
                    and data["pid"] == pid
                    and data["math"] == int(arm != "host") and Path(data["provider"]).samefile(provider),
                    f"steady-state sample mismatch {trial} {arm}/{operation}/{length}")
        if arm == "host":
            dag.require(row["log_sha256"] is None, f"unexpected host log {trial}")
        else:
            log = directory / f"{number}.jsonl"
            logs.add(log.name)
            dag.require(ws8_build.matches_digest(row["log_sha256"], dag.digest(log)),
                        f"steady-state log changed {trial}")
            try:
                account = ws8_build.fixture_runtime_accounting(log, arm, pid)
                dag.require(not any(account[k] for k in ("healing_attempts", "repair_decisions", "policy_denials",
                                                         "abi_denials")), f"steady-state repair or denial {trial}")
            except ValueError as exc:
                # The launch and byte results are still attributable. Keep
                # checking other processes, but invalidate even a bad warmup.
                rejected.append(dict(trial=trial, case=f"{arm}/{operation}/{length}", reason=str(exc)))
        if index >= 0:
            samples[operation, length, arm].append(data["elapsed_ns"])
    dag.require({p.name for p in directory.glob("*.jsonl")} == logs | {"samples.jsonl"},
                "unexpected steady-state logs")
    cases = bench.paired_overhead(samples, plan)
    for key in {entry["case"] for entry in rejected}:
        cases[key]["failures"].append("rejected runtime log")
    failures = [f"{key} {', '.join(case['failures'])}" for key, case in cases.items() if case["failures"]]
    observations = dict(trials=len(lines), mode_logs=len(logs) - len(rejected), rejected_logs=rejected,
                        raw_sha256=hashlib.sha256(raw).hexdigest(), cases=cases, failures=failures)
    if rejected:
        raise SteadyLogError(observations)
    return observations


def steady_replay(candidate, commit, builds, run_id):
    import check_membrane_access as bench
    import check_provenance_dag as dag
    from ws8_build import matches_digest
    from subsystem_advancement import INPUT_ERRORS

    result = dict(status="incomplete", measured_build=False, run_id=run_id, source_commit=commit,
                  plan=steady_requirements())
    pin = os.environ.get("FLC_GENTOO_RELEASE_LIBRARY")
    directory = os.environ.get("FLC_CLAIM_RECON_STEADY_FIXTURES")
    if not pin or not directory:
        return dict(result, reason="steady-state calls need FLC_GENTOO_RELEASE_LIBRARY and FLC_CLAIM_RECON_STEADY_FIXTURES")
    try:
        dag.require(re.fullmatch("[0-9a-f]{32}", run_id), "invalid steady-state run ID")
        library = candidate.resolve(strict=True)
        sha = dag.digest(library)
        dag.require(Path(pin).resolve(strict=True) == library and not re.search(r"[:\s]", str(library))
                    and matches_digest(os.environ.get("E2E_EXPECTED_LIBRARY_SHA256", sha), sha),
                    "conflicting steady-state pin")
        for key in ("FRANKENLIBC_LIB", "FRANKENLIBC_TEST_LIBRARY", "FRANKENLIBC_E2E_LIB_PATH",
                    "FRANKENLIBC_SMOKE_LIB_PATH"):
            if os.environ.get(key):
                dag.require(library.samefile(os.environ[key]), f"conflicting steady-state pin {key}")
        fixtures = Path(directory).resolve(strict=True)
        plan = steady_plan(fixtures)
        dag.require(not library.samefile(plan["host"]), "steady-state candidate is the host")
        result.update(candidate=str(library), lib_sha256=sha, fixtures=str(fixtures), plan=plan)
        measured = builds.get("runs", {}).get("interpose-x86_64", {})
        if measured.get("status") == "passed":
            dag.require(commit and measured["source_commit"] == commit and measured["artifact"] == str(candidate)
                        and matches_digest(measured["artifact_sha256"], sha),
                        "steady-state candidate differs from measured interposer")
            result.update(measured_build=True, build_trace=measured["trace_id"])
        result["load_factor"] = os.getloadavg()[0] / len(os.sched_getaffinity(0))
        dag.require(result["load_factor"] <= plan["max_load_factor"], "steady-state host overloaded")
        base = REPO_ROOT / "target/conformance"
        base.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="steady-claim-", dir=base))
        result.update(directory=repo_relative(root), evidence_path=repo_relative(root / "samples.jsonl"))
        bench.collect_steady(root, plan, library, run_id)
        log_error = None
        try:
            observations = steady_evidence(root, plan, library, run_id)
        except SteadyLogError as exc:
            observations = exc.observations
            log_error = str(exc)
        dag.require(plan == steady_plan(fixtures) and matches_digest(dag.digest(library), sha),
                    "steady-state inputs changed during measurement")
        result["observations"] = observations
        reasons = [] if result["measured_build"] else ["diagnostic only, missing current measured interposer"]
        if plan["uncovered"]:
            reasons.append(f"{len(plan['uncovered'])} hot paths outside this caller, first {plan['uncovered'][0]}")
        if log_error:
            reasons.append(log_error)
        failures = observations["failures"]
        if failures:
            cases = observations["cases"]
            first = next(case for case in cases.values() if case["failures"])
            reasons.append(f"{len(failures)} of {len(cases)} comparisons failed, first {failures[0]} "
                           f"(paired {first['paired_overhead_ns']:.3f} ns vs {first['budget_ns']} ns, "
                           f"max batch {first['max_batch_mean_ns']:.3f} ns, "
                           f"CV {first['cv_pct']:.2f}% vs {plan['max_cv_pct']}%)")
        status = "incomplete" if reasons else "passed"
        if failures and result["measured_build"]:
            status = "failed"
        if log_error:
            status = "blocked"
        return dict(result, status=status, reason=". ".join(reasons))
    except INPUT_ERRORS as exc:
        return dict(result, status="blocked", reason=f"{type(exc).__name__} {exc}")


def verify_steady_handoff(live, run_id, commit, library, interpose):
    import check_provenance_dag as dag
    from ws8_build import matches_digest

    dag.require(live.get("status") == "passed" and live.get("measured_build") is True
                and live["run_id"] == run_id and live["source_commit"] == commit
                and live["candidate"] == str(library) and matches_digest(live["lib_sha256"], interpose["artifact_sha256"])
                and live["build_trace"] == interpose["trace_id"], "missing or stale steady-state replay")
    plan = steady_plan(Path(live["fixtures"]))
    dag.require(not plan["uncovered"] and json.dumps(plan, sort_keys=True) == json.dumps(live["plan"], sort_keys=True)
                and type(live["load_factor"]) is float and 0 <= live["load_factor"] <= plan["max_load_factor"],
                "incomplete or changed steady-state plan")
    actual = steady_evidence(REPO_ROOT / live["directory"], plan, library, run_id)
    dag.require(not actual["failures"] and json.dumps(actual, sort_keys=True) == json.dumps(live["observations"], sort_keys=True),
                "steady-state handoff differs from trial evidence")


STARTUP_GATES = {
    "heavyweight_runtime_perf": ("scripts/check_heavyweight_runtime_perf.sh", 10, 2),
    "preload_e2e_battery": ("scripts/check_preload_e2e_battery.sh", 5, 1),
}


def startup_requirements(gate):
    """Freeze installed executables and the complete case order before launching either arm."""
    import startup_workload as startup
    import check_provenance_dag as dag

    heavy = gate == "heavyweight_runtime_perf"
    host = startup.host_libc().resolve(strict=True)
    programs = [host, Path("/bin/bash"), REPO_ROOT / "scripts/startup_workload.py",
                REPO_ROOT / STARTUP_GATES[gate][0]]
    if not heavy:
        import shutil
        for name in ("head", "env"):
            path = shutil.which(name)
            dag.require(path, f"startup needs {name}")
            programs.append(Path(path))
    cases = {}
    runtimes = set()
    for mode, name, label, argv, expected in startup.latency_cases(heavy):
        key = f"{mode}/{name}/{label}"
        dag.require(key not in cases, f"duplicate startup workload {key}")
        runtimes.add(name)
        static = startup.static_control(name, argv[0])
        cases[key] = dict(mode=mode, case_type=label, executable=argv[0],
                          executable_sha256=startup.file_digest(argv[0]),
                          command_sha256=startup.latency_command(argv),
                          budget_ppm=2_000_000 if name in ("ls", "cat", "echo") else 3_000_000,
                          coverage="static_control" if static else "dynamic",
                          **({"runtime": name} if heavy else {"binary": name}))
        if expected is not None:
            cases[key]["expected_output"] = hashlib.sha256(expected).hexdigest()
    dag.require({"python3", "perl"} <= runtimes, "startup needs python3 and perl")
    if not heavy:
        cases["strict/nonexistent/missing_binary"] = dict(
            mode="strict", binary="nonexistent", case_type="missing_binary")
    return dict(cases=cases, host=str(host), programs={str(p): dag.digest(p) for p in programs},
                unavailable_runtimes=sorted(set(startup.RUNTIMES) - runtimes))


def startup_fields(row, expected, key):
    import check_provenance_dag as dag

    for field, value in expected.items():
        dag.require(field in row and json.dumps(row[field], sort_keys=True) == json.dumps(value, sort_keys=True),
                    f"startup {key} {field} mismatch")


def startup_observation(row, key, case, samples, host, library):
    """Recompute every percentile and compare the unrounded times to the release budget."""
    import check_provenance_dag as dag

    def positive(value):
        return type(value) is int and value > 0

    if case["case_type"] == "missing_binary":
        ok = row["exit_code"] == 127
        startup_fields(row, dict(status="EXPECTED_FAIL" if ok else "FAIL",
                                 message="correctly_failed" if ok else "expected_exit_127",
                                 ratio_ppm=0 if ok else None), key)
        dag.require(type(row["exit_code"]) is int and (not ok or positive(row["latency_ns"])),
                    f"startup {key} invalid negative control")
        return dict(status=row["status"], reason="" if ok else f"exit {row['exit_code']} expected 127")
    if "samples_ns" not in row:
        # A failed command is a real observation, never a successful latency row.
        dag.require(row["status"] == "FAIL" and row.get("phase") in ("baseline", "preload")
                    and type(row["exit_code"]) is int and isinstance(row.get("message"), str) and row["message"],
                    f"startup {key} missing samples")
        return dict(status="FAIL", reason=f"{row['phase']} exit {row['exit_code']} {row['message']}")
    times, outputs, bindings = row["samples_ns"], row["sample_output_sha256"], row["bindings"]
    dynamic = case["coverage"] == "dynamic"
    phases = {"baseline", "preload"}
    dag.require(times.keys() == outputs.keys() == phases and bindings.keys() == (phases if dynamic else set()),
                f"startup {key} missing or extra arms")
    heavy = "runtime" in case
    digest = row["output_sha256"]
    dag.require(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest)
                and digest == case.get("expected_output", digest),
                f"startup {key} invalid output digest")
    # The binding probe is a separate pair. Its output may differ from
    # earlier timings for a live directory listing, but both arms must agree.
    expected = dict(exit_code=0, probe_output_sha256=dict(baseline=digest, preload=digest))
    for arm, provider in (("baseline", host), ("preload", str(library))):
        if dynamic:
            symbols = bindings[arm]
            dag.require({"malloc", "free"} <= symbols.keys()
                        and all(p == provider for p in symbols.values()), f"startup {key} {arm} provider mismatch")
        values, hashes = times[arm], outputs[arm]
        dag.require(isinstance(values, list) and len(values) == samples and all(map(positive, values)),
                    f"startup {key} {arm} invalid samples")
        dag.require(isinstance(hashes, list) and len(hashes) == samples and hashes == outputs["baseline"]
                    and all(isinstance(h, str) and re.fullmatch("[0-9a-f]{64}", h)
                            and h == case.get("expected_output", h) for h in hashes),
                    f"startup {key} {arm} output mismatch")
        ordered = sorted(values)
        if heavy:
            expected[f"{arm}_p50_ns"] = ordered[(samples - 1) // 2]
            expected[f"{arm}_p95_ns"] = ordered[(95 * samples - 1) // 100]
            expected[f"{arm}_p999_ns"] = max(values)
        else:
            expected[f"{arm}_p99_ns"] = ordered[(99 * samples - 1) // 100]
    tail = "p999_ns" if heavy else "p99_ns"
    base, pre = expected["baseline_" + tail], expected["preload_" + tail]
    ppm = pre * 1_000_000 // base
    passed = pre * 1_000_000 <= base * case["budget_ppm"]
    expected["status"] = "PASS" if passed else "FAIL"
    if heavy:
        expected["ratio_p999_ppm"] = ppm
    else:
        expected.update(ratio_ppm=ppm, latency_ns=pre, message="")
    startup_fields(row, expected, key)
    reason = "" if passed else f"{pre} ns vs {base} ns exceeds {case['budget_ppm']} ppm budget"
    return dict(status=expected["status"], reason=reason, baseline_ns=base, preload_ns=pre,
                ratio_ppm=ppm, budget_ppm=case["budget_ppm"], coverage=case["coverage"])


def startup_evidence(directory, gate, plan, library, sha, run_id, exit_code):
    """Read only fixed child outputs. Do not follow a JSONL path supplied by a report."""
    import check_provenance_dag as dag
    from ws8_build import matches_digest

    _, samples, warmups = STARTUP_GATES[gate]
    heavy = gate == "heavyweight_runtime_perf"
    path = directory / (gate + ".v1.json")
    dag.require(not path.is_symlink(), "unexpected startup report path")
    data = path.read_bytes()
    report = dag.parse(data)
    digests = {path.name: hashlib.sha256(data).hexdigest()}
    startup_fields(report, dict(schema_version=gate + ".v1", bead_id="bd-35hjg.4" if heavy else "bd-35hjg.7",
                                claim_run=run_id, lib_path=str(library), lib_sha256=sha, sample_count=samples,
                                warmup_runs=warmups, timeout_sec=10.0,
                                unavailable_runtimes=plan["unavailable_runtimes"]), gate)
    if heavy:
        rows = report["results"]
        dag.require("results_jsonl" not in report, "unexpected startup JSONL")
    else:
        raw = directory / "results.jsonl"
        dag.require("results" not in report and not raw.is_symlink() and report["results_jsonl"] == str(raw),
                    "unexpected startup results path")
        data = raw.read_bytes()
        digests[raw.name] = hashlib.sha256(data).hexdigest()
        rows = [dag.parse(line) for line in data.splitlines()]
    cases = plan["cases"]
    dag.require(isinstance(rows, list) and len(rows) == len(cases), f"startup {gate} incomplete case count")
    observed = {}
    for (key, case), row in zip(cases.items(), rows, strict=True):
        identity = {k: v for k, v in case.items() if k != "expected_output"}
        startup_fields(row, dict(claim_run=run_id, lib_sha256=sha, **identity), key)
        observed[key] = startup_observation(row, key, case, samples, plan["host"], library)
    failures = [f"{key} {obs['reason']}" for key, obs in observed.items() if obs["status"] == "FAIL"]
    startup_fields(report, dict(failures=len(failures), overall_status="fail" if failures else "pass"), gate)
    dag.require(type(exit_code) is int and exit_code == int(bool(failures)),
                f"startup {gate} runner exit disagrees with observations")
    dag.require(startup_requirements(gate) == plan and matches_digest(dag.digest(library), sha),
                "startup inputs changed")
    return dict(cases=observed, failures=failures, hashes=digests)


def startup_command(root, gate, run_id):
    match = re.fullmatch("[0-9a-f]{32}", run_id)
    if not match or gate not in STARTUP_GATES:
        raise ValueError("invalid startup gate or run ID")
    return ["/bin/bash", STARTUP_GATES[gate][0], "--out-dir", str(root / gate), "--claim-run"]


def startup_replay(candidate, commit, builds, run_id):
    """Run both existing gates on the explicit interposer without invoking a build."""
    import check_provenance_dag as dag
    import ws8_build
    from subsystem_advancement import INPUT_ERRORS

    result = dict(status="incomplete", run_id=run_id, source_commit=commit, measured_build=False,
                  gates={gate: {} for gate in STARTUP_GATES})
    pin = os.environ.get("FLC_GENTOO_RELEASE_LIBRARY")
    if not pin or os.environ.get("FLC_CLAIM_RECON_STARTUP") != "1":
        return dict(result, reason="live startup needs FLC_GENTOO_RELEASE_LIBRARY and FLC_CLAIM_RECON_STARTUP=1")
    try:
        library = candidate.resolve(strict=True)
        dag.require(library == Path(pin).resolve(strict=True), "startup candidate conflicts with explicit library")
        sha = dag.digest(library)
        result.update(candidate=str(library), lib_sha256=sha)
        measured = builds.get("runs", {}).get("interpose-x86_64", {})
        if measured.get("status") == "passed":
            dag.require(commit and measured["source_commit"] == commit and measured["artifact"] == str(candidate)
                        and ws8_build.matches_digest(measured["artifact_sha256"], sha),
                        "startup candidate differs from measured interposer")
            result.update(measured_build=True, build_trace=measured["trace_id"])
        env = ws8_build.probe_environment()
        env["FLC_CLAIM_RECON_RUN_ID"] = run_id
        env.setdefault("FRANKENLIBC_TEST_LIBRARY", str(library))
        env.setdefault("E2E_EXPECTED_LIBRARY_SHA256", sha)
        dag.require(Path(env["FRANKENLIBC_TEST_LIBRARY"]).resolve(strict=True) == library
                    and ws8_build.matches_digest(env["E2E_EXPECTED_LIBRARY_SHA256"], sha),
                    "conflicting startup library pins")
        # A developer's shortened smoke test must never become the release workload.
        for key in ("SAMPLE_COUNT", "WARMUP_RUNS", "TIMEOUT_SEC", "BASH_ENV", "ENV",
                    "PYTHON3_BUDGET_PPM", "PERL_BUDGET_PPM", "NODE_BUDGET_PPM"):
            env.pop(key, None)
        base = REPO_ROOT / "target/conformance"
        base.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="startup-claim-", dir=base))
        result["directory"] = repo_relative(root)
    except INPUT_ERRORS as exc:
        return dict(result, status="blocked", reason=f"{type(exc).__name__} {exc}")

    reasons = [] if result["measured_build"] else ["diagnostic only, missing current measured interposer"]
    for gate in STARTUP_GATES:
        item = result["gates"][gate]
        try:
            item["plan"] = startup_requirements(gate)
        except INPUT_ERRORS as exc:
            item.update(status="blocked", reason=str(exc))
    for gate in STARTUP_GATES:
        item = result["gates"][gate]
        if "plan" in item:
            try:
                # Construct argv from the fixed gate inventory, never from a report.
                command = startup_command(root, gate, run_id)
                item["command"] = command
                with (root / f"{gate}.log").open("xb") as log:
                    run = subprocess.run(command, cwd=REPO_ROOT, env=env, stdout=log, stderr=subprocess.STDOUT,
                                         timeout=65, check=False)
                item["exit_code"] = run.returncode
                if not (root / gate / (gate + ".v1.json")).is_file():
                    lines = (root / f"{gate}.log").read_text(errors="replace").strip().splitlines()
                    detail = lines[-1] if lines else "no startup report"
                    raise ValueError(f"runner exited {run.returncode} — {detail}")
                observed = startup_evidence(root / gate, gate, item["plan"], library, sha, run_id, run.returncode)
                item.update(observations=observed, status="failed" if observed["failures"] else "passed",
                            reason=". ".join(observed["failures"]))
            except INPUT_ERRORS as exc:
                item.update(status="blocked", reason=f"{type(exc).__name__} {exc}")
        if item["reason"]:
            reasons.append(f"{gate} {item['reason']}")
    statuses = {item["status"] for item in result["gates"].values()}
    verdict = next((s for s in ("blocked", "failed") if s in statuses), "incomplete" if reasons else "passed")
    return dict(result, status=verdict, reason=". ".join(reasons))


def verify_startup_handoff(live, run_id, commit, library, interpose):
    import check_provenance_dag as dag

    sha = interpose["artifact_sha256"]
    dag.require(live.get("status") == "passed" and live["measured_build"] is True
                and live["run_id"] == run_id and live["source_commit"] == commit
                and live["candidate"] == str(library) and live["lib_sha256"] == sha
                and live["build_trace"] == interpose["trace_id"] and live["gates"].keys() == STARTUP_GATES.keys(),
                "missing or stale startup replay")
    root = (REPO_ROOT / live["directory"]).resolve(strict=True)
    for gate, item in live["gates"].items():
        plan = startup_requirements(gate)
        directory = root / gate
        command = startup_command(root, gate, run_id)
        startup_fields(item, dict(plan=plan, command=command, status="passed", exit_code=0, reason=""), gate)
        observed = startup_evidence(directory, gate, plan, library, sha, run_id, 0)
        startup_fields(item, dict(observations=observed), gate)


ISA_GATE = "scripts/check_baseline_isa.sh"
ISA_CPUS = ("Nehalem", "qemu64")
ISA_SPEC = "tests/conformance/c_fixture_spec.json"


def isa_requirements(fixtures):
    """Freeze the checked-in spec and verify the actual caller builds before launch."""
    import check_provenance_dag as dag
    import ws8_build

    qemu = shutil.which("qemu-x86_64")
    dag.require(qemu and Path(qemu).is_absolute(), "baseline ISA needs qemu-x86_64")
    spec = dag.parse((REPO_ROOT / ISA_SPEC).read_bytes())
    callers = {}
    for row in spec["fixtures"]:
        source = REPO_ROOT / row["source"]
        ((name, command),) = ws8_build.fixture_commands(source, row)
        dag.require(name == row["id"] and name not in callers, f"invalid baseline ISA fixture {name}")
        _, _, callers[name] = ws8_build.prepare_fixture(fixtures, source, name, command, reuse_only=True)
    dag.require("fixture_malloc_stress" in callers, "missing baseline ISA stress fixture")
    files = (ISA_GATE, ISA_SPEC, "scripts/c_fixture_suite.sh", "scripts/startup_workload.py", "support_matrix.json",
             "scripts/ws8_build.py", "scripts/gentoo/log_parser.py", "scripts/gentoo/log_validator.py",
             "scripts/gentoo/log_stats.py")
    return dict(qemu=qemu, qemu_sha256=dag.digest(Path(qemu)), callers=callers,
                files={p: dag.digest(REPO_ROOT / p) for p in files})


def isa_program_evidence(work, library, plan, run_id):
    """Read the actual untraced output and loader traces for both arms of every case."""
    import check_provenance_dag as dag
    import startup_workload as startup

    corpus = work / "sort.in"
    dag.require(corpus.read_bytes() == b"pear\napple\nfig\n", "baseline ISA sort input changed")
    inputs = startup.isa_inputs(plan["qemu"], library, corpus)
    dag.require(inputs[plan["qemu"]] == plan["qemu_sha256"], "baseline ISA emulator changed")
    cases = [startup.IsaCase(cpu, argv, expected, mode) for cpu in ISA_CPUS
             for argv, expected in startup.isa_programs(corpus) for mode in ("strict", "hardened")]
    rows = (work / "programs.jsonl").read_bytes().splitlines()
    dag.require(len(rows) == len(cases), "incomplete baseline ISA programs")
    failures = []
    for number, case in enumerate(cases):
        row = dag.parse(rows[number])
        key = f"baseline ISA {case.cpu}/{case.mode}/{case.argv[0]}"
        startup_fields(row, dict(cpu=case.cpu, mode=case.mode, argv=case.argv, claim_run=run_id,
                                 library=str(library), qemu=plan["qemu"], inputs=inputs), key)
        for phase in ("run", "probe"):
            directory = work / f"guest-{number}-{phase}"
            if "error" in row[phase]:
                failures.append(f"{key} {phase} {row[phase]['error']}")
                continue
            observed = {}
            for arm, provider in (("host", startup.host_libc()), ("preload", library)):
                stdout = (directory / f"{arm}.stdout").read_bytes()
                stderr = (directory / f"{arm}.stderr").read_bytes()
                _, observed[arm] = startup.isa_observation(
                    arm, provider, case, phase == "probe", (row[phase][arm]["exit_code"], stdout, stderr))
            startup_fields(row, {phase: observed}, key)
            dag.require(observed["host"]["stdout_sha256"] == observed["preload"]["stdout_sha256"],
                        f"{key} {phase} guest output mismatch")
    return dict(cases=len(rows), sha256=dag.digest(work / "programs.jsonl"), failures=failures)


def isa_fixture_evidence(path, runner, plan, library, sha, run_id):
    import check_provenance_dag as dag
    from ws8_build import fixture_observation, matches_digest

    root = path.parent
    report = dag.parse(path.read_bytes())
    builds = root / "builds.json"
    callers = plan["callers"]
    fixtures = {f["id"]: f for f in dag.parse((REPO_ROOT / ISA_SPEC).read_bytes())["fixtures"]}
    dag.require(callers.keys() == fixtures.keys(), "baseline ISA caller set differs from spec")
    expected = {(name, mode) for name in fixtures for mode in ("strict", "hardened")}
    dag.require(path.name == "results.json" and dag.parse(builds.read_bytes()) == callers,
                "baseline ISA fixture builds changed")
    startup_fields(report, dict(claim_run=run_id, run_id=root.name, lib_path=str(library), lib_sha256=sha,
                                runner=runner, runner_sha256=plan["files"]["scripts/c_fixture_suite.sh"],
                                spec_sha256=plan["files"][ISA_SPEC], fixture_builds_sha256=dag.digest(builds),
                                total=len(expected)), "baseline ISA fixture suite")
    failures, outcomes, observations = [], {}, {}
    for row in report["fixtures"]:
        name, mode = row["name"], row["mode"]
        key = f"{mode}/{name}"
        dag.require((name, mode) in expected, f"unexpected or duplicate baseline ISA fixture {key}")
        expected.remove((name, mode))
        case = root / mode / name
        code = int((case / "exit_code").read_text())
        binary = dag.digest(root / "bin" / name)
        dag.require(matches_digest(callers[name]["executable_sha256"], binary), f"baseline ISA caller changed {name}")
        streams = {stream: dag.digest(case / f"{stream}.txt") for stream in ("stdout", "stderr")}
        startup_fields(row, dict(exit_code=code, source_sha256=callers[name]["source_sha256"],
                                 binary_sha256=binary, runtime_sha256=dag.digest(case / "runtime.jsonl"),
                                 pid_sha256=dag.digest(case / "pid.txt"),
                                 stdout_sha256=streams["stdout"], stderr_sha256=streams["stderr"],
                                 **{"pass": code == 0}), f"baseline ISA {key}")
        # A rehashed log or a valid summary from another process must not
        # suffice. Keep the actual cause when the runner returned 86.
        try:
            observations[key] = fixture_observation(case, fixtures[name], mode, library)
        except (OSError, ValueError) as exc:
            dag.require(code != 0, f"baseline ISA {key} {exc}")
            failures.append(f"{key} exit {code} ({exc})")
            outcomes[key] = streams
            continue
        if code:
            failures.append(f"{key} exit {code}")
        elif name == "fixture_malloc_stress":
            dag.require((case / "stdout.txt").read_bytes() ==
                        b"fixture_malloc_stress: PASS (3 tests) checksum=7534576072275484270\n"
                        and not (case / "stderr.txt").stat().st_size, f"baseline ISA stress output {key}")
        outcomes[key] = streams
    dag.require(not expected, f"missing baseline ISA fixtures {sorted(expected)}")
    startup_fields(report, dict(passes=len(outcomes) - len(failures), fails=len(failures)), "baseline ISA totals")
    return dict(path=repo_relative(path), sha256=dag.digest(path), cases=len(outcomes),
                observations=observations, failures=failures), outcomes


def isa_evidence(root, library, sha, plan, run_id, exit_code):
    """A successful process alone cannot establish what ran on either CPU."""
    import check_provenance_dag as dag
    from ws8_build import matches_digest

    log = (root / "gate.log").read_text(errors="replace")

    def field(pattern):
        matches = re.findall("^" + pattern + "$", log, re.M)
        dag.require(len(matches) == 1, f"missing or duplicate baseline ISA observation {pattern}")
        return matches[0]

    work = Path(field(r"artifacts=(.+)")).resolve(strict=True)
    dag.require(work.parent == root and field(r"lib=(.+)") == str(library)
                and matches_digest(field(r"sha256=(.+)"), sha) and matches_digest(sha, dag.digest(library)),
                "baseline ISA candidate changed")
    decoded = int(field(r"decoded_instructions=([1-9]\d*)"))
    functions, unlisted = map(int, field(r"functions_with_extensions=(\d+) unlisted=(\d+)"))
    exports, calls = map(int, field(r"math_abi_exports=([1-9]\d*) non_math_abi_math_calls=(\d+)"))
    programs = isa_program_evidence(work, library, plan, run_id)
    failures = list(programs["failures"])
    if unlisted or calls:
        failures.append(f"{unlisted} unlisted functions, {calls} internal math calls")
    suites = {}
    labels = ("native", *ISA_CPUS)
    dag.require(re.findall(r"^fixture_results\[([^]]+)\]=", log, re.M) == list(labels),
                "missing or unexpected baseline ISA CPU suite")
    for cpu in labels:
        path = Path(field(rf"fixture_results\[{cpu}\]=(.+)"))
        runner = "" if cpu == "native" else f"{plan['qemu']} -cpu {cpu}"
        suite, streams = isa_fixture_evidence(path, runner, plan, library, sha, run_id)
        suites[cpu] = suite
        failures.extend(f"{cpu}/{message}" for message in suite["failures"])
        if cpu == "native":
            reference = streams
        elif not suite["failures"] and not suites["native"]["failures"]:
            for key, result in streams.items():
                if result != reference[key]:
                    failures.append(f"{cpu}/{key} differs from native")
    summary = field(r"check_baseline_isa: (PASS|FAILED \(\d+\))")
    dag.require(type(exit_code) is int and exit_code == int(bool(failures)) and (summary == "PASS") == (not failures),
                "baseline ISA runner exit contradicts evidence")
    return dict(decoded_instructions=decoded, functions_with_extensions=functions, unlisted=unlisted,
                math_abi_exports=exports, non_math_abi_math_calls=calls, log_sha256=dag.digest(root / "gate.log"),
                programs=programs, suites=suites, failures=failures)


def isa_arguments(library, fixtures, measured):
    build = ["--measured", str(library.parents[2]), "1"] if measured else []
    return [*build, "--reuse-dir", str(fixtures)]


def isa_replay(candidate, commit, builds, run_id):
    """Run the actual gate on existing callers. A stale build is diagnostic only."""
    import check_provenance_dag as dag
    import ws8_build
    from subsystem_advancement import INPUT_ERRORS

    result = dict(status="incomplete", cpus=list(ISA_CPUS), run_id=run_id, source_commit=commit, measured_build=False)
    pin = os.environ.get("FLC_GENTOO_RELEASE_LIBRARY")
    directory = os.environ.get("FLC_CLAIM_RECON_ISA_FIXTURES")
    if not pin or not directory:
        return dict(result, reason="baseline ISA needs FLC_GENTOO_RELEASE_LIBRARY and FLC_CLAIM_RECON_ISA_FIXTURES")
    try:
        dag.require(re.fullmatch("[0-9a-f]{32}", run_id), "invalid baseline ISA run ID")
        library = candidate.resolve(strict=True)
        dag.require(Path(pin).resolve(strict=True) == library, "conflicting baseline ISA candidate")
        sha = dag.digest(library)
        result.update(candidate=str(library), lib_sha256=sha)
        measured = builds.get("runs", {}).get("interpose-x86_64", {})
        if measured.get("status") == "passed":
            dag.require(commit and measured["source_commit"] == commit and measured["artifact"] == str(candidate)
                        and ws8_build.matches_digest(measured["artifact_sha256"], sha),
                        "baseline ISA candidate differs from measured interposer")
            result.update(measured_build=True, build_trace=measured["trace_id"])
        for key in ("FRANKENLIBC_LIB", "FRANKENLIBC_TEST_LIBRARY", "FRANKENLIBC_E2E_LIB_PATH",
                    "FRANKENLIBC_SMOKE_LIB_PATH"):
            if os.environ.get(key):
                dag.require(library.samefile(os.environ[key]), f"conflicting baseline ISA pin {key}")
        dag.require(ws8_build.matches_digest(os.environ.get("E2E_EXPECTED_LIBRARY_SHA256", sha), sha),
                    "conflicting baseline ISA SHA-256")
        fixtures = Path(directory).resolve(strict=True)
        plan = isa_requirements(fixtures)
        base = REPO_ROOT / "target/conformance"
        base.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="isa-claim-", dir=base))
        args = isa_arguments(library, fixtures, result["measured_build"])
        result.update(directory=repo_relative(root), fixtures=str(fixtures), plan=plan)
        env = ws8_build.probe_environment()
        for key in ("BASH_ENV", "ENV", "V3_LIB", "FRANKENLIBC_MODE", "FRANKENLIBC_LOG"):
            env.pop(key, None)
        env.update(FLC_CLAIM_RECON_RUN_ID=run_id, LIB=str(library), E2E_EXPECTED_LIBRARY_SHA256=sha,
                   QEMU=plan["qemu"], QEMU_CPUS=" ".join(ISA_CPUS), TIMEOUT_SECONDS="60",
                   KEEP_ISA_ARTIFACTS="1", TMPDIR=str(root))
        with (root / "gate.log").open("xb") as log:
            process = subprocess.run(["/bin/bash", ISA_GATE, *args], cwd=REPO_ROOT, env=env, stdout=log,
                                     stderr=subprocess.STDOUT, timeout=180, check=False)
        result.update(command=process.args, exit_code=process.returncode)
        dag.require(isa_requirements(fixtures) == plan, "baseline ISA inputs changed during execution")
        observations = isa_evidence(root, library, sha, plan, run_id, process.returncode)
        result["observations"] = observations
        reasons = [] if result["measured_build"] else ["diagnostic only, missing current measured interposer"]
        reasons.extend(observations["failures"])
        status = "failed" if process.returncode else "incomplete" if reasons else "passed"
        return dict(result, status=status, reason=". ".join(reasons))
    except INPUT_ERRORS as exc:
        return dict(result, status="blocked", reason=f"{type(exc).__name__} {exc}")


def verify_isa_handoff(live, run_id, commit, library, interpose):
    import check_provenance_dag as dag

    sha = interpose["artifact_sha256"]
    directory = os.environ.get("FLC_CLAIM_RECON_ISA_FIXTURES")
    dag.require(directory and live.get("status") == "passed" and live["measured_build"] is True
                and live["run_id"] == run_id and live["source_commit"] == commit
                and live["candidate"] == str(library) and live["lib_sha256"] == sha
                and live["build_trace"] == interpose["trace_id"], "missing or stale baseline ISA replay")
    fixtures = Path(directory).resolve(strict=True)
    plan = isa_requirements(fixtures)
    expected = ["/bin/bash", ISA_GATE, *isa_arguments(library, fixtures, True)]
    startup_fields(live, dict(plan=plan, cpus=list(ISA_CPUS), command=expected,
                              fixtures=str(fixtures), exit_code=0, reason=""), "baseline ISA")
    root = (REPO_ROOT / live["directory"]).resolve(strict=True)
    observations = isa_evidence(root, library, sha, plan, run_id, 0)
    startup_fields(live, dict(observations=observations), "baseline ISA")


ROUTING_GATE = "scripts/check_runtime_math_routing_influence_e2e.sh"


def routing_evidence(directory, library, sha, exit_code):
    """Recompute every observation from the private child run, including failed controls."""
    import check_provenance_dag as dag
    import ws8_build
    from runtime_math_admission_gate import routing_observations

    report = dag.parse((directory / "routing.json").read_bytes())
    dag.require(report["schema_version"] == "runtime_math_routing_influence_report.v1"
                and report["bead_id"] == "bd-reality-202609-lx578q.4"
                and report["lib_path"] == str(library)
                and ws8_build.matches_digest(report["lib_sha256"], sha)
                and ws8_build.matches_digest(dag.digest(library), sha), "routing candidate changed")
    observed = routing_observations(directory)
    for field, expected in observed.items():
        # A JSON boolean compares equal to a Python integer. Compare the typed wire values.
        if json.dumps(report[field], sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise ValueError(f"routing {field} disagrees with raw trials")
    dag.require(isinstance(exit_code, int) and not isinstance(exit_code, bool)
                and exit_code == int(bool(observed["failures"])), "routing runner exit disagrees with observations")
    return observed


def routing_replay(candidate, commit, builds, run_id):
    """Only explicit opt-in can execute native code. Never compile during reconciliation."""
    import check_provenance_dag as dag
    import ws8_build
    from runtime_math_admission_gate import routing_trials
    from subsystem_advancement import INPUT_ERRORS

    fixtures = os.environ.get("FLC_CLAIM_RECON_ROUTING_FIXTURES")
    result = dict(status="incomplete", run_id=run_id, expected_trials=[row[0] for row in routing_trials()],
                  measured_build=False, source_commit=commit)
    if not fixtures or not os.environ.get("FLC_GENTOO_RELEASE_LIBRARY"):
        return dict(result, reason="live routing needs FLC_GENTOO_RELEASE_LIBRARY and "
                    "FLC_CLAIM_RECON_ROUTING_FIXTURES containing the RCH caller")
    try:
        library = candidate.resolve(strict=True)
        dag.require(library == Path(os.environ["FLC_GENTOO_RELEASE_LIBRARY"]).resolve(strict=True),
                    "routing candidate conflicts with explicit library")
        fixtures = Path(fixtures).resolve(strict=True)
        measured = builds.get("runs", {}).get("interpose-x86_64", {})
        sha = dag.digest(library)
        result.update(candidate=str(library), lib_sha256=sha, fixture_dir=repo_relative(fixtures))
        if measured.get("status") == "passed":
            dag.require(commit and measured["source_commit"] == commit and measured["artifact"] == str(candidate)
                        and ws8_build.matches_digest(measured["artifact_sha256"], sha),
                        "routing candidate differs from measured interposer")
            result.update(measured_build=True, build_trace=measured["trace_id"])
        env = ws8_build.probe_environment()
        env["FLC_FIXTURE_REUSE_DIR"] = str(fixtures)
        env.setdefault("FRANKENLIBC_TEST_LIBRARY", str(library))
        dag.require(Path(env["FRANKENLIBC_TEST_LIBRARY"]).resolve(strict=True) == library,
                    "conflicting routing library pins")
        env.setdefault("E2E_EXPECTED_LIBRARY_SHA256", sha)
        dag.require(ws8_build.matches_digest(env["E2E_EXPECTED_LIBRARY_SHA256"], sha), "routing SHA-256 pin mismatch")
        base = REPO_ROOT / "target/runtime_math_routing_influence_e2e"
        base.mkdir(parents=True, exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="claim-", dir=base))
        directory = root / "trials"
        log = root / "gate.log"
        result["log"] = repo_relative(log)
        with log.open("xb") as stream:
            run = subprocess.run(["bash", ROUTING_GATE, "--replay", directory], cwd=REPO_ROOT, env=env,
                                 stdout=stream, stderr=subprocess.STDOUT, timeout=120, check=False)
        result["exit_code"] = run.returncode
        if not (directory / "routing.json").is_file():
            lines = log.read_text(errors="replace").strip().splitlines()
            detail = lines[-1] if lines else "no routing report"
            raise ValueError(f"routing runner exited {run.returncode} — {detail}")
        name = "fixture_routing_influence"
        source, command = ws8_build.runtime_fixtures(directory)[name]
        _, _, caller = ws8_build.prepare_fixture(fixtures, source, name, command, reuse_only=True)
        dag.require(ws8_build.matches_digest(caller["executable_sha256"], dag.digest(directory / name)),
                    "staged routing caller changed")
        result.update(caller=caller, evidence_path=repo_relative(directory / "routing.json"))
        observed = routing_evidence(directory, library, sha, run.returncode)
        result["observations"] = observed
    except INPUT_ERRORS as exc:
        return dict(result, status="blocked", reason=f"{type(exc).__name__} {exc}")

    reason = "" if result["measured_build"] else "diagnostic only, missing current measured interposer"
    if failures := observed["failures"]:
        reason = ". ".join(filter(None, (reason, f"{len(failures)} routing failures")))
        reason += "\n\n" + "\n".join(f"- {failure}" for failure in failures)
        return dict(result, status="failed", reason=reason)
    return dict(result, status="incomplete" if reason else "passed", reason=reason)


def scoped_report(report, scope, matrix, replacement):
    """Add the requested decision without changing the historical consistency snapshot."""
    import generate_proof_obligations_binder as binder
    import subsystem_advancement as phase4
    from gentoo import release_gate

    report["scope"] = scope
    if "FLC_CLAIM_RECON_OUTPUT" in os.environ:
        report["report_artifact_path"] = repo_relative(Path(os.environ["FLC_CLAIM_RECON_OUTPUT"]))
    if scope == "bounded":
        report["excluded"] = list(FULL_CHECKS)
        return

    candidate = env_path("FLC_GENTOO_RELEASE_LIBRARY", REPO_ROOT / "target/release/libfrankenlibc_abi.so")
    data = env_path("FLC_GENTOO_RELEASE_DATA", REPO_ROOT / "artifacts/gentoo-tests")
    run_id = os.environ.get("FLC_CLAIM_RECON_RUN_ID") or secrets.token_hex(16)
    checks = {}
    findings = []

    def check(name, path, command, read):
        try:
            result = read()
        except phase4.INPUT_ERRORS as exc:
            result = dict(status="blocked", reason=f"{type(exc).__name__} {exc}")
        source = result.get("evidence_path", repo_relative(path))
        checks[name] = dict(result, evidence_path=source, replay_command=command)
        if result["status"] != "passed":
            findings.append(dict(category="full_claim", field=name, source=source, severity="error",
                                 message=f"{name} {result['status']} — {result['reason']}"))

    def bindings():
        if not matrix:
            raise ValueError(f"missing support inventory {SUPPORT_MATRIX}")
        if "subsystem_advancement" not in report:
            report["subsystem_advancement"] = phase4.decisions(REPO_ROOT, matrix, candidate)
        return binding_check(report["subsystem_advancement"])

    def theorem_scope():
        coverage = binder.source_coverage(phase4.dag.parse(binder.COMMITTED_PATH.read_bytes()),
                                          REPO_ROOT, checks["proofs"])
        for row in coverage["requirements"]:
            if row["residual"]:
                coverage["reason"] += (
                    f". {row['source_id']} in {row['document']} at line {row['span'][0]}"
                    f" needs {row['residual']} ({row['issue']})"
                )
                break
        return coverage

    try:
        commit = release_gate.source_commit()
    except (OSError, subprocess.SubprocessError) as exc:
        commit = None
        findings.append(dict(category="full_claim", field="source", source=".git", severity="error",
                             message=f"Cannot identify source revision — {exc}"))
    overrides = [f"{key}={os.environ[key]}" for key in
                 ("FLC_STANDALONE_READINESS_MATRIX", "FLC_CLAIM_RECON_REPLACEMENT_LEVELS") if key in os.environ]
    command = ["bash", "scripts/check_replacement_levels.sh", "--scope", "full"]
    check("replacement", REPLACEMENT_LEVELS, shlex.join(["env", *overrides, *command] if overrides else command),
          lambda: replacement_check(matrix, replacement, commit))
    check("release_builds", candidate, "python3 scripts/claim_reconciliation.py --scope full",
          lambda: release_builds(candidate))
    check("proofs", REPO_ROOT / "tests/conformance/proof_obligations_binder.v1.json",
          "bash scripts/check_proof_obligations.sh", lambda: proof_check(commit))
    check("theorem_scope", binder.COMMITTED_PATH,
          "python3 scripts/gentoo/proof_binder_validator.py --scope full", theorem_scope)
    check("bindings", REPO_ROOT / phase4.dag.RECEIPTS,
          "python3 scripts/claim_reconciliation.py --advancement", bindings)
    check("gentoo", data / "summary.json",
          shlex.join(["python3", "scripts/gentoo/release_gate.py", "--level", "all",
                      "--data-dir", str(data), "--library", str(candidate)]),
          lambda: campaign_check(data, candidate))
    steady_command = shlex.join(["env", f"FLC_GENTOO_RELEASE_LIBRARY={candidate}"])
    if fixtures := os.environ.get("FLC_CLAIM_RECON_STEADY_FIXTURES"):
        steady_command += " " + shlex.quote(f"FLC_CLAIM_RECON_STEADY_FIXTURES={fixtures}")
    else:
        steady_command = ('dir="$(mktemp -d)" && bash scripts/rch_build_preflight.sh '
                          '--fixture-binary fixture_membrane_access "$dir" && '
                          + steady_command + ' FLC_CLAIM_RECON_STEADY_FIXTURES="$dir/build"')
    check("steady_state", REPO_ROOT / STEADY_POLICY,
          steady_command + " bash scripts/check_claim_reconciliation.sh --scope full",
          lambda: steady_replay(candidate, commit, checks["release_builds"], run_id))
    try:
        independent = independent_goals(commit)
    except phase4.INPUT_ERRORS as exc:
        independent = {name: {f"bd-reality-202609-lx578q.{n}": dict(reason=str(exc)) for n in ids}
                       for name, ids in INDEPENDENT_GOALS.items()}
    for name, rows in independent.items():
        first = next(iter(rows))
        result = dict(status="incomplete", required=rows,
                      reason=". ".join(f"{key} {row['reason']}" for key, row in rows.items()))
        command = f"bash scripts/check_closure_gate.sh --admit {first}"
        if name == "interposition_and_startup":
            # Keep full L1 smoke and steady-state performance independent.
            live = result["startup"] = startup_replay(candidate, commit, checks["release_builds"], run_id)
            isa = result["baseline_isa"] = isa_replay(candidate, commit, checks["release_builds"], run_id)
            if any(row["status"] == "blocked" for row in (isa, live)):
                result["status"] = "blocked"
            elif any(row["status"] == "failed" and row["measured_build"] for row in (isa, live)):
                result["status"] = "failed"
            location = live.get("directory", "scripts/startup_workload.py")
            result["reason"] = "\n\n".join(filter(None, (
                f"Startup {live['status']} in {location}.", live["reason"],
                f"Baseline ISA {isa['status']} in {isa.get('directory', ISA_GATE)}.", isa["reason"], result["reason"])))
            args = ["env", f"FLC_GENTOO_RELEASE_LIBRARY={candidate}", "FLC_CLAIM_RECON_STARTUP=1"]
            if fixtures := os.environ.get("FLC_CLAIM_RECON_ISA_FIXTURES"):
                args.append(f"FLC_CLAIM_RECON_ISA_FIXTURES={fixtures}")
            command = shlex.join([*args, "python3", "scripts/claim_reconciliation.py", "--scope", "full"])
        if name == "controller_influence":
            # The three production families do not cover the separate module
            # ablations, bootstrap/reentry and architecture requirements.
            live = result["routing"] = routing_replay(candidate, commit, checks["release_builds"], run_id)
            if live["status"] == "blocked" or (live["status"] == "failed" and live["measured_build"]):
                result["status"] = live["status"]
            location = live.get("evidence_path", live.get("log", ROUTING_GATE))
            result["reason"] = "\n\n".join(filter(None, (f"Routing {live['status']} in {location}.",
                                                         live["reason"], result["reason"])))
            args = ["env", f"FRANKENLIBC_TEST_LIBRARY={candidate}"]
            if fixtures := os.environ.get("FLC_CLAIM_RECON_ROUTING_FIXTURES"):
                args.append(f"FLC_FIXTURE_REUSE_DIR={fixtures}")
            if sha := live.get("lib_sha256"):
                args.append(f"E2E_EXPECTED_LIBRARY_SHA256={sha}")
            command = shlex.join([*args, "bash", ROUTING_GATE])
        check(name, REPO_ROOT / "tests/conformance/verification_matrix.json", command, lambda: result)
    enrich_findings(findings)
    for finding in findings:
        if finding["field"] in checks:
            finding["remediation"] = checks[finding["field"]]["replay_command"]
    report["full_claim"] = dict(run_id=run_id,
                               source_commit=commit, candidate=repo_relative(candidate), checks=checks,
                               consistency_status=report["status"])
    if findings:
        report["status"] = "fail"
    report["findings"].extend(findings)
    report["summary"]["errors"] += len(findings)
    report["summary"]["total_findings"] = len(report["findings"])
    report["owner_summary"] = build_owner_summary(report["findings"])


def read_full_claim(output, run_id, candidate, commit, exit_code):
    """Validate the specific child decision even if another run published to the same path."""
    import check_provenance_dag as dag
    from ws8_build import matches_digest

    report = dag.parse(output.read_bytes())
    full = report["full_claim"]
    dag.require(report["scope"] == "full" and report["report_artifact_path"] == repo_relative(output)
                and full["run_id"] == run_id, "stale or unrelated full claim report")
    dag.require(full["source_commit"] == commit and full["candidate"] == repo_relative(candidate),
                "full claim source or candidate mismatch")
    checks = full["checks"]
    missing = sorted(set(FULL_CHECKS) - checks.keys())
    extra = sorted(checks.keys() - set(FULL_CHECKS))
    dag.require(not missing and not extra, f"full claim missing {missing}, unexpected {extra}")
    errors = [f"{row['source']} — {row['message']}" for row in report["findings"]
              if row["severity"] in ("error", "critical")]
    if exit_code or report["status"] != "pass" or full["consistency_status"] != "pass" or errors:
        return errors or [f"full claim blocked in {output}"]
    for name, result in checks.items():
        dag.require(result["status"] == "passed", f"full claim did not pass {name}")
    summary = report["summary"]
    clean = all(type(summary[k]) is int and summary[k] == 0 for k in ("errors", "critical"))
    dag.require(clean and not report.get("excluded"), "contradictory full claim summary")
    # Recheck the caller's paths after all gates, including the package campaign, have finished.
    runs = checks["release_builds"]["runs"]
    inputs = release_inputs(candidate)
    dag.require(runs.keys() == {f"{kind}-{arch}" for kind, arch, _ in inputs}, "wrong full claim build set")
    for kind, arch, path in inputs:
        key = f"{kind}-{arch}"
        measured = runs[key]
        dag.require(path and measured["artifact"] == str(path) and measured["status"] == "passed"
                    and measured["source_commit"] == commit
                    and matches_digest(measured["artifact_sha256"], dag.digest(REPO_ROOT / path)),
                    f"{key} full claim candidate changed since measurement")
    live = checks["controller_influence"].get("routing", {})
    interpose = runs["interpose-x86_64"]
    library = (REPO_ROOT / candidate).resolve(strict=True)
    dag.require(live.get("status") == "passed" and live["measured_build"] is True
                and live["run_id"] == run_id and live["source_commit"] == commit
                and live["candidate"] == str(library) and live["exit_code"] == 0
                and live["build_trace"] == interpose["trace_id"]
                and matches_digest(live["lib_sha256"], interpose["artifact_sha256"]),
                "missing or stale controller routing replay")
    evidence = REPO_ROOT / live["evidence_path"]
    dag.require(evidence.name == "routing.json", "unexpected routing evidence path")
    replayed = routing_evidence(evidence.parent, library, interpose["artifact_sha256"], live["exit_code"])
    dag.require(live["expected_trials"] == list(replayed["exit_codes"])
                and json.dumps(live["observations"], sort_keys=True) == json.dumps(replayed, sort_keys=True),
                "routing handoff differs from trial evidence")
    verify_startup_handoff(checks["interposition_and_startup"].get("startup", {}), run_id, commit, library, interpose)
    verify_isa_handoff(checks["interposition_and_startup"].get("baseline_isa", {}), run_id, commit, library, interpose)
    verify_steady_handoff(checks["steady_state"], run_id, commit, library, interpose)
    return []


def full_claim_failures(output, library=None):
    """Run the same reader for L3 consumers. Never accept a previous report after a runner error."""
    from gentoo import release_gate

    env = os.environ.copy()
    if library:
        env["FLC_GENTOO_RELEASE_LIBRARY"] = str(Path(library).resolve())
    candidate = Path(env.get("FLC_GENTOO_RELEASE_LIBRARY", REPO_ROOT / "target/release/libfrankenlibc_abi.so"))
    run_id = secrets.token_hex(16)
    env["FLC_CLAIM_RECON_RUN_ID"] = run_id
    try:
        output = output.resolve()
        run = subprocess.run(["bash", "scripts/check_claim_reconciliation.sh", str(output),
                              "--scope", "full"], cwd=REPO_ROOT, env=env, text=True,
                             capture_output=True, check=False, timeout=300)
        if run.returncode not in (0, 1):
            return [f"full claim runner exited {run.returncode} for {output} — {run.stderr.strip()}"]
        return read_full_claim(output, run_id, candidate, release_gate.source_commit(), run.returncode)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as exc:
        return [f"cannot replay full claim in {output} — {exc}"]


def scoped_markdown(report):
    """Render the already evaluated decision, including independent blockers."""
    scope = report["scope"]
    lines = [f"# FrankenLibC {scope} claim", "", f"Decision **{report['status']}**", ""]
    if scope == "bounded":
        lines += ["This check covers consistency of the published claims.", "",
                  "## Excluded checks", ""]
        lines.extend(f"- `{name}`" for name in report["excluded"])
    else:
        full = report["full_claim"]
        lines += [f"Run `{full['run_id']}`",
                  f"Source revision `{full['source_commit'] or 'unknown'}`",
                  f"Candidate `{full['candidate']}`",
                  f"Published claim consistency **{full['consistency_status']}**", ""]
        for name, result in full["checks"].items():
            lines += [f"## {name} — {result['status']}", ""]
            if result.get("reason"):
                lines += [result["reason"], ""]
            lines += [f"Evidence in `{result['evidence_path']}`", "",
                      "```bash", result["replay_command"], "```", ""]
            if name == "steady_state" and "plan" in result:
                plan = result["plan"]
                lines += [f"The inventory requires {len(plan['required'])} hot paths. "
                          f"The short-call fixture excludes {len(plan['uncovered'])}.", ""]
                if observed := result.get("observations"):
                    if rejected := observed.get("rejected_logs"):
                        lines += [f"Rejected {len(rejected)} runtime logs. Affected comparisons are diagnostic only.",
                                  "", "| Case | Rejected logs | First trial | First error |", "|---|---:|---|---|"]
                        grouped = defaultdict(list)
                        for item in rejected:
                            grouped[item["case"]].append(item)
                        for key, items in grouped.items():
                            reason = items[0]["reason"].replace("|", "&#124;").replace("\n", " ")
                            lines.append(f"| {key} | {len(items)} | {items[0]['trial']} | {reason} |")
                        lines.append("")
                    lines += [f"Ran {observed['trials']} processes and verified {observed['mode_logs']} mode logs. "
                              f"Each input used the same CPU across arms and rounds from {plan['cpus']}. "
                              "Each value measures a batch of warmed calls in nanoseconds per call. "
                              "Stack and heap lengths are in bytes. Scalar calls use length zero. "
                              "The caller checks the C locale and single-thread error slots. "
                              "Byte-vector cases retain both return observations and both 64-byte buffers. "
                              "Concatenation resets the destination to empty on each timed call. "
                              "Paired overhead uses the median of within-round differences. "
                              "These measurements do not establish single-call tail latency.", "",
                              "| Mode / operation / bytes | Pairs | Host | Candidate | Overhead | Budget | Max batch | CV % | Result |",
                              "|---|---:|---:|---:|---:|---:|---:|---:|---|"]
                    for key, case in observed["cases"].items():
                        values = ("host_ns", "candidate_ns", "paired_overhead_ns", "budget_ns", "max_batch_mean_ns", "cv_pct")
                        verdict = ", ".join(case["failures"]) or "pass"
                        lines.append(f"| {key} | {case['pairs']} | " + " | ".join(f"{case[k]:.3f}" for k in values)
                                     + f" | {verdict} |")
                    lines.append("")
                if plan["uncovered"]:
                    lines += ["### Hot paths outside the short-call fixture", "",
                              ", ".join(f"`{s}`" for s in plan["uncovered"]), ""]
            if isa := result.get("baseline_isa", {}).get("observations"):
                lines += ["### Baseline x86-64", "",
                          f"Decoded {isa['decoded_instructions']:,} instructions. "
                          f"Found {isa['unlisted']} unlisted functions and {isa['non_math_abi_math_calls']} "
                          f"internal math calls. Ran {isa['programs']['cases']} paired program cases "
                          f"with {len(isa['programs']['failures'])} failed comparisons.", "",
                          "| CPU | C cases | Failures | Results |", "|---|---:|---:|---|"]
                for cpu, suite in isa["suites"].items():
                    lines.append(f"| {cpu} | {suite['cases']} | {len(suite['failures'])} | `{suite['path']}` |")
                lines.append("")
            for gate, item in result.get("startup", {}).get("gates", {}).items():
                if cases := item.get("observations", {}).get("cases"):
                    tail = "Max" if gate == "heavyweight_runtime_perf" else "p99"
                    lines += [f"### {gate} · {tail} startup latency", "",
                              "| Mode / workload / case | Coverage | Host ns | Preload ns | Ratio ppm | Budget ppm | Result |",
                              "|---|---|---:|---:|---:|---:|---|"]
                    for key, row in cases.items():
                        fields = ("coverage", "baseline_ns", "preload_ns", "ratio_ppm", "budget_ppm", "status")
                        lines.append(f"| {key} | " + " | ".join(str(row.get(k, "—")) for k in fields) + " |")
                    lines.append("")
            if trials := result.get("routing", {}).get("observations"):
                lines += ["### Faults caught on the first access", "",
                          "Each count covers three buffers. The 256-byte malloc segments check every access. "
                          "The two arena cases test whether adverse history changes the check frequency.", "",
                          "The last two columns show the decision family after an adverse call with healing "
                          "mirrors enabled and disabled. A dash means the trial returned no usable row.", "",
                          "| Allocation | Operation | Adverse | Benign | Adverse, math off | Family, log on | Family, log off |",
                          "|---|---|---:|---:|---:|---|---|"]
                family_names = {1: "Allocator", 2: "StringMemory", 12: "IoFd", 13: "Socket"}
                for allocation, group in (("malloc 256 B", "interventions"),
                                          ("posix_memalign 256 B", "aligned_interventions"),
                                          ("malloc 32768 B", "large_interventions")):
                    for family, cases in trials[group].items():
                        counts = [str(cases.get("hardened_math_" + key, {}).get("caught_immediate", "—"))
                                  for key in ("on_adverse", "on_benign", "off_adverse")]
                        for suffix in ("", "_log_off"):
                            row = cases.get("hardened_math_on_adverse" + suffix, {})
                            actual = row.get("snap_family") if row.get("snap_ok") == 1 else None
                            counts.append(family_names.get(actual, str(actual) if actual is not None else "—"))
                        lines.append(f"| {allocation} | {family} | " + " | ".join(counts) + " |")
                lines.append("")
            if name == "replacement" and "blocked_obligations" in result:
                lines += [f"Standalone matrix in `{result['evidence']}`",
                          f"Required rows in `{result['contract']}`", ""]
                for key, reason in sorted(result["blocked_obligations"].items()):
                    lines.append(f"- `{key}` — {reason}")
                lines.append("")
            if result.get("unresolved_ids"):
                lines += ["### Unresolved requirements", ""]
                for row in result["requirements"]:
                    if row["residual"]:
                        lines.append(f"- `{row['source_id']}` ({row['relation']}, {row['status']}) "
                                     f"— {row['residual']} ({row['owner']}, {row['issue']})")
    other = [f for f in report["findings"] if f.get("category") != "full_claim"]
    if other:
        lines += ["", "## Consistency findings", ""]
        for finding in other:
            lines.append(f"- **{finding['severity']}** in `{finding['source']}` — {finding['message']}")
    return "\n".join(lines) + "\n"


def emit_report(report, args):
    if args.markdown:
        path = args.markdown
        try:
            output = Path(report["report_artifact_path"])
            if path.resolve() == output.resolve() or (path.exists() and output.exists() and path.samefile(output)):
                raise ValueError("JSON and Markdown must have different output paths")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(scoped_markdown(report), encoding="utf-8")
        except (OSError, ValueError) as exc:
            print(f"Cannot write Markdown report to {path} — {exc}", file=sys.stderr)
            sys.exit(2)
    json.dump(report, sys.stdout, indent=2)
    print()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--advancement", action="store_true",
                        help="report all Phase 4 obligations, including partial families")
    parser.add_argument("--scope", choices=("bounded", "full"),
                        help="report consistency with exclusions or require independent full replacement evidence")
    parser.add_argument("--markdown", type=Path, help="also write the scoped decision as Markdown")
    args = parser.parse_args()
    if args.markdown and not args.scope:
        parser.error("--markdown requires --scope bounded or --scope full")
    findings = []
    missing = []
    input_artifacts = [
        repo_relative(SUPPORT_MATRIX),
        repo_relative(REALITY_REPORT),
        repo_relative(REPLACEMENT_LEVELS),
        repo_relative(SMOKE_SUMMARY),
        repo_relative(HARD_PARTS),
        repo_relative(FEATURE_PARITY),
        repo_relative(README),
    ]

    # Load all artifacts
    matrix = load_json(SUPPORT_MATRIX)
    if not matrix:
        missing.append("support_matrix.json")

    reality = load_json(REALITY_REPORT)
    if not reality:
        missing.append("tests/conformance/reality_report.v1.json")

    replacement = load_json(REPLACEMENT_LEVELS)
    smoke_summary = load_json(SMOKE_SUMMARY)
    if not smoke_summary:
        missing.append("tests/conformance/ld_preload_smoke_summary.v1.json")
    hard_parts = load_json(HARD_PARTS)

    fp_text = FEATURE_PARITY.read_text(encoding="utf-8") if FEATURE_PARITY.exists() else ""
    readme_text = README.read_text(encoding="utf-8") if README.exists() else ""

    if missing:
        for m in missing:
            findings.append({
                "severity": "critical",
                "category": "missing_artifact",
                "source": m,
                "message": f"Critical artifact missing: {m}",
            })
        # Can't continue without ground truth
        enrich_findings(findings)
        report = {
            "schema_version": "v1",
            "bead": "bd-w2c3.10.1",
            "status": "error",
            "report_artifact_path": repo_relative(REPORT_ARTIFACT),
            "input_artifacts": input_artifacts,
            "owner_summary": build_owner_summary(findings),
            "findings": findings,
            "summary": {"errors": len(findings), "warnings": 0},
        }
        if args.scope:
            scoped_report(report, args.scope, matrix, replacement)
        emit_report(report, args)
        sys.exit(1 if args.scope == "full" else 2)

    # Build ground-truth counts from support_matrix
    matrix_counts = Counter()
    for sym in matrix.get("symbols", []):
        matrix_counts[sym.get("status", "unknown")] += 1
    matrix_counts["total"] = sum(matrix_counts.values())

    # Extract counts from markdown docs
    fp_counts = extract_md_counts(fp_text, "FEATURE_PARITY")
    readme_counts = extract_md_counts(readme_text, "README")

    # Run all checks
    check_count_consistency(findings, dict(matrix_counts), reality, replacement, fp_counts, readme_counts)
    check_replacement_levels(findings, dict(matrix_counts), replacement)
    check_replacement_level_text_consistency(findings, replacement, matrix)
    check_replacement_level_smoke_obligations(findings, replacement, smoke_summary)
    check_module_taxonomy(findings, matrix)
    check_hard_parts(findings, hard_parts, matrix)
    check_timestamp_consistency(findings, reality, matrix, hard_parts, replacement)
    check_readme_claims(findings, readme_text, dict(matrix_counts))
    check_readme_replacement_smoke_claims(findings, readme_text, replacement, smoke_summary)
    check_readme_smoke_summary_claims(findings, readme_text, smoke_summary)
    candidate = env_path("FLC_GENTOO_RELEASE_LIBRARY", REPO_ROOT / "target/release/libfrankenlibc_abi.so")
    advancement = check_feature_parity_done_claims(
        findings, fp_text, matrix, detailed=args.advancement,
        candidate=candidate if args.advancement else None)
    enrich_findings(findings)

    errors = sum(1 for f in findings if f["severity"] == "error")
    warnings = sum(1 for f in findings if f["severity"] == "warning")
    critical = sum(1 for f in findings if f["severity"] == "critical")

    report = {
        "schema_version": "v1",
        "bead": "bd-w2c3.10.1",
        "status": "pass" if errors == 0 and critical == 0 else "fail",
        "report_artifact_path": repo_relative(REPORT_ARTIFACT),
        "input_artifacts": input_artifacts,
        "ground_truth": {
            "source": "support_matrix.json",
            "generated_at": matrix.get("generated_at_utc", "unknown"),
            "total": matrix_counts["total"],
            **{status: matrix_counts[status] for status in SUPPORT_STATUSES},
        },
        "summary": {
            "critical": critical,
            "errors": errors,
            "warnings": warnings,
            "total_findings": len(findings),
        },
        "owner_summary": build_owner_summary(findings),
        "findings": findings,
    }

    if advancement is not None:
        report["subsystem_advancement"] = advancement
    if args.scope:
        scoped_report(report, args.scope, matrix, replacement)
    emit_report(report, args)
    sys.exit(0 if report["status"] == "pass" else 1)


if __name__ == "__main__":
    main()
