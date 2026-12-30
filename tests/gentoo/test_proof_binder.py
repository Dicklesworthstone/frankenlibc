#!/usr/bin/env python3
"""Tests for proof obligations binder validator (bd-5fw.4).

Validates:
- ObligationViolation and ObligationStatus models
- Obligation validation logic (evidence, gates, join keys, scope)
- Binder validation (schema, duplicates, full check)
- Report generation and schema
- Failure injection (missing artifacts, missing gates)
- CLI execution
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

REPO_ROOT = Path(__file__).resolve().parents[2]
VALIDATOR_SCRIPT = REPO_ROOT / "scripts" / "gentoo" / "proof_binder_validator.py"
BINDER_PATH = REPO_ROOT / "tests" / "conformance" / "proof_obligations_binder.v1.json"

import importlib.util

spec = importlib.util.spec_from_file_location("proof_binder_validator", str(VALIDATOR_SCRIPT))
pbv_mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
sys.modules["proof_binder_validator"] = pbv_mod
spec.loader.exec_module(pbv_mod)  # type: ignore[union-attr]

ObligationViolation = pbv_mod.ObligationViolation
ObligationStatus = pbv_mod.ObligationStatus
BinderValidationReport = pbv_mod.BinderValidationReport
CounterexampleWitness = pbv_mod.CounterexampleWitness
validate_obligation = pbv_mod.validate_obligation
validate_binder = pbv_mod.validate_binder
build_counterexample_witness = pbv_mod.build_counterexample_witness
file_sha256 = pbv_mod.file_sha256
parse_source_ref = pbv_mod.parse_source_ref
source_binder = pbv_mod.source_binder


class TestObligationViolation(unittest.TestCase):
    def test_to_dict(self) -> None:
        v = ObligationViolation(
            obligation_id="PO-01",
            violation_code="EVIDENCE_MISSING",
            message="Not found",
            remediation_hint="Create it",
        )
        d = v.to_dict()
        self.assertEqual(d["obligation_id"], "PO-01")
        self.assertEqual(d["violation_code"], "EVIDENCE_MISSING")
        self.assertIn("remediation_hint", d)

    def test_no_hint(self) -> None:
        v = ObligationViolation("PO-01", "CODE", "msg")
        d = v.to_dict()
        self.assertNotIn("remediation_hint", d)


class TestObligationStatus(unittest.TestCase):
    def test_valid(self) -> None:
        s = ObligationStatus(
            obligation_id="PO-01", statement="Test", category="core",
            evidence_found=1, gates_found=1,
        )
        self.assertTrue(s.valid)
        d = s.to_dict()
        self.assertEqual(d["obligation_id"], "PO-01")

    def test_invalid(self) -> None:
        s = ObligationStatus(
            obligation_id="PO-01", statement="Test", category="core",
            valid=False,
            violations=[ObligationViolation("PO-01", "CODE", "msg")],
        )
        self.assertFalse(s.valid)
        d = s.to_dict()
        self.assertEqual(len(d["violations"]), 1)


class TestValidateObligation(unittest.TestCase):
    def test_valid_obligation(self) -> None:
        ob = {
            "id": "PO-01",
            "statement": "Test theorem",
            "category": "core_safety",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertTrue(status.valid)
        self.assertEqual(status.evidence_found, 1)
        self.assertEqual(status.gates_found, 1)

    def test_planned_obligation_requires_owner_schema_and_command(self) -> None:
        ob = {
            "id": "PO-PLAN-MISSING",
            "statement": "Planned theorem",
            "status": "planned",
            "category": "core_safety",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertFalse(status.valid)
        codes = {v.violation_code for v in status.violations}
        self.assertIn("MISSING_OWNER", codes)
        self.assertIn("MISSING_ARTIFACT_SCHEMA", codes)
        self.assertIn("MISSING_VERIFICATION_COMMAND", codes)

    def test_planned_obligation_with_required_metadata_passes(self) -> None:
        ob = {
            "id": "PO-PLAN-OK",
            "statement": "Planned theorem",
            "status": "planned",
            "owner": "bd-w2c3.6.1",
            "artifact_schema": "proof_obligation_record.v1",
            "verification_command": "bash scripts/check_proof_binder.sh",
            "category": "core_safety",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertTrue(status.valid)

    def test_missing_evidence(self) -> None:
        ob = {
            "id": "PO-X",
            "statement": "Test",
            "category": "core",
            "evidence_artifacts": ["nonexistent/file.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertFalse(status.valid)
        self.assertEqual(status.evidence_missing, 1)
        codes = [v.violation_code for v in status.violations]
        self.assertIn("EVIDENCE_MISSING", codes)

    def test_missing_gate(self) -> None:
        ob = {
            "id": "PO-X",
            "statement": "Test",
            "category": "core",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["nonexistent/gate.sh"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertFalse(status.valid)
        codes = [v.violation_code for v in status.violations]
        self.assertIn("GATE_MISSING", codes)

    def test_missing_join_keys(self) -> None:
        ob = {
            "id": "PO-X",
            "statement": "Test",
            "category": "core",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": [],
            "scope": {"modes": ["strict"]},
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertFalse(status.valid)
        codes = [v.violation_code for v in status.violations]
        self.assertIn("MISSING_JOIN_KEYS", codes)

    def test_missing_scope(self) -> None:
        ob = {
            "id": "PO-X",
            "statement": "Test",
            "category": "core",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {},
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertFalse(status.valid)
        codes = [v.violation_code for v in status.violations]
        self.assertIn("MISSING_SCOPE", codes)

    def test_sha256_computed(self) -> None:
        ob = {
            "id": "PO-X",
            "statement": "Test",
            "category": "core",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=True)
        self.assertIn("tests/conformance/proof_obligations_binder.v1.json",
                       status.evidence_hashes)
        h = status.evidence_hashes["tests/conformance/proof_obligations_binder.v1.json"]
        self.assertIsNotNone(h)
        self.assertEqual(len(h), 64)  # SHA-256 hex digest

    def test_valid_source_ref(self) -> None:
        ob = {
            "id": "PO-SRC",
            "statement": "Source refs",
            "category": "core",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
            "source_refs": ["tests/conformance/proof_obligations_binder.v1.json:1"],
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertTrue(status.valid)
        self.assertEqual(status.source_refs_total, 1)
        self.assertEqual(status.source_refs_valid, 1)
        self.assertEqual(status.source_refs_invalid, 0)

    def test_missing_source_ref_file(self) -> None:
        ob = {
            "id": "PO-SRC",
            "statement": "Source refs",
            "category": "core",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
            "source_refs": ["does/not/exist.rs:10"],
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertFalse(status.valid)
        self.assertEqual(status.source_refs_total, 1)
        self.assertEqual(status.source_refs_valid, 0)
        self.assertEqual(status.source_refs_invalid, 1)
        codes = [v.violation_code for v in status.violations]
        self.assertIn("SOURCE_REF_MISSING_FILE", codes)

    def test_source_ref_line_out_of_range(self) -> None:
        ob = {
            "id": "PO-SRC",
            "statement": "Source refs",
            "category": "core",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
            "source_refs": ["tests/conformance/proof_obligations_binder.v1.json:999999"],
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertFalse(status.valid)
        codes = [v.violation_code for v in status.violations]
        self.assertIn("SOURCE_REF_BAD_LINE", codes)

    def test_source_ref_invalid_format(self) -> None:
        ob = {
            "id": "PO-SRC",
            "statement": "Source refs",
            "category": "core",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
            "source_refs": ["bad-format-without-line"],
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertFalse(status.valid)
        codes = [v.violation_code for v in status.violations]
        self.assertIn("SOURCE_REF_INVALID_FORMAT", codes)


class TestValidateBinder(unittest.TestCase):
    def test_real_binder(self) -> None:
        report = validate_binder(BINDER_PATH, REPO_ROOT, check_hashes=False)
        self.assertGreater(report.total_obligations, 0)

    def test_missing_binder(self) -> None:
        report = validate_binder(Path("/nonexistent"), REPO_ROOT)
        self.assertFalse(report.binder_valid)
        self.assertFalse(report.to_dict()["accepted"])

    def test_bad_schema(self) -> None:
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump({"schema_version": "v99"}, f)
            f.flush()
            report = validate_binder(Path(f.name), REPO_ROOT)
        self.assertFalse(report.binder_valid)
        self.assertFalse(report.to_dict()["binder_valid"])

    def test_duplicate_ids(self) -> None:
        binder = {
            "schema_version": "v1",
            "bead": "test",
            "obligations": [
                {"id": "PO-01", "statement": "A", "category": "c",
                 "evidence_artifacts": [], "gates": [],
                 "join_keys": ["k"], "scope": {"m": "v"}},
                {"id": "PO-01", "statement": "B", "category": "c",
                 "evidence_artifacts": [], "gates": [],
                 "join_keys": ["k"], "scope": {"m": "v"}},
            ],
        }
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(binder, f)
            f.flush()
            report = validate_binder(Path(f.name), REPO_ROOT, check_hashes=False)
        dup_violations = [
            v for o in report.obligations
            for v in o.violations if v.violation_code == "DUPLICATE_ID"
        ]
        self.assertGreater(len(dup_violations), 0)

    def test_failure_injection_missing_evidence(self) -> None:
        binder = {
            "schema_version": "v1",
            "bead": "test",
            "obligations": [
                {
                    "id": "PO-INJ",
                    "statement": "Injected failure",
                    "category": "test",
                    "evidence_artifacts": ["nonexistent/proof.json"],
                    "gates": ["nonexistent/gate.sh"],
                    "join_keys": ["gate=test"],
                    "scope": {"modes": ["strict"]},
                },
            ],
        }
        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(binder, f)
            f.flush()
            report = validate_binder(Path(f.name), REPO_ROOT, check_hashes=False)
        self.assertFalse(report.binder_valid)
        self.assertEqual(report.invalid_obligations, 1)
        codes = [
            v.violation_code for o in report.obligations for v in o.violations
        ]
        self.assertIn("EVIDENCE_MISSING", codes)
        self.assertIn("GATE_MISSING", codes)


class TestSourceCoverage(unittest.TestCase):
    def setUp(self) -> None:
        self.binder = json.loads(BINDER_PATH.read_text())

    def test_generator_preserves_every_binder_row_and_deferral(self) -> None:
        result = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts/generate_proof_obligations_binder.py")],
            text=True, capture_output=True, timeout=30, check=True,
        )
        self.assertEqual(json.loads(result.stdout), self.binder)
        self.assertEqual({ob["id"] for ob in self.binder["obligations"]},
                         {f"PO-{n:02}" for n in range(1, 25)})

    def test_solver_gate_requires_reviewed_scope_even_for_unexecuted_rows(self) -> None:
        rows = self.binder["obligations"]
        row = next(ob for ob in rows if ob["id"] == "PO-15")
        self.assertEqual(row["status"], "deferred")
        without = [ob for ob in rows if ob is not row]
        with tempfile.TemporaryDirectory() as tmp:
            def replay(label: str, obligations: list[dict]) -> subprocess.CompletedProcess:
                path = Path(tmp) / f"{label}.json"
                path.write_text(json.dumps(dict(self.binder, obligations=obligations)))
                return subprocess.run(
                    ["bash", str(REPO_ROOT / "scripts/check_proof_obligations.sh"), "--replay-json"],
                    env=dict(os.environ, FRANKENLIBC_PROOF_BINDER=str(path)), cwd=tmp,
                    text=True, capture_output=True, timeout=120,
                )

            for label, change in (
                ("missing", []),
                ("renamed", [dict(row, id="PO-99")]),
                ("statement", [dict(row, statement=rows[0]["statement"])]),
                ("owner", [dict(row, target_bead="unreviewed")]),
                ("scope", [dict(row, scope=rows[0]["scope"])]),
                ("wrong-location", [dict(row, source_refs=[
                    ref.split(":")[0] + ":1" for ref in row["source_refs"]
                ])]),
            ):
                with self.subTest(label=label):
                    failed = replay(label, without + change)
                    self.assertEqual(failed.returncode, 1, failed.stderr)
                    self.assertIn("proof scope review", failed.stderr)
                    self.assertEqual(failed.stdout, "")

            ordered = replay("reversed", list(reversed(rows)))
            self.assertEqual(ordered.returncode, 0, ordered.stderr)
            report = json.loads(ordered.stdout)
            summary = report["events"][-1]
            self.assertEqual(summary["source_requirements_reviewed"], 50)
            requirements = [r for r in report["events"] if r["event"] == "proof_source_requirement"]
            self.assertEqual(len(requirements), 50)
            by_id = {r["source_id"]: r for r in requirements}
            self.assertEqual(len(by_id), 50)
            self.assertEqual(summary["source_coverage"], "incomplete")
            self.assertEqual(summary["unresolved_ids"], sorted(by_id))
            self.assertEqual(sum(r["observed_status"] == "partial_sublemma" for r in requirements), 6)
            self.assertEqual(sum(r["observed_status"] == "scoped_proof" for r in requirements), 8)
            gap = by_id["plan.transition-entropy"]
            self.assertEqual(gap["mapped_ids"], [])
            self.assertEqual(gap["solver_invocations"], [])
            self.assertEqual(gap["observed_status"], "no_mapping")
            lemma = by_id["architecture.hardened-safety"]
            self.assertEqual(lemma["status"], "deferred")
            self.assertEqual(lemma["proof_scope"]["PO-02"]["partial_sublemma"]["id"], "PO-02a")
            self.assertTrue(lemma["solver_invocations"])
            scoped = by_id["architecture.admissibility"]
            self.assertEqual(scoped["relation"], "narrower")
            self.assertEqual(scoped["mapped_ids"], ["PO-05"])
            self.assertGreater(scoped["proof_scope"]["PO-05"]["observation"]["assertion_count"], 0)
            self.assertTrue(scoped["residual"])
            self.assertEqual(summary["source_documents"], {
                name: file_sha256(REPO_ROOT / name)
                for name in ("PLAN_TO_PORT_GLIBC_TO_RUST.md", "PROPOSED_ARCHITECTURE.md")
            })
            files = {ref.rsplit(":", 1)[0] for ob in rows for ref in ob.get("source_refs", [])}
            self.assertEqual(summary["source_files_sha256"], {
                name: file_sha256(REPO_ROOT / name) for name in files
            })
            for record in requirements:
                for evidence in record["proof_scope"].values():
                    cited = {ref.rsplit(":", 1)[0] for ref in evidence["source_refs"]}
                    self.assertEqual(evidence["source_files_sha256"], {
                        name: summary["source_files_sha256"][name] for name in cited
                    })
            self.assertEqual(summary["sublemmas_verified"], ["PO-01a", "PO-02a", "PO-03a"])
            self.assertEqual(summary["discharged_count"], 7)
            self.assertEqual(summary["deferred_count"], 17)
            executed = {row["obligation_id"] for row in report["execution"]["obligations"]}
            self.assertEqual(executed, {ob["id"] for ob in rows if ob["status"] == "discharged"})

    def test_source_reference_must_still_reach_the_reviewed_target(self) -> None:
        rows = self.binder["obligations"]
        row = next(ob for ob in rows if ob["id"] == "PO-24")
        refs = row["source_refs"]
        path, line = refs[0].rsplit(":", 1)
        lines = (REPO_ROOT / path).read_text().splitlines()
        self.assertIn("fn proof_siphash_collision_resistance_empirical(", lines[int(line) - 1])
        for bad_ref in (f"{path}:1", refs[1], f"{path}:0", f"{path}:308"):
            altered = dict(row, source_refs=[bad_ref, *refs[1:]])
            data = dict(self.binder, obligations=[altered if ob is row else ob for ob in rows])
            with self.subTest(reference=bad_ref):
                with self.assertRaisesRegex(ValueError, "PO-24"):
                    source_binder.source_coverage(data, REPO_ROOT)
                status = validate_obligation(altered, REPO_ROOT, check_hashes=False)
                self.assertFalse(status.valid)
                self.assertEqual(status.source_refs_invalid, 1)
                witness = build_counterexample_witness(status, altered, BINDER_PATH)
                self.assertEqual(witness.minimized_inputs["source_refs"], [bad_ref])

    def test_changed_body_with_unchanged_source_anchor_invalidates_replay(self) -> None:
        # PO-01 maps to two source requirements. PO-22 is binder-only.
        inputs = {ref.rsplit(":", 1)[0] for ob in self.binder["obligations"] for ref in ob.get("source_refs", [])}
        saved = {name: file_sha256(REPO_ROOT / name) for name in inputs}
        for module, before, after in (
            ("config", "return u8_to_level(cached);", "return SafetyLevel::Strict;"),
            ("galois", "let live_states = [", "let changed_states = ["),
        ):
            changed = f"crates/frankenlibc-membrane/src/{module}.rs"
            with self.subTest(module=module), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for name in inputs | {doc for doc, _ in source_binder.SECTIONS.values()}:
                    path = root / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    if name == changed:
                        text = (REPO_ROOT / name).read_text()
                        self.assertIn(before, text)
                        path.write_text(text.replace(before, after, 1))
                    else:
                        path.symlink_to(REPO_ROOT / name)
                current = source_binder.source_coverage(self.binder, root)
                self.assertEqual(len(current["unresolved_ids"]), 50)
                with self.assertRaisesRegex(ValueError, "changed proof source.*" + module):
                    source_binder.source_coverage(self.binder, root, {"source_files_sha256": saved})

    def test_source_reference_order_and_updated_line_numbers_are_not_identity(self) -> None:
        row = next(ob for ob in self.binder["obligations"] if ob["id"] == "PO-22")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in {ref.rsplit(":", 1)[0] for ref in row["source_refs"]}:
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                prefix = "\n" if name.endswith(".rs") else ""
                target.write_text(prefix + (REPO_ROOT / name).read_text())
            with self.assertRaisesRegex(ValueError, "PO-22"):
                source_binder.check_source_anchors({"PO-22": row}, root)
            moved = []
            for ref in reversed(row["source_refs"]):
                name, line = ref.rsplit(":", 1)
                moved.append(f"{name}:{int(line) + 1}" if name.endswith(".rs") else ref)
            source_binder.check_source_anchors({"PO-22": dict(row, source_refs=moved)}, root)

    def test_independent_statement_review(self) -> None:
        coverage = source_binder.source_coverage(self.binder, REPO_ROOT)
        self.assertEqual(set(coverage["binder_only"]),
                         {"PO-18", "PO-19", "PO-20", "PO-22", "PO-23", "PO-24"})
        self.assertEqual(coverage["binder_only"]["PO-20"], "deferred")
        # Original ordinals are a convenient independent audit of this revision
        # only. Match on the actual text below, so reversing a list is harmless.
        cases = [
            ("PLAN_TO_PORT_GLIBC_TO_RUST.md", "## Proof Obligations (Must Exist Before Release)",
             [*range(1, 15), None, 15, 16, None, None, 17, 21]),
            ("PROPOSED_ARCHITECTURE.md", "### 3.3 Proof Targets",
             [1, 2, 3, *range(5, 15), None, 15, 16, None, None, 17, *([None] * 10)]),
        ]
        rows = coverage["requirements"]
        self.assertEqual(len(rows), 50)
        self.assertEqual(len(coverage["unresolved_ids"]), 50)
        for doc, heading, expected in cases:
            section = (REPO_ROOT / doc).read_text().split(heading + "\n", 1)[1].split("\n#", 1)[0]
            statements = re.findall(r"^(\d+)\. .+\n- (.+)$", section, re.MULTILINE)
            self.assertEqual(len(statements), len(expected))
            for ordinal, text in statements:
                row, = [r for r in rows if r["document"] == doc and r["statement"] == text]
                candidate = expected[int(ordinal) - 1]
                self.assertEqual(row["mapped_ids"], [f"PO-{candidate:02}"] if candidate else [])
                self.assertEqual(row["relation"] == "uncovered", candidate is None)
                self.assertTrue(row["owner"] and row["issue"] and row["next_probes"])
                self.assertTrue(row["residual"] and row["quantified_domain"] and row["assumptions"])
        by_id = {r["source_id"]: r for r in rows}
        self.assertEqual(by_id["plan.transition-entropy"]["overlap"], ["architecture.transition-entropy"])
        self.assertEqual(by_id["plan.interaction-coverage"]["relation"], "narrower")
        self.assertIn("minimum", by_id["plan.interaction-coverage"]["residual"])
        self.assertEqual(by_id["architecture.interaction-coverage"]["relation"], "exact")
        self.assertEqual(by_id["architecture.interaction-coverage"]["status"], "deferred")
        self.assertEqual(by_id["architecture.admissibility"]["relation"], "narrower")
        self.assertEqual(by_id["plan.rewrites"]["relation"], "narrower")

    def test_unmapped_probes_reach_the_named_membrane_tests(self) -> None:
        coverage = source_binder.source_coverage(self.binder, REPO_ROOT)
        modules = {
            "transition-entropy": "schrodinger_bridge",
            "topological-shift": "persistence",
            "rough-signature": "rough_path",
        }
        for row in coverage["requirements"]:
            if row["mapped_ids"]:
                continue
            with self.subTest(source_id=row["source_id"]):
                probe, = row["next_probes"]
                self.assertIn("rch exec --require-remote -- cargo test -p frankenlibc-membrane --lib ", probe)
                path = probe.split()[-1]
                target = row["source_id"].split(".")[1]
                if target in modules:
                    self.assertEqual(path, modules[target] + "::")
                else:
                    self.assertTrue(path.startswith("runtime_math::"))
                module = REPO_ROOT / "crates/frankenlibc-membrane/src" / path.removesuffix("::").replace("::", "/")
                self.assertIn("#[test]", module.with_suffix(".rs").read_text())
                self.assertEqual(row["observed_status"], "no_mapping")

    def test_nested_heading_cannot_hide_a_new_requirement(self) -> None:
        for doc, heading in source_binder.SECTIONS.values():
            with self.subTest(document=doc):
                level = heading.split()[0]
                text = (REPO_ROOT / doc).read_text().split(heading + "\n", 1)[1].split("\n#", 1)[0]
                section = heading + "\n" + text
                extra = "\n99. Additional theorem\n- Every route must satisfy a new property.\n"
                reviewed = source_binder.source_statements(section, heading)
                sibling = section + f"\n{level} Other section" + extra
                self.assertEqual(source_binder.source_statements(sibling, heading), reviewed)
                nested = section + f"\n{level}# More targets" + extra
                rows = source_binder.source_statements(nested, heading)
                self.assertEqual(rows[-1]["title"], "Additional theorem")

    def test_reorder_both_documents_then_change_one_qualifier(self) -> None:
        original = source_binder.source_coverage(self.binder, REPO_ROOT)
        self.binder["obligations"].reverse()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("crates", "scripts", "docs", "tests"):
                (root / name).symlink_to(REPO_ROOT / name, target_is_directory=True)
            for doc, heading in source_binder.SECTIONS.values():
                body = (REPO_ROOT / doc).read_text().split(heading + "\n", 1)[1].split("\n#", 1)[0]
                entries = re.findall(r"^\d+\. (.+\n- .+)$", body, re.MULTILINE)
                reordered = [f"{i}. {item}" for i, item in enumerate(reversed(entries), 1)]
                (root / doc).write_text(heading + "\n\n" + "\n\n".join(reordered))
            result = source_binder.source_coverage(self.binder, root)
            for before, after in zip(original["requirements"], result["requirements"], strict=True):
                for field in ("source_id", "statement_sha256", "mapped_ids", "relation", "overlap"):
                    self.assertEqual(before[field], after[field])
            for doc, old, new in [
                ("PLAN_TO_PORT_GLIBC_TO_RUST.md", "each API family", "one API family"),
                ("PROPOSED_ARCHITECTURE.md", "all reachable abstract states", "one state"),
                ("PROPOSED_ARCHITECTURE.md", "Conformal validity:", "Release gate qualification:"),
            ]:
                path = root / doc
                valid = path.read_text()
                path.write_text(valid.replace(old, new))
                with self.assertRaisesRegex(ValueError, "unreviewed or duplicate"):
                    source_binder.source_coverage(self.binder, root)
                report = validate_binder(BINDER_PATH, root, dry_run=True)
                self.assertTrue(any("unreviewed or duplicate" in error for error in report.errors))
                self.assertFalse(report.to_dict()["accepted"])
                path.write_text(valid)

    def test_dependency_changes_cannot_silently_expand_credit(self) -> None:
        rows = self.binder["obligations"]
        controller = next(ob for ob in rows if ob["id"] == "PO-05")
        deferred = next(ob for ob in rows if ob["id"] == "PO-20")
        for change in (
            dict(controller, scope={"modes": ["strict", "hardened"], "families": ["all"]}),
            dict(controller, gates=controller["gates"][:-1]),
            dict(controller, owner=""),
            dict(deferred, status="discharged"),
            dict(deferred, target_bead=""),
        ):
            altered = [change if ob["id"] == change["id"] else ob for ob in rows]
            with self.assertRaisesRegex(ValueError, "unreviewed binder"):
                source_binder.source_coverage(dict(self.binder, obligations=altered), REPO_ROOT)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            source_binder.source_coverage(dict(self.binder, obligations=rows[1:] + rows[-1:]), REPO_ROOT)

    def test_full_scope_rejects_partial_or_missing_execution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / "report.json"
            log = Path(tmp) / "requirements.jsonl"
            for scope, expected in (("bounded", 0), ("full", 1)):
                result = subprocess.run(
                    [sys.executable, str(VALIDATOR_SCRIPT), "--scope", scope, "--format", "json",
                     "--output", str(output), "--source-log", str(log)],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(result.returncode, expected, result.stderr)
                report = json.loads(output.read_text())
                self.assertTrue(report["binder_valid"])
                self.assertEqual(report["accepted"], scope == "bounded")
                self.assertEqual(report["source_coverage"]["status"], "incomplete")
                rows = [json.loads(line) for line in log.read_text().splitlines()]
                self.assertEqual(rows, report["source_coverage"]["requirements"])
                self.assertEqual(len(rows), 50)
                for row in rows:
                    self.assertIn(row["source_id"], report["source_coverage"]["unresolved_ids"])
                    self.assertEqual(len(row["span"]), 2)


class TestBinderValidationReport(unittest.TestCase):
    def test_empty(self) -> None:
        report = BinderValidationReport(timestamp="2025-01-01T00:00:00Z")
        d = report.to_dict()
        self.assertEqual(d["schema_version"], "v1")
        self.assertEqual(d["bead"], "bd-5fw.4")
        self.assertTrue(d["binder_valid"])

    def test_with_obligations(self) -> None:
        o = ObligationStatus(
            obligation_id="PO-01", statement="Test", category="core",
            evidence_found=1, gates_found=1,
        )
        ce = CounterexampleWitness(
            counterexample_id="CE-PO-01",
            obligation_id="PO-01",
            statement="Test",
            category="core",
            primary_violation_code="EVIDENCE_MISSING",
            primary_message="missing",
            remediation_hint="fix it",
            reproduction_command="python3 scripts/gentoo/proof_binder_validator.py",
        )
        report = BinderValidationReport(
            obligations=[o],
            counterexamples=[ce],
            timestamp="2025-01-01T00:00:00Z",
        )
        d = report.to_dict()
        self.assertEqual(d["total_obligations"], 1)
        self.assertEqual(d["valid_obligations"], 1)
        self.assertTrue(d["binder_valid"])
        self.assertEqual(len(d["counterexamples"]), 1)

    def test_markdown(self) -> None:
        o = ObligationStatus(
            obligation_id="PO-01", statement="Test theorem", category="core",
            valid=False,
            violations=[ObligationViolation("PO-01", "EVIDENCE_MISSING", "missing")],
        )
        ce = CounterexampleWitness(
            counterexample_id="CE-PO-01",
            obligation_id="PO-01",
            statement="Test theorem",
            category="core",
            primary_violation_code="EVIDENCE_MISSING",
            primary_message="missing",
            remediation_hint="create artifact",
            reproduction_command="python3 scripts/gentoo/proof_binder_validator.py",
        )
        report = BinderValidationReport(
            obligations=[o],
            counterexamples=[ce],
            timestamp="2025-01-01T00:00:00Z",
        )
        md = report.to_markdown()
        self.assertIn("Proof Obligations Binder", md)
        self.assertIn("PO-01", md)
        self.assertIn("Counterexamples", md)
        self.assertIn("CE-PO-01", md)


class TestCounterexampleWitness(unittest.TestCase):
    def test_to_dict(self) -> None:
        witness = CounterexampleWitness(
            counterexample_id="CE-PO-X",
            obligation_id="PO-X",
            statement="Theorem",
            category="core",
            primary_violation_code="GATE_MISSING",
            primary_message="missing gate",
            remediation_hint="add gate",
            reproduction_command="python3 scripts/gentoo/proof_binder_validator.py",
            minimized_inputs={"gates": ["scripts/missing.sh"]},
        )
        data = witness.to_dict()
        self.assertEqual(data["counterexample_id"], "CE-PO-X")
        self.assertEqual(data["minimized_inputs"]["gates"], ["scripts/missing.sh"])

    def test_build_counterexample_prefers_missing_evidence(self) -> None:
        obligation = {
            "id": "PO-CE",
            "statement": "Counterexample theorem",
            "category": "core",
            "evidence_artifacts": ["nonexistent/proof.json"],
            "gates": ["nonexistent/gate.sh"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
        }
        status = validate_obligation(obligation, REPO_ROOT, check_hashes=False)
        witness = build_counterexample_witness(status, obligation, BINDER_PATH)
        self.assertIsNotNone(witness)
        assert witness is not None
        self.assertEqual(witness.primary_violation_code, "EVIDENCE_MISSING")
        self.assertEqual(
            witness.minimized_inputs["evidence_artifacts"],
            ["nonexistent/proof.json"],
        )
        self.assertIn("proof_binder_validator.py", witness.reproduction_command)

    def test_build_counterexample_for_invalid_source_ref(self) -> None:
        obligation = {
            "id": "PO-CE-SRC",
            "statement": "Counterexample theorem",
            "category": "core",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {"modes": ["strict"]},
            "source_refs": ["missing/file.rs:19"],
        }
        status = validate_obligation(obligation, REPO_ROOT, check_hashes=False)
        witness = build_counterexample_witness(status, obligation, BINDER_PATH)
        self.assertIsNotNone(witness)
        assert witness is not None
        self.assertEqual(witness.primary_violation_code, "SOURCE_REF_MISSING_FILE")
        self.assertEqual(witness.minimized_inputs["source_refs"], ["missing/file.rs:19"])

    def test_build_counterexample_for_missing_scope(self) -> None:
        obligation = {
            "id": "PO-CE-SCOPE",
            "statement": "Counterexample theorem",
            "category": "core",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/gentoo/proof_binder_validator.py"],
            "join_keys": ["gate=test"],
            "scope": {},
        }
        status = validate_obligation(obligation, REPO_ROOT, check_hashes=False)
        witness = build_counterexample_witness(status, obligation, BINDER_PATH)
        self.assertIsNotNone(witness)
        assert witness is not None
        self.assertEqual(witness.primary_violation_code, "MISSING_SCOPE")
        self.assertEqual(witness.minimized_inputs["scope"], [])

    def test_rejects_all_family_algebraic_smt_proof_class_inflation(self) -> None:
        ob = {
            "id": "PO-INFLATED",
            "statement": "Inflated whole-library theorem",
            "status": "discharged",
            "category": "core_safety",
            "evidence_artifacts": ["tests/conformance/proof_obligations_binder.v1.json"],
            "gates": ["scripts/check_proof_obligations.sh"],
            "join_keys": ["gate=proof_obligations"],
            "scope": {"modes": ["strict"], "families": ["all"]},
            "mechanized_proof": {
                "method": "z3_smt_unsat_of_negation",
                "artifacts": [
                    {
                        "path": "docs/proofs/mechanized/po01_mode_immutability.smt2",
                        "sha256": "0" * 64,
                    }
                ],
            },
        }
        status = validate_obligation(ob, REPO_ROOT, check_hashes=False)
        self.assertFalse(status.valid)
        codes = {v.violation_code for v in status.violations}
        self.assertIn("PROOF_CLASS_INFLATION_SCOPE_MISMATCH", codes)

    def test_rejects_unbound_toy_loom_model(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            toy_loom = tmp_root / "crates/frankenlibc-membrane/tests/loom_toy_proofs.rs"
            toy_loom.parent.mkdir(parents=True, exist_ok=True)
            toy_loom.write_text(
                "use loom::sync::atomic::AtomicUsize;\n#[test] fn toy() {}\n",
                encoding="utf-8",
            )
            gate = tmp_root / "scripts/gate.sh"
            gate.parent.mkdir(parents=True, exist_ok=True)
            gate.write_text("#!/bin/sh\n", encoding="utf-8")
            ob = {
                "id": "PO-TOY-LOOM",
                "statement": "Toy loom claim",
                "status": "discharged",
                "category": "concurrency",
                "evidence_artifacts": ["crates/frankenlibc-membrane/tests/loom_toy_proofs.rs"],
                "gates": ["scripts/gate.sh"],
                "join_keys": ["gate=proof_obligations"],
                "scope": {"modes": ["strict", "hardened"], "families": ["ebr"]},
                "mechanized_proof": {
                    "method": "z3_smt_and_loom_concurrency_model_check",
                    "artifacts": [
                        {
                            "path": "crates/frankenlibc-membrane/tests/loom_toy_proofs.rs",
                            "sha256": "0" * 64,
                        }
                    ],
                },
            }
            status = validate_obligation(ob, tmp_root, check_hashes=False)
            self.assertFalse(status.valid)
            codes = {v.violation_code for v in status.violations}
            self.assertIn("UNBOUND_TOY_LOOM_MODEL", codes)


class TestFileSha256(unittest.TestCase):
    def test_existing_file(self) -> None:
        h = file_sha256(BINDER_PATH)
        self.assertIsNotNone(h)
        self.assertEqual(len(h), 64)

    def test_missing_file(self) -> None:
        h = file_sha256(Path("/nonexistent"))
        self.assertIsNone(h)


class TestParseSourceRef(unittest.TestCase):
    def test_parse_valid(self) -> None:
        parsed = parse_source_ref("crates/frankenlibc-core/src/errno/mod.rs:69")
        self.assertEqual(parsed, ("crates/frankenlibc-core/src/errno/mod.rs", 69))

    def test_parse_invalid(self) -> None:
        self.assertIsNone(parse_source_ref("missing-line"))
        self.assertIsNone(parse_source_ref("bad-line:abc"))
        self.assertIsNone(parse_source_ref("bad-line:0"))


class TestCLI(unittest.TestCase):
    def test_scope_reports_cannot_replace_reviewed_inputs(self) -> None:
        for path in (
            BINDER_PATH,
            REPO_ROOT / "tests/conformance/proof_binder_validation.v1.json",
            REPO_ROOT / "PLAN_TO_PORT_GLIBC_TO_RUST.md",
            REPO_ROOT / "PROPOSED_ARCHITECTURE.md",
            REPO_ROOT / "crates/frankenlibc-membrane/src/galois.rs",
            REPO_ROOT / "crates/frankenlibc-abi/src/runtime_policy.rs",
            REPO_ROOT / "scripts/check_proof_obligations.sh",
            REPO_ROOT / "docs/proofs/mechanized/verify_core_proofs.py",
            REPO_ROOT / "docs/proofs/mechanized/stdio_tables.smt2",
            REPO_ROOT / "target/conformance/proof_obligations_execution.report.json",
            REPO_ROOT / "target/conformance/proof_obligations_execution.log.jsonl",
            REPO_ROOT / "target/conformance/mechanized_solver_proofs.log.jsonl",
        ):
            with self.subTest(path=path):
                for outputs in ((path, None), (None, path)):
                    with self.assertRaisesRegex(ValueError, "aliases"):
                        pbv_mod.validate_report_paths(Path("other-binder.json"), *outputs)

    def test_scope_reports_reject_aliases_before_writing_either_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            binder = root / "binder.json"
            original = BINDER_PATH.read_bytes()
            binder.write_bytes(original)
            link = root / "link"
            link.symlink_to(binder)
            hardlink = root / "hardlink"
            hardlink.hardlink_to(binder)
            fresh = root / "new" / "report.json"
            for output, log in ((fresh, fresh), (link, fresh), (fresh, hardlink)):
                with self.subTest(output=output, log=log):
                    result = subprocess.run(
                        [sys.executable, str(VALIDATOR_SCRIPT), "--dry-run", "--binder", str(binder),
                         "--output", str(output), "--source-log", str(log)],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertRegex(result.stderr, "aliases|must be distinct")
                    self.assertFalse(fresh.parent.exists())
                    self.assertEqual(binder.read_bytes(), original)

    def test_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            output = Path(tmpdir) / "report.json"
            result = subprocess.run(
                [sys.executable, str(VALIDATOR_SCRIPT),
                 "--dry-run", "--format", "json",
                 "--no-hashes", "--output", str(output)],
                capture_output=True, text=True, timeout=30,
            )
            self.assertTrue(output.exists(), f"stderr: {result.stderr[-300:]}")
            data = json.loads(output.read_text())
            self.assertEqual(data["schema_version"], "v1")
            self.assertEqual(data["bead"], "bd-5fw.4")
            self.assertIn("obligations", data)
            self.assertIn("counterexamples", data)

    def test_terminal_mode(self) -> None:
        result = subprocess.run(
            [sys.executable, str(VALIDATOR_SCRIPT),
             "--dry-run", "--format", "terminal", "--no-hashes"],
            capture_output=True, text=True, timeout=30,
        )
        self.assertIn("Proof Obligations Binder", result.stdout)


if __name__ == "__main__":
    unittest.main()
