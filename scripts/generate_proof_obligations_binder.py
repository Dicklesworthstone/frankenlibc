#!/usr/bin/env python3
"""generate_proof_obligations_binder.py — bd-3yr14.5

Regenerates proof_obligations_binder.v1.json by validating and refreshing
the existing artifact:
- Validates that all evidence_artifacts exist
- Validates that all gates exist
- Validates that all source_refs point to existing files with valid lines
- Checks both source documents against the reviewed statement identities

The semantic content (proof obligation statements, scopes, categories) is
preserved from the committed artifact.
"""
import argparse
import hashlib
import hmac
import json
import re
from pathlib import Path
from typing import NamedTuple

from check_provenance_dag import parse

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent

COMMITTED_PATH = REPO_ROOT / "tests" / "conformance" / "proof_obligations_binder.v1.json"

SECTIONS = {
    "plan": ("PLAN_TO_PORT_GLIBC_TO_RUST.md", "## Proof Obligations (Must Exist Before Release)"),
    "architecture": ("PROPOSED_ARCHITECTURE.md", "### 3.3 Proof Targets"),
}


class Target(NamedTuple):
    key: str
    mapped_ids: tuple[str, ...]
    lane: str
    domain: str
    assumptions: str
    required_proof: str
    plan: str = ""
    architecture: str = ""
    modes: tuple[str, ...] = ("strict", "hardened")
    narrower: tuple[str, ...] = ()
    probe_module: str = ""


# Reviewed against the two sections at f1099c169. Pins cover the normalized
# title, a newline and the normalized statement. A shared key records overlap,
# never an implication. "Exact" compares the requested statements only. No
# cross-document implication has a checked certificate in this binder.
TARGETS = (
    Target("strict-refinement", ("PO-01",), "ABI", "all families and defined inputs",
           "same reference glibc ABI", "code-extracted return, errno and memory equivalence including GNU domains",
           "f190f18c06d2b19d1c94728b639774a8e2420f580fc2c55903523044e5c21425",
           "29ac8d25c4569c86938a31f07ed79f28cfb19008e8421e56124e3a9f36a3e0dc",
           modes=("strict",), narrower=("plan", "architecture")),
    Target("hardened-safety", ("PO-02",), "membrane", "all routed calls",
           "initial machine state is safe", "code-extracted preservation including every denial path",
           "fc501631ea1bbd32b0e56185cc21c4cc5015c7b7581e9534611a8ca1e7f462bb",
           "bc6ebb182f1d63f12febd807ac5c63f37ac96dde726eb80d9957205f012444d7",
           modes=("hardened",)),
    Target("replay", ("PO-03",), "membrane", "every decision trace and telemetry stream",
           "identical mode, inputs and environment snapshot", "bitwise trace and evidence equivalence",
           "5aaa475fa5405dffd02ebb991a2be045791dd48a7c629baaf17aa24db5b0c46a",
           "b029a178b7709f66f53d190fc176a3324391356cd7048e1431c41d486b97ba7c"),
    Target("sequential-monitor", ("PO-04",), "conformance", "all continuous conformance and performance monitors",
           "declared null and alarm budget", "anytime-valid false alarm bound",
           plan="22d701dfef5d616c0f3081e2064c9c39d47e357b2d4db8e088e06e031633698d"),
    Target("admissibility", ("PO-05",), "runtime policy", "all reachable controller states and actions",
           "declared safety and ABI constraints", "reachable-state proof beyond hardened malloc, string and stdio",
           "249f07bf07758aaade405f593d3a23b76134eba71e7ef5d154445e6a6d2a7ddf",
           "1ddbf7bc41e4f7e88bcba3c3dfc897758fd5074a0ea9433a5d4fdd8475af7aec",
           narrower=("plan", "architecture")),
    Target("rewrites", ("PO-06",), "optimization", "all accepted kernel rewrites",
           "baseline semantics under the formal model", "checked equivalence certificates beyond string and math",
           "466c373a04ae8d4b51fa611b2bcbf9694ceca44a6cda290942c3f7ce539bad41",
           "59369a15bffc498416ae1472f3da04bb7fb5d132310ac9a83617d7574e175f6b",
           narrower=("plan", "architecture")),
    Target("barrier", ("PO-07",), "runtime policy", "every admitted runtime action",
           "safe initial state", "simulation from production transitions to the polynomial barrier model",
           "dd6dc811e4d8973001294d13d2a267e6d6cf068ebcb42f0caa50b7823bee95b8",
           "1868ce43627f15cbada9d47b7fa495d3a25c046b7cff1a960f50e6ca4daccaac",
           narrower=("plan", "architecture")),
    Target("robustness", ("PO-08",), "runtime policy", "all workloads in the declared ambiguity set",
           "declared Wasserstein radius and budgets", "uniform safety and latency bound across modes",
           "4dd2c21931b3b3037839bd8c21c31db49ee9e61958fb8cc5f996f87cb8789647",
           "5998a7dbd4dc8daa80b1f20b54dbb8e1db4f2d045f12689e73bfed32ecd02263",
           narrower=("plan", "architecture")),
    Target("linearizability", ("PO-09",), "concurrency", "all metadata operations and schedules",
           "documented memory models", "production linearization proof and measured nonzero Loom exploration",
           "611197cf91ca749b57765b3334a7019f4fc6367b44899273026c6509bb97a216",
           "3f5ccb8c794de40494459f03d287a3d9936d4011e04cbf1a7cc5cbdc26f8bf55",
           narrower=("plan", "architecture")),
    Target("viability", ("PO-10",), "runtime policy", "all admitted policies and disturbances",
           "initial state in computed kernel", "production viability beyond discrete hardened HJI states",
           "1d1231d42fc403838cbbb132cec48a30f452705aa5162ff63c17f23c97d2f8af",
           "21f8a6ff48043fa004083452e5bb70ad44abffdc461d93845548978ff4443772",
           narrower=("plan", "architecture")),
    Target("sheaf-consistency", ("PO-11",), "metadata", "every declared inconsistency and metadata cover",
           "declared overlap relation", "diagnostic completeness across covers beyond the seven named families",
           "3d46d507525840c95749b6797cd755961e8173c401cea060c8bf5f86cef35419",
           "37ef61ef61846a6467ae01e5767dc88788fed662288cf2775319263658183e5b",
           narrower=("plan", "architecture")),
    Target("interaction-coverage", ("PO-12",), "conformance", "all campaign interactions of declared strength",
           "fixed factor set and constraints", "t-wise coverage certificate",
           "689319aeb5c98fe7947308c4aa6c18f9a33ff74b560106e8c7308b3aaf224112",
           "2e4a7f80b45372fe26dea230a854cb01fba2f31fecf9307d76b19824fa9430bb",
           narrower=("plan",)),
    Target("divergence", ("PO-13",), "conformance", "paired strict and hardened observables",
           "certified domains and coupling", "certified concentration bound for observable divergence",
           "36451937cdfc24345a28683e4d30b6e52ef4eca4f6b906ab82a0826d3924f709",
           "414abaebf2c2abe7fe069938556c26bd9c7f8e7e37e847c20c6543f9d2a1a8ad",
           narrower=("plan",)),
    Target("mean-field", ("PO-14",), "runtime policy", "all declared traffic classes",
           "declared controller update law", "convergence to stable equilibria across modes",
           "c8b707730510b6676999c02ea36a01352305e7c4040289bff9a1d831dd3d225c",
           "a0773715638504c1db9bca6d729aae2923824950ba7be561a3d02e443212a0de",
           narrower=("plan", "architecture")),
    Target("transition-entropy", (), "runtime policy", "every regime transition",
           "declared transport metric and overshoot budget", "joint information transport and overshoot risk bounds",
           "8bc20e119d3bb787d533ae1b6aaccdbd11d7e699acd7bd3cfc1eb5485801cc45",
           "cf2c2707f410f07e9271031f9e93d2de9090bd44bb4c8f40c9ab3d1440f3e378",
           probe_module="schrodinger_bridge"),
    Target("sos", ("PO-15",), "runtime policy", "every synthesized polynomial certificate",
           "specified invariant and stability predicates", "soundness for stability as well as invariance",
           "074c14e0e679ca899ae3c0dcbce5b260c87730dbab01f0729aebf96b19915078",
           "2b9309a9af637b9057c6f7b2858b32c32b4412aa4eb9f5747ab48ea4259e6b9c",
           narrower=("plan", "architecture")),
    Target("large-deviation", ("PO-16",), "risk", "rare safety and performance events",
           "declared release thresholds", "certified tail bounds including non-catastrophic rare events",
           "4150c6822150ea5e8a0ac8e603f0f86dc8d5fba3d7664a633b87b36f73d8df37",
           "7d0ce6748a6edbebd57991194672a850ffd6890e118aa3718e6aa4303c0b95a9",
           narrower=("plan",)),
    Target("topological-shift", (), "anomaly detection", "all declared topology shifts",
           "declared anomaly classes and miss rates", "persistent-homology detection and miss-rate guarantee",
           "1c6b23d0311d65d1097794c9233f7b26237d47df10efafb94af2da49088976c0",
           "9ce1a93a20210dbb9d5fff8dd8dcde18b13622ad68077d471af61f5331f42b88",
           probe_module="persistence"),
    Target("rough-signature", (), "runtime policy", "all production trace embeddings",
           "bounded perturbations of controller inputs", "trace signature stability bound",
           "76c656017d239abdc6851732cd0095989fa806f6787222b279f8cc82266e37e7",
           "10090c234a8fc027c44841db5c8784829a9bbc3b487a9c8a86c2ba65e9eac988",
           probe_module="rough_path"),
    Target("tropical-latency", ("PO-17",), "performance", "all pipeline compositions",
           "valid component latency envelopes", "conservative end-to-end composition proof",
           "cd096f9e10d95f2566b28b5aa4f659d0dafd048776ed5f7e989e0b2daefd05d0",
           "16362a6cb6b11635ca88220c1d744200f2ddb4f42f64fc420f1b03ce8c672448"),
    Target("primal-dual", ("PO-21",), "runtime policy", "all online constrained updates",
           "declared failure and rollback criteria", "convergence or safe rollback across modes",
           plan="80b005a41ca20d5565924af8d43980a40e5468d342c841ebd128c516d3e0475d",
           narrower=("plan",)),
    Target("conformal", (), "risk", "all runtime decision sets",
           "declared confidence levels", "coverage and risk-control bounds",
           architecture="f53d9c69a0211312e339c88a622e58ee2502891b90de2ac634c8567b389ebf8f",
           probe_module="runtime_math::conformal"),
    Target("obstruction", (), "metadata", "all declared global inconsistency classes",
           "specified obstruction signatures", "signature detection completeness",
           architecture="acaa24afaa20ffbe5c4f4993755e429a421b5b683302c2a35e86219212eb4463",
           probe_module="runtime_math::obstruction_detector"),
    Target("normal-form", (), "dispatch", "equivalent policy, parser and dispatch compositions",
           "declared equivalence laws", "canonical reduction uniqueness",
           architecture="f3a3daa3377eae106cf7f66530df8ef2cc204934c95dda22468dda338752c364",
           probe_module="runtime_math::grobner_normalizer"),
    Target("contention-tails", (), "concurrency", "all declared contention workloads",
           "certified spectral risk budgets", "noncommutative concentration bound",
           architecture="5f47a63126c88f21eca77a0a4c0eea18a0d2a230d3ff063fff34e5684066e2e7",
           probe_module="runtime_math::matrix_concentration"),
    Target("arithmetic-compatibility", (), "ABI", "layout, symbol and time-width transitions",
           "declared compatibility invariants", "invariant preservation for every transition",
           architecture="9fcacc9285a43fd4945f02aa502dff08bc31c1e256fcdc113e559c13591d23dd",
           probe_module="runtime_math::ktheory"),
    Target("serre", (), "metadata", "all declared invariant classes under filtration lift",
           "declared filtration", "certified spectral convergence or explicit obstruction",
           architecture="e3099869e8ad7895a4b128f5b14d08a0478620b15c27ca5246943ffa7c3ba9e8",
           probe_module="runtime_math::serre_spectral"),
    Target("descent", (), "metadata", "all local runtime and compatibility witnesses",
           "declared coverage axioms", "coherent gluing to global contracts",
           architecture="473a5c4292bb38d39872a8fa0c395a1d26d4739053c947ba3c6e7125403da3af",
           probe_module="runtime_math::higher_topos"),
    Target("families-index", (), "ABI", "all release-critical compatibility bundles",
           "required index constraints", "index nullity or localized obstruction report",
           architecture="765aae9048865f165715f39b210b6a836d4f8777ee3fcab975f5fa9a63938b21",
           probe_module="runtime_math::ktheory"),
    Target("localization", (), "metadata", "all fixed-point reductions",
           "declared reduction bounds", "bidirectional equivalence to full obligations",
           architecture="4b1f24aefdc636ea5c2648bf3e7082618c6684940102bb08acd092b61b32b225",
           probe_module="runtime_math::localization_chooser"),
    Target("clifford", (), "optimization", "every architecture-specific kernel realization",
           "certified regime partitions", "partition-wise equivalence to reference kernels",
           architecture="781d2a3f7354334c25db6eb8b3817f8fe6609c762ae7ddeeedb2df06923a9a4a",
           probe_module="runtime_math::clifford"),
)


def source_statements(text: str, heading: str) -> list[dict]:
    """Parse only the reviewed section. Ordinals and line numbers are provenance."""
    lines = text.splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == heading]
    if len(starts) != 1:
        raise ValueError(f"expected one {heading} heading, found {len(starts)}")
    level = len(heading.split()[0])
    found = []
    title = None
    for line_no, line in enumerate(lines[starts[0] + 1:], starts[0] + 2):
        line = " ".join(line.split())
        if not line:
            continue
        # A subsection still belongs to this review. Only a sibling or
        # ancestor heading ends the list of requirements.
        if title is None and (marker := re.match(r"^(#{1,6})(?: |$)", line)):
            if len(marker[1]) <= level:
                break
            continue
        if title is None:
            item = re.fullmatch(r"(\d+)\. (.+)", line)
            if not item:
                raise ValueError(f"{heading} unexpected text at line {line_no}")
            ordinal, title = item.groups()
            start = line_no
        else:
            if not line.startswith("- "):
                raise ValueError(f"{heading} missing statement for {title} at line {start}")
            statement = line[2:]
            found.append(dict(title=title, statement=statement, ordinal=int(ordinal),
                              span=[start, line_no],
                              statement_sha256=hashlib.sha256(statement.encode()).hexdigest(),
                              identity_sha256=hashlib.sha256(f"{title}\n{statement}".encode()).hexdigest()))
            title = None
    if title is not None or not found:
        raise ValueError(f"{heading} incomplete section")
    return found


def reviewed_binder(data: dict) -> dict:
    """Pin the reviewed scopes, dependencies, proof classes and deferral decisions.

    Sorting by ID permits reorder. Source line numbers may move independently
    of the dependency paths. Never refresh this pin from a validation run.
    """
    rows = data.get("obligations", [])
    by_id = {row["id"]: row for row in rows}
    if (data.get("schema_version") != "v1" or len(rows) != len(by_id)
            or set(by_id) != {f"PO-{n:02}" for n in range(1, 25)}):
        raise ValueError("invalid binder schema, missing, duplicate or unexpected obligation ID")
    canonical = [
        dict(row, source_refs=sorted(ref.rsplit(":", 1)[0] for ref in row.get("source_refs", [])))
        for _, row in sorted(by_id.items())
    ]
    pin = "9e525e5fb7236d1f7d005c9195379ed2a5bda33a2650863a190a1226bb64c6af"
    actual = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode()).hexdigest()
    if not hmac.compare_digest(actual, pin):
        raise ValueError("unreviewed binder statement, scope, dependency or deferral change")
    return by_id


# The review above fixes the paths but deliberately ignores line numbers.
# Match the cited declarations and checks independently of their line numbers
# and order. File-level references (line 1) need no declaration. A source
# anchor identifies code to inspect, never a successful proof execution.
SOURCE_ANCHORS = {
    "PO-01": {
        "config.rs": ("pub fn safety_level(",),
        "ptr_validator.rs": ("if !deep_decision.requires_full_validation() && !mode.heals_enabled()",),
        "decision_contract.rs": ("pub const fn effective_action_for_mode(",),
        "runtime_policy.rs": ("fn apply_decision_contract(", "fn strict_mode_projects_contract_actions_to_log("),
        "errno_abi.rs": ('pub unsafe extern "C" fn __errno_location(',),
        "mod.rs": ("thread_local! {", "pub fn get_errno("),
        "math_abi.rs": ("fn unary_entry(",),
        "fenv_abi.rs": ('pub unsafe extern "C" fn fegetround(',),
    },
    "PO-02": {
        "heal.rs": ("pub enum HealingAction {",),
        "mod.rs": ("fn decide_hardened_repair_trigger_never_allows(",),
        "runtime_policy.rs": ("fn hardened_repair_completes_unsafe_to_safe_contract_edge(",),
        "hardened_repair_deny_matrix_test.rs": ("fn gate_script_is_executable_and_passes(",),
    },
    "PO-03": {
        "config.rs": ("pub fn safety_level(",),
        "runtime_policy.rs": ("pub(crate) fn mode(", "pub(crate) fn decide("),
        "mod.rs": ("fn deterministic_replay_produces_identical_decisions_and_evidence(",),
        "runtime_math_dual_mode_e2e_test.rs": ("fn e2e_deterministic_replay_emits_identical_decisions_and_logs(",),
        "runtime_math_determinism_proofs.rs": ("pub fn run_and_write(",),
        "e2e_suite.sh": ("compute_replay_key()", "env FRANKENLIBC_MODE"),
        "check_e2e_suite.sh": ("export FRANKENLIBC_E2E_SEED", 'for field in ("replay_key", "env_fingerprint")'),
    },
    "PO-07": {"barrier.rs": (
        "fn proof_admissibility_monotone_in_risk(", "fn proof_size_guard_is_necessary(",
        "fn proof_risk_guard_is_necessary(", "fn proof_mode_coverage_complete(",
    )},
    "PO-10": {
        "hji_reachability.rs": ("pub fn viability_proof_artifact(",),
        "mod.rs": ("use crate::hji_reachability::", "pub hji_safety_value:", "hji_safety_value: hji_summary.value"),
        "runtime_math_hji_viability_proofs.rs": ("pub fn run_and_write(",),
    },
    "PO-11": {},  # Whole-file references only.
    "PO-15": {
        "build.rs": ("const SOUNDNESS_REPORT_FILE_NAME:", "let psd = verify_psd_cholesky("),
        "sos_barrier.rs": (
            'include_str!(concat!(env!("OUT_DIR"), "/sos_soundness_verification.json"))',
            "fn build_time_soundness_report_covers_all_certificates(", "fn proof_cholesky_stability_fragmentation(",
            "fn proof_barrier_separation_fragmentation(", "fn proof_all_certificates_have_valid_integrity(",
        ),
    },
    "PO-22": {"galois.rs": (
        "fn proof_galois_connection_valid_operations_never_denied(", "fn proof_alpha_maps_null_to_invalid(",
    )},
    "PO-23": {"lattice.rs": (
        "fn join_is_commutative(", "fn join_is_associative(", "fn join_is_idempotent(",
        "fn proof_join_never_increases_permissiveness(", "fn proof_permission_consistency_with_lattice(",
    )},
    "PO-24": {
        "fingerprint.rs": (
            "fn proof_siphash_collision_resistance_empirical(", "fn proof_generation_change_always_changes_hash(",
            "fn proof_fingerprint_single_bit_sensitivity(", "fn proof_canary_detects_all_single_byte_corruptions(",
            "fn proof_fingerprint_serialization_bijection(",
        ),
        "arena.rs": ("fn proof_generation_strict_monotonicity(", "fn proof_double_free_always_detected("),
    },
}


def source_anchor(oid: str, name: str, number: int, line: str) -> str | None:
    """Identify a reviewed target without trusting its position in the reference list."""
    line = line.strip()
    if not line:
        return None
    prefixes = SOURCE_ANCHORS[oid].get(Path(name).name)
    if not prefixes:
        return name if number == 1 else None
    if line.startswith(("env ", "export ")):
        assignment, _, value = line.partition("=")
        return assignment if assignment in prefixes and value else None
    return next((prefix for prefix in prefixes if line.startswith(prefix)), None)


def check_source_anchors(binder: dict, root: Path) -> dict[str, str]:
    """Hash the same bytes used to check every citation, including binder-only rows."""
    sources = {}
    hashes = {}
    for oid, row in binder.items():
        seen = set()
        for ref in row.get("source_refs", []):
            name, _, number = ref.rpartition(":")
            if name not in sources:
                raw = (root / name).read_bytes()
                hashes[name] = hashlib.sha256(raw).hexdigest()
                sources[name] = raw.decode("utf-8").splitlines()
            lines = sources[name]
            if not re.fullmatch(r"[1-9][0-9]*", number) or int(number) > len(lines):
                raise ValueError(f"{oid} invalid source reference {ref}")
            line = lines[int(number) - 1].strip()
            anchor = source_anchor(oid, name, int(number), line)
            if anchor is None or anchor in seen:
                raise ValueError(f"{oid} stale or duplicate source reference {ref}: {line[:100]!r}")
            seen.add(anchor)
        remaining = {p for prefixes in SOURCE_ANCHORS.get(oid, {}).values() for p in prefixes} - seen
        if remaining:
            raise ValueError(f"{oid} missing source anchors: {sorted(remaining)}")
    return hashes


def source_coverage(data: dict, root: Path, execution: dict | None = None) -> dict:
    """Keep the review, binder disposition and execution evidence independent."""
    binder = reviewed_binder(data)
    hashes = check_source_anchors(binder, root)
    execution = execution or {}
    observations = execution.get("observations", {})
    sublemmas = execution.get("sublemmas", {})
    if observations or sublemmas or "source_files_sha256" in execution:
        saved = execution.get("source_files_sha256")
        if not isinstance(saved, dict):
            raise ValueError("missing or invalid proof source hashes")
        changed = hashes.keys() ^ saved.keys()
        changed.update(name for name in hashes if saved.get(name) != hashes[name])
        if changed:
            raise ValueError(f"changed proof sources: {', '.join(sorted(changed))}")
    records = []
    mapped = set()
    for doc, (filename, heading) in SECTIONS.items():
        expected = {getattr(t, doc): t for t in TARGETS if getattr(t, doc)}
        raw = (root / filename).read_bytes()
        document_sha = hashlib.sha256(raw).hexdigest()
        for source in source_statements(raw.decode(), heading):
            target = expected.pop(source["identity_sha256"], None)
            if target is None:
                raise ValueError(f"{filename}:{source['span'][0]} unreviewed or duplicate "
                                 f"statement {source['title']} ({source['statement_sha256']})")
            source_id = f"{doc}.{target.key}"
            overlap = [f"{other}.{target.key}" for other in SECTIONS if other != doc and getattr(target, other)]
            dependencies = [binder[key] for key in target.mapped_ids]
            mapped.update(target.mapped_ids)
            required = target.required_proof
            if source_id == "plan.interaction-coverage":
                required += " and a proof of minimum campaign size"
            # A matching topic says nothing about execution. No current
            # sublemma or experimental gate is a checked implication.
            if not dependencies:
                relation = "uncovered"
            elif doc in target.narrower:
                relation = "narrower"
            else:
                relation = "exact"
            evidence = {}
            for ob in dependencies:
                oid = ob["id"]
                refs = ob.get("source_refs", [])
                paths = {ref.rsplit(":", 1)[0] for ref in refs}
                evidence[oid] = dict(
                    scope=ob["scope"], statement=ob["statement"], owner=ob["owner"],
                    binder_status=ob["status"], deferred_reason=ob.get("deferred_reason"),
                    target_bead=ob.get("target_bead"), gates=ob["gates"],
                    source_refs=refs,
                    source_files_sha256={name: hashes[name] for name in sorted(paths)},
                    proof_class=ob.get("mechanized_proof", {}).get("method"),
                    observation=observations.get(oid),
                    partial_sublemma=sublemmas.get(oid),
                )
            if any(ob["status"] == "deferred" for ob in dependencies):
                status = "deferred"
            elif relation != "exact":
                status = relation
            elif all(key in observations for key in target.mapped_ids):
                status = "proved"
            else:
                status = "unverified"
            probes = [ob["verification_command"] for ob in dependencies]
            if "PO-09" in target.mapped_ids:
                probes.append("bash scripts/check_loom_mutation_kills.sh")
            if target.probe_module:
                probes.append("rch exec --require-remote -- cargo test -p frankenlibc-membrane "
                              f"--lib {target.probe_module}::")
            issue = "bd-reality-202609-lx578q." + ("70" if dependencies else "114")
            if not (probes and all(probes) and target.lane and required and target.domain and target.assumptions):
                raise ValueError(f"{source_id} missing owner, scope, proof class or resumption probe")
            observed = [observations[key] for key in target.mapped_ids if key in observations]
            partial_queries = [query for key in target.mapped_ids if key in sublemmas
                               for query in sublemmas[key]["queries"]]
            if observed:
                observed_status = "scoped_proof"
            elif partial_queries:
                observed_status = "partial_sublemma"
            elif not dependencies:
                observed_status = "no_mapping"
            elif status == "deferred":
                observed_status = "deferred"
            else:
                observed_status = "no_verified_run"
            records.append(dict(
                source, source_id=source_id, document=filename, document_sha256=document_sha,
                heading=heading, overlap=overlap, quantified_domain=target.domain,
                assumptions=target.assumptions, blocking_scope="full", profile="all release profiles",
                modes=list(target.modes),
                mapped_ids=list(target.mapped_ids), relation=relation, proof_scope=evidence,
                required_proof_class=required, status=status, owner=target.lane, issue=issue,
                residual=None if status == "proved" else required, next_probes=probes,
                solver_invocations=[run["solver_invocation"] for run in observed + partial_queries],
                observed_status=observed_status,
                source_commit=execution.get("source_commit"),
            ))
        if expected:
            raise ValueError(f"{filename} missing reviewed statements: {', '.join(t.key for t in expected.values())}")

    records.sort(key=lambda r: r["source_id"])
    if len({r["source_id"] for r in records}) != len(records):
        raise ValueError("duplicate source identity")
    unresolved = [r["source_id"] for r in records if r["residual"]]
    independent = {key: binder[key]["status"] for key in sorted(binder.keys() - mapped)}
    return dict(status="incomplete" if unresolved else "passed",
                reason=f"{len(unresolved)} of {len(records)} source requirements unresolved",
                requirements=records, unresolved_ids=unresolved, binder_only=independent)


def load_json(path: Path):
    """Load and parse JSON file."""
    return parse(path.read_bytes())


def file_exists(path_str: str) -> bool:
    """Check if a file exists (relative to repo root)."""
    path = Path(path_str)
    if path.is_absolute():
        return path.is_file()
    return (REPO_ROOT / path).is_file()


def validate_source_ref(ref: str) -> tuple[bool, str]:
    """
    Validate a source_ref (file:line format).
    Returns (is_valid, updated_ref).
    """
    if ":" not in ref:
        return False, ref

    file_part, line_part = ref.rsplit(":", 1)
    try:
        line_no = int(line_part)
    except ValueError:
        return False, ref

    path = Path(file_part)
    if not path.is_absolute():
        path = REPO_ROOT / file_part

    if not path.is_file():
        return False, ref

    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return False, ref

    if line_no < 1 or line_no > len(lines):
        return False, ref

    # Line exists and is non-empty
    if lines[line_no - 1].strip():
        return True, ref

    return False, ref


def validate_obligation(obligation: dict) -> dict:
    """Validate and refresh a single proof obligation."""
    errors = []
    warnings = []

    # Validate evidence_artifacts
    for artifact in obligation.get("evidence_artifacts", []):
        if not file_exists(artifact):
            warnings.append(f"evidence_artifact not found: {artifact}")

    # Validate gates
    for gate in obligation.get("gates", []):
        if not file_exists(gate):
            warnings.append(f"gate not found: {gate}")

    # Validate source_refs
    valid_refs = []
    for ref in obligation.get("source_refs", []):
        is_valid, updated_ref = validate_source_ref(ref)
        if is_valid:
            valid_refs.append(updated_ref)
        else:
            warnings.append(f"source_ref invalid or stale: {ref}")

    # Return updated obligation with validation metadata
    result = dict(obligation)
    result["_validation"] = {
        "errors": errors,
        "warnings": warnings,
        "valid_source_refs": len(valid_refs),
        "total_source_refs": len(obligation.get("source_refs", [])),
    }
    return result


def generate_binder(output_path: Path | None = None) -> dict:
    """Generate the proof obligations binder."""
    committed = load_json(COMMITTED_PATH)
    source_coverage(committed, REPO_ROOT)
    result = dict(committed)
    result["obligations"] = [validate_obligation(row) for row in committed["obligations"]]

    # Remove validation metadata for output (it's for internal use)
    output = {k: v for k, v in result.items() if not k.startswith("_")}
    output["obligations"] = [
        {k: v for k, v in ob.items() if not k.startswith("_")}
        for ob in result.get("obligations", [])
    ]

    if output_path:
        output_path.write_text(
            json.dumps(output, indent=2, sort_keys=False) + "\n",
            encoding="utf-8",
        )
    else:
        print(json.dumps(output, indent=2, sort_keys=False))

    return output


def main():
    parser = argparse.ArgumentParser(
        description="Generate proof_obligations_binder.v1.json"
    )
    parser.add_argument(
        "-o", "--output",
        type=Path,
        help="Output file path (default: stdout)",
    )
    args = parser.parse_args()

    try:
        generate_binder(args.output)
    except (OSError, ValueError, KeyError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
