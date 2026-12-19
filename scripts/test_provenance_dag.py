"""Content and cross-file controls for semantic promotion admission."""

import json
import os
from pathlib import Path
import subprocess
import tempfile

import pytest

import check_provenance_dag as dag
import claim_reconciliation as claims
import subsystem_advancement as phase4
from run_live_differential_promotion import interpose_candidate, providers_match, suite_environments
from ws8_build import MAX_RELEASE_RSS_KIB


def retain(root, env, key, data):
    path = root / key
    path.write_bytes(data)
    env[key + "_path"] = key
    env[key + "_sha256"] = dag.digest(path)


def jsonl(rows):
    return b"".join(json.dumps(row).encode() + b"\n" for row in rows)


@pytest.fixture
def bundle(tmp_path):
    # An independent, empty Git fixture keeps dirty-source tests off the shared checkout.
    def git(*args):
        return subprocess.check_output(["git", "-C", str(tmp_path), *args], text=True).strip()

    git("init", "--quiet", "-b", "main")
    git("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "test fixture")
    head = git("rev-parse", "HEAD")
    env = dict(git_head_sha=head, git_tree_sha=git("rev-parse", "HEAD^{tree}"),
               cargo_profile="release", target_triple="x86_64-unknown-linux-gnu",
               standalone=False, oracle_kind="host_glibc_live")
    # Only the verifier is under test. No test fixture is loaded or executed.
    retain(tmp_path, env, "elf", b"\x7fELF\x02\x01" + bytes(10) + b"\x03\x00\x3e\x00" + bytes(44))
    retain(tmp_path, env, "binary_build_manifest", json.dumps(dict(env, exit_code=0)).encode())
    rec = dict(strict_passed=2, hardened_passed=1, strict_failed=0, hardened_failed=0,
               trace_id="run", source_commit=head, fixture_id="diff.c", dladdr_verified=True,
               oracle="host_glibc_exact_live")
    common = [dict(symbol="strlen", mode=mode, trace_id="run", source_commit=head,
                   artifact_sha256=env["elf_sha256"]) for mode in dag.MODES]
    providers = [dict(row, dladdr_verified=True, candidate_provider_sha256=env["elf_sha256"],
                      host_provider_sha256="b" * 64) for row in common]
    retain(tmp_path, env, "oracle_provider_dladdr", jsonl(providers))
    results = [dict(row, fixture_id="diff.c", oracle=rec["oracle"], errno_match=True,
                    status="PASS", passed=rec[row["mode"] + "_passed"], failed=0, skipped=0,
                    errors=0, oracle_provider_dladdr_sha256=env["oracle_provider_dladdr_sha256"])
               for row in common]
    retain(tmp_path, env, "execution_log_jsonl", jsonl(results))
    return dict(schema_version="semantic_promotion_receipts.v1", source_commit=head,
                candidate_libc_path="elf", candidate_libc_sha256=env["elf_sha256"],
                receipts={"strlen": rec}, build_provenance=env)


def test_complete_bundle_and_dirty_source(tmp_path, bundle):
    assert list(dag.validate(tmp_path, bundle)) == ["strlen"]
    (tmp_path / "Cargo.toml").write_text("[package]\n")
    with pytest.raises(ValueError, match="untracked build inputs"):
        dag.validate(tmp_path, bundle)


def test_isolated_interpose_path_and_clean_oracle(tmp_path, bundle, monkeypatch):
    env = bundle["build_provenance"]
    library = tmp_path / "target/run-123/cargo-target/release/libfrankenlibc_abi.so"
    library.parent.mkdir(parents=True)
    library.write_bytes((tmp_path / "elf").read_bytes())
    env["elf_path"] = str(library.relative_to(tmp_path))
    assert interpose_candidate(tmp_path, env, bundle["source_commit"]) == library
    monkeypatch.setenv("LD_PRELOAD", "/stale/candidate.so")
    monkeypatch.setenv("FRANKENLIBC_MODE", "hardened")
    modes = dict(suite_environments(library))
    assert "LD_PRELOAD" not in modes["glibc"]
    assert "FRANKENLIBC_MODE" not in modes["glibc"]
    for mode in ("strict", "hardened"):
        assert modes[mode]["LD_PRELOAD"] == str(library)
        assert modes[mode]["FRANKENLIBC_MODE"] == mode
    with library.open("ab") as stream:
        stream.write(b"changed")
    with pytest.raises(ValueError, match="elf digest"):
        interpose_candidate(tmp_path, env, bundle["source_commit"])


@pytest.mark.parametrize("name", ["stale.so", "a:b/libfrankenlibc_abi.so",
                                  "a b/libfrankenlibc_abi.so", "$ORIGIN/libfrankenlibc_abi.so"])
def test_ambiguous_preload_names(tmp_path, bundle, name):
    env = bundle["build_provenance"]
    (tmp_path / name).parent.mkdir(exist_ok=True)
    (tmp_path / name).write_bytes((tmp_path / "elf").read_bytes())
    env["elf_path"] = name
    with pytest.raises(ValueError, match="LD_PRELOAD"):
        interpose_candidate(tmp_path, env, bundle["source_commit"])


def test_measured_manifest_rejects_rehashed_experiments_and_lock_drift(tmp_path, bundle):
    env = bundle["build_provenance"]
    lock = tmp_path / "Cargo.lock"
    with (tmp_path / ".git/info/exclude").open("a") as stream:
        stream.write("\n/Cargo.lock\n")
    lock.write_bytes(b"resolution")
    wrapper = tmp_path / "scripts/rch_build_preflight.sh"
    wrapper.parent.mkdir()
    wrapper.write_bytes(b"measurement wrapper fixture")
    key = "binary_build_manifest"
    manifest = dict(dag.parse((tmp_path / key).read_bytes()), event="interpose_build", status="pass",
                    profile="release", source_commit=env["git_head_sha"], target=env["target_triple"],
                    artifact_sha256=env["elf_sha256"], artifact_bytes=64, features=[], compiler_exit_code=0,
                    codegen_units=1, peak_rss_kib=MAX_RELEASE_RSS_KIB, wall_ms=10,
                    wrapper_sha256=dag.digest(wrapper), cargo_lock_sha256=dag.digest(lock))
    for change in (dict(peak_rss_kib=MAX_RELEASE_RSS_KIB + 1), dict(wall_ms=False), dict(codegen_units=4),
                   dict(artifact_bytes=65), dict(features=["standalone"]), dict(compiler_exit_code=1),
                   dict(source_commit="1" * 40), dict(status="blocked"), dict(wrapper_sha256="a" * 64)):
        retain(tmp_path, env, key, json.dumps({**manifest, **change}).encode())
        with pytest.raises(ValueError, match="interpose"):
            dag.validate(tmp_path, bundle)
    retain(tmp_path, env, key, json.dumps(manifest).encode())
    assert list(dag.validate(tmp_path, bundle)) == ["strlen"]
    with lock.open("ab") as stream:
        stream.write(b"changed")
    with pytest.raises(ValueError, match="Cargo.lock"):
        dag.validate(tmp_path, bundle)


def test_quarantine_does_not_authorize_release(tmp_path, bundle):
    archived = dict(schema_version=bundle["schema_version"], receipts={},
                    quarantined_receipts=bundle["receipts"])
    assert dag.validate(tmp_path, archived, require_live=False) == {}
    with pytest.raises(ValueError, match="no live"):
        dag.validate(tmp_path, archived)
    archived["wraps_host_promoted_symbols"] = ["strlen"]
    with pytest.raises(ValueError, match="promoted symbol"):
        dag.validate(tmp_path, archived, require_live=False)


@pytest.mark.parametrize("field,value", [
    ("dladdr_verified", False), ("dladdr_verified", 1),
    ("oracle", "conformance_matrix_strict_hardened"), ("oracle", "rust_self"),
    ("fixture_id", "tests/conformance/conformance_matrix.v1.json"),
    ("strict_passed", True), ("strict_passed", 0), ("hardened_failed", 1),
    ("trace_id", ""), ("source_commit", "6" * 40),
])
def test_invalid_receipt(tmp_path, bundle, field, value):
    bundle["receipts"]["strlen"][field] = value
    with pytest.raises(ValueError, match="strlen"):
        dag.validate(tmp_path, bundle, require_live=False)


@pytest.mark.parametrize("key", ["elf", "binary_build_manifest", "oracle_provider_dladdr",
                                 "execution_log_jsonl"])
def test_tampered_content(tmp_path, bundle, key):
    with (tmp_path / key).open("ab") as stream:
        stream.write(b"\n")
    with pytest.raises(ValueError, match=key + " digest mismatch"):
        dag.validate(tmp_path, bundle)


@pytest.mark.parametrize("field,value", [
    ("git_head_sha", "4" * 40), ("git_tree_sha", "2" * 40),
    ("elf_sha256", "9" * 64), ("exit_code", False), ("exit_code", 1),
])
def test_rehashed_mixed_manifest(tmp_path, bundle, field, value):
    key = "binary_build_manifest"
    manifest = dag.parse((tmp_path / key).read_bytes())
    manifest[field] = value
    retain(tmp_path, bundle["build_provenance"], key, json.dumps(manifest).encode())
    with pytest.raises(ValueError, match="manifest|unsuccessful"):
        dag.validate(tmp_path, bundle)


@pytest.mark.parametrize("patch", [
    {"status": "SKIP"}, {"skipped": 1}, {"errno_match": False}, {"failed": 1},
    {"passed": 2}, {"mode": "strict"}, {"trace_id": "another-run"},
    {"artifact_sha256": "0" * 64}, {"fixture_id": "other.c"},
    {"oracle_provider_dladdr_sha256": "a" * 64}, None,
])
def test_rehashed_invalid_execution(tmp_path, bundle, patch):
    key = "execution_log_jsonl"
    rows = [dag.parse(line) for line in (tmp_path / key).read_bytes().splitlines()]
    if patch is None:
        rows.pop()
    else:
        rows[1].update(patch)
    retain(tmp_path, bundle["build_provenance"], key, jsonl(rows))
    with pytest.raises(ValueError, match="execution|mixed run"):
        dag.validate(tmp_path, bundle)


def test_rehashed_host_alias(tmp_path, bundle):
    key = "oracle_provider_dladdr"
    rows = [dag.parse(line) for line in (tmp_path / key).read_bytes().splitlines()]
    rows[0]["host_provider_sha256"] = bundle["candidate_libc_sha256"]
    retain(tmp_path, bundle["build_provenance"], key, jsonl(rows))
    with pytest.raises(ValueError, match="invalid providers"):
        dag.validate(tmp_path, bundle)


def test_envelope_checks_tree_path_and_loader(tmp_path, bundle):
    env = bundle["build_provenance"]
    tree = env["git_tree_sha"]
    env["git_tree_sha"] = "0" * 40
    with pytest.raises(ValueError, match="git tree"):
        dag.validate(tmp_path, bundle)
    env["git_tree_sha"] = tree
    env["standalone"] = True
    with pytest.raises(ValueError, match="missing"):
        dag.validate(tmp_path, bundle)
    env["standalone"] = False
    env["binary_build_manifest_path"] = ".."
    with pytest.raises(ValueError, match="outside workspace"):
        dag.validate(tmp_path, bundle)


def test_duplicate_fields_and_provider_lookalikes():
    with pytest.raises(ValueError, match="duplicate"):
        dag.parse('{"passed":0,"passed":1}')
    candidate = "libfrankenlibc_abi.so"
    assert providers_match("libc.so.6", candidate, candidate)
    assert not providers_match("libc.so.6", candidate + ".old", candidate)
    assert not providers_match(candidate, candidate, candidate)


TABLE = """## Mode-Specific Parity Matrix
| memory ops | strict | hardened | DONE |
| string ops | strict | hardened | DONE |
"""


def test_duplicate_roadmap_owner():
    findings = []
    claims.check_feature_parity_done_claims(
        findings, TABLE.replace("DONE", "PLANNED") + "| Memory | a | b | PLANNED |\n", {})
    assert len(findings) == 1 and "Duplicate" in findings[0]["message"]


@pytest.mark.parametrize("change", ["current", "old_total", "wrong_split", "duplicate"])
def test_checked_snapshot_follows_support_counts(change):
    root = dag.ROOT
    contract = dag.parse((root / "tests/conformance/claim_reconciliation_completion_contract.v1.json").read_bytes())
    paths = contract["source_artifacts"]
    snapshot, = [line for line in (root / paths["feature_parity"]).read_text().splitlines()
                 if line.startswith("Reality snapshot:")]
    if change == "old_total":
        snapshot = "Reality snapshot: total_exported=4119," + snapshot.split(",", 1)[1]
    elif change == "wrong_split":
        fields = snapshot.split(", ")
        for i, delta in ((1, 1), (3, -1)):
            name, number = fields[i].split("=")
            fields[i] = f"{name}={int(number) + delta}"
        snapshot = ", ".join(fields)
    elif change == "duplicate":
        snapshot += "\n" + snapshot
    # The completion checker requires every referenced artifact under the repo.
    output = root / "target/conformance"
    output.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="claim-snapshot-", dir=output))
    sample = folder / "snapshot.txt"
    sample.write_text(snapshot + "\n")
    paths["feature_parity"] = str(sample.relative_to(root))
    manifest = folder / "contract.json"
    manifest.write_text(json.dumps(contract))
    result = subprocess.run(["bash", root / paths["completion_checker"], manifest, folder],
                            capture_output=True, text=True, timeout=30)
    report = dag.parse((folder / "claim_reconciliation_completion_contract.report.json").read_bytes())
    if change == "current":
        assert result.returncode == 0 and not report["errors"]
    else:
        assert result.returncode == 1
        assert len(report["errors"]) == 1 and "checked taxonomy snapshot" in report["errors"][0]


@pytest.fixture
def phase4_run(tmp_path, bundle, monkeypatch):
    """Two independent test contracts. These inputs are never promotion evidence."""
    root = tmp_path
    profile = phase4.census.PROFILE_INTERPOSE
    names = ("strlen", "memcpy")
    matrix = dict(symbols=[dict(module="string_abi", symbol=s, status="Implemented",
                                perf_class="strict_hotpath") for s in names])
    exports = {profile: {phase4.abi_audit.Export(s): {} for s in names}}
    monkeypatch.setattr(phase4, "declarations", lambda *_: (exports, {}, {profile: []}))
    monkeypatch.setattr(claims, "REPO_ROOT", root)
    conformance = root / "tests/conformance"
    conformance.mkdir(parents=True)

    def write(file, **fields):
        (conformance / file).write_text(json.dumps(fields))

    write("posix_obligation_matrix.v1.json", obligations=[
        dict(symbol=s, obligation_id=s, posix_ref="string.h", obligation_kinds=["functional"],
             test_refs=[f"fixture::{s}::empty::{m}" for m in dag.MODES], artifact_refs=[])
        for s in names])
    write("overflow.json", cases=[dict(function="memcpy", name="overflow", mode="hardened",
                                       expected_output="AB", expected_errno=0)])
    write("hardened_repair_deny_matrix.v1.json", entries=[
        dict(symbol="memcpy", policy_id="bounds", decision_path="Repair", healing_action="ClampSize",
             fixture_case_refs=["tests/conformance/overflow.json#/cases/overflow"])])
    write("semantic_contract_inventory.v1.json", entries=[])
    write("support_semantic_overlay.v1.json", audited_entries=[])
    write("host_delegation_census.v1.json", symbol_census=[])
    write("hard_parts_truth_table.v1.json", subsystems=[])
    write("perf_budget_policy.json", regression_policy=dict(max_regression_pct=15),
          budgets=dict(strict_hotpath=dict(strict_mode_ns=20, hardened_mode_ns=200)))
    write("perf_baseline_spec.json", regression_detection=dict(max_regression_pct=15),
          benchmark_suites=dict(suites=[dict(id="string", benchmarks=[dict(name=s) for s in names],
              criterion_config=dict(sample_size=3, warm_up_time_ms=1, measurement_time_secs=2))]))
    (root / "workload").write_bytes(b"16-byte test input")
    write("benchmark_coverage_inventory.v1.json", inventory_rows=[
        dict(symbol=s, runtime_mode=m, missing_benchmark_reason="none",
             current_benchmark=dict(mode_aware=True, benchmark_id=f"string/{s}", bench_file="workload"))
        for s in names for m in dag.MODES])

    env = bundle["build_provenance"]
    # With FLC_PHASE4_TEST_LIBRARY, inspect a real RCH-built DSO exporting just
    # unversioned strlen and memcpy. Offline tests replay the readelf table.
    if path := os.environ.get("FLC_PHASE4_TEST_LIBRARY"):
        retain(root, env, "elf", Path(path).read_bytes())
        bundle["candidate_libc_sha256"] = env["elf_sha256"]
    else:
        def replay(library):
            return dag.digest(library), """Class: ELF64
  Machine: Advanced Micro Devices X86-64
  Type: DYN
Symbol table '.dynsym' contains 2 entries:
Num: Value Size Type Bind Vis Ndx Name
0: 0000000000001100 33 FUNC GLOBAL DEFAULT 9 strlen
1: 0000000000001130 104 FUNC GLOBAL DEFAULT 9 memcpy
"""

        monkeypatch.setattr(phase4.abi_audit, "read_library", replay)
    with (root / ".git/info/exclude").open("a") as stream:
        stream.write("\n/Cargo.lock\n")
    (root / "Cargo.lock").write_bytes(b"test lock")
    (root / "scripts").mkdir()
    wrapper = root / "scripts/rch_build_preflight.sh"
    wrapper.write_bytes(b"test wrapper")
    head = bundle["source_commit"]
    elf = env["elf_sha256"]
    manifest = dict(env, event="interpose_build", status="pass", profile="release",
                    source_commit=head, target=env["target_triple"], features=[], compiler_exit_code=0,
                    exit_code=0, codegen_units=1, peak_rss_kib=100, wall_ms=10, artifact_sha256=elf,
                    artifact_bytes=(root / "elf").stat().st_size, wrapper_sha256=dag.digest(wrapper),
                    cargo_lock_sha256=dag.digest(root / "Cargo.lock"))
    retain(root, env, "binary_build_manifest", json.dumps(manifest).encode())
    common = [dict(symbol=s, mode=m, source_commit=head, artifact_sha256=elf, trace_id="run")
              for s in names for m in dag.MODES]
    retain(root, env, "oracle_provider_dladdr", jsonl([
        dict(r, dladdr_verified=True, candidate_provider_sha256=elf, host_provider_sha256="b" * 64)
        for r in common]))
    work, _ = phase4.required_work(root, matrix, exports, {})
    logs = {}
    bundle["receipts"]["memcpy"] = bundle["receipts"]["strlen"].copy()
    for row in common:
        symbol, mode = row["symbol"], row["mode"]
        common_case = dict(binding=symbol, mode=mode, status="PASS", executed=True,
                           workload_sha256=work[symbol]["workload_sha256"])
        effect = dict(output=0, errno=0)
        cases = [dict(common_case, id=f"fixture::{symbol}::empty::{mode}", defined=True,
                      host=effect, candidate=effect.copy())]
        if (symbol, mode) == ("memcpy", "hardened"):
            cases.append(dict(common_case, id="tests/conformance/overflow.json#/cases/overflow",
                              candidate=dict(output="AB", errno=0, policy_id="bounds",
                                             decision_path="Repair", healing_action="ClampSize")))
        arm = dict(common_case, ns=[9, 10, 11], cpu="cpu0", trace_id="run",
                   benchmark_id=f"string/{symbol}", iterations=1)
        pair = dict(id=arm["benchmark_id"], family="memory" if symbol == "memcpy" else "string",
                    cpu="cpu0", executed=True, status="PASS", binding=symbol,
                    candidate=dict(arm, provider_sha256=elf), incumbent=dict(arm, provider_sha256="b" * 64))
        rec = bundle["receipts"][symbol]
        rec[mode + "_passed"] = len(cases)
        logs[symbol, mode] = dict(row, profile=profile, cases=cases, benchmarks=[pair],
            fixture_id=rec["fixture_id"], oracle=rec["oracle"], errno_match=True, status="PASS",
            passed=len(cases), failed=0, skipped=0, errors=0,
            oracle_provider_dladdr_sha256=env["oracle_provider_dladdr_sha256"])

    def reconcile():
        retain(root, env, "execution_log_jsonl", jsonl(logs.values()))
        (root / dag.RECEIPTS).write_text(json.dumps(bundle))
        findings = []
        report = claims.check_feature_parity_done_claims(
            findings, TABLE, matrix, detailed=True, candidate=root / "elf")
        rows = {r["family"]: r for r in report["records"] if r["profile"] == profile} if report else {}
        return findings, rows

    return logs, reconcile


def test_benchmark_owner_isolates_family_and_old_build(tmp_path, phase4_run):
    logs, reconcile = phase4_run
    row = logs["memcpy", "hardened"]
    findings, before = reconcile()
    assert not findings and {r["status"] for r in before.values()} == {"eligible"}  # exact ties
    directory = tmp_path / "target/conformance/qualified" / dag.digest(tmp_path / "elf")
    snapshots = {p: dag.digest(p) for p in directory.glob("*.json")}
    assert len(snapshots) == 2 and all(p.stem == digest for p, digest in snapshots.items())
    row["benchmarks"][0]["family"] = "string"
    findings, after = reconcile()
    assert [f["field"] for f in findings] == ["memory"]
    assert after["string"]["status"] == "eligible"
    assert after["memory"]["status"] == "blocked"
    assert "owner" in str(after["memory"]["failures"])
    assert before["memory"]["status"] == "eligible"
    row["benchmarks"][0]["family"] = "memory"
    (tmp_path / "Cargo.toml").write_text("[package]\n")
    findings, after = reconcile()
    assert "untracked build inputs" in findings[0]["message"]
    assert after["memory"]["expected"] == ["memcpy"]
    assert all(record["status"] == "blocked" for record in after.values())
    assert snapshots == {p: dag.digest(p) for p in directory.glob("*.json")}


@pytest.mark.parametrize("samples", [[10], [9, 10, 10, 11]])
def test_phase4_rejects_resized_timing_pairs(phase4_run, samples):
    logs, reconcile = phase4_run
    findings, before = reconcile()
    assert not findings and before["memory"]["status"] == "eligible"
    pair, = logs["memcpy", "hardened"]["benchmarks"]
    # Both arms still have the same size, p50, ratio, and iteration count.
    for arm in ("candidate", "incumbent"):
        pair[arm]["ns"] = samples.copy()
    findings, after = reconcile()
    assert [f["field"] for f in findings] == ["memory"]
    assert after["string"]["status"] == "eligible"
    assert after["memory"]["status"] == "blocked"
    assert after["memory"]["failures"]["memcpy"] == [
        f"hardened: string/memcpy: candidate sample count {len(samples)}, expected 3"]


@pytest.mark.parametrize("field", ["sample_size", "warm_up_time_ms", "measurement_time_secs"])
def test_phase4_rejects_retained_pair_after_plan_change(tmp_path, phase4_run, field):
    _, reconcile = phase4_run
    path = tmp_path / "tests/conformance/perf_baseline_spec.json"
    spec = dag.parse(path.read_bytes())
    spec["benchmark_suites"]["suites"][0]["criterion_config"][field] += 1
    path.write_text(json.dumps(spec))
    findings, rows = reconcile()
    assert {f["field"] for f in findings} == {"memory", "string"}
    for row in rows.values():
        assert row["status"] == "blocked"
        assert "candidate binding mismatch" in str(row["failures"])


@pytest.mark.parametrize("other, affected", [
    (("strlen", "hardened"), {"memory", "string"}),
    (("memcpy", "strict"), {"memory"}),
])
def test_phase4_pair_exchange_preserves_totals(phase4_run, other, affected):
    logs, reconcile = phase4_run
    a, b = logs["memcpy", "hardened"], logs[other]
    a["benchmarks"], b["benchmarks"] = b["benchmarks"], a["benchmarks"]
    findings, rows = reconcile()
    assert {f["field"] for f in findings} == affected
    for family, row in rows.items():
        if family in affected:
            assert row["status"] == "blocked"
            reason = "unknown benchmarks binding" if other[0] == "strlen" else "candidate binding mismatch"
            assert reason in str(row["failures"])
        else:
            assert row["status"] == "eligible"


@pytest.mark.parametrize("change", ["absent", "mixed", "self", "size", "regression", "budget",
                                    "stale", "policy", "host", "waived", "duplicate", "cpu",
                                    "mode", "binding", "unexecuted", "control", "truncated_host",
                                    "version", "profile", "no_binding", "strict", "hardened"])
def test_phase4_rejects_rehashed_bad_detail(phase4_run, change):
    logs, reconcile = phase4_run
    row = logs["memcpy", "hardened"]
    pair = row["benchmarks"][0]
    if change == "absent":
        row["benchmarks"] = []
    elif change == "mixed":
        pair["incumbent"]["trace_id"] = "earlier"
    elif change == "self":
        pair["incumbent"]["provider_sha256"] = pair["candidate"]["provider_sha256"]
    elif change == "size":
        pair["candidate"]["iterations"] = 2
    elif change == "regression":
        pair["candidate"]["ns"] = [12, 12, 12]
    elif change == "budget":
        pair["candidate"]["ns"] = pair["incumbent"]["ns"] = [201] * 3
    elif change == "stale":
        row["cases"][0]["workload_sha256"] = "d" * 64
    elif change == "policy":
        row["cases"][1]["candidate"]["healing_action"] = "Allow"
    elif change == "host":
        row["cases"][0]["host"]["errno"] = 22
    elif change == "waived":
        pair["waived"] = True
    elif change == "duplicate":
        row["benchmarks"].append(pair)
    elif change == "cpu":
        pair["candidate"]["cpu"] = "cpu1"
    elif change == "mode":
        pair["candidate"]["mode"] = "strict"
    elif change == "binding":
        row["cases"][0]["binding"] = "strlen"
    elif change == "unexecuted":
        pair["incumbent"]["executed"] = False
    elif change == "control":
        row["cases"][1]["candidate"]["output"] = "ABC"
    elif change == "truncated_host":
        pair["incumbent"]["ns"] = [10]
    elif change == "version":
        pair["binding"] = "memcpy@GLIBC_2.2.5"
    elif change == "profile":
        row["profile"] = "standalone-replace-release-linux-aarch64"
    elif change == "no_binding":
        pair["candidate"].pop("binding")
    elif change in ("strict", "hardened"):
        # Preserve log counts while replacing a required case with an unrelated one.
        logs["memcpy", change]["cases"][0]["id"] = f"fixture::strlen::empty::{change}"
    findings, rows = reconcile()
    assert [f["field"] for f in findings] == ["memory"]
    assert rows["string"]["status"] == "eligible"
    assert rows["memory"]["failures"]["memcpy"]


@pytest.mark.parametrize("candidate_ns, allowed", [(115, True), (116, False)])
def test_phase4_threshold_uses_incumbent_p50(phase4_run, candidate_ns, allowed):
    logs, reconcile = phase4_run
    pair, = logs["memcpy", "hardened"]["benchmarks"]
    # Unsorted, with an outlier on the incumbent. Comparing means or array
    # midpoints would miss the loss immediately above the 15 percent limit.
    pair["incumbent"]["ns"] = [100, 1000, 99]
    pair["candidate"]["ns"] = [candidate_ns + 1, 1, candidate_ns]
    findings, rows = reconcile()
    assert rows["string"]["status"] == "eligible"
    if allowed:
        assert not findings and rows["memory"]["status"] == "eligible"
    else:
        assert [f["field"] for f in findings] == ["memory"]
        assert rows["memory"]["failures"]["memcpy"] == [
            "hardened: string/memcpy: benchmark regression"]
