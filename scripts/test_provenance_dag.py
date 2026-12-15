"""Content and cross-file controls for semantic promotion admission."""

import json
import subprocess

import pytest

import check_provenance_dag as dag
from run_live_differential_promotion import providers_match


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
