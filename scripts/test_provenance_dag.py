"""Content and cross-file controls for semantic promotion admission."""

import copy
import hashlib
import hmac
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

import pytest

import check_provenance_dag as dag
import claim_reconciliation as claims
import run_live_differential_promotion as live
import subsystem_advancement as phase4
from run_live_differential_promotion import interpose_candidate, provider_matches, suite_environments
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
        return subprocess.check_output(["git", "-C", str(tmp_path), *args], text=True, timeout=30).strip()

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
                receipts={"strlen": rec}, build_provenance=env, errno_observations=errno_arms(env["elf_sha256"]))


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
    for key in ("LD_AUDIT", "LD_LIBRARY_PATH", "LOCPATH", "GCONV_PATH", "FRANKENLIBC_TEST_LIBRARY"):
        monkeypatch.setenv(key, "/stale")
    modes = dict(suite_environments(library))
    for arm_env in modes.values():
        assert not {"LD_AUDIT", "LD_LIBRARY_PATH", "LOCPATH", "GCONV_PATH", "FRANKENLIBC_TEST_LIBRARY"} & arm_env.keys()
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


def test_rehashed_host_substitution_in_one_mode(tmp_path, bundle):
    env = bundle["build_provenance"]
    key = "oracle_provider_dladdr"
    providers = [dag.parse(line) for line in (tmp_path / key).read_bytes().splitlines()]
    providers[0]["host_provider_sha256"] = "c" * 64
    retain(tmp_path, env, key, jsonl(providers))
    key = "execution_log_jsonl"
    results = [dag.parse(line) for line in (tmp_path / key).read_bytes().splitlines()]
    for row in results:
        row["oracle_provider_dladdr_sha256"] = env["oracle_provider_dladdr_sha256"]
    retain(tmp_path, env, key, jsonl(results))
    with pytest.raises(ValueError, match="strlen.*inconsistent host provider"):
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
    assert provider_matches("glibc", "libc.so.6")
    assert not provider_matches("glibc", candidate)
    for mode in dag.MODES:
        assert provider_matches(mode, candidate)
        assert not provider_matches(mode, candidate + ".old")


def test_provider_probes_reject_duplicate_and_aliased_owners(tmp_path):
    candidate = tmp_path / live.LIB_NAME
    candidate.write_bytes(b"candidate")
    alias = tmp_path / "libc.so.6"
    alias.hardlink_to(candidate)
    assert not live.verified_providers(f"PROV strlen {alias}\n", "glibc", candidate)
    output = f"PROV strlen {candidate}\nPROV memcpy MISSING\nPROV memcpy {candidate}\n"
    assert live.verified_providers(output, "strict", candidate) == {"strlen"}


def observations(body, *, host="libc.so.6"):
    return {mode: body.replace("@", host if mode == "glibc" else live.LIB_NAME)
            for mode in ("glibc", *dag.MODES)}


@pytest.mark.parametrize("arm,change,reason", [
    ("strict", "duplicate", "duplicate"),
    ("glibc", "duplicate", "duplicate"),
    ("hardened", "drop", "absent"),
    ("glibc", "drop", "absent"),
    ("strict", "provider", "provider"),
    ("glibc", "provider", "provider"),
    ("hardened", "errno", "e=34"),
    ("strict", "whitespace", "candidate="),
    ("strict", "cr", "candidate="),
])
def test_only_affected_symbol_excluded(arm, change, reason):
    runs = observations("SYM strtol @ | r=42,e=0\nSYM strtoul @ 42,!,0\n")
    first, second = runs[arm].splitlines(keepends=True)
    bad = first.replace("e=0", "e=34")
    runs[arm] = {
        "duplicate": bad + first,
        "drop": "",
        "provider": first.replace(" |", ".old |"),
        "errno": bad,
        "whitespace": first.replace("\n", " \n"),
        "cr": first.replace("\n", "\r\n"),
    }[change] + second
    passed, excluded = live.compare_observations(runs)
    assert passed == [("strtoul", 0, 1)]
    failure, = excluded
    assert failure["symbol"] == "strtol" and reason in failure["reason"]
    report = live.comparison_suite("test", "fixture.c", passed, excluded)
    mismatch = change in {"errno", "whitespace", "cr"}
    for mode in dag.MODES:
        assert report[mode + "_failed"] == int(mismatch and mode == arm)
        assert sum(report["excluded_by_mode"][mode].values()) == 1
        if arm == "glibc":
            assert failure["status"][mode] == "unverified"
        elif mode != arm:
            assert failure["status"][mode] == "matched"


@pytest.mark.parametrize("payload", ["", " | ", " SKIP", " | MISSING", " | ?"])
def test_equal_empty_or_unexecuted_rows_never_agree(payload):
    passed, excluded = live.compare_observations(observations(f"SYM getc @{payload}\n"))
    assert not passed and [row["symbol"] for row in excluded] == ["getc"]


def test_empty_suite_and_missing_or_repeated_invariants():
    with pytest.raises(RuntimeError, match="zero SYM"):
        live.compare_observations(observations(""))
    header = "SYM fstat @ ok\n"
    meta = "".join(f"META {name} PASS\n" for name in sorted(live.REQUIRED_INVARIANTS))
    runs = observations(header + meta)
    assert live.compare_observations(runs, require_metamorphic=True) == ([("fstat", 0, 1)], [])
    for malformed in (header, header + "META idempotence FAIL\n" + meta, header + meta * 2):
        with pytest.raises(RuntimeError, match="invariant"):
            live.compare_observations(dict(runs, strict=malformed), require_metamorphic=True)


def test_math_shape_tokens_and_admissible_ulp_bounds():
    unit = " |f64:3ff0000000000000"

    def row(sym, *, shape=0, count=3, ulp=0):
        return f"SYM {sym} @ {shape}{(unit * count)[:-1]}{ulp}\n"

    runs = observations("".join(map(row, ("sin", "cos", "sqrt", "atan", "log"))), host="libm.so.6")
    runs["strict"] = observations(row("sin", ulp=1) + row("cos", shape=1) + row("sqrt", ulp=1)
                                  + row("atan", ulp=4) + row("log", count=2))["strict"]
    passed, failed = live.compare_observations(runs, tokenized=True, math_live=True)
    assert passed == [("sin", 1, 3)]
    assert [row["symbol"] for row in failed] == ["atan", "cos", "log", "sqrt"]
    assert "shape mismatch" in failed[1]["reason"]


def test_variable_math_payloads_reject_bad_encodings_and_repeated_rows():
    runs = observations("SYM sinl @ |ld:3fff:8000000000000000 |ld:4000:8000000000000000\n"
                        "SYM logl @ |ld:0001:0000000000000001\nSYM acosf @ |f32:0000000g\n"
                        "SYM atan @ |f64:bad\nSYM fadvise @ |9,7777\nSYM fadvise @ |9,7777\n")
    passed, failed = live.compare_observations(runs, tokenized=True)
    assert passed == [("sinl", 0, 2)]
    assert [row["symbol"] for row in failed] == ["acosf", "atan", "fadvise", "logl"]


def test_cross_fixture_conflicts_survive_replay(tmp_path, bundle):
    ok = live.comparison_suite("fixture", "diff.c", ["strlen"], [])
    other = live.comparison_suite("other", "other.c", [], [
        dict(symbol="memcpy", reason="strict: absent", status=dict(strict="absent", hardened="matched"))
    ])
    bundle["suites"] = [ok, other]
    assert list(dag.validate(tmp_path, bundle)) == ["strlen"]
    other["excluded"][0]["symbol"] = "strlen"
    for suites in ([ok, other], [other, ok]):
        assert dag.comparison_exclusions(suites) == {"strlen"}
        with pytest.raises(ValueError, match="divergent symbols.*strlen"):
            dag.validate(tmp_path, dict(bundle, suites=suites))
    other["excluded"] = []
    with pytest.raises(ValueError, match="incomplete comparison"):
        dag.validate(tmp_path, bundle)


def errno_test_library():
    # The release caller gate pins its interposer for the entire invocation.
    # Only use a separate retained probe artifact outside that gate.
    path = os.environ.get("FRANKENLIBC_TEST_LIBRARY", os.environ.get("FLC_ERRNO_TEST_LIBRARY"))
    if path is None:
        return None
    library = Path(path).resolve(strict=True)
    if not library.is_file():
        raise ValueError(f"expected a candidate library file, got {path!r}")
    return library


def test_real_errno_probe():
    import hashlib

    required = {"mbrlen", "mbrtowc", "mbrtoc8", "mbrtoc16", "mbrtoc32", "wcrtomb", "c8rtomb",
                "c16rtomb", "c32rtomb", "mbsinit", "mbsrtowcs", "mbsnrtowcs", "wcsrtombs", "wcsnrtombs",
                "posix_fadvise", "posix_fadvise64", "posix_fallocate", "posix_fallocate64", "posix_madvise"}
    for stem in ("strto", "wcsto"):
        for suffix in ("l", "ul", "ll", "ull", "imax", "umax", "l_l", "ul_l", "ll_l", "ull_l"):
            required.update((stem + suffix, "__isoc23_" + stem + suffix))
    required.update({"lseek", "lseek64", "read", "write", "readv", "writev", "pread", "pwrite",
                     "pread64", "pwrite64", "preadv", "pwritev", "preadv64", "pwritev64",
                     "preadv2", "pwritev2", "preadv64v2", "pwritev64v2"})
    required.update({"inet_pton", "inet_ntop", "inet_aton", "inet_addr", "inet_ntoa", "inet_network",
                     "inet_netof", "inet_lnaof", "inet_makeaddr", "inet_nsap_addr", "inet_nsap_ntoa",
                     "htonl", "htons", "ntohl", "ntohs"})
    required.update({"memmove", "mempcpy", "memcpy", "memcmp", "memchr", "memccpy", "memmem", "strlen",
                     "wmemmove", "wmempcpy", "wmemcmp", "wcscat", "wcslcpy", "wcschrnul", "stpncpy", "wcpncpy"})
    assert required | {"iconv_open", "iconv", "iconv_close"} <= dag.ERRNO_SYMBOLS
    candidate = errno_test_library()
    if candidate is not None:
        digest = dag.digest(candidate)
        observations = live.run_errno_probe(candidate)
        assert not dag.errno_failures(observations, digest, {})
        host = observations["glibc"]["symbols"]
        owners = {sym: row["provider_sha256"] for sym, row in host.items()}
        assert {owners[s] for s in dag.ERRNO_SYMBOLS - dag.FENV_SYMBOLS} == {
            observations["glibc"]["errno_provider_sha256"]}
        assert {owners[s] for s in dag.FENV_SYMBOLS} == {observations["glibc"]["libm_provider_sha256"]}
        assert len(set(owners.values())) == 2
        # Selection runs before any dladdr receipts exist. Substituting
        # another host DSO must be visible even at that stage.
        host["inet_pton"]["provider_sha256"] = dag.digest(Path(sys.executable))
        assert dag.errno_failures(observations, digest, {}) == {
            "inet_pton": {"glibc": "wrong host provider"}
        }
        host["inet_pton"]["provider_sha256"] = owners["inet_pton"]
        # Host and network order conversions can have the same provider,
        # operands and results. The identities must still be distinct.
        left, right = host["htonl"]["cases"], host["ntohl"]["cases"]
        left[0], right[0] = right[0], left[0]
        assert dag.errno_failures(observations, digest, owners) == {
            "htonl": {"glibc": "case 0 symbol mismatch"},
            "ntohl": {"glibc": "case 0 symbol mismatch"},
        }
        left[0], right[0] = right[0], left[0]
        # A successful return alone cannot distinguish the POSIX advice
        # from a destructive Linux MADV_DONTNEED on private memory.
        page = next(case for case in observations["hardened"]["symbols"]["posix_madvise"]["cases"]
                    if case["seed"] == 7777 and case["advice"] == 4 and case["offset"] == 0)
        original = page["buffer_sha256"]
        page["buffer_sha256"] = hashlib.sha256(bytes(page["length"])).hexdigest()
        assert dag.errno_failures(observations, digest, owners) == {
            "posix_madvise": {"hardened": "case 3 buffer_sha256 mismatch"}
        }
        page["buffer_sha256"] = original
        # Equivalent large-file aliases have identical byte results. Even a
        # single exchange of their observations must invalidate both names.
        first, second = host["preadv"]["cases"], host["preadv64"]["cases"]
        first[0], second[0] = second[0], first[0]
        assert dag.errno_failures(observations, digest, owners) == {
            "preadv": {"glibc": "case 0 symbol mismatch"},
            "preadv64": {"glibc": "case 0 symbol mismatch"},
        }
        first[0], second[0] = second[0], first[0]
        # These two decoders return identical bytes for U+1F30D. Swapping
        # their real observations must still invalidate exactly both calls.
        left, right = host["mbrtowc"]["cases"], host["mbrtoc32"]["cases"]
        left[2], right[2] = right[2], left[2]
        assert dag.errno_failures(observations, digest, owners) == {
            "mbrtowc": {"glibc": "case 2 symbol mismatch"},
            "mbrtoc32": {"glibc": "case 2 symbol mismatch"},
        }
        left[2], right[2] = right[2], left[2]
        # A legacy call relabeled as C23 has matching decimal results.
        # Its behavior on a binary prefix still gives away the substitution.
        name = "__isoc23_wcstol_l"
        actual = host[name]["cases"]
        host[name]["cases"] = [dict(row, symbol=name) for row in host["wcstol_l"]["cases"]]
        assert dag.errno_failures(observations, digest, owners) == {
            name: {"glibc": "case 4 result mismatch"}
        }
        host[name]["cases"] = actual
        # A copied result still has the right values. Only identity differs.
        host["strtol"]["cases"] = observations["strict"]["symbols"]["strtol"]["cases"]
        assert dag.errno_failures(observations, digest, owners) == {
            "strtol": {"glibc": "case 0 mode mismatch"}
        }
        return
    arm = host_errno_probe()
    assert arm["mode"] == "glibc" and set(arm["symbols"]) == dag.ERRNO_SYMBOLS
    assert arm["libm_provider_sha256"] != arm["errno_provider_sha256"]
    for symbol, row in arm["symbols"].items():
        if symbol in dag.FENV_SYMBOLS and os.uname().machine != "x86_64":
            assert row == {"error": "unreviewed floating-point environment layout"}
            continue
        anchor = "libm_provider_sha256" if symbol in dag.FENV_SYMBOLS else "errno_provider_sha256"
        assert row["provider_sha256"] == arm[anchor]
        assert row["cases"] == dag.expected_errno_cases(symbol, "glibc")


def test_cached_digest_still_checks_the_live_address():
    import ctypes as c
    import probe_errno_channels as probe

    scope = c.CDLL(None)
    # Even after a valid symbol populated the cache, this process's
    # executable cannot be credited for a function provided by libc.
    assert probe.provider(scope.mbrlen, None) == probe.provider(scope.mbsinit, None)
    with pytest.raises(ValueError, match="unexpected function provider"):
        probe.provider(scope.mbsinit, sys.executable)
    with pytest.raises(ValueError, match="unexpected function provider"):
        probe.provider(scope.fesetround, None)
    with pytest.raises(ValueError, match="unexpected function provider"):
        probe.provider(scope.mbsinit, None, host_soname="libm.so.6")


@pytest.mark.parametrize("change", ["errno", "end", "seed", "alias", "copied", "provider", "absent",
                                    "skipped", "duplicate", "swapped", "return_code", "boolean", "copied_cases",
                                    "reused_pid", "substituted_mode", "missing_case", "candidate_provider", "float",
                                    "signed_zero", "precision", "wide_end", "locale", "range_errno", "buffer",
                                    "terminator", "count", "wrong_family", "unsigned", "wide_skipped",
                                    "pending", "surrogate", "wrong_unit", "eilseq", "cursor", "short_write",
                                    "sizing", "nul_cursor", "encoder_guard", "mb_provider", "skipped_decoder",
                                    "mbsinit_result", "mb_mode", "limit", "missing_continuation",
                                    "c23_absent", "c23_errno", "c23_base", "c23_unsigned", "c23_wide_end",
                                    "c23_prefix", "c23_locale", "c23_host", "legacy_binary", "legacy_range",
                                    "allocation_errno", "allocation_size", "allocation_bytes", "allocation_offset",
                                    "advice_position", "advice_pipe", "advice_alias", "advice_skipped",
                                    "page_advice", "page_error", "page_provider",
                                    "read_tail", "write_nul", "iov_gap", "iov_size", "io_short", "io_empty",
                                    "io_bad_fd", "io_error", "pos_cursor", "io_current", "io_flags", "io_missing",
                                    "seek_high", "seek_error", "seek_whence", "seek_cursor",
                                    "inet_missing", "inet_host", "inet_family", "inet_guard", "inet_errno",
                                    "missing_anchor", "candidate_anchor", "other_anchor", "receipt_disagreement",
                                    "inet_pointer", "inet_capacity", "inet_order", "inet_network", "inet_static",
                                    "nsap_partial", "nsap_nul", "iconv_provider", "iconv_open_errno",
                                    "iconv_policy", "iconv_denial", "iconv_seed", "iconv_input", "iconv_in_left",
                                    "iconv_out_left", "iconv_in_cursor", "iconv_out_cursor", "iconv_flush",
                                    "iconv_guard", "iconv_retry", "iconv_source", "iconv_missing", "iconv_copied",
                                    "iconv_errno", "iconv_close_errno", "iconv_close_result",
                                    "attr_result", "attr_errno", "attr_readback", "attr_value", "attr_guard",
                                    "stdio_guard", "stdio_close", "stdio_flush", "stdio_seek", "stdio_copied"])
def test_errno_replay_invalidates_only_affected_symbol(tmp_path, bundle, change):
    env = bundle["build_provenance"]
    digest = env["elf_sha256"]
    arms = bundle.pop("errno_observations")
    symbol = {
        "return_code": "posix_fadvise", "signed_zero": "wcstof_l", "precision": "strtod",
        "wide_end": "wcstoimax", "locale": "strtoull_l", "range_errno": "wcstod_l",
        "buffer": "strfromd", "terminator": "strfromf", "count": "strfromd",
        "wrong_family": "wcstoll_l", "unsigned": "strtouq", "wide_skipped": "wcstoul",
        "pending": "mbrlen", "surrogate": "mbrtoc16", "wrong_unit": "c16rtomb", "eilseq": "c32rtomb",
        "cursor": "wcsrtombs", "short_write": "mbsnrtowcs", "sizing": "mbsrtowcs",
        "nul_cursor": "wcsnrtombs", "encoder_guard": "wcrtomb", "mb_provider": "c8rtomb",
        "skipped_decoder": "mbrtowc", "mbsinit_result": "mbsinit", "mb_mode": "mbrtoc32",
        "limit": "wcsnrtombs", "missing_continuation": "mbrtoc8",
        "c23_absent": "__isoc23_strtoimax", "c23_errno": "__isoc23_wcstoumax",
        "c23_base": "__isoc23_strtol", "c23_unsigned": "__isoc23_strtoull_l",
        "c23_wide_end": "__isoc23_wcstol_l", "c23_prefix": "__isoc23_wcstoll",
        "c23_locale": "__isoc23_wcstoul_l", "c23_host": "__isoc23_strtoul_l",
        "legacy_binary": "wcstoq", "legacy_range": "strtoll_l",
        "allocation_errno": "posix_fallocate", "allocation_size": "posix_fallocate64",
        "allocation_bytes": "posix_fallocate", "allocation_offset": "posix_fallocate64",
        "advice_position": "posix_fadvise64", "advice_pipe": "posix_fadvise",
        "advice_alias": "posix_fadvise64", "advice_skipped": "posix_fadvise64",
        "page_advice": "posix_madvise", "page_error": "posix_madvise", "page_provider": "posix_madvise",
        "read_tail": "read", "write_nul": "write", "iov_gap": "readv", "iov_size": "writev",
        "io_short": "pread64", "io_empty": "pwritev64", "io_bad_fd": "preadv64", "io_error": "pwrite",
        "pos_cursor": "pwrite64", "io_current": "preadv2", "io_flags": "pwritev64v2",
        "io_missing": "preadv64v2", "seek_high": "lseek64", "seek_error": "lseek",
        "seek_whence": "lseek64", "seek_cursor": "lseek",
        "inet_missing": "inet_aton", "inet_host": "inet_netof", "inet_family": "inet_pton",
        "inet_guard": "inet_pton", "inet_errno": "inet_ntop", "inet_pointer": "inet_ntop",
        "inet_capacity": "inet_ntop", "inet_order": "inet_makeaddr", "inet_network": "inet_network",
        "inet_static": "inet_ntoa", "nsap_partial": "inet_nsap_addr", "nsap_nul": "inet_nsap_ntoa",
        "iconv_provider": "iconv_open", "iconv_open_errno": "iconv_open",
        "iconv_policy": "iconv_open", "iconv_denial": "iconv_open",
        "iconv_close_errno": "iconv_close", "iconv_close_result": "iconv_close",
        "attr_result": "pthread_attr_setscope", "attr_errno": "pthread_attr_setscope",
        "attr_readback": "pthread_mutexattr_settype", "attr_value": "pthread_condattr_getclock",
        "attr_guard": "pthread_rwlockattr_destroy",
        "stdio_guard": "fread", "stdio_close": "fclose", "stdio_flush": "fflush_unlocked",
        "stdio_seek": "fseeko64", "stdio_copied": "ungetc",
    }.get(change, "iconv" if change.startswith("iconv_") else "strtol")
    bundle["receipts"][symbol] = bundle["receipts"].pop("strlen")
    for key in ("oracle_provider_dladdr", "execution_log_jsonl"):
        rows = [dag.parse(line) for line in (tmp_path / key).read_bytes().splitlines()]
        for row in rows:
            row["symbol"] = symbol
            if key == "execution_log_jsonl":
                row["oracle_provider_dladdr_sha256"] = env["oracle_provider_dladdr_sha256"]
        retain(tmp_path, env, key, jsonl(rows))
    with pytest.raises(ValueError, match="missing errno probe"):
        dag.validate(tmp_path, bundle)
    bundle["errno_observations"] = arms
    assert set(dag.validate(tmp_path, bundle)) == {symbol}
    if change in {"missing_anchor", "candidate_anchor", "other_anchor"}:
        if change == "missing_anchor":
            arms["glibc"].pop("errno_provider_sha256")
        else:
            arms["glibc"]["errno_provider_sha256"] = digest if change == "candidate_anchor" else "invalid"
        with pytest.raises(ValueError, match="invalid host errno provider"):
            dag.validate(tmp_path, bundle)
        return
    if change == "receipt_disagreement":
        # A self-consistent set of observations cannot overrule the
        # independent per-symbol dladdr log retained with the receipt.
        arms["glibc"]["errno_provider_sha256"] = "c" * 64
        for name in dag.ERRNO_SYMBOLS - dag.FENV_SYMBOLS:
            arms["glibc"]["symbols"][name]["provider_sha256"] = "c" * 64
        assert not dag.errno_failures(arms, digest, {})
        with pytest.raises(ValueError, match="invalid errno comparisons.*" + symbol):
            dag.validate(tmp_path, bundle)
        return
    if change in {"reused_pid", "substituted_mode"}:
        field = "pid" if change == "reused_pid" else "mode"
        arms["glibc"][field] = arms["strict"][field]
        with pytest.raises(ValueError, match="invalid errno probe identity"):
            dag.validate(tmp_path, bundle)
        return
    host = arms["glibc"]["symbols"]
    candidate = arms["strict"]["symbols"][symbol]
    if change in {"errno", "end", "seed"}:
        candidate["cases"][1][change] += 1
    elif change == "alias":
        host[symbol]["provider_sha256"] = digest
    elif change == "copied":
        host[symbol] = candidate.copy()
    elif change == "copied_cases":
        host[symbol]["cases"] = candidate["cases"]
    elif change in {"provider", "mb_provider", "c23_host", "page_provider", "inet_host"}:
        host[symbol]["provider_sha256"] = "c" * 64
    elif change == "candidate_provider":
        candidate["provider_sha256"] = "c" * 64
    elif change == "missing_case":
        host[symbol]["cases"].pop()
    elif change in {"absent", "c23_absent", "advice_skipped", "io_missing", "inet_missing"}:
        host.pop(symbol)
    elif change == "skipped":
        host[symbol] = dict(error="skipped")
    elif change == "duplicate":
        candidate["cases"][1] = candidate["cases"][0]
    elif change == "swapped":
        candidate["cases"] = arms["strict"]["symbols"]["strtoll"]["cases"]
    elif change == "return_code":
        candidate["cases"][0].update(result=-1, errno=9)
    elif change == "boolean":
        candidate["cases"][0]["errno"] = False
    elif change == "float":
        candidate["cases"][0]["errno"] = 0.0
    elif change == "signed_zero":
        candidate["cases"][0]["result_bits"] = "00000000"
    elif change == "precision":
        candidate["cases"][2]["result_bits"] = "3ff0000000000000"
    elif change == "wide_end":
        candidate["cases"][0]["end"] += 1
    elif change == "locale":
        host[symbol]["cases"][0].pop("locale")
    elif change == "range_errno":
        candidate["cases"][7]["errno"] = 7777
    elif change == "buffer":
        candidate["cases"][0]["buffer"] = "a500" + "a5" * 7
    elif change == "terminator":
        candidate["cases"][2]["buffer"] = "a52d3132" + "a5" * 5
    elif change == "count":
        candidate["cases"][2]["result"] = 3
    elif change == "wrong_family":
        candidate["cases"] = arms["strict"]["symbols"]["strtoll_l"]["cases"]
    elif change == "unsigned":
        candidate["cases"][0]["result"] = -42
    elif change in {"wide_skipped", "skipped_decoder"}:
        host.pop(symbol)
    elif change == "pending":
        candidate["cases"][1]["initial"] = 1
    elif change == "surrogate":
        candidate["cases"][3]["result"] = 1
    elif change == "wrong_unit":
        candidate["cases"][0]["unit"] += 1
    elif change == "eilseq":
        candidate["cases"][-1]["errno"] = 7777
    elif change == "cursor":
        candidate["cases"][2]["end"] = 1  # elements instead of bytes
    elif change == "short_write":
        candidate["cases"][2]["buffer"] = candidate["cases"][3]["buffer"]
    elif change == "sizing":
        host[symbol]["cases"][0]["end"] = None
    elif change == "nul_cursor":
        candidate["cases"][3]["end"] = 12
    elif change == "encoder_guard":
        row = candidate["cases"][0]
        row["buffer"] = row["buffer"][:-2] + "00"
    elif change == "mbsinit_result":
        candidate["cases"][-1]["result"] = 1
    elif change == "mb_mode":
        host[symbol]["cases"] = candidate["cases"]
    elif change == "limit":
        candidate["cases"][-1]["limit"] += 1
    elif change == "missing_continuation":
        host[symbol]["cases"].pop(4)
    elif change == "c23_errno":
        candidate["cases"][9]["errno"] = 7777  # binary overflow
    elif change == "c23_base":
        candidate["cases"][4]["base"] = 2  # same value, different operand
    elif change == "c23_unsigned":
        candidate["cases"][6]["result"] = -5
    elif change == "c23_wide_end":
        candidate["cases"][4]["end"] = 7  # characters instead of bytes
    elif change == "c23_prefix":
        candidate["cases"][10]["end"] = 8  # consumed the b in 0b2
    elif change == "c23_locale":
        host[symbol]["cases"][0].pop("locale")
    elif change == "legacy_binary":
        candidate["cases"][4].update(result=21, end=28)
    elif change == "legacy_range":
        candidate["cases"][-1]["errno"] = 7777
    elif change == "allocation_errno":
        candidate["cases"][1]["errno"] = 9  # correct return code, clobbered errno
    elif change == "allocation_size":
        candidate["cases"][2]["size"] = 4
    elif change == "allocation_bytes":
        candidate["cases"][2]["buffer"] = "00" * 8
    elif change == "allocation_offset":
        negative = next(row for row in candidate["cases"] if row["offset"] < -(1 << 31))
        negative["offset"] &= 0xffffffff
    elif change == "advice_position":
        candidate["cases"][2]["position"] = 0
    elif change == "advice_pipe":
        next(row for row in host[symbol]["cases"] if row["fd"] == "pipe")["result"] = 0
    elif change == "advice_alias":
        candidate["cases"] = arms["strict"]["symbols"]["posix_fadvise"]["cases"]
    elif change == "page_advice":
        candidate["cases"][2]["advice"] = 0  # outputs identical to POSIX_MADV_NORMAL
    elif change == "page_error":
        candidate["cases"][-1].update(result=-1, errno=22)
    elif change in {"read_tail", "iov_gap", "write_nul"}:
        field = "buffer" if change == "write_nul" else "data"
        index = {"read_tail": 3, "iov_gap": 2, "write_nul": 3}[change]
        row = candidate["cases"][0]
        data = bytearray.fromhex(row[field])
        data[index] ^= 1
        row[field] = data.hex()
    elif change == "iov_size":
        candidate["cases"][0]["first_length"] = 2
    elif change == "io_short":
        candidate["cases"][0]["result"] = 4
    elif change == "io_empty":
        next(row for row in candidate["cases"] if row["count"] == 0)["result"] = -1
    elif change == "io_bad_fd":
        next(row for row in host[symbol]["cases"] if row["fd"] == -1)["errno"] = 0
    elif change == "io_error":
        next(row for row in candidate["cases"] if row["offset"] < 0)["errno"] = 7777
    elif change == "pos_cursor":
        candidate["cases"][0]["position"] = 5
    elif change == "io_current":
        next(row for row in candidate["cases"] if row["offset"] == -1)["position"] = 2
    elif change == "io_flags":
        next(row for row in candidate["cases"] if row["flags"])["flags"] = 0
    elif change == "seek_high":
        next(row for row in candidate["cases"] if row["result"] > 2**32)["result"] = 1
    elif change == "seek_error":
        next(row for row in candidate["cases"] if row["fd"] == "pipe")["errno"] = 9
    elif change == "seek_whence":
        candidate["cases"][0]["whence"] = -1
    elif change == "seek_cursor":
        candidate["cases"][0]["position"] = 2
    elif change == "inet_family":
        candidate["cases"][0]["family"] = 10
    elif change == "inet_guard":
        case = next(row for row in candidate["cases"] if row["result"] == 0)
        case["buffer"] = case["buffer"][:-2] + "00"
    elif change == "inet_errno":
        case = next(row for row in host[symbol]["cases"] if row["capacity"] == 9 and row["seed"] == 7777)
        case["errno"] = case["seed"]
    elif change == "inet_pointer":
        next(row for row in candidate["cases"] if row["result"] == 0)["result"] = 1
    elif change == "inet_capacity":
        candidate["cases"][0]["capacity"] += 1
    elif change == "inet_order":
        case = candidate["cases"][0]
        case["result"] = bytes.fromhex(case["result"])[::-1].hex()
    elif change == "inet_network":
        next(row for row in candidate["cases"] if row["input"] == "127.1")["result"] = 0x7f000001
    elif change == "inet_static":
        candidate["cases"][0]["result"] = candidate["cases"][-1]["result"]
    elif change == "nsap_partial":
        case = next(row for row in candidate["cases"] if row["input"] == "47.0")
        case["buffer"] = "a5" * (len(case["buffer"]) // 2)
    elif change == "nsap_nul":
        case = candidate["cases"][0]
        case["buffer"] = case["buffer"].replace("00", "a5", 1)
    elif change == "iconv_provider":
        host[symbol]["provider_sha256"] = digest
    elif change == "iconv_open_errno":
        next(row for row in host[symbol]["cases"] if row["result"] == "error")["errno"] = 0
    elif change in ("iconv_policy", "iconv_denial"):
        row = next(row for row in arms["hardened"]["symbols"][symbol]["cases"] if row["fromcode"] == "UTF-7")
        if change == "iconv_policy":
            row["basis"] = "host"
        else:
            row["result"] = "descriptor"
    elif change == "iconv_missing":
        host.pop(symbol)
    elif change == "iconv_copied":
        host[symbol]["cases"][0] = candidate["cases"][0]
    elif change == "iconv_flush":
        row = next(row for row in host[symbol]["cases"] if row["step"] == "flush" and row["tocode"] == "UTF-7")
        row["buffer"] = "a5" * 24
    elif change == "iconv_retry":
        row = next(row for row in candidate["cases"] if row["step"] == "retry" and row["tocode"] == "UTF-32")
        row["buffer"] = "a5" * 8 + "fffe0000" + row["buffer"][24:]
    elif change == "iconv_guard":
        row = candidate["cases"][0]
        row["buffer"] = row["buffer"][:-2] + "00"
    elif change in ("iconv_input", "iconv_source"):
        candidate["cases"][0][change.removeprefix("iconv_")] = "00"
    elif change == "iconv_errno":
        next(row for row in candidate["cases"] if row["errno"] == 84)["errno"] = 22
    elif change.startswith("iconv_"):
        field = change.removeprefix("iconv_").removeprefix("close_")
        candidate["cases"][1][field] += 1
    elif change.startswith("attr_"):
        field = change.removeprefix("attr_")
        # Process scope fails with ENOTSUP and leaves 7777 in errno. Change
        # just one channel, retaining all other evidence and the pass log.
        index = {"result": 6, "errno": 6, "readback": 3, "value": 6, "guard": 0}[field]
        candidate["cases"][index][field] = "" if field == "guard" else 0
    elif change == "stdio_guard":
        row = candidate["cases"][1]
        row["buffer"] = row["buffer"][:-2] + "00"
    elif change == "stdio_close":
        next(row for row in candidate["cases"] if row["stream"] == "full_close")["closed"] = 0
    elif change == "stdio_flush":
        next(row for row in candidate["cases"] if row["result"] == -1)["errno"] = 0
    elif change == "stdio_seek":
        candidate["cases"][0]["position"] &= 0xffffffff
    elif change == "stdio_copied":
        host[symbol]["cases"] = candidate["cases"]
    assert set(dag.errno_failures(arms, digest, {symbol: "b" * 64})) == {symbol}
    with pytest.raises(ValueError, match="invalid errno comparisons.*" + symbol):
        dag.validate(tmp_path, bundle)


TABLE = """## Mode-Specific Parity Matrix
| memory ops | strict | hardened | DONE |
| string ops | strict | hardened | DONE |
"""


def test_duplicate_roadmap_owner():
    findings = []
    claims.check_feature_parity_done_claims(
        findings, TABLE.replace("DONE", "PLANNED") + "| Memory | a | b | PLANNED |\n", {})
    assert len(findings) == 1 and "Duplicate" in findings[0]["message"]


STEADY_BUFFERS = (
    "strlen", "memcmp", "strcmp", "memcpy", "strnlen", "memset", "memmove",
    "memchr", "memrchr", "memmem", "index", "rindex", "strchr", "strchrnul", "strrchr",
    "strpbrk", "strstr", "strcasestr", "strspn", "strcspn", "argz_count", "argz_next",
    "bcmp", "strncmp", "strcasecmp", "strncasecmp", "strcoll", "mempcpy", "memccpy",
    "strcpy", "stpcpy", "strncpy", "stpncpy", "strcat", "strncat", "strxfrm",
    "bcopy", "bzero", "explicit_bzero", "swab",
    "wcscat", "wcschr", "wcscmp", "wcscpy", "wcslen", "wcsncmp", "wcsncpy", "wcsnlen",
    "wcsrchr", "wcsstr", "wcswidth", "wmemchr", "wmemcmp", "wmemcpy", "wmemmove", "wmemset",
)
STEADY_SINGLE = (
    "isalnum", "isalpha", "isdigit", "islower", "isprint", "ispunct", "isspace", "isupper", "isxdigit",
    "tolower", "toupper", "btowc", "wctob", "__ctype_b_loc", "__ctype_tolower_loc", "__ctype_toupper_loc",
    "__errno_location", "__h_errno_location",
)


def test_scope_does_not_promote_consistent_documents(tmp_path):
    gate = dag.ROOT / "scripts/check_claim_reconciliation.sh"
    env = dict(os.environ, FLC_GENTOO_RELEASE_DATA=str(tmp_path / "no campaign"),
               FLC_GENTOO_RELEASE_LIBRARY=str(tmp_path / "no candidate"))
    env.pop("FLC_CLAIM_RECON_ROUTING_FIXTURES", None)
    env.pop("FLC_CLAIM_RECON_STARTUP", None)
    env.pop("FLC_CLAIM_RECON_ISA_FIXTURES", None)
    env.pop("FLC_CLAIM_RECON_STEADY_FIXTURES", None)
    for scope in ("bounded", "full"):
        path = tmp_path / f"{scope} report.json"
        human = tmp_path / "reports" / f"{scope} report.md"
        run = subprocess.run(["bash", gate, path, "--scope", scope, "--markdown", human], env=env, cwd=dag.ROOT,
                             text=True, capture_output=True, timeout=180, check=False)
        assert run.returncode == int(scope == "full"), run.stderr
        report = dag.parse(path.read_bytes())
        text = human.read_text()
        assert f"Decision **{report['status']}**" in text
        assert report["scope"] == scope
        assert report["report_artifact_path"] == str(path)
        if scope == "bounded":
            assert report["status"] == "pass" and "gentoo" in report["excluded"]
            assert "theorem_scope" in report["excluded"]
            assert "steady_state" in report["excluded"]
            assert all(name in text for name in report["excluded"])
            assert "full_claim" not in report
            continue
        assert report["status"] == "fail"
        assert report["full_claim"]["run_id"] in text
        checks = report["full_claim"]["checks"]
        assert checks.keys() == set(claims.FULL_CHECKS)
        for name, result in checks.items():
            assert f"## {name} — {result['status']}" in text
            assert result["evidence_path"] in text and result["replay_command"] in text
            if result["status"] != "passed":
                assert result["reason"] in text and result["reason"] in run.stdout
        assert checks["gentoo"]["status"] == "blocked"
        steady = checks["steady_state"]
        assert steady["status"] == "incomplete" and "FLC_CLAIM_RECON_STEADY_FIXTURES" in steady["reason"]
        assert "fixture_membrane_access" in steady["replay_command"]
        required = {r["symbol"] for r in dag.parse((dag.ROOT / "support_matrix.json").read_bytes())["symbols"]
                    if r.get("perf_class") in ("strict_hotpath", "hardened_hotpath")}
        assert set(steady["plan"]["required"]) == required
        assert set(steady["plan"]["uncovered"]) == required - set(STEADY_BUFFERS + STEADY_SINGLE)
        buffers = {f"{s}-{kind}" for s in STEADY_BUFFERS for kind in ("stack", "heap")}
        assert sorted(steady["plan"]["operations"]) == sorted(buffers | set(STEADY_SINGLE))
        assert steady["plan"]["lengths"] == [0, 1, 7, 15, 31, 63]
        assert all(symbol in text for symbol in steady["plan"]["uncovered"])
        startup = checks["interposition_and_startup"]["startup"]
        assert startup["status"] == "incomplete" and "FLC_CLAIM_RECON_STARTUP=1" in startup["reason"]
        assert startup["gates"] == {"heavyweight_runtime_perf": {}, "preload_e2e_battery": {}}
        isa = checks["interposition_and_startup"]["baseline_isa"]
        assert isa["status"] == "incomplete" and "FLC_CLAIM_RECON_ISA_FIXTURES" in isa["reason"]
        assert isa["cpus"] == ["Nehalem", "qemu64"] and isa["run_id"] == report["full_claim"]["run_id"]
        assert "FLC_CLAIM_RECON_ISA_FIXTURES" in text
        controller = checks["controller_influence"]
        assert controller["status"] == controller["routing"]["status"] == "incomplete"
        assert len(controller["routing"]["expected_trials"]) == 39
        assert controller["routing"]["run_id"] == report["full_claim"]["run_id"]
        assert "FLC_CLAIM_RECON_ROUTING_FIXTURES" in controller["reason"]
        assert claims.ROUTING_GATE in controller["replay_command"]
        assert set(controller["required"]) == {f"bd-reality-202609-lx578q.{n}" for n in (4, 106, 107)}
        assert "summary.json" in run.stdout and "PO-20" in run.stdout
        assert "PO-20" in checks["proofs"]["deferred"]
        coverage = checks["theorem_scope"]
        assert coverage["status"] == "incomplete"
        assert "bd-reality-202609-lx578q.115" in checks["theorem_scope_receipts"]["required"]
        assert "plan.transition-entropy" in coverage["unresolved_ids"]
        assert "architecture.conformal" in coverage["unresolved_ids"]
        assert all(key in text for key in coverage["unresolved_ids"])
        assert "architecture.admissibility" in run.stdout
        assert coverage["binder_only"]["PO-20"] == "deferred"
        for row in coverage["requirements"]:
            for oid, dependency in row["proof_scope"].items():
                assert dependency["observation"] == checks["proofs"]["observations"].get(oid)
        standalone = checks["replacement"]
        assert standalone["hosted"] and standalone["status"] == "blocked"
        assert standalone["readiness"]["status"] == "pass" and not standalone["conflicts"]
        assert len(standalone["expected"]) == len(standalone["blocked"]) == 14
        assert len(standalone["expected_obligations"]) == len(standalone["blocked_obligations"]) == 12
        assert "l3-zero-host-glibc" in run.stdout and "l3-zero-host-glibc" in text
        assert set(checks["release_builds"]["runs"]) == {
            "interpose-x86_64", "standalone-x86_64", "standalone-aarch64"}
        assert checks["release_builds"]["runs"]["interpose-x86_64"]["status"] == "blocked"
        assert set(checks["bindings"]["profiles"]) == {p.name for p in phase4.census.CFG_PROFILES}
        assert all(row["expected"] for row in report["subsystem_advancement"]["records"])


def test_standalone_replay_preserves_outputs_and_checks_input_bytes(tmp_path, monkeypatch):
    from gentoo import release_gate

    folder = dag.ROOT / "tests/conformance"
    original = folder / "standalone_readiness_proof_matrix.v1.json"
    gate = dag.ROOT / "scripts/check_standalone_readiness_matrix.sh"
    out = tmp_path / "saved"
    monkeypatch.setenv("FLC_STANDALONE_READINESS_OUT_DIR", str(out))
    monkeypatch.setenv("FLC_STANDALONE_READINESS_MATRIX", str(original))
    monkeypatch.setenv("FLC_STANDALONE_READINESS_LEVELS", str(claims.REPLACEMENT_LEVELS))
    run = subprocess.run(["bash", gate], cwd=dag.ROOT, capture_output=True, check=True, timeout=30)
    original_report = dag.parse(run.stdout)
    saved = {file: file.read_bytes() for file in out.iterdir()}
    assert len(saved) == 2
    replay = claims.replay_readiness(original)
    digests = replay.pop("input_sha256")
    assert digests.keys() == {"levels", "matrix"}
    assert hmac.compare_digest(digests["levels"], dag.digest(claims.REPLACEMENT_LEVELS))
    assert hmac.compare_digest(digests["matrix"], dag.digest(original))
    assert replay == original_report and replay["source_commit"] == release_gate.source_commit()
    reordered = dag.parse(original.read_bytes())
    for key in ("proof_rows", "required_proof_surfaces", "obligations"):
        reordered[key].reverse()
    matrix = tmp_path / "reordered.json"
    matrix.write_text(json.dumps(reordered))
    monkeypatch.setenv("FLC_STANDALONE_READINESS_MATRIX", str(matrix))
    levels = dag.parse(claims.REPLACEMENT_LEVELS.read_bytes())
    result = claims.standalone_readiness(release_gate.source_commit(), levels)
    assert hmac.compare_digest(result["input_sha256"]["matrix"], dag.digest(matrix))
    assert not hmac.compare_digest(result["input_sha256"]["matrix"], digests["matrix"])
    assert not result["conflicts"]
    # Cross-check the full scope against the separate L2 and L3 completion gates.
    l2 = dag.parse((folder / "l2_partial_replace_completion_contract.v1.json").read_bytes())["completion_debt_evidence"]
    l3 = dag.parse((folder / "l3_full_replace_claim_control_completion_contract.v1.json").read_bytes())
    assert result["expected"] == sorted(l2["required_proof_row_ids"])
    assert result["expected_obligations"] == sorted(l2["required_l2_obligation_ids"]
                                                     + l3["completion_debt_evidence"]["required_l3_obligation_ids"])
    assert sorted(result["required_controls"].values()) == sorted(l2["required_negative_claim_tests"])
    levels["current_level"] = "L3"
    changed = claims.standalone_readiness(release_gate.source_commit(), levels)
    assert "replacement levels changed before standalone replay" in changed["conflicts"]
    assert {file: file.read_bytes() for file in out.iterdir()} == saved


def test_standalone_missing_inputs_preserve_other_deficits(tmp_path, monkeypatch):
    from gentoo import release_gate

    matrix = tmp_path / "missing.json"
    monkeypatch.setenv("FLC_STANDALONE_READINESS_MATRIX", str(matrix))
    levels = dag.parse(claims.REPLACEMENT_LEVELS.read_bytes())
    for error in ("unreadable", "duplicate JSON field proof_rows"):
        if error.startswith("duplicate"):
            matrix.write_text('{"proof_rows": [], "proof_rows": []}')
        result = claims.replacement_check(None, levels, release_gate.source_commit())
        assert result["status"] != "passed" and error in result["reason"]
        assert "missing support_matrix.json" in result["reason"] and "current level L1" in result["reason"]
        assert len(result["expected"]) == 14 and result["expected"] == result["missing"]
        assert len(result["expected_obligations"]) == 12
        assert result["missing_obligations"] == result["expected_obligations"]


@pytest.mark.parametrize("change,reason", [
    ("drop-both", "missing proof tls"),
    ("duplicate-declaration", "duplicate declared proof tls"),
    ("duplicate-row", "duplicate proof tls"),
    ("swap-scenarios", "tls scenario_id"),
    ("level", "tls replacement_level"),
    ("mode", "tls runtime_mode"),
    ("surface", "tls surface"),
    ("allow", "tls: current standalone proof rows must remain claim_blocked"),
    ("summary", "summary counts do not match"),
    ("obligation", "missing obligation l3-zero-host-glibc"),
    ("control", "l3-zero-host-glibc negative control neg-l3-host-glibc-present"),
    ("swap-controls", "l3-zero-host-glibc negative control neg-l3-host-glibc-present"),
    ("stale", "stale standalone matrix source"),
])
def test_standalone_rejects_an_individual_change(tmp_path, monkeypatch, change, reason):
    from gentoo import release_gate

    folder = dag.ROOT / "tests/conformance"
    doc = dag.parse((folder / "standalone_readiness_proof_matrix.v1.json").read_bytes())
    proofs = {r["proof_row_id"]: r for r in doc["proof_rows"]}
    tls = proofs["tls"]
    obligations = {r["id"]: r for r in doc["obligations"]}
    host = obligations["l3-zero-host-glibc"]
    if change == "drop-both":
        doc["required_proof_surfaces"].remove("tls")
        doc["proof_rows"].remove(tls)
        for field in ("proof_row_count", "claim_blocked_proof_row_count", "missing_evidence_proof_row_count"):
            doc["summary"][field] -= 1
    elif change == "duplicate-declaration":
        doc["required_proof_surfaces"].append("tls")
    elif change == "duplicate-row":
        doc["proof_rows"].append(tls)
    elif change == "swap-scenarios":
        crt = proofs["crt_objects"]
        tls["scenario_id"], crt["scenario_id"] = crt["scenario_id"], tls["scenario_id"]
    elif change == "level":
        tls["replacement_level"] = "L3"
    elif change == "mode":
        tls["runtime_mode"] = "strict"
    elif change == "surface":
        tls["surface"] = "crt_objects"
    elif change == "allow":
        tls.update(expected_decision="claim_allowed", actual_decision="claim_allowed", missing_evidence=[])
    elif change == "summary":
        doc["summary"]["blocked_obligation_count"] = 0
    elif change == "obligation":
        doc["obligations"].remove(host)
    elif change == "control":
        host["negative_claim_tests"] = []
    elif change == "swap-controls":
        other = obligations["l3-native-hard-parts"]
        key = "negative_claim_tests"
        host[key], other[key] = other[key], host[key]
    elif change == "stale":
        doc["source_commit"] = "0" * 40
    matrix = tmp_path / "changed.json"
    matrix.write_text(json.dumps(doc))
    monkeypatch.setenv("FLC_STANDALONE_READINESS_MATRIX", str(matrix))
    levels = dag.parse(claims.REPLACEMENT_LEVELS.read_bytes())
    result = claims.replacement_check(dict(symbols=[dict(symbol="strlen", status="Implemented")]),
                                      levels, release_gate.source_commit())
    assert result["status"] == "failed" and reason in result["reason"]
    assert "tls" in result["expected"] and "l3-zero-host-glibc" in result["expected_obligations"]
    assert "loader_startup" in result["blocked"]
    if change == "drop-both":
        assert result["missing"] == ["tls"]
        assert result["readiness"]["status"] == "pass"  # The shortened file remains internally consistent.
    if change == "obligation":
        assert result["missing_obligations"] == ["l3-zero-host-glibc"]


def test_full_proof_identity_is_independent_of_position_and_status():
    folder = dag.ROOT / "tests/conformance"
    inventory = dag.parse((folder / "proof_binder_validation.v1.json").read_bytes())["obligations"]
    binder = dag.parse((folder / "proof_obligations_binder.v1.json").read_bytes())["obligations"]
    required = claims.proof_requirements(inventory)
    with pytest.raises(ValueError, match="missing or duplicate"):
        claims.proof_requirements(inventory[:-1] + inventory[:1])
    original = claims.proof_differences(required, binder)
    assert claims.proof_differences(required, binder[::-1]) == original
    assert "PO-20" in original["deferred"] and not original["conflicts"]
    query = original["queries"]["PO-09"]
    assert query["verdicts"] == ["unsat", "sat"]
    record = dict(query_sha256=query["sha256"], solver_result="unsat,sat", solver_name="z3",
                  solver_version="unit")
    detail = dict(sha256=query["sha256"], solver_result="unsat,sat", solver_name="z3",
                  solver_version="unit", solver_exit_code=0, check_sat_count=2, solver_results=["unsat", "sat"])
    assert claims.solver_result_matches(query, detail, record)
    for synthetic in (0, 1000000):
        observation = claims.solver_observation(
            dict(record, trace_id="solver-only", obligation_id="PO-09", loom_schedules_explored=synthetic),
            dict(smt2_artifact=dict(detail, path=query["path"]), assertion_count=2, status="proved"),
            dict(verifier_sha256="b" * 64, verifier_version="unit",
                 solver_path="/tools/bin/z3", solver_sha256="c" * 64),
        )
        assert observation["assertion_count"] == 2
        assert observation["solver_invocation"] == ["/tools/bin/z3", query["path"]]
        assert observation["solver_sha256"] == "c" * 64
        assert observation["measured_schedules"] is None
    for wrong in ("unsat", "sat,unsat", "unsat,unknown"):
        assert not claims.solver_result_matches(query, detail, dict(record, solver_result=wrong))
        assert not claims.solver_result_matches(query, dict(detail, solver_results=wrong.split(",")), record)
    package = next(row for row in binder if row["id"] == "PO-20")
    without = [row for row in binder if row is not package]
    assert claims.proof_differences(required, without)["missing"] == ["PO-20"]
    for extra in ([package, package], [dict(package, statement=binder[19]["statement"])],
                  [dict(package, status="discharged")], [dict(package, id="20")]):
        result = claims.proof_differences(required, without + extra)
        assert "PO-20" in result["conflicts"] + result["missing"]
        assert result["expected"] == original["expected"]


@pytest.fixture(scope="module")
def proof_runs():
    # Two independent verifier invocations. Neither replaces any checkout receipts.
    return claims.replay_proofs(), claims.replay_proofs()


def test_replayed_sublemmas_remain_separate_from_parent_proofs(proof_runs, tmp_path, monkeypatch):
    import generate_proof_obligations_binder as source_binder

    saved, replay = proof_runs
    binder = source_binder.load_json(source_binder.COMMITTED_PATH)
    paths = {"tests/conformance/proof_binder_validation.v1.json",
             "tests/conformance/proof_obligations_binder.v1.json"}
    for row in binder["obligations"]:
        for field in ("mechanized_proof", "partial_sublemma"):
            paths.update(a["path"] for a in row.get(field, {}).get("artifacts", []))
    for path in paths:
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(dag.ROOT / path, tmp_path / path)

    logs = tmp_path / "target/conformance"
    logs.mkdir(parents=True)
    raw = (json.dumps(saved["execution"], indent=2, sort_keys=True) + "\n").encode()
    (logs / "proof_obligations_execution.report.json").write_bytes(raw)
    (logs / "proof_obligations_execution.log.jsonl").write_bytes(jsonl(saved["events"]))
    (logs / "mechanized_solver_proofs.log.jsonl").write_bytes(jsonl(saved["solver"]))
    monkeypatch.setattr(claims, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(claims, "replay_proofs", lambda: replay)
    commit = saved["solver"][0]["source_commit"]
    checked = claims.proof_check(commit)
    assert checked["status"] == "incomplete", checked["reason"]
    assert len(checked["observations"]) == 7
    names = {ref.rsplit(":", 1)[0] for ob in binder["obligations"] for ref in ob.get("source_refs", [])}
    assert checked["source_files_sha256"] == {name: dag.digest(dag.ROOT / name) for name in names}
    without_sources = dict(checked)
    without_sources.pop("source_files_sha256")
    with pytest.raises(ValueError, match="missing or invalid proof source hashes"):
        source_binder.source_coverage(binder, dag.ROOT, without_sources)
    coverage = source_binder.source_coverage(binder, dag.ROOT, checked)
    assert len(coverage["unresolved_ids"]) == 50
    records = {e["source_id"]: e for e in saved["events"] if e["event"] == "proof_source_requirement"}
    assert sorted(records) == coverage["unresolved_ids"]
    for requirement in coverage["requirements"]:
        event = records[requirement["source_id"]]
        assert event["source_commit"] == commit
        assert event["execution_sha256"] == hashlib.sha256(raw).hexdigest()
        for field in ("document", "span", "statement", "identity_sha256", "assumptions", "mapped_ids",
                      "observed_status", "solver_invocations", "residual", "next_probes"):
            assert event[field] == requirement[field]
        assert sorted(event["proof_scope"]) == sorted(requirement["mapped_ids"])
    partial = [r for r in coverage["requirements"] if r["observed_status"] == "partial_sublemma"]
    assert len(partial) == 6
    reviewed = {r["id"]: r["partial_sublemma"] for r in binder["obligations"] if "partial_sublemma" in r}
    for row in partial:
        parent, = row["mapped_ids"]
        assert row["status"] == "deferred" and row["residual"]
        scope = row["proof_scope"][parent]
        assert scope["observation"] is None
        lemma = scope["partial_sublemma"]
        assert lemma["id"] == reviewed[parent]["id"]
        assert lemma["scope_class"] == "narrow_algebraic_sublemma"
        assert lemma["status"] == "proved" and lemma["assertion_count"] == {"PO-01": 6, "PO-02": 8, "PO-03": 2}[parent]
        assert lemma["execution_sha256"] == hashlib.sha256(raw).hexdigest()
        assert [(q["path"], q["sha256"]) for q in lemma["queries"]] == [
            (a["path"], a["sha256"]) for a in reviewed[parent]["artifacts"]]
        assert row["solver_invocations"] == [[saved["execution"]["solver_path"], q["path"]] for q in lemma["queries"]]
        assert all(q["check_sat_count"] > 0 and q["solver_exit_code"] == 0 for q in lemma["queries"])

    stale = claims.proof_check("stale")
    assert stale["status"] == "failed"
    assert not stale["observations"] and not stale["sublemmas"]
    assert not any(r["solver_invocations"] for r in source_binder.source_coverage(binder, dag.ROOT, stale)["requirements"])


def test_counterexample_requires_a_new_satisfiable_check():
    verifier = runpy.run_path(str(dag.ROOT / "docs/proofs/mechanized/verify_core_proofs.py"))
    indices = verifier["counterexample_indices"]
    clean = ["unsat", "sat"]
    assert indices(clean, ["sat", "sat"], "mixed") == [0]
    with pytest.raises(AssertionError, match="no unsat-to-sat"):
        indices(clean, clean, "unchanged")
    for changed in (["sat"], ["sat", "sat", "sat"], ["sat", "unknown"]):
        with pytest.raises(AssertionError, match="incomplete or invalid"):
            indices(clean, changed, "malformed")


def test_real_proof_replay_distinguishes_solver_and_verifier_controls(proof_runs):
    saved, replay = proof_runs
    execution = saved["execution"]
    controls = {m["mutant_id"]: m for m in execution["negative_mutants"]["mutants"]}
    assert len(controls) == 16
    assert {m["mutant_id"] for m in saved["solver"] if m["mutant_id"] != "none"} == controls.keys()
    assert sum("solver_name" in m for m in controls.values()) == 8
    installed = Path(execution["solver_path"])
    assert installed.is_absolute() and hmac.compare_digest(execution["solver_sha256"], dag.digest(installed))
    for row in saved["solver"]:
        assert row["loom_schedules_explored"] == 0
        if row["solver_name"] == "z3":
            assert row["solver_path"] == str(installed)
            assert hmac.compare_digest(row["solver_sha256"], execution["solver_sha256"])
        else:
            assert "solver_path" not in row and "solver_sha256" not in row
        if row["mutant_id"] == "none":
            continue
        control = controls[row["mutant_id"]]
        assert row["obligation_id"] == control["obligation_id"]
        if "solver_name" in control:
            assert row["solver_name"] == "z3" and row["solver_result"] == "sat_counterexample_rejected"
            assert row["solver_verdicts"] == control["counterexample"]["z3_verdicts"]
            assert "sat" in row["solver_verdicts"]
            assert row["query_sha256"] == control["query_sha256"]
            assert row["clean_query_sha256"] == control["clean_query_sha256"]
            assert len({row["query_sha256"], row["clean_query_sha256"], row["verifier_sha256"]}) == 3
            assert control["counterexample"]["unsat_to_sat_indices"]
        else:
            assert row["solver_name"] is row["solver_result"] is row["solver_verdicts"] is None
            assert row["query_sha256"] is row["clean_query_sha256"] is None
    stdio = controls["mutant_5_stdio_tables_missing_specifier_z3_sat"]
    original = (dag.ROOT / "docs/proofs/mechanized/stdio_tables.smt2").read_bytes()
    altered = original.replace(b"(ite (= c 100) 1\n", b"(ite (= c 100) 0\n", 1)
    assert stdio["clean_query_sha256"] == hashlib.sha256(original).hexdigest()
    assert stdio["query_sha256"] == hashlib.sha256(altered).hexdigest()
    assert stdio["counterexample"]["unsat_to_sat_indices"] == [0, 1]
    # Record order is immaterial, but verdict order inside each proof is not.
    first = saved["solver"][0]
    claims.verify_proof_replay(execution, first["execution_sha256"], saved["events"][::-1],
                               saved["solver"][::-1], replay, first["source_commit"])


@pytest.mark.parametrize("change,reason", [
    ("omit", "solver missing"), ("duplicate", "duplicate proof trace_id"),
    ("rename", "mutant_id"), ("swap", "obligation_id"), ("unknown", "solver_name"),
    ("rejected", "rejected"), ("count", "assertion_count"), ("witness", "counterexample"),
    ("stdio", "rc41-z3-stdio-tables"), ("summary", "total_assertions"),
    ("event", "rc28-summary"), ("unrelated", "different proof execution"),
    ("stale", "stale source"), ("timestamp", "mixed or missing proof timestamps"),
    ("verdict", "solver_results"), ("schedules", "loom_schedules_explored"),
    ("all_logs", "mutant_id|missing"), ("boolean", "exit_status"),
    ("digest", "query_sha256"), ("clean_digest", "clean_query_sha256"),
    ("indices", "unsat_to_sat_indices"),
    ("solver_binary", "solver_sha256"),
    ("partial_parent", "parent_obligation_id"), ("partial_hash", "smt2_artifact.sha256"),
    ("partial_count", "assertion_count"), ("missing_partial", "sublemmas missing"),
    ("omit_requirement", "plan.transition-entropy"), ("change_requirement", "observed_status"),
    ("expand_scope", "families"), ("replace_invocation", "solver_invocations"),
    ("omit_independent_file", "galois.rs"), ("substitute_mapped_file", "config.rs"),
])
def test_rehashed_proof_cannot_manufacture_observations(proof_runs, change, reason):
    original, replay = proof_runs
    saved = copy.deepcopy(original)
    execution, events, solver = saved["execution"], saved["events"], saved["solver"]
    controls = execution["negative_mutants"]["mutants"]
    commit = solver[0]["source_commit"]
    if change == "omit":
        solver.pop()
    elif change == "duplicate":
        solver.append(solver[-1])
    elif change == "rename":
        solver[-1]["mutant_id"] = "made_up"
    elif change == "swap":
        a, b = solver[-2:]
        assert a["obligation_id"] != b["obligation_id"]
        a["obligation_id"], b["obligation_id"] = b["obligation_id"], a["obligation_id"]
    elif change == "unknown":
        solver[-1]["solver_name"] = "unknown"
    elif change == "rejected":
        controls[-1]["rejected"] = False
    elif change == "count":
        execution["obligations"][0]["assertion_count"] += 23
        events[0]["assertion_count"] += 23
        execution["total_assertions"] += 23
        events[-1]["assertion_count"] += 23
    elif change == "witness":
        controls[-1]["counterexample"] = {}
        events[-2]["counterexample"] = {}
    elif change == "stdio":
        solver = [row for row in solver if row["obligation_id"] != "STDIO-TABLES"]
    elif change == "partial_parent":
        execution["sublemmas"][0]["parent_obligation_id"] = "PO-09"
    elif change == "partial_hash":
        execution["sublemmas"][0]["smt2_artifact"]["sha256"] = "0" * 64
    elif change == "partial_count":
        execution["sublemmas"][0]["assertion_count"] = 0
    elif change == "missing_partial":
        execution["sublemmas"].pop()
    elif change == "omit_requirement":
        events = [row for row in events if row.get("source_id") != "plan.transition-entropy"]
    elif change == "omit_independent_file":
        del events[-1]["source_files_sha256"]["crates/frankenlibc-membrane/src/galois.rs"]
    elif change == "substitute_mapped_file":
        row = next(e for e in events if e.get("source_id") == "plan.strict-refinement")
        row["proof_scope"]["PO-01"]["source_files_sha256"]["crates/frankenlibc-membrane/src/config.rs"] = "0" * 64
    elif change in ("change_requirement", "expand_scope", "replace_invocation"):
        row = next(e for e in events if e.get("source_id") == "architecture.admissibility")
        if change == "change_requirement":
            row["observed_status"] = "proved"
        elif change == "expand_scope":
            row["proof_scope"]["PO-05"]["scope"]["families"] = ["all"]
        else:
            row["solver_invocations"][0][1] = "unrelated.smt2"
    elif change == "summary":
        execution["total_assertions"] = 0
    elif change == "event":
        events.pop()
    elif change == "stale":
        events[-1]["source_commit"] = "stale"
    elif change == "timestamp":
        solver[-1]["timestamp"] = "2001-01-01T00:00:00Z"
    elif change == "verdict":
        detail = next(row for row in execution["obligations"] if row["obligation_id"] == "PO-09")
        detail["smt2_artifact"]["solver_results"].reverse()
    elif change == "schedules":
        next(row for row in solver if row["obligation_id"] == "PO-09")["loom_schedules_explored"] = 99999
    elif change == "all_logs":
        controls[-1]["mutant_id"] = solver[-1]["mutant_id"] = events[-2]["mutant_id"] = "unknown"
    elif change == "boolean":
        events[0]["exit_status"] = False
    elif change == "solver_binary":
        execution["solver_sha256"] = "0" * 64
        for row in solver:
            if row["solver_name"] == "z3":
                row["solver_sha256"] = execution["solver_sha256"]
    elif change in ("digest", "clean_digest", "indices"):
        row = next(r for r in solver if r["solver_result"] == "sat_counterexample_rejected")
        control = next(m for m in controls if m["mutant_id"] == row["mutant_id"])
        if change == "indices":
            event = next(e for e in events if e.get("mutant_id") == row["mutant_id"])
            for record in (control, event):
                record["counterexample"]["unsat_to_sat_indices"] = []
        else:
            field = "query_sha256" if change == "digest" else "clean_query_sha256"
            row[field] = control[field] = row["verifier_sha256"]
    digest = hashlib.sha256((json.dumps(execution, indent=2, sort_keys=True) + "\n").encode()).hexdigest()
    for row in events + solver:
        row["execution_sha256"] = digest
    if change == "unrelated":
        solver[-1]["execution_sha256"] = "0" * 64
    with pytest.raises(ValueError, match=reason):
        claims.verify_proof_replay(execution, digest, events, solver, replay, commit)


def test_missing_solver_does_not_reuse_retained_proofs(tmp_path, monkeypatch):
    monkeypatch.setenv("FRANKENLIBC_Z3_BIN", str(tmp_path / "absent"))
    with pytest.raises(FileNotFoundError, match="skipped_missing_solver"):
        claims.replay_proofs()
    (tmp_path / "absent").write_bytes(b"not an executable")
    with pytest.raises(FileNotFoundError, match="skipped_missing_solver"):
        claims.replay_proofs()


def test_proof_replay_refuses_disabled_assertions(monkeypatch):
    monkeypatch.setenv("PYTHONOPTIMIZE", "1")
    with pytest.raises(ValueError, match="requires enabled assertions"):
        claims.replay_proofs()


def test_solver_override_selects_only_installed_z3(monkeypatch):
    verifier = dag.ROOT / "docs/proofs/mechanized/verify_core_proofs.py"
    z3 = Path(shutil.which("z3"))
    for path in (z3, z3.resolve()):
        monkeypatch.setenv("FRANKENLIBC_Z3_BIN", str(path))
        assert runpy.run_path(str(verifier))["resolve_z3"]()[0] == str(z3.resolve())
    monkeypatch.setenv("FRANKENLIBC_Z3_BIN", sys.executable)
    with pytest.raises(RuntimeError, match="does not select an installed z3"):
        runpy.run_path(str(verifier))["resolve_z3"]()


def test_full_consumer_preserves_independent_omissions_when_matrix_missing(tmp_path, monkeypatch):
    # Read a real failed child report. No successful legacy snapshot can substitute for this run.
    monkeypatch.setenv("FLC_CLAIM_RECON_SUPPORT_MATRIX", str(tmp_path / "absent.json"))
    monkeypatch.setenv("FLC_GENTOO_RELEASE_DATA", str(tmp_path / "no-trials"))
    path = tmp_path / "full claim's report.json"
    failures = claims.full_claim_failures(path)
    report = dag.parse(path.read_bytes())
    assert report["full_claim"]["consistency_status"] == "error"
    assert any("support_matrix.json" in row for row in failures)
    assert any("summary.json" in row for row in failures)
    assert "PO-20" in report["full_claim"]["checks"]["proofs"]["expected"]
    assert report["full_claim"]["checks"]["terminal"]["required"]["bd-reality-202609-lx578q.65"]
    assert "runner exited 2" in claims.full_claim_failures(tmp_path)[0]


def routing_parser_inputs(directory, candidate):
    """Boundary values for the handoff parser only. No native program or build receipt."""
    from runtime_math_admission_gate import routing_observations

    directory.mkdir()
    cases = {}
    counters = "pipeline_decisions_delta=0 bounds_delta=0 tls_hits_delta=0"
    for suffix, size in (("", 256), ("--aligned", 256), ("--large", 32768)):
        for probe, family, calls in (("hot", 2, 64), ("socket", 13, 130), ("iofd", 12, 130)):
            for setting, workload, logging in (("on", "adverse", 1), ("on", "adverse", 0),
                                               ("on", "benign", 1), ("off", "adverse", 1)):
                enabled = int(setting == "on")
                adverse = int(workload == "adverse")
                escalated = enabled * adverse
                caught = 3 if escalated or not suffix else 0
                stem = f"hardened-{setting}-{probe}-{workload}{suffix}" + ("" if logging else "-log-off")
                fields = (f"probe={probe} aligned={int(suffix == '--aligned')} heal_log={logging} "
                          f"bytes={size} adverse={adverse} math_enabled={enabled} "
                          f"abi_decisions_delta={calls * enabled} pipeline_decisions_delta={enabled if suffix else 0} "
                          f"bounds_delta=1 tls_hits_delta={3 if suffix else 0} canary_failures_delta={caught} "
                          f"math_off_delta={calls * (1-enabled)} escalated_mask={escalated << family} "
                          f"snap_ok=1 snap_family={family} snap_risk=0 caught_immediate={caught} "
                          "caught_within_16=3")
                if probe == "hot":
                    fields += (f" heals_delta={64 * adverse} hot_cached_delta=3 cadence_mask={0 if escalated else 15}"
                               " snap_action=0 warm_ok=1 warm_family=2")
                elif probe == "socket":
                    fields += " snap_profile=0 snap_action=0"
                cases[stem] = fields
    for mode, setting in (("strict", "on"), ("hardened", "on"), ("hardened", "off")):
        enabled = int(setting == "on")
        cases[f"{mode}-{setting}-bench-same-invocation"] = (
            f"probe=bench mode={mode} math_enabled={enabled} strlen_fl_ns=1.000 strlen_glibc_ns=1.500 "
            f"sendrecv_fl_ns=2.500 sendrecv_glibc_ns=3.500 abi_decisions_delta={73728 * enabled} "
            f"{counters} ffi_pcc_delta={589824 * enabled} hot_cached_delta=0 math_off_delta={663552 * (1-enabled)}")
    assert len(cases) == 39
    for stem, line in cases.items():
        (directory / f"{stem}.out").write_text(line + "\n")
        (directory / f"{stem}.err").write_text("")
    (directory / "status.tsv").write_text("".join(f"{stem}\t0\n" for stem in cases))
    data = routing_observations(directory)
    assert list(data["exit_codes"]) == list(cases) and data["failures"] == []
    report = dict(data, schema_version="runtime_math_routing_influence_report.v1",
                  bead_id="bd-reality-202609-lx578q.4", lib_path=str(candidate), lib_sha256=dag.digest(candidate))
    (directory / "routing.json").write_text(json.dumps(report))
    return data


def test_routing_replay_requires_both_explicit_inputs(tmp_path, monkeypatch):
    candidate = tmp_path / "unmeasured.so"
    candidate.write_bytes(b"parser test")
    monkeypatch.delenv("FLC_GENTOO_RELEASE_LIBRARY", raising=False)
    monkeypatch.setenv("FLC_CLAIM_RECON_ROUTING_FIXTURES", str(tmp_path))
    args = (candidate, "1" * 40, {}, "2" * 32)
    assert claims.routing_replay(*args)["status"] == "incomplete"
    monkeypatch.setenv("FLC_GENTOO_RELEASE_LIBRARY", str(candidate))
    monkeypatch.setenv("FRANKENLIBC_TEST_LIBRARY", str(candidate))
    monkeypatch.setenv("E2E_EXPECTED_LIBRARY_SHA256", "0" * 64)
    blocked = claims.routing_replay(*args)
    assert blocked["status"] == "blocked" and "pin mismatch" in blocked["reason"] and "log" not in blocked
    for key, value in (("source_commit", "9" * 40), ("artifact", "/wrong"), ("artifact_sha256", "a" * 64)):
        measured = dict(status="passed", artifact=str(candidate), source_commit=args[1],
                        artifact_sha256=dag.digest(candidate))
        measured[key] = value
        result = claims.routing_replay(candidate, args[1], {"runs": {"interpose-x86_64": measured}}, args[3])
        assert result["status"] == "blocked" and "differs from measured" in result["reason"]
        assert "log" not in result
    monkeypatch.delenv("E2E_EXPECTED_LIBRARY_SHA256")
    monkeypatch.setenv("FRANKENLIBC_TEST_LIBRARY", sys.executable)
    assert "conflicting" in claims.routing_replay(*args)["reason"]


def test_routing_summary_cannot_override_raw_observations(tmp_path):
    from runtime_math_admission_gate import routing_observations

    candidate = tmp_path / "input"
    candidate.write_bytes(b"test bytes")
    directory = tmp_path / "trials"
    original = routing_parser_inputs(directory, candidate)
    args = (directory, candidate, dag.digest(candidate))
    assert claims.routing_evidence(*args, 0) == original
    with pytest.raises(ValueError, match="runner exit"):
        claims.routing_evidence(*args, 1)
    report = directory / "routing.json"
    initial = report.read_text()
    for key, value in (("lib_path", "unrelated"), ("lib_sha256", "0" * 64),
                       ("bead_id", "other"), ("schema_version", "other")):
        report.write_text(json.dumps(dict(dag.parse(initial), **{key: value})))
        with pytest.raises(ValueError, match="routing candidate"):
            claims.routing_evidence(*args, 0)
    changed = dag.parse(initial)
    changed["interventions"]["hot_string_memory"]["hardened_math_on_adverse"]["math_enabled"] = True
    report.write_text(json.dumps(changed))
    with pytest.raises(ValueError, match="interventions disagrees"):
        claims.routing_evidence(*args, 0)
    report.write_text(initial)
    exits = directory / "status.tsv"
    text = exits.read_text()
    for contents, why in ((text + text, "duplicate"), (text.split("\n", 1)[1], "missing"),
                          (text + "foreign\t0\n", "unexpected")):
        exits.write_text(contents)
        with pytest.raises(ValueError, match=why):
            claims.routing_evidence(*args, 0)
    exits.write_text(text.replace("strict-on-bench-same-invocation\t0", "strict-on-bench-same-invocation\t124"))
    (directory / "hardened-on-socket-benign.err").write_text("unexpected loader diagnostic\n")
    probe = directory / "hardened-on-hot-adverse--large.out"
    probe.write_text(probe.read_text().replace("snap_family=2", "snap_family=1"))
    observed = routing_observations(directory)
    assert observed["overall_status"] == "fail" and len(observed["failures"]) == 3
    for message in ("bench-same-invocation exited 124", "socket-benign.err", "32768.hot_string_memory"):
        assert any(message in failure for failure in observed["failures"])
    with pytest.raises(ValueError, match="disagrees with raw trials"):
        claims.routing_evidence(*args, 0)
    report.write_text(json.dumps(dict(dag.parse(initial), **observed)))
    assert claims.routing_evidence(*args, 1) == observed
    with pytest.raises(ValueError, match="runner exit"):
        claims.routing_evidence(*args, 0)
    candidate.write_bytes(b"changed")
    with pytest.raises(ValueError, match="candidate changed"):
        claims.routing_evidence(*args, 1)


@pytest.mark.parametrize("stem,field,before,after,reason", [
    ("socket-adverse", "snap_family", 13, 1, "snap_family"),
    ("hot-adverse--aligned", "warm_family", 2, 1, "warm_family"),
    ("hot-adverse--large-log-off", "heal_log", 0, 1, "heal_log"),
    ("socket-adverse-log-off", "snap_action", 0, 2, "snap_action differs"),
    ("socket-adverse--large-log-off", "snap_profile", 0, 1, "snap_profile differs"),
    ("iofd-adverse--aligned-log-off", "snap_risk", 0, 1, "snap_risk differs"),
    ("iofd-benign--aligned", "aligned", 1, 0, "aligned expected"),
    ("socket-benign", "caught_immediate", 3, 1, "caught_immediate expected = 3"),
    ("socket-benign--aligned", "caught_immediate", 0, 3, "caught_immediate expected <= 1"),
    ("hot-benign--aligned", "tls_hits_delta", 3, 0, "tls_hits_delta"),
])
def test_routing_keeps_segment_and_arena_controls_independent(tmp_path, stem, field, before, after, reason):
    from runtime_math_admission_gate import routing_observations

    directory = tmp_path / "trials"
    candidate = tmp_path / "input"
    candidate.write_bytes(b"test bytes")
    routing_parser_inputs(directory, candidate)
    probe = directory / f"hardened-on-{stem}.out"
    probe.write_text(probe.read_text().replace(f"{field}={before}", f"{field}={after}"))
    observed = routing_observations(directory)
    assert len(observed["failures"]) == 1 and reason in observed["failures"][0]
    assert observed["overall_status"] == "fail"
    result = dict(status="failed", routing=dict(observations=observed), evidence_path=str(directory),
                  replay_command=claims.ROUTING_GATE)
    report = dict(scope="full", status="fail", findings=[], full_claim=dict(
        run_id="run", source_commit="source", candidate="library", consistency_status="pass",
        checks=dict(controller_influence=result)))
    markdown = claims.scoped_markdown(report)
    assert markdown.count("| posix_memalign 256 B |") == 3
    assert markdown.count("| malloc 256 B |") == 3
    assert markdown.count("| malloc 32768 B |") == 3
    if field == "snap_family":
        assert "| malloc 256 B | synchronous_socket_send | 3 | 3 | 3 | Allocator | Socket |" in markdown


def startup_parser_inputs(root, candidate, commit, run_id):
    """Parser controls only. Use exact integer times on the budget boundary."""
    digest = dag.digest(candidate)
    startup = dict(status="passed", measured_build=True, run_id=run_id, source_commit=commit,
                   candidate=str(candidate), lib_sha256=digest, build_trace="3" * 32,
                   directory=str(root), gates={}, reason="")
    for gate, count, warmups in (("heavyweight_runtime_perf", 10, 2), ("preload_e2e_battery", 5, 1)):
        directory = root / gate
        directory.mkdir(parents=True)
        plan = claims.startup_requirements(gate)
        heavy = count == 10
        rows = []
        for case in plan["cases"].values():
            row = dict(case, claim_run=run_id, lib_sha256=digest)
            rows.append(row)
            if case["case_type"] == "missing_binary":
                row.update(status="EXPECTED_FAIL", exit_code=127, message="correctly_failed", ratio_ppm=0,
                           latency_ns=100)
                continue
            stdout = row.pop("expected_output", "a" * 64)
            base, pre = 2_000_000, case["budget_ppm"] * 2
            row.update(status="PASS", bindings={}, output_sha256=stdout, exit_code=0,
                       probe_output_sha256=dict(baseline=stdout, preload=stdout),
                       samples_ns={"baseline": [base] * count, "preload": [pre] * count},
                       sample_output_sha256={"baseline": [stdout] * count, "preload": [stdout] * count})
            if case["coverage"] == "dynamic":
                for arm, provider in (("baseline", plan["host"]), ("preload", str(candidate))):
                    row["bindings"][arm] = {"malloc": provider, "free": provider}
            if heavy:
                # The median is distinct from the p95 and max.
                for arm, value in (("baseline", base), ("preload", pre)):
                    row["samples_ns"][arm][:5] = [value // 2] * 5
                    row[arm + "_p50_ns"] = value // 2
                    row[arm + "_p95_ns"] = row[arm + "_p999_ns"] = value
                row["ratio_p999_ppm"] = case["budget_ppm"]
            else:
                row.update(baseline_p99_ns=base, preload_p99_ns=pre, ratio_ppm=case["budget_ppm"],
                           latency_ns=pre, message="")
        report = dict(schema_version=gate + ".v1", claim_run=run_id, lib_path=str(candidate), lib_sha256=digest,
                      bead_id="bd-35hjg.4" if heavy else "bd-35hjg.7", failures=0, overall_status="pass",
                      sample_count=count, warmup_runs=warmups, timeout_sec=10.0,
                      unavailable_runtimes=plan["unavailable_runtimes"])
        if heavy:
            report["results"] = rows
        else:
            raw = directory / "results.jsonl"
            raw.write_bytes(jsonl(rows))
            report["results_jsonl"] = str(raw)
        (directory / (gate + ".v1.json")).write_text(json.dumps(report))
        observations = claims.startup_evidence(directory, gate, plan, candidate, digest, run_id, 0)
        startup["gates"][gate] = dict(
            status="passed", reason="", observations=observations, plan=plan, exit_code=0,
            command=["/bin/bash", f"scripts/check_{gate}.sh", "--out-dir", str(directory), "--claim-run"])
    return startup


def test_startup_mismatch_survives_replay_without_exposing_stdout():
    import startup_workload as startup

    host = startup.host_libc()
    expected, actual = b"first\nprivateX\n", b"first\nprivateY\n"
    case = ("strict", "echo", "echo_hello", ["/bin/echo", "first\nprivateY"], expected)
    row = startup.latency_row(case, host, host, 2_000_000, startup.LatencySettings(1, 0, 10, False))
    assert row["phase"] == "baseline" and row["exit_code"] == 0
    observed = claims.startup_observation(row, "echo", {"case_type": "echo_hello"}, 1, host, host)
    assert observed["status"] == "FAIL"
    reason = observed["reason"]
    assert "sample 1 at byte offset 13, line 2" in reason and "private" not in reason
    assert all(hashlib.sha256(value).hexdigest() in reason for value in (expected, actual))
    settings = startup.LatencySettings(1, 2, 10, False)
    assert "binding probe at byte offset 0" in startup.stdout_mismatch(b"", actual, 1, settings)
    assert "warmup 2 at byte offset 6, line 2" in startup.stdout_mismatch(expected, b"first\n", -1, settings)


def test_startup_pipe_traces_only_the_workload_and_keeps_pipefail(tmp_path):
    import startup_workload as startup

    text = tmp_path / "input"
    text.write_bytes(b"first\nsecond\n")

    def run(probe, path):
        return subprocess.run(
            ["/bin/bash", "-o", "pipefail", "-c", startup.latency_shell("pipe", probe),
             "--", "", "", "/bin/cat", str(path)],
            capture_output=True, timeout=10, env={"PATH": os.defpath, "LC_ALL": "C"})

    timed = run(False, text)
    traced = run(True, text)
    assert timed.returncode == traced.returncode == 0
    assert timed.stdout == traced.stdout == b"first\n" and not timed.stderr
    # A trace from the consuming head or the shell must never mix with cat's.
    callers = {line.split(b":", 1)[0].strip() for line in traced.stderr.splitlines() if b"binding file " in line}
    assert len(callers) == 1
    startup.allocation_bindings(traced.stderr, "/bin/cat", "cat", startup.host_libc())
    for probe in (False, True):
        assert run(probe, tmp_path / "missing").returncode != 0


def test_startup_requires_both_pins_before_execution(tmp_path, monkeypatch):
    candidate = tmp_path / "input"
    candidate.write_bytes(b"test bytes")
    args = (candidate, "a" * 40, {}, "b" * 32)
    monkeypatch.delenv("FLC_GENTOO_RELEASE_LIBRARY", raising=False)
    monkeypatch.setenv("FLC_CLAIM_RECON_STARTUP", "1")
    assert claims.startup_replay(*args)["status"] == "incomplete"
    monkeypatch.setenv("FLC_GENTOO_RELEASE_LIBRARY", str(candidate))
    monkeypatch.setenv("FLC_CLAIM_RECON_STARTUP", "0")
    assert claims.startup_replay(*args)["status"] == "incomplete"
    monkeypatch.setenv("FLC_CLAIM_RECON_STARTUP", "1")
    monkeypatch.setenv("E2E_EXPECTED_LIBRARY_SHA256", "d" * 64)
    monkeypatch.setenv("FRANKENLIBC_TEST_LIBRARY", str(candidate))
    assert "conflicting startup" in claims.startup_replay(*args)["reason"]
    row = dict(status="passed", source_commit=args[1], artifact=str(candidate), artifact_sha256="e" * 64)
    run = claims.startup_replay(candidate, args[1], {"runs": {"interpose-x86_64": row}}, args[3])
    assert run["status"] == "blocked" and "measured interposer" in run["reason"]
    for gate, identifier in (("other", args[3]), ("heavyweight_runtime_perf", "--verbose"),
                             ("preload_e2e_battery", "c" * 31)):
        with pytest.raises(ValueError, match="invalid startup"):
            claims.startup_command(tmp_path, gate, identifier)


def test_startup_claim_gate_refuses_cached_reports_and_unpinned_runs(tmp_path):
    gate = dag.ROOT / "scripts/check_preload_e2e_battery.sh"
    command = ["bash", gate, "--out-dir", tmp_path, "--claim-run"]
    cached = tmp_path / "preload_e2e_battery.v1.json"
    cached.write_text('{"overall_status":"pass"}')
    env = {"PATH": os.defpath, "FLC_CLAIM_RECON_RUN_ID": "1" * 32}
    out = subprocess.run(command, env=env, capture_output=True, timeout=10)
    assert out.returncode == 2 and b"pinned library" in out.stderr
    env.update(FRANKENLIBC_TEST_LIBRARY=str(tmp_path / "no.so"), E2E_EXPECTED_LIBRARY_SHA256="f" * 64)
    out = subprocess.run(command, env=env, capture_output=True, timeout=10)
    assert out.returncode != 0 and b"File exists" in out.stderr
    assert cached.read_text() == '{"overall_status":"pass"}'


def test_startup_rejects_partial_swapped_and_mislabeled_rows(tmp_path):
    candidate = tmp_path / "input"
    candidate.write_bytes(b"test bytes")
    run_id = "1" * 32
    gate = "preload_e2e_battery"
    inputs = startup_parser_inputs(tmp_path, candidate, "2" * 40, run_id)
    directory = tmp_path / gate
    args = (directory, gate, inputs["gates"][gate]["plan"], candidate, dag.digest(candidate), run_id)
    raw = directory / "results.jsonl"
    rows = [dag.parse(line) for line in raw.read_bytes().splitlines()]
    for invalid in (rows[:-1], [rows[1], *rows[1:]], rows[::-1], rows + rows[:1]):
        raw.write_bytes(jsonl(invalid))
        with pytest.raises(ValueError, match="startup"):
            claims.startup_evidence(*args, 0)
    for field, value in (("mode", "hardened"), ("claim_run", "3" * 32), ("lib_sha256", "b" * 64),
                         ("command_sha256", "4" * 64), ("executable_sha256", "c" * 64), ("status", "FAIL"),
                         ("exit_code", False), ("coverage", "static_control"), ("budget_ppm", 9_000_000),
                         ("output_sha256", "d" * 64), ("baseline_p99_ns", 1), ("ratio_ppm", 1)):
        invalid = copy.deepcopy(rows)
        invalid[0][field] = value
        raw.write_bytes(jsonl(invalid))
        with pytest.raises(ValueError, match="startup"):
            claims.startup_evidence(*args, 0)
    for path, value in (
        (("bindings", "preload", "malloc"), inputs["gates"][gate]["plan"]["host"]),
        (("samples_ns", "preload", 0), True),
        (("samples_ns", "baseline", 0), 0),
        (("sample_output_sha256", "preload", 0), "e" * 64),
    ):
        invalid = copy.deepcopy(rows)
        invalid[0][path[0]][path[1]][path[2]] = value
        raw.write_bytes(jsonl(invalid))
        with pytest.raises(ValueError, match="startup"):
            claims.startup_evidence(*args, 0)
    # The listing has no constant expected hash. A forged summary or either
    # mismatching probe arm must still be rejected independently.
    for field in ("output_sha256", "baseline", "preload"):
        invalid = copy.deepcopy(rows)
        listing = next(row for row in invalid if row["case_type"] == "list_root")
        if field == "output_sha256":
            listing[field] = "e" * 64
        else:
            listing["probe_output_sha256"][field] = "e" * 64
        raw.write_bytes(jsonl(invalid))
        with pytest.raises(ValueError, match="probe_output_sha256"):
            claims.startup_evidence(*args, 0)
    raw.write_bytes(jsonl([*rows[:-1], dict(rows[-1], exit_code=0)]))
    with pytest.raises(ValueError, match="missing_binary"):
        claims.startup_evidence(*args, 0)
    raw.write_bytes(jsonl(rows))
    report_path = directory / (gate + ".v1.json")
    report = dag.parse(report_path.read_bytes())
    for change in (dict(sample_count=1), dict(warmup_runs=False), dict(results_jsonl="different"),
                   dict(claim_run="5" * 32), dict(unavailable_runtimes=["perl"]), dict(failures=False)):
        report_path.write_text(json.dumps(dict(report, **change)))
        with pytest.raises(ValueError, match="startup"):
            claims.startup_evidence(*args, 0)


def test_startup_one_ns_over_budget_fails_despite_equal_printed_ppm(tmp_path):
    candidate = tmp_path / "input"
    candidate.write_bytes(b"test bytes")
    run_id = "1" * 32
    gate = "heavyweight_runtime_perf"
    inputs = startup_parser_inputs(tmp_path, candidate, "2" * 40, run_id)
    directory = tmp_path / gate
    args = (directory, gate, inputs["gates"][gate]["plan"], candidate, dag.digest(candidate), run_id)
    path = directory / (gate + ".v1.json")
    report = dag.parse(path.read_bytes())
    row = report["results"][0]
    row["samples_ns"]["preload"][-1] += 1
    row["preload_p95_ns"] += 1
    row["preload_p999_ns"] += 1
    assert row["ratio_p999_ppm"] == row["budget_ppm"] == 3_000_000
    path.write_text(json.dumps(report))
    with pytest.raises(ValueError, match="status mismatch"):
        claims.startup_evidence(*args, 0)
    row["status"] = "FAIL"
    report.update(failures=1, overall_status="fail")
    path.write_text(json.dumps(report))
    failures = claims.startup_evidence(*args, 1)["failures"]
    assert len(failures) == 1 and "6000001 ns vs 2000000 ns" in failures[0]
    with pytest.raises(ValueError, match="runner exit"):
        claims.startup_evidence(*args, 0)
    with pytest.raises(ValueError, match="runner exit"):
        claims.startup_evidence(*args, True)


def isa_parser_inputs(root, candidate, commit, run_id, monkeypatch):
    """Parser controls only. None of the temporary caller bytes are run."""
    from gentoo.log_parser import COUNTER_FIELDS
    import startup_workload as startup
    import ws8_build

    fixtures = root / "callers"
    monkeypatch.setenv("FLC_CLAIM_RECON_ISA_FIXTURES", str(fixtures))
    spec = dag.parse((dag.ROOT / claims.ISA_SPEC).read_bytes())["fixtures"]
    counts = {row["id"]: row["tests"] for row in spec}
    # The receipt reader now inspects ELF comments. Keep parser inputs
    # distinct by fixture name without running or linking any test caller.
    elf = Path("/bin/true").read_bytes()
    for row in spec:
        source = dag.ROOT / row["source"]
        ((name, command),) = ws8_build.fixture_commands(source, row)
        entry = fixtures / name
        probe = entry / "caller/probe"
        probe.parent.mkdir(parents=True)
        probe.write_bytes(elf + name.encode())
        probe.chmod(0o755)
        hashes = {k: dag.digest(p) for k, p in ws8_build.fixture_inputs(source).items()}
        files = [dict(path=k, sha256=v) for k, v in hashes.items()]
        receipt = dict(schema="rch.source_content_receipt.v1", worker_id="parser-test", build_id=name,
                       root_count=1, roots=[dict(is_primary=True, files=files)], command_exit_code=0,
                       command_sha256=hashlib.sha256(" ".join(command).encode()).hexdigest())
        log = entry / "rch.log"
        log.write_text("[RCH] source content receipt: " + json.dumps(receipt))
        record = dict(command=command, compiler=ws8_build.fixture_compiler(probe, command[0]),
                      input_sha256=hashes, source_sha256=dag.digest(source),
                      worker_id="parser-test", build_id=name, log_sha256=dag.digest(log), executable_sha256=dag.digest(probe))
        (entry / "build.json").write_text(json.dumps(record))
    if not shutil.which("qemu-x86_64"):
        (root / "qemu-x86_64").symlink_to(sys.executable)
        monkeypatch.setenv("PATH", str(root) + os.pathsep + os.environ["PATH"])
    plan = claims.isa_requirements(fixtures)
    work = root / "work"
    work.mkdir()
    corpus = work / "sort.in"
    corpus.write_bytes(b"pear\napple\nfig\n")
    inputs = startup.isa_inputs(plan["qemu"], candidate, corpus)
    rows = []
    for cpu in ("Nehalem", "qemu64"):
        for argv, output in startup.isa_programs(corpus):
            for mode in ("strict", "hardened"):
                row = dict(cpu=cpu, argv=argv, mode=mode, library=str(candidate), claim_run=run_id,
                           qemu=plan["qemu"], inputs=inputs)
                for phase in ("run", "probe"):
                    directory = work / f"guest-{len(rows)}-{phase}"
                    directory.mkdir()
                    row[phase] = {}
                    for arm, provider in (("host", startup.host_libc()), ("preload", candidate)):
                        stdout = output or b"root listing\n"
                        stderr = b""
                        if phase == "probe":
                            stderr = "".join(f"binding file {argv[0]} [0] to {provider} [0]: normal symbol "
                                             f"\x60{symbol}'\n" for symbol in ("malloc", "free")).encode()
                        (directory / f"{arm}.stdout").write_bytes(stdout)
                        (directory / f"{arm}.stderr").write_bytes(stderr)
                        obs = dict(exit_code=0, stdout_sha256=hashlib.sha256(stdout).hexdigest(),
                                   stderr_sha256=hashlib.sha256(stderr).hexdigest())
                        if phase == "probe":
                            obs["bindings"] = dict(malloc=str(provider), free=str(provider))
                        row[phase][arm] = obs
                rows.append(row)
    (work / "programs.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    sha = dag.digest(candidate)
    lines = [f"lib={candidate}", f"sha256={sha}", f"artifacts={work}", "decoded_instructions=100",
             "functions_with_extensions=1 unlisted=0", "math_abi_exports=1268 non_math_abi_math_calls=0"]
    pid = 100
    for cpu in ("native", "Nehalem", "qemu64"):
        folder = root / cpu
        (folder / "bin").mkdir(parents=True)
        builds = folder / "builds.json"
        builds.write_text(json.dumps(plan["callers"]))
        cases = []
        for name, record in plan["callers"].items():
            shutil.copyfile(fixtures / name / "caller/probe", folder / "bin" / name)
            for mode in ("strict", "hardened"):
                directory = folder / mode / name
                directory.mkdir(parents=True)
                stdout = f"{name}: PASS ({counts[name]} tests)\n".encode()
                if name == "fixture_malloc_stress":
                    stdout = b"fixture_malloc_stress: PASS (3 tests) checksum=7534576072275484270\n"
                if name == "fixture_cxx_runtime":
                    stdout = b"ok: case\n" * counts[name] + b"fixture_cxx_runtime: PASS\n"
                if name in ("fixture_malloc", "fixture_malloc_stress"):
                    (directory / "provider.tsv").write_text(f"{mode}\t{candidate}\n")
                (directory / "stdout.txt").write_bytes(stdout)
                (directory / "stderr.txt").write_bytes(b"")
                pid += 1
                (directory / "pid.txt").write_text(f"{pid}\n")
                zeros = dict.fromkeys(COUNTER_FIELDS, 0)
                summary = dict(zeros, schema_version="1.0", event="exit_summary", pid=pid, runtime_mode=mode,
                               seq=1, counter_scope="image", counter_parent_pid=0, counter_baseline=zeros)
                (directory / "runtime.jsonl").write_text(json.dumps(summary) + "\n")
                (directory / "exit_code").write_text("0\n")
                cases.append(dict(name=name, mode=mode, source_sha256=record["source_sha256"],
                                  pid_sha256=dag.digest(directory / "pid.txt"),
                                  binary_sha256=record["executable_sha256"], stdout_sha256=dag.digest(directory / "stdout.txt"),
                                  stderr_sha256=dag.digest(directory / "stderr.txt"), runtime_sha256=dag.digest(directory / "runtime.jsonl"),
                                  exit_code=0, **{"pass": True}))
        runner = "" if cpu == "native" else f"{plan['qemu']} -cpu {cpu}"
        report = dict(claim_run=run_id, run_id=cpu, lib_path=str(candidate), lib_sha256=sha, runner=runner,
                      runner_sha256=plan["files"]["scripts/c_fixture_suite.sh"], spec_sha256=plan["files"][claims.ISA_SPEC],
                      fixture_builds_sha256=dag.digest(builds), total=len(cases), passes=len(cases), fails=0, fixtures=cases)
        (folder / "results.json").write_text(json.dumps(report))
        lines.append(f"fixture_results[{cpu}]={folder}/results.json")
    (root / "gate.log").write_text("\n".join([*lines, "check_baseline_isa: PASS", ""]))
    observations = claims.isa_evidence(root, candidate, sha, plan, run_id, 0)
    return dict(status="passed", measured_build=True, run_id=run_id, source_commit=commit,
                candidate=str(candidate), lib_sha256=sha, build_trace="3" * 32, directory=str(root),
                command=["/bin/bash", claims.ISA_GATE, "--measured", str(candidate.parents[2]), "1",
                         "--reuse-dir", str(fixtures)], fixtures=str(fixtures),
                plan=plan, cpus=["Nehalem", "qemu64"], exit_code=0, reason="", observations=observations)


def test_isa_requires_pinned_inputs_without_build_fallback(tmp_path, monkeypatch):
    candidate = tmp_path / "lib.so"
    candidate.write_bytes(b"parser control")
    args = (candidate, "1" * 40, {}, "2" * 32)
    for key in ("FLC_GENTOO_RELEASE_LIBRARY", "FLC_CLAIM_RECON_ISA_FIXTURES", "FRANKENLIBC_LIB",
                "FRANKENLIBC_SMOKE_LIB_PATH", "FRANKENLIBC_TEST_LIBRARY", "FRANKENLIBC_E2E_LIB_PATH",
                "E2E_EXPECTED_LIBRARY_SHA256"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("FLC_CLAIM_RECON_ISA_FIXTURES", str(tmp_path))
    assert claims.isa_replay(*args)["status"] == "incomplete"
    monkeypatch.setenv("FLC_GENTOO_RELEASE_LIBRARY", str(candidate))
    row = dict(status="passed", source_commit=args[1], artifact=str(candidate), artifact_sha256="b" * 64)
    invalid = claims.isa_replay(candidate, args[1], {"runs": {"interpose-x86_64": row}}, args[3])
    assert invalid["status"] == "blocked" and "measured interposer" in invalid["reason"]
    blocked = claims.isa_replay(*args)
    assert blocked["status"] == "blocked" and "command" not in blocked
    assert list(tmp_path.iterdir()) == [candidate]
    monkeypatch.setenv("E2E_EXPECTED_LIBRARY_SHA256", "d" * 64)
    assert "conflicting" in claims.isa_replay(*args)["reason"]


def test_isa_rechecks_captured_guest_and_fixture_files(tmp_path, monkeypatch):
    candidate = tmp_path / "library"
    candidate.write_bytes(b"parser control")
    root = tmp_path / "isa"
    run_id = "1" * 32
    live = isa_parser_inputs(root, candidate, "2" * 40, run_id, monkeypatch)
    args = root, candidate, dag.digest(candidate), live["plan"], run_id
    observed = claims.isa_evidence(*args, 0)
    assert not observed["failures"] and observed["programs"]["cases"] == 16
    assert list(observed["suites"]) == ["native", "Nehalem", "qemu64"]
    with pytest.raises(ValueError, match="runner exit"):
        claims.isa_evidence(*args, False)

    def reject(path, changed, reason):
        original = path.read_bytes()
        path.write_bytes(changed)
        with pytest.raises(ValueError, match=reason):
            claims.isa_evidence(*args, 0)
        path.write_bytes(original)

    log = root / "gate.log"
    reject(log, log.read_bytes().replace(b"unlisted=0", b"unlisted=1"), "runner exit")
    reject(log, log.read_bytes().replace(b"decoded_instructions=100", b"decoded_instructions=0"), "decoded")
    work = root / "work"
    programs = work / "programs.jsonl"
    rows = programs.read_bytes().splitlines()
    reject(programs, b"\n".join(rows[:-1]), "incomplete")
    reject(programs, b"\n".join([*rows[:-1], rows[0]]), "mismatch")
    reject(programs, programs.read_bytes().replace(run_id.encode(), b"old", 1), "claim_run")
    reject(work / "guest-0-run/preload.stdout", b"wrong\n", "stdout mismatch")
    reject(work / "guest-0-run/preload.stderr", b"ignored\n", "stderr")
    reject(work / "guest-0-probe/preload.stderr", (work / "guest-0-probe/host.stderr").read_bytes(),
           "provider mismatch")
    reject(root / "native/strict/fixture_malloc/exit_code", b"1\n", "exit_code")
    reject(root / "qemu64/hardened/fixture_malloc/runtime.jsonl", b"changed", "runtime_sha256")
    reject(root / "Nehalem/bin/fixture_malloc", b"different caller", "caller changed")
    results = root / "qemu64/results.json"
    original = dag.parse(results.read_bytes())
    for key, value in (("claim_run", "other"), ("runner", ""), ("passes", False),
                       ("lib_sha256", "0" * 64), ("spec_sha256", "0" * 64)):
        reject(results, json.dumps(dict(original, **{key: value})).encode(), key)
    cases = original["fixtures"]
    reject(results, json.dumps(dict(original, fixtures=cases[:-1])).encode(), "missing baseline ISA")
    reject(results, json.dumps(dict(original, fixtures=cases[:-1] + [cases[0]])).encode(), "duplicate")
    # Even consistent local hashes cannot certify divergence from native.
    output = root / "qemu64/strict/fixture_malloc/stdout.txt"
    output.write_bytes(b"changed\n" + output.read_bytes())
    next(r for r in cases if r["mode"] == "strict" and r["name"] == "fixture_malloc")["stdout_sha256"] = dag.digest(output)
    results.write_text(json.dumps(original))
    with pytest.raises(ValueError, match="runner exit"):
        claims.isa_evidence(*args, 0)
    log.write_text(log.read_text().replace("check_baseline_isa: PASS", "check_baseline_isa: FAILED (1)"))
    assert claims.isa_evidence(*args, 1)["failures"] == ["qemu64/strict/fixture_malloc differs from native"]


def test_isa_rechecks_runtime_and_provider_even_with_matching_hashes(tmp_path, monkeypatch):
    candidate = tmp_path / "library"
    candidate.write_bytes(b"parser control")
    root = tmp_path / "isa"
    run_id = "1" * 32
    live = isa_parser_inputs(root, candidate, "2" * 40, run_id, monkeypatch)
    results = root / "Nehalem/results.json"
    report = dag.parse(results.read_bytes())
    args = results, report["runner"], live["plan"], candidate, dag.digest(candidate), run_id
    case = results.parent / "hardened/fixture_malloc"
    row = next(r for r in report["fixtures"] if r["mode"] == "hardened" and r["name"] == "fixture_malloc")
    runtime = case / "runtime.jsonl"
    summary = dag.parse(runtime.read_bytes())

    def replace(name, data, field=None):
        path = case / name
        path.write_bytes(data)
        if field:
            row[field] = dag.digest(path)
        results.write_text(json.dumps(report))

    def lines(*records):
        return b"".join(json.dumps(record).encode() + b"\n" for record in records)

    diagnostic = dict(schema_version="1.0", timestamp="1970-01-01T00:00:00Z", pid=summary["pid"],
                      event="runtime_math_upgrade_to_safe_variant", seq=1, runtime_mode="hardened")
    end = dict(summary, seq=2, runtime_log_written_records=1)
    replace("runtime.jsonl", lines(diagnostic, end), "runtime_sha256")
    suite, _ = claims.isa_fixture_evidence(*args)
    assert len(suite["observations"]) == suite["cases"]
    assert suite["observations"]["hardened/fixture_malloc"]["runtime_records"] == 2
    for data, reason in (
        (b"", "empty"),
        (b"{", "invalid JSON"),
        (lines(diagnostic), "missing exit_summary"),
        (lines(summary, summary), "duplicate_summary"),
        (lines(dict(summary, pid=summary["pid"] + 1)), "unexpected_pid"),
        (lines(dict(summary, runtime_mode="strict")), "runtime mode mismatch"),
        (lines(dict(diagnostic, runtime_mode=None), end), "runtime mode mismatch"),
        (lines(dict(diagnostic, runtime_mode="strict"), end), "runtime mode mismatch"),
        (lines(end), "sequence_gap"),
        (lines(dict(summary, runtime_log_written_records=1)), "written_count_mismatch"),
        (lines(dict(summary, runtime_log_dropped_records=1)), "runtime_log_dropped_records"),
        (lines(dict(summary, denials=1)), "denials_mismatch"),
    ):
        replace("runtime.jsonl", data, "runtime_sha256")
        with pytest.raises(ValueError, match=reason):
            claims.isa_fixture_evidence(*args)
    replace("runtime.jsonl", lines(summary), "runtime_sha256")
    for name, field, data, reason in (
        ("pid.txt", "pid_sha256", b"0\n", "invalid fixture launch pid"),
        ("pid.txt", "pid_sha256", b"42\n", "unexpected_pid"),
        ("provider.tsv", None, f"strict\t{candidate}\n".encode(), "allocator provider"),
        ("provider.tsv", None, b"hardened\thost\n", "allocator provider"),
        ("stdout.txt", "stdout_sha256", b"", "missing or duplicate fixture verdict"),
        ("stdout.txt", "stdout_sha256", b"fixture_malloc: PASS (6 tests)\n" * 2, "duplicate fixture verdict"),
        ("stdout.txt", "stdout_sha256", b"fixture_malloc: PASS (6 tests)\nerror\n", "invalid final"),
        ("stdout.txt", "stdout_sha256", b"fixture_malloc: PASS (1 tests)\n", "spec declares"),
    ):
        original = (case / name).read_bytes()
        replace(name, data, field)
        with pytest.raises(ValueError, match=reason):
            claims.isa_fixture_evidence(*args)
        replace(name, original, field)
    # A real failing run still reports the other cases and the first diagnostic.
    replace("runtime.jsonl", lines(dict(summary, runtime_mode="strict")), "runtime_sha256")
    row.update(exit_code=86, **{"pass": False})
    report.update(passes=report["total"] - 1, fails=1)
    replace("exit_code", b"86\n")
    suite, _ = claims.isa_fixture_evidence(*args)
    assert len(suite["observations"]) == suite["cases"] - 1
    assert len(suite["failures"]) == 1 and "runtime mode mismatch" in suite["failures"][0]


def test_fixture_accounting_uses_launched_pid_and_final_verdict():
    import ws8_build

    result = ws8_build.run_cmd([sys.executable, "-c", "import os; print(os.getpid())"])
    assert result["exit_code"] == 0 and result["pid"] == int(result["stdout"])
    fixture = dict(id="fixture_cxx_runtime", tests=2)
    stdout = b"ok: first\nok: second\nfixture_cxx_runtime: PASS\n"
    assert ws8_build.fixture_verdict(stdout, fixture, "strict") == 2
    with pytest.raises(ValueError, match="spec declares"):
        ws8_build.fixture_verdict(stdout.split(b"\n", 1)[1], fixture, "strict")
    with pytest.raises(ValueError, match="missing C\\+\\+ fixture verdict"):
        ws8_build.fixture_verdict(stdout + b"more\n", fixture, "strict")


def steady_parser_inputs(root, candidate, commit, run_id):
    """A small, independently ordered parser case. No native execution or release credit."""
    from gentoo.log_parser import COUNTER_FIELDS

    root.mkdir()
    host = root / "libc.so.6"
    host.write_bytes(b"host parser input")
    plan = dict(host=str(host), probe="fixture", cpus=[1], lengths=[7], operations=["strcmp-stack"],
                warmups=1, samples=3, iterations=10, required=["strcmp"], uncovered=[],
                budgets={"strict": 20, "hardened": 200}, max_cv_pct=15, max_load_factor=0.85)
    order = [("hardened", "host", "strict"), ("host", "strict", "hardened"),
             ("strict", "hardened", "host"), ("hardened", "host", "strict")]
    rows = []
    for index, arms in enumerate(order, -1):
        for arm in arms:
            trial = f"{run_id}-{len(rows)}"
            pid = len(rows) + 10
            provider = host if arm == "host" else candidate
            command = ["fixture", "host" if arm == "host" else str(candidate), "benchmark", "strcmp-stack", "7", "10"]
            data = dict(trial=trial, pid=pid, cpu=1, math=int(arm != "host"), operation="strcmp-stack",
                        length=7, iterations=10, checksum=10, provider=str(provider),
                        elapsed_ns={"host": 10, "strict": 210, "hardened": 2000}[arm])
            log_sha = None
            if arm != "host":
                log = root / f"{len(rows)}.jsonl"
                zeros = dict.fromkeys(COUNTER_FIELDS, 0)
                summary = dict(zeros, schema_version="1.0", event="exit_summary", pid=pid, runtime_mode=arm,
                               seq=1, counter_scope="image", counter_parent_pid=0, counter_baseline=zeros)
                log.write_text(json.dumps(summary) + "\n")
                log_sha = dag.digest(log)
            rows.append(dict(trial=trial, round=index, pid=pid, command=command, arm=arm, exit_code=0,
                             stdout=json.dumps(data), stderr="", log_sha256=log_sha))
    (root / "samples.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
    observations = claims.steady_evidence(root, plan, candidate, run_id)
    assert observations["trials"] == 12 and observations["mode_logs"] == 8 and not observations["failures"]
    assert observations["cases"]["strict/strcmp-stack/7"]["paired_overhead_ns"] == 20
    return dict(status="passed", measured_build=True, run_id=run_id, source_commit=commit,
                candidate=str(candidate), lib_sha256=dag.digest(candidate), build_trace="3" * 32,
                directory=str(root), fixtures=str(root), load_factor=0.2, plan=plan, observations=observations)


def test_steady_state_rejects_bad_trials_even_when_the_aggregates_match(tmp_path):
    candidate = tmp_path / "candidate.so"
    candidate.write_bytes(b"parser control")
    root = tmp_path / "raw"
    live = steady_parser_inputs(root, candidate, "1" * 40, "2" * 32)
    raw = root / "samples.jsonl"
    rows = [dag.parse(line) for line in raw.read_bytes().splitlines()]

    def replay(items):
        raw.write_text("".join(json.dumps(item) + "\n" for item in items))
        return claims.steady_evidence(root, live["plan"], candidate, live["run_id"])

    for invalid in (rows[1:], rows + [rows[-1]], [rows[1], rows[0], *rows[2:]], rows[:3] + rows[2:-1]):
        with pytest.raises(ValueError, match="steady-state"):
            replay(invalid)
    for field, value in (("round", True), ("arm", "strict"), ("pid", 9), ("exit_code", False),
                         ("exit_code", 91), ("stderr", "failure"), ("command", []), ("trial", "old"),
                         ("log_sha256", "0" * 64)):
        with pytest.raises(ValueError, match="steady-state"):
            replay([dict(rows[0], **{field: value}), *rows[1:]])
    data = dag.parse(rows[0]["stdout"])
    for field, value in (("pid", 9), ("trial", "old"), ("cpu", 0), ("math", 0), ("provider", live["plan"]["host"]),
                         ("length", 8), ("operation", "memcmp-heap"), ("checksum", 9), ("iterations", 11),
                         ("elapsed_ns", 0), ("elapsed_ns", 1.5), ("elapsed_ns", True)):
        with pytest.raises(ValueError, match="steady-state sample"):
            replay([dict(rows[0], stdout=json.dumps(dict(data, **{field: value}))), *rows[1:]])
    log = root / "0.jsonl"
    original = dag.parse(log.read_bytes())
    for change in (dict(runtime_mode="strict"), dict(pid=77)):
        log.write_text(json.dumps(dict(original, **change)) + "\n")
        with pytest.raises(ValueError, match="runtime log"):
            replay([dict(rows[0], log_sha256=dag.digest(log)), *rows[1:]])


def test_steady_state_reports_all_bad_logs_without_admitting_the_run(tmp_path):
    candidate = tmp_path / "candidate.so"
    candidate.write_bytes(b"parser control")
    root = tmp_path / "raw"
    live = steady_parser_inputs(root, candidate, "1" * 40, "2" * 32)
    raw = root / "samples.jsonl"
    rows = [dag.parse(line) for line in raw.read_bytes().splitlines()]
    # One damaged warmup and two bad samples, with fresh digests. Both arms
    # must be disqualified even though every timing is still within budget.
    for number in (0, 4, 7):
        log = root / f"{number}.jsonl"
        summary = dag.parse(log.read_bytes())
        summary.pop("runtime_mode")
        log.write_text(json.dumps(summary) + "\n")
        rows[number]["log_sha256"] = dag.digest(log)
    raw.write_text("".join(json.dumps(row) + "\n" for row in rows))
    with pytest.raises(claims.SteadyLogError, match="3 rejected runtime logs") as error:
        claims.steady_evidence(root, live["plan"], candidate, live["run_id"])
    observations = error.value.observations
    assert observations["mode_logs"] == 5 and observations["trials"] == 12
    assert [r["trial"] for r in observations["rejected_logs"]] == [rows[i]["trial"] for i in (0, 4, 7)]
    assert len(observations["failures"]) == 2
    for result in observations["cases"].values():
        assert result["failures"] == ["rejected runtime log"]


def test_steady_state_scalar_domain_and_timed_tail():
    from check_membrane_access import steady_trials

    plan = claims.steady_requirements()
    trials = list(steady_trials(plan))
    assert len(trials) == 12 * 3 * (len(STEADY_BUFFERS) * 2 * 6 + len(STEADY_SINGLE))
    assert {n for _, op, n, _ in trials if op in STEADY_SINGLE} == {0}
    for symbol in ("btowc", "wctob"):
        values, checksum = claims.steady_scalar_reference(symbol, 385)
        assert values == [-1, *range(128)] + [-1] * 128
        assert checksum == 2 * sum(range(128)) + 129 * 0xFFFFFFFF
    classes, checksum = claims.steady_scalar_reference("__ctype_b_loc", 259)
    assert checksum == 259 and classes[:128] == [0] * 128
    assert classes[128:129] == [2] and classes[128 + 9] == 0x2003
    assert classes[128 + 65] == 0xD508 and classes[128 + 255] == 0
    for symbol in ("tolower", "toupper"):
        values, checksum = claims.steady_scalar_reference(f"__ctype_{symbol}_loc", 11)
        assert values[:128] == [*range(128, 255), -1] and checksum == 11
        assert values[128 + 65] == values[128 + 97] == (97 if symbol == "tolower" else 65)


def test_paired_release_requires_every_steady_case_and_both_modes():
    import check_membrane_access as bench

    expected = {f"{symbol}-{kind}" for symbol in STEADY_BUFFERS for kind in ("heap", "stack")}
    plan = claims.steady_requirements()
    assert sorted(bench.PAIRED_OPERATIONS) == sorted(expected | set(STEADY_SINGLE))
    assert list(bench.PAIRED_OPERATIONS) == plan["operations"]
    cases = [(name, n) for name in bench.PAIRED_OPERATIONS for n in bench.steady_lengths(plan, name)]
    arms = ("glibc", "strict", "hardened", "incumbent-strict", "incumbent-hardened")
    samples = {(name, length, arm): [100, 100, 100] for name, length in cases for arm in arms}
    samples["wcsncpy-stack", 63, "strict"] = [103, 99, 103]
    samples["memrchr-heap", 1, "hardened"] = [105, 107, 101]
    samples["tolower", 0, "strict"] = [104, 100, 103]
    results = bench.paired_latency(samples, cases, 3)
    assert len(results) == 1380
    assert {(r["operation"], r["mode"]) for r in results if not r["passed"]} == {
        ("wcsncpy-stack", "strict"), ("memrchr-heap", "hardened"), ("tolower", "strict")}
    samples.pop(("wmemmove-heap", 7, "incumbent-hardened"))
    with pytest.raises(ValueError, match="wmemmove-heap/7/incumbent-hardened"):
        bench.paired_latency(samples, cases, 3)


@pytest.mark.parametrize("operation", ("isalpha", "__ctype_tolower_loc", "__h_errno_location"))
def test_steady_state_requires_the_full_scalar_vector_even_when_checksum_matches(tmp_path, operation):
    candidate = tmp_path / "candidate.so"
    candidate.write_bytes(b"parser control")
    root = tmp_path / "raw"
    live = steady_parser_inputs(root, candidate, "1" * 40, "2" * 32)
    plan = dict(live["plan"], operations=[operation], required=[operation])
    raw = root / "samples.jsonl"
    rows = [dag.parse(line) for line in raw.read_bytes().splitlines()]
    values, checksum = claims.steady_scalar_reference(operation, 10)
    for row in rows:
        row["command"][3:5] = [operation, "0"]
        row["stdout"] = json.dumps(dict(dag.parse(row["stdout"]), operation=operation, length=0,
                                        checksum=checksum, values=values))
    original = dag.parse(rows[0]["stdout"])

    def replay(**changes):
        rows[0]["stdout"] = json.dumps(dict(original, **changes))
        raw.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return claims.steady_evidence(root, plan, candidate, live["run_id"])

    assert set(replay()["cases"]) == {f"{arm}/{operation}/0" for arm in ("strict", "hardened")}
    for bad in (None, values[1:], [False, *values[1:]], [*values[:-1], values[-1] + 1]):
        with pytest.raises(ValueError, match=f"steady-state values .* hardened/{operation}"):
            replay(values=bad)
    with pytest.raises(ValueError, match="steady-state sample"):
        replay(checksum=checksum + 1)


def test_steady_state_pins_entire_cases_and_retains_failed_child(tmp_path):
    import check_membrane_access as bench

    plan = dict(operations=["strlen-heap", "isalpha", "strchr-heap", "strchr-stack"],
                lengths=[0, 1, 7, 15, 31, 63], cpus=[3, 5], samples=3, warmups=2,
                probe="/usr/bin/false", iterations=1)
    for _, op, length, _ in bench.steady_trials(plan):
        cpu = 5 if op.startswith("strchr-") and length in (1, 15, 63) else 3
        assert bench.steady_cpu(plan, op, length) == cpu
        assert bench.steady_cpu(dict(plan, cpus=[7]), op, length) == 7
    before = os.sched_getaffinity(0)
    cpus = bench.steady_cpus()
    assert 1 <= len(cpus) <= 2 and set(cpus) <= before
    with pytest.raises(ValueError, match="CPU unavailable"):
        bench.collect_steady(tmp_path, dict(plan, cpus=[]), tmp_path / "absent", "bad")
    assert not (tmp_path / "samples.jsonl").exists()
    # Exercise cancellation using real failing host processes in the first
    # round. No candidate library or preload is needed for either first arm.
    with pytest.raises(ValueError, match="host/.* exited 1"):
        bench.collect_steady(tmp_path, dict(plan, cpus=cpus, warmups=0), tmp_path / "absent", "failure")
    rows = [dag.parse(line) for line in (tmp_path / "samples.jsonl").read_bytes().splitlines()]
    assert 1 <= len(rows) <= len(cpus) and os.sched_getaffinity(0) == before
    assert all(r["exit_code"] == 1 and r["arm"] == "host" for r in rows)


def test_steady_state_byte_results_at_empty_short_and_full_capacity():
    ref = claims.steady_byte_reference
    for symbol in ("strchr", "memchr", "index", "strpbrk", "strcasestr", "strstr", "memmem"):
        assert ref(symbol, 0)[:2] == [-1, -1]
        assert ref(symbol, 1)[:2] == [0, -1]
    assert ref("strchrnul", 0)[:2] == [0, 0]
    assert ref("strchrnul", 63)[:2] == [62, 63]
    for symbol in ("memrchr", "strrchr", "rindex"):
        assert ref(symbol, 7)[:2] == [4, -1]
    for symbol in ("strspn", "strcspn"):
        assert ref(symbol, 7)[:2] == [6, 7]
    for symbol in ("strstr", "memmem"):
        assert ref(symbol, 7)[:2] == [5, -1]
    assert ref("argz_next", 0)[:2] == [0, -1]
    assert ref("argz_next", 7)[:2] == [0, 4]
    assert ref("argz_count", 7)[:2] == [2, 2]
    assert ref("bcmp", 7)[:2] == [1, 0]
    for symbol in ("strncmp", "strncasecmp", "strcasecmp", "strcoll"):
        assert ref(symbol, 0)[:2] == [0, 0]
        assert ref(symbol, 7)[:2] == [-1, 1]
    for symbol in ("bzero", "explicit_bzero"):
        assert bytes(ref(symbol, 63)[66:]) == bytes(63) + b"g"
    assert bytes(ref("swab", 7)[66:]) == b"dadada" + b"g" * 58
    for symbol in ("strcat", "strncat", "strcpy", "stpcpy", "strxfrm"):
        assert bytes(ref(symbol, 7)[66:]) == b"adadadB\0" + b"g" * 56
    for symbol in ("mempcpy", "memccpy", "strncpy", "stpncpy", "bcopy"):
        assert bytes(ref(symbol, 7)[66:]) == b"adadadB" + b"g" * 57
    assert ref("memccpy", 0)[:2] == [-1, -1]
    assert ref("mempcpy", 0)[:2] == [0, 0]
    assert ref("stpncpy", 63)[:2] == [63, 63]
    with pytest.raises(ValueError, match="unknown steady-state byte operation"):
        ref("unknown", 1)


def test_wide_returns_offsets_padding_bounds_and_overlap():
    def vector(symbol, n, iterations=10):
        return claims.steady_wide_reference(symbol, n, iterations)

    for symbol in ("wcschr", "wmemchr", "wcsstr"):
        assert vector(symbol, 0)[:2] == [-1, -1]
        assert vector(symbol, 1)[:2] == [0, -1]
    assert vector("wcsstr", 63)[:2] == [61, -1]
    assert vector("wcsrchr", 7)[:2] == [4, -1]
    assert vector("wcslen", 63)[:2] == [63, 63]
    for symbol in ("wcsnlen", "wcswidth"):
        assert vector(symbol, 0)[:2] == [0, 0]
        assert vector(symbol, 7)[:2] == [7, 6]
    for symbol in ("wcscmp", "wmemcmp"):
        assert vector(symbol, 0)[:2] == [0, 0]
        assert vector(symbol, 7)[:2] == [-1, 1]
    assert vector("wcsncmp", 7)[:2] == [-1, 0]
    for symbol in ("wcscat", "wcscpy"):
        assert vector(symbol, 3)[66:] == [0x03a9, 0x1f642, 0x4e2d, 0] + [0x25a1] * 60
    assert vector("wcsncpy", 1)[66:] == [0x4e2d, 0, 0] + [0x25a1] * 61
    assert vector("wcsncpy", 63)[-2:] == [0x4e2d, 0x25a1]
    assert vector("wmemcpy", 1)[66:] == [0x4e2d] + [0x25a1] * 63
    assert vector("wmemset", 63)[66:] == [0x1f642] * 63 + [0x25a1]
    a, b = 0x1f642, 0x03a9
    assert vector("wmemmove", 0)[66:] == [a, b] * 32
    assert vector("wmemmove", 3, 3)[66:72] == [a, a, b, a, a, b]
    assert vector("wmemmove", 3, 4)[66:72] == [a, b, a, a, a, b]


@pytest.mark.parametrize("operation", ("stpcpy-heap", "wmemmove-heap", "wcsncpy-stack"))
def test_steady_state_rejects_bad_offsets_and_buffer_bytes_with_correct_timing(tmp_path, operation):
    candidate = tmp_path / "candidate.so"
    candidate.write_bytes(b"parser control")
    root = tmp_path / "raw"
    live = steady_parser_inputs(root, candidate, "1" * 40, "2" * 32)
    symbol = operation.split("-")[0]
    plan = dict(live["plan"], operations=[operation], required=[symbol], cpus=[1, 2])
    raw = root / "samples.jsonl"
    rows = [dag.parse(line) for line in raw.read_bytes().splitlines()]
    values = [7, 7, *b"adadadB\0", *(b"ad" * 28), *b"adadadB\0", *(b"g" * 56)]
    if symbol != "stpcpy":
        values = claims.steady_wide_reference(symbol, 7, plan["iterations"])
    for row in rows:
        row["command"][3] = operation
        row["stdout"] = json.dumps(dict(dag.parse(row["stdout"]), operation=operation, values=values))
    original = dag.parse(rows[0]["stdout"])

    def replay(vector):
        rows[0]["stdout"] = json.dumps(dict(original, values=vector))
        raw.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return claims.steady_evidence(root, plan, candidate, live["run_id"])

    assert replay(values)["cases"][f"strict/{operation}/7"]["pairs"] == 3
    for slot, section in ((0, "return"), (1, "return"), (2, "source"), (65, "source"),
                          (66, "destination"), (73, "destination"), (129, "destination")):
        damaged = values.copy()
        damaged[slot] ^= 1
        with pytest.raises(ValueError, match=f"hardened/{operation} length 7 {section}"):
            replay(damaged)
    with pytest.raises(ValueError, match="wrong length"):
        replay(values[:-1])
    original["cpu"] = 2
    with pytest.raises(ValueError, match="steady-state sample"):
        replay(values)


def test_steady_state_pairs_before_aggregation_and_preserves_worst_hardened_batch():
    from check_membrane_access import paired_overhead

    plan = dict(iterations=10, samples=3, operations=["memcpy-heap"], lengths=[0],
                budgets={"strict": 20, "hardened": 200}, max_cv_pct=15)
    data = {("memcpy-heap", 0, "host"): [100, 110, 120],
            ("memcpy-heap", 0, "strict"): [307, 315, 310],
            ("memcpy-heap", 0, "hardened"): [1999, 1999, 2001]}
    cases = paired_overhead(data, plan)
    assert cases["strict/memcpy-heap/0"]["paired_overhead_ns"] == 20.5
    assert cases["strict/memcpy-heap/0"]["failures"] == ["paired overhead"]
    assert cases["hardened/memcpy-heap/0"]["failures"] == ["maximum batch mean"]
    data["memcpy-heap", 0, "strict"] = [20, 20, 190]
    assert paired_overhead(data, plan)["strict/memcpy-heap/0"]["failures"] == ["excess variance"]
    for bad in (dict(iterations=0), dict(samples=2), dict(samples=True)):
        with pytest.raises(ValueError, match="at least three"):
            paired_overhead(data, dict(plan, **bad))
    data["memcpy-heap", 0, "host"].pop()
    with pytest.raises(ValueError, match="incomplete steady-state"):
        paired_overhead(data, plan)


def test_steady_state_needs_a_pinned_candidate_and_existing_rch_caller(tmp_path, monkeypatch):
    candidate = tmp_path / "candidate.so"
    candidate.write_bytes(b"parser control")
    args = (candidate, "1" * 40, {}, "2" * 32)
    for key in ("E2E_EXPECTED_LIBRARY_SHA256", "FLC_CLAIM_RECON_STEADY_FIXTURES", "FRANKENLIBC_LIB",
                "FRANKENLIBC_TEST_LIBRARY", "FRANKENLIBC_E2E_LIB_PATH", "FRANKENLIBC_SMOKE_LIB_PATH"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("FLC_GENTOO_RELEASE_LIBRARY", str(candidate))
    assert claims.steady_replay(*args)["status"] == "incomplete"
    monkeypatch.setenv("FLC_CLAIM_RECON_STEADY_FIXTURES", str(tmp_path))
    missing = claims.steady_replay(*args)
    assert missing["status"] == "blocked" and "missing or indirect fixture build" in missing["reason"]
    assert list(tmp_path.iterdir()) == [candidate]
    monkeypatch.setenv("E2E_EXPECTED_LIBRARY_SHA256", "0" * 64)
    assert "conflicting steady-state pin" in claims.steady_replay(*args)["reason"]


def test_steady_state_inventory_cannot_shrink_from_one_missing_row(tmp_path, monkeypatch):
    root = tmp_path / "tests/conformance"
    root.mkdir(parents=True)
    shutil.copy2(dag.ROOT / claims.STEADY_POLICY, root)
    monkeypatch.setattr(claims, "REPO_ROOT", tmp_path)
    rows = [dict(symbol=name, perf_class="strict_hotpath")
            for name in STEADY_BUFFERS + STEADY_SINGLE + ("malloc",)]
    support = tmp_path / "support_matrix.json"
    latency = root / "symbol_latency_baseline.v1.json"
    for path in (support, latency):
        path.write_text(json.dumps(dict(symbols=rows)))
    assert claims.steady_requirements()["uncovered"] == ["malloc"]
    for path in (support, latency):
        for invalid in [rows[:-1], rows + rows[-1:], rows[:-1] + [dict(rows[-1], perf_class="coldpath")]]:
            path.write_text(json.dumps(dict(symbols=invalid)))
            with pytest.raises(ValueError, match="steady-state"):
                claims.steady_requirements()
        path.write_text(json.dumps(dict(symbols=rows)))


def test_full_consumer_requires_its_own_run_and_unchanged_builds(tmp_path, monkeypatch):
    # Exercise report handoff only. The real gate above still blocks a full release.
    output = tmp_path / "report.json"
    candidate = tmp_path / "candidate.so"
    paths = {"interpose-x86_64": candidate, "standalone-x86_64": tmp_path / "x86.so",
             "standalone-aarch64": tmp_path / "arm.so"}
    monkeypatch.setenv("WS8_E2E_X86_ARTIFACT", str(paths["standalone-x86_64"]))
    monkeypatch.setenv("WS8_E2E_AARCH64_ARTIFACT", str(paths["standalone-aarch64"]))
    commit, run_id = "1" * 40, "2" * 32
    runs = {}
    for key, path in paths.items():
        path.write_bytes(key.encode())
        runs[key] = dict(status="passed", artifact=str(path), artifact_sha256=dag.digest(path), source_commit=commit)
    checks = {name: dict(status="passed") for name in claims.FULL_CHECKS}
    checks["release_builds"]["runs"] = runs
    runs["interpose-x86_64"]["trace_id"] = "3" * 32
    directory = tmp_path / "observations"
    observations = routing_parser_inputs(directory, candidate)
    routing = dict(status="passed", measured_build=True, run_id=run_id, source_commit=commit,
                   candidate=str(candidate), lib_sha256=dag.digest(candidate), exit_code=0, build_trace="3" * 32,
                   observations=observations, expected_trials=list(observations["exit_codes"]),
                   evidence_path=str(directory / "routing.json"))
    checks["controller_influence"]["routing"] = routing
    startup = startup_parser_inputs(tmp_path / "startup", candidate, commit, run_id)
    checks["interposition_and_startup"]["startup"] = startup
    full = dict(checks=checks, source_commit=commit, candidate=str(candidate), run_id=run_id, consistency_status="pass")
    report = dict(scope="full", full_claim=full, report_artifact_path=str(output), status="pass",
                  summary=dict(errors=0, critical=0), findings=[])

    def read(**changes):
        output.write_text(json.dumps(dict(report, **changes)))
        return claims.read_full_claim(output, run_id, candidate, commit, 0)

    with pytest.raises(ValueError, match="missing or stale baseline ISA"):
        read()
    isa = isa_parser_inputs(tmp_path / "isa", candidate, commit, run_id, monkeypatch)
    checks["interposition_and_startup"]["baseline_isa"] = isa
    with pytest.raises(ValueError, match="missing or stale steady-state"):
        read()
    steady = steady_parser_inputs(tmp_path / "steady", candidate, commit, run_id)
    checks["steady_state"] = steady
    monkeypatch.setattr(claims, "steady_plan", lambda directory: steady["plan"])
    assert read() == []
    for key, value in (("measured_build", False), ("run_id", "4" * 32), ("load_factor", 1.5),
                       ("source_commit", "5" * 40), ("candidate", "elsewhere"), ("lib_sha256", "6" * 64),
                       ("build_trace", "7" * 32), ("plan", {}), ("observations", {})):
        with pytest.raises(ValueError, match="steady-state"):
            read(full_claim=dict(full, checks=dict(checks, steady_state=dict(steady, **{key: value}))))
    steady["plan"]["uncovered"] = ["memcpy"]
    with pytest.raises(ValueError, match="incomplete or changed steady-state"):
        read()
    steady["plan"]["uncovered"] = []
    provider = tmp_path / "isa/qemu64/strict/fixture_malloc_stress/provider.tsv"
    original = provider.read_bytes()
    provider.write_bytes(b"strict\twrong.so\n")
    with pytest.raises(ValueError, match="allocator provider mismatch"):
        read()
    provider.write_bytes(original)
    for key, value in (("status", "incomplete"), ("measured_build", False), ("run_id", "4" * 32),
                       ("source_commit", "5" * 40), ("candidate", "elsewhere"), ("lib_sha256", "6" * 64),
                       ("build_trace", "7" * 32), ("command", []), ("cpus", ["Nehalem"]), ("exit_code", False),
                       ("plan", {}), ("observations", {})):
        modified = dict(checks["interposition_and_startup"], baseline_isa=dict(isa, **{key: value}))
        with pytest.raises(ValueError, match="baseline ISA"):
            read(full_claim=dict(full, checks=dict(checks, interposition_and_startup=modified)))
    assert claims.read_full_claim(output, run_id, candidate, commit, 1)
    for key, value in (("status", "incomplete"), ("measured_build", False), ("run_id", "4" * 32),
                       ("source_commit", "5" * 40), ("candidate", "elsewhere"), ("lib_sha256", "6" * 64),
                       ("build_trace", "7" * 32), ("gates", {})):
        modified = dict(interposition_and_startup=dict(status="passed", startup=dict(startup, **{key: value})))
        with pytest.raises(ValueError, match="startup"):
            read(full_claim=dict(full, checks=dict(checks, **modified)))
    for field, value in (("command", []), ("observations", {}), ("plan", {}), ("exit_code", False)):
        changed = copy.deepcopy(startup)
        changed["gates"]["heavyweight_runtime_perf"][field] = value
        modified = dict(interposition_and_startup=dict(status="passed", startup=changed))
        with pytest.raises(ValueError, match="startup"):
            read(full_claim=dict(full, checks=dict(checks, **modified)))
    for key, value in (("status", "incomplete"), ("measured_build", False), ("run_id", "4" * 32),
                       ("source_commit", "5" * 40), ("candidate", "elsewhere"), ("lib_sha256", "6" * 64),
                       ("exit_code", False), ("exit_code", 1), ("build_trace", "7" * 32), ("expected_trials", []), ("observations", {})):
        modified = dict(controller_influence=dict(status="passed", routing=dict(routing, **{key: value})))
        with pytest.raises(ValueError, match="routing"):
            read(full_claim=dict(full, checks=dict(checks, **modified)))
    for change, reason in (
        (dict(run_id="3" * 32), "stale or unrelated"),
        (dict(source_commit="4" * 40), "source or candidate"),
        (dict(candidate=str(paths["standalone-x86_64"])), "source or candidate"),
        (dict(checks={name: row for name, row in checks.items() if name != "terminal"}), "missing .*terminal"),
        (dict(checks=dict(checks, unrelated=checks["proofs"])), "unexpected .*unrelated"),
        (dict(checks=dict(checks, proofs=dict(status="incomplete"))), "did not pass proofs"),
        (dict(checks=dict(checks, release_builds=dict(status="passed", runs={}))), "wrong full claim build set"),
    ):
        with pytest.raises(ValueError, match=reason):
            read(full_claim=dict(full, **change))
    with pytest.raises(ValueError, match="contradictory"):
        read(summary=dict(errors=False, critical=0))
    with pytest.raises(ValueError, match="contradictory"):
        read(excluded=["proofs"])
    output.write_text('{"scope":"bounded",' + json.dumps(report)[1:])
    with pytest.raises(ValueError, match="duplicate JSON field scope"):
        claims.read_full_claim(output, run_id, candidate, commit, 0)
    for key, path in paths.items():
        path.write_bytes(b"changed")
        with pytest.raises(ValueError, match=key):
            read()
        path.write_bytes(key.encode())


def test_full_bindings_require_every_profile_and_unique_identity():
    key = "strlen@@GLIBC_2.2.5"
    modes = {mode: dict(trace_id="unit", cases=["empty"], benchmarks=["strlen"], failures=[])
             for mode in dag.MODES}
    rows = [dict(profile=p.name, family="string", denominator=1, expected=[key],
                 observed={key: modes}, failures={}, inventory_errors=[])
            for p in phase4.census.CFG_PROFILES]
    required = {key: dict(family="string", profiles={p.name: {"kind": "FUNC"} for p in phase4.census.CFG_PROFILES})}

    def check(records):
        return claims.binding_check(dict(records=records, required=required))

    assert check(rows)["status"] == "passed"
    # Missing one obligation must leave independent profiles unchanged.
    failed = dict(rows[0], failures={key: ["missing strict workload"]})
    decision = check([failed, *rows[1:]])
    assert decision["status"] == "incomplete"
    assert f"{key} — missing strict workload" in decision["reason"]
    assert [name for name, counts in decision["profiles"].items() if counts["failed"]] == [rows[0]["profile"]]
    with pytest.raises(ValueError, match="unexpected binding"):
        check([dict(rows[0], failures={"unknown": ["stale"]})])
    with pytest.raises(ValueError, match="duplicate binding"):
        check(rows + rows[:1])
    partial = check(rows[1:])
    assert partial["status"] == "incomplete" and rows[0]["profile"] in partial["reason"]
    rows[0]["observed"] = {key: {"strict": modes["strict"]}}
    with pytest.raises(ValueError, match="mode evidence"):
        check(rows)


def test_full_bindings_cannot_shrink_the_inventory_by_losing_one_family():
    names = [p.name for p in phase4.census.CFG_PROFILES]
    target = next(name for name in names if name.endswith("aarch64"))
    common, arm = "strlen", "memchr@@GLIBC_2.17"
    required = {
        common: dict(family="string", profiles={name: {"kind": "FUNC"} for name in names}),
        arm: dict(family="memory", profiles={target: {"kind": "FUNC"}}),
    }

    def record(name, key):
        modes = {mode: dict(trace_id="t", cases=["empty"], benchmarks=[key], failures=[]) for mode in dag.MODES}
        return dict(profile=name, family=required[key]["family"], denominator=1, expected=[key],
                    observed={key: modes}, failures={}, inventory_errors=[])

    rows = [record(name, common) for name in names]
    extra = record(target, arm)
    complete = claims.binding_check(dict(required=required, records=[extra, *reversed(rows)]))
    assert complete["status"] == "passed"
    partial = claims.binding_check(dict(required=required, records=rows))
    assert partial["status"] == "incomplete" and arm in partial["reason"]
    assert partial["profiles"][target] == dict(required=2, failed=1, missing=[arm])
    for name in set(names) - {target}:
        assert partial["profiles"][name] == complete["profiles"][name] == dict(required=1, failed=0)
    other = next(name for name in names if name != target)
    for change in (dict(family="other"), dict(profile=other), dict(denominator=True), dict(denominator=2)):
        with pytest.raises(ValueError, match="unexpected binding|wrong binding count"):
            claims.binding_check(dict(required=required, records=[*rows, dict(extra, **change)]))
    # Unqualified declarations remain in every target's required set.
    required["unresolved"] = dict(family="long tail", profiles={})
    incomplete = claims.binding_check(dict(required=required, records=[*rows, extra]))
    assert all(c["missing"] == ["unresolved"] for c in incomplete["profiles"].values())
    with pytest.raises(ValueError, match="unresolved binding"):
        claims.binding_check(dict(required=required, records=[*rows, extra, record(target, "unresolved")]))


def test_full_campaign_preserves_package_identities_across_overlapping_tiers():
    atom = "sys-apps/coreutils"
    cohorts = {level: ({atom}, {}) for level in ("tier1", "top100")}
    cases = [dict(name="first", occurrence=i, baseline="PASS", instrumented="PASS") for i in (1, 2)]
    package = dict(package=atom, status="NEUTRAL", run_id="a" * 32, tests=2, test_pass=2,
                   cases=cases, commands=[["first"], ["second"]], unresolved=[])
    gates = [dict(gate_level=level, results=dict(campaign=dict(id="b" * 32), packages=[copy.deepcopy(package)]))
             for level in cohorts]
    complete = {level: [] for level in cohorts}
    assert claims.campaign_observations(gates[::-1], cohorts) == (complete, [])
    for field, value in (("run_id", "c" * 32), ("commands", [["second"], ["first"]]),
                         ("cases", cases[:1] * 2), ("test_pass", 1)):
        altered = copy.deepcopy(gates)
        altered[1]["results"]["packages"][0][field] = value
        missing, conflicts = claims.campaign_observations(altered, cohorts)
        assert f"top100 {atom} differs across tiers" in conflicts
        assert not missing["tier1"]
        if field in ("cases", "test_pass"):
            assert missing["top100"] == [atom]
    extra = copy.deepcopy(gates)
    extra[0]["results"]["packages"].append(package)
    assert f"tier1 duplicate package {atom}" in claims.campaign_observations(extra, cohorts)[1]
    gates[1]["results"]["campaign"]["id"] = "d" * 32
    assert "top100 changed package campaign" in claims.campaign_observations(gates, cohorts)[1]
    gates[1].pop("results")
    assert claims.campaign_observations(gates, cohorts) == ({"tier1": [], "top100": [atom]}, [])


def test_full_campaign_replays_inputs_before_accepting_gate_totals(tmp_path):
    from gentoo import release_gate

    summary = tmp_path / "summary.json"
    candidate = tmp_path / "absent.so"
    expected, excluded = release_gate.cohort("top100")
    for value, cause in (
        (release_gate.read_object(release_gate.CONFIGS_DIR / "release-gates.json"), "simulated"),
        (dict(dry_run=True, package_count=5, qualification="PASS"), "simulated"),
        (dict(dry_run=False, campaign=dict(id="a" * 32, source="0" * 40)), "stale"),
    ):
        summary.write_text(json.dumps(value))
        check = claims.campaign_check(tmp_path, candidate)
        assert check["status"] == "blocked" and cause in check["reason"]
        assert check["expected"]["top100"] == sorted(expected)
        assert check["excluded"]["top100"] == excluded
        assert check["missing"]["top100"] == sorted(expected)
        assert all(not gate["passed"] for gate in check["gates"])


def test_claim_report_write_failure_is_a_runner_error(tmp_path):
    blocked = tmp_path / "regular-file"
    blocked.write_text("unchanged")
    run = subprocess.run(["bash", dag.ROOT / "scripts/check_claim_reconciliation.sh",
                          blocked / "report.json", "--scope", "full"], capture_output=True,
                         text=True, timeout=10, check=False)
    assert run.returncode == 2 and "report" in run.stderr
    assert blocked.read_text() == "unchanged"


def test_scoped_report_output_collision_or_unwritable_parent(tmp_path):
    gate = dag.ROOT / "scripts/check_claim_reconciliation.sh"
    path = tmp_path / "report.json"
    path.write_text("previous report")
    for markdown in (path, path / "report.md"):
        run = subprocess.run(["bash", gate, path, "--scope", "bounded", "--markdown", markdown],
                             capture_output=True, text=True, timeout=60, check=False)
        assert run.returncode == 2 and "Cannot write Markdown report" in run.stderr
        assert path.read_text() == "previous report"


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
        bundle["errno_observations"] = errno_arms(env["elf_sha256"])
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


def host_errno_probe():
    env = dict(suite_environments(Path("unused")))["glibc"]
    probe = Path(__file__).with_name("probe_errno_channels.py")
    return dag.parse(subprocess.check_output([sys.executable, "-I", "-S", "-B", str(probe)],
                                             env=env, timeout=30))


def errno_arms(digest):
    """Synthetic evidence for the verifier's mutation tests only."""
    def owner(symbol):
        return "d" * 64 if symbol in dag.FENV_SYMBOLS else "b" * 64

    arms = {mode: dict(mode=mode, pid=pid, libm_provider_sha256="d" * 64, symbols={
        sym: dict(provider_sha256=owner(sym) if mode == "glibc" else digest,
                  cases=dag.expected_errno_cases(sym, mode)) for sym in dag.ERRNO_SYMBOLS
    }) for pid, mode in enumerate(("glibc", *dag.MODES), start=1)}
    arms["glibc"]["errno_provider_sha256"] = "b" * 64
    return arms


def test_string_receipt_requires_measured_errno(tmp_path, bundle):
    # A true errno_match flag in the retained execution log is insufficient.
    arms = bundle.pop("errno_observations")
    with pytest.raises(ValueError, match="missing errno probe"):
        dag.validate(tmp_path, bundle)
    bundle["errno_observations"] = arms
    arms["hardened"]["symbols"]["strlen"]["cases"][1]["errno"] = 0
    with pytest.raises(ValueError, match="invalid errno comparisons.*strlen"):
        dag.validate(tmp_path, bundle)


def test_string_case_mutations(bundle):
    arms = bundle["errno_observations"]
    digest = bundle["candidate_libc_sha256"]
    for mode, name, index, field in (
        ("strict", "mempcpy", 2, "result"), ("glibc", "wmempcpy", 2, "result"),
        ("hardened", "wmemmove", 0, "arg0"), ("strict", "bcopy", 0, "arg1"),
        ("glibc", "wcscat", 0, "width"), ("strict", "memchr", 0, "result"),
        ("strict", "wmemchr", 2, "result"), ("hardened", "strlcat", 2, "result"),
        ("strict", "wcsnlen", 2, "seed"), ("hardened", "memset", 3, "errno"),
        ("glibc", "memmem", 2, "arg3"), ("hardened", "memcpy", 8, "input"),
        ("strict", "wcsncpy", 6, "buffer"), ("strict", "explicit_bzero", 2, "buffer"),
        ("glibc", "stpncpy", 2, "result"), ("strict", "wmemcmp", 0, "result"),
    ):
        row = arms[mode]["symbols"][name]["cases"][index]
        original = row[field]
        if field in ("buffer", "input"):
            altered = bytearray.fromhex(original)
            # Corrupt a padding element, the trailing guard or a source byte.
            altered[{"wcsncpy": 20, "explicit_bzero": -1, "memcpy": 49}[name]] ^= 1
            row[field] = altered.hex()
        elif name == "wmemcmp":
            row[field] = False  # Python's False compares equal to integer zero.
        else:
            row[field] = 0 if original is None else original + 1
        assert dag.errno_failures(arms, digest, {}) == {name: {mode: f"case {index} {field} mismatch"}}
        row[field] = original


def test_live_string_replay():
    import probe_errno_channels as probe

    assert set(probe.STRING_OPERATIONS) == dag.STRING_SYMBOLS
    assert len(dag.STRING_SYMBOLS) == 57
    library = errno_test_library()
    if library is None:
        # Independently check the model against GNU even without a release.
        host = host_errno_probe()["symbols"]
        for name in dag.STRING_SYMBOLS:
            assert dag.errno_case_error(name, "glibc", host[name]["cases"]) is None, name
        assert sum(len(host[name]["cases"]) for name in dag.STRING_SYMBOLS) == 558
        return
    digest = dag.digest(library)
    arms = live.run_errno_probe(library)
    failures = dag.errno_failures(arms, digest, {})
    assert not dag.STRING_SYMBOLS.intersection(failures), failures
    for arm in arms.values():
        cases = [row for name in dag.STRING_SYMBOLS for row in arm["symbols"][name]["cases"]]
        assert len(cases) == 558
        assert {row["seed"] for row in cases} == {0, 7777}

    host = arms["glibc"]["symbols"]
    for mode in dag.MODES:
        for name in dag.STRING_SYMBOLS:
            measured = arms[mode]["symbols"][name]["cases"]
            assert [dict(row, mode="glibc") for row in measured] == host[name]["cases"], (mode, name)
            for index, row in enumerate(measured):
                altered = measured.copy()
                altered[index] = dict(row, errno=row["errno"] + 1)
                assert dag.errno_case_error(name, mode, altered) == f"case {index} errno mismatch", (mode, name)

    # Exchange actual measurements, retaining both counts and provider hashes.
    left, right = host["memmove"]["cases"], host["wmemmove"]["cases"]
    left[0], right[0] = right[0], left[0]
    assert dag.errno_failures(arms, digest, {}) == {
        **failures, "memmove": {"glibc": "case 0 symbol mismatch"},
        "wmemmove": {"glibc": "case 0 symbol mismatch"},
    }
    left[0], right[0] = right[0], left[0]
    host["wcscpy"]["provider_sha256"] = digest
    arms["strict"]["symbols"].pop("memcpy")
    assert dag.errno_failures(arms, digest, {}) == {
        **failures, "wcscpy": {"glibc": "wrong host provider"},
        "memcpy": {"strict": "absent or incomplete execution"},
    }


def checked_live_cases(names, total):
    library = errno_test_library()
    if library is not None:
        digest = dag.digest(library)
        arms = live.run_errno_probe(library)
        # Also require distinct processes and an independently observed GNU
        # provider. Comparing every row to its own arm's hash cannot prove this.
        failures = dag.errno_failures(arms, digest, {})
        assert not names.intersection(failures), {name: failures[name] for name in names.intersection(failures)}
    else:
        arms = {"glibc": host_errno_probe()}
    reference = arms["glibc"]["symbols"]
    for mode, arm in arms.items():
        assert sum(len(arm["symbols"][name]["cases"]) for name in names) == total
        for name in sorted(names):
            anchor = "libm_provider_sha256" if name in dag.FENV_SYMBOLS else "errno_provider_sha256"
            expected_digest = arm[anchor] if mode == "glibc" else digest
            entry = arm["symbols"][name]
            assert hmac.compare_digest(entry["provider_sha256"], expected_digest)
            cases = entry["cases"]
            assert {row["seed"] for row in cases} == {0, 7777}
            assert dag.errno_case_error(name, mode, cases) is None, (mode, name, cases)
            assert [dict(row, mode="glibc") for row in cases] == reference[name]["cases"]
            for index, row in enumerate(cases):
                for field in ("result", "errno"):
                    changed = cases.copy()
                    changed[index] = dict(row, **{field: 0 if row[field] is None else row[field] + 1})
                    assert dag.errno_case_error(name, mode, changed) == f"case {index} {field} mismatch"
    return reference


@pytest.mark.skipif(os.uname().machine != "x86_64", reason="GNU x86-64 register layout")
def test_live_fenv_environment_and_flags():
    import probe_errno_channels as probe

    assert set(probe.FENV_SIGNATURES) == dag.FENV_SYMBOLS
    assert len(dag.FENV_SYMBOLS) == 18
    host = checked_live_cases(dag.FENV_SYMBOLS - {"fesetround"}, 56)
    for symbol, expected in (("fesetmode", 4), ("fesetenv", 8), ("feupdateenv", 12)):
        for row in host[symbol]["cases"]:
            assert row["before_flags"] == 4 and row["after_flags"] == expected
            assert row["after_round"] == row["after_sse_round"] == 0x800
    for row in host["feholdexcept"]["cases"]:
        assert row["output_flags"] == 1 and row["output_traps"] == 4
        assert row["after_flags"] == row["after_traps"] == row["after_sse_traps"] == 0


@pytest.mark.skipif(os.uname().machine != "x86_64", reason="GNU x86-64 rejection result")
def test_live_fenv_fesetround():
    host = checked_live_cases({"fesetround"}, 16)
    for row in host["fesetround"]["cases"]:
        if row["arg"] in (1, -1, 0x401, 0x1000):
            assert row["result"] == 1
            assert row["after_round"] == row["after_sse_round"] == row["before_round"] == 0x400
        else:
            assert row["result"] == 0 and row["after_round"] == row["after_sse_round"] == row["arg"]
        assert row["before_flags"] == row["after_flags"] == 1


def test_fenv_replay_isolates_bad_fields_and_providers(bundle):
    arms = bundle["errno_observations"]
    digest = bundle["candidate_libc_sha256"]
    host = arms["glibc"]["symbols"]
    for mode, symbol, index, field, value in (
        ("strict", "fesetround", 4, "result", -1),
        ("hardened", "fesetround", 12, "errno", 0),
        ("glibc", "fesetround", 2, "arg", 0),
        ("strict", "fesetround", 0, "after_sse_round", 0x400),
        ("hardened", "feholdexcept", 0, "output_flags", 0),
        ("strict", "fegetmode", 0, "output_sse_traps", 0),
        ("glibc", "fegetenv", 1, "guards", "00" * 16),
        ("hardened", "fesetenv", 0, "unchanged", True),
        ("strict", "feupdateenv", 0, "after_flags", 8),
        ("glibc", "fegetexceptflag", 0, "width", 4),
        ("hardened", "fetestexceptflag", 0, "input_flags", 1),
        ("strict", "fedisableexcept", 0, "before_traps", 0),
    ):
        row = arms[mode]["symbols"][symbol]["cases"][index]
        original, row[field] = row[field], value
        assert dag.errno_failures(arms, digest, {}) == {symbol: {mode: f"case {index} {field} mismatch"}}
        row[field] = original
    assert dag.errno_failures(arms, digest, {"fegetround": "b" * 64}) == {
        "fegetround": {"glibc": "wrong host provider"}}
    host["fegetround"]["provider_sha256"] = "b" * 64
    host["fegetenv"]["cases"] = arms["strict"]["symbols"]["fegetenv"]["cases"]
    host.pop("fegetexcept")
    left, right = host["feraiseexcept"]["cases"], host["fesetexcept"]["cases"]
    left[0], right[0] = right[0], left[0]
    assert dag.errno_failures(arms, digest, {}) == {
        "fegetround": {"glibc": "wrong host provider"},
        "fegetenv": {"glibc": "case 0 mode mismatch"},
        "fegetexcept": {"glibc": "absent or incomplete execution"},
        "feraiseexcept": {"glibc": "case 0 symbol mismatch"},
        "fesetexcept": {"glibc": "case 0 symbol mismatch"},
    }


def test_fenv_requires_independent_state_reader_and_matching_architecture(bundle):
    arms = bundle["errno_observations"]
    digest = bundle["candidate_libc_sha256"]
    for bad in (None, "invalid", "b" * 64, digest):
        arms["glibc"]["libm_provider_sha256"] = bad
        failures = dag.errno_failures(arms, digest, {})
        assert failures.keys() == dag.FENV_SYMBOLS
        assert all(errors == dict.fromkeys(arms, "wrong libm state provider") for errors in failures.values())
    arms["glibc"]["libm_provider_sha256"] = "d" * 64
    arms["hardened"].pop("libm_provider_sha256")
    assert dag.errno_failures(arms, digest, {}) == {
        name: {"hardened": "wrong libm state provider"} for name in dag.FENV_SYMBOLS}
    failures = dag.errno_failures(arms, digest, {}, arch="aarch64")
    assert failures == {name: dict.fromkeys(arms, "unreviewed floating-point environment layout")
                        for name in dag.FENV_SYMBOLS}


def test_stdio_and_pthread_checks_reject_missing_or_identical_candidates(monkeypatch):
    # An explicit candidate must exercise both modes with a distinct DSO.
    # The reference alone is useful only when no candidate was configured.
    host = next(line.split(maxsplit=5)[5] for line in Path("/proc/self/maps").read_text().splitlines()
                if line.endswith("/libc.so.6"))
    monkeypatch.setenv("FRANKENLIBC_TEST_LIBRARY", "")
    with pytest.raises(ValueError, match="expected a candidate library file"):
        checked_live_cases({"fread"}, 4)
    monkeypatch.setenv("FRANKENLIBC_TEST_LIBRARY", host)
    with pytest.raises(ValueError, match="invalid host errno provider"):
        checked_live_cases({"fread"}, 4)


def test_live_stdio_streams():
    import errno

    names = set("fdopen fclose fseek fseeko fseeko64 ftell ftello ftello64 ungetc rewind".split())
    for stem in "fileno fgetc getc fread fwrite fputc putc fflush feof ferror clearerr".split():
        names.update((stem, stem + "_unlocked"))
    assert names <= dag.ERRNO_SYMBOLS
    assert names == dag.STDIO_SYMBOLS
    reference = checked_live_cases(names, 220)
    for suffix in ("", "_unlocked"):
        def cases(op):
            return reference[op + suffix]["cases"]

        assert [(row["result"], row["errno"]) for row in cases("fgetc") if row["stream"] == "pipe"] == [
            (-1, errno.EAGAIN), (-1, errno.EAGAIN)]
        assert [row["result"] for row in cases("ferror")] == [0, 1, 0, 1] * 2
        assert [row["result"] for row in cases("feof")] == [1, 0, 1, 0, 0] * 2
        assert [row["result"] for row in cases("fread")] == [0, 2] * 2
        assert [row["result"] for row in cases("fwrite")] == [0, 2] * 2
        assert [row["buffer"] for row in cases("fflush") if row["stream"] == "memfd"] == [
            "4100c55a", "00ff510a", "00ff510ac5", "00ff510ac55a"] * 2
        assert [(row["result"], row["errno"], row["error"]) for row in cases("fflush")
                if row["stream"] == "full_flush"] == [(-1, errno.EAGAIN, 1)] * 2
    assert all(row["closed"] == 1 for row in reference["fclose"]["cases"])
    assert [(row["result"], row["errno"]) for row in reference["fclose"]["cases"]
            if row["stream"] == "full_close"] == [(-1, errno.EAGAIN)] * 4
    assert all(row["result"] == (1 << 32) + 3 for row in reference["ftello64"]["cases"])


def test_stdio_state_and_identity_are_checked_per_symbol(bundle):
    arms = bundle["errno_observations"]
    digest = bundle["candidate_libc_sha256"]
    host = arms["glibc"]["symbols"]
    strict = arms["strict"]["symbols"]
    hardened = arms["hardened"]["symbols"]
    # These functions can produce exactly the same bytes and item counts.
    host["fread"], host["fread_unlocked"] = host["fread_unlocked"], host["fread"]
    host["fileno"]["provider_sha256"] = digest
    strict["feof"]["cases"][1]["step"] = "cleared"
    strict["fflush"]["cases"][1]["buffer"] = "4100c55a"
    strict["fwrite"]["cases"][1]["count"] = 4
    strict["fdopen"]["cases"][1]["access"] = "w+"
    hardened["ungetc"]["cases"][0]["readback"] = -1
    hardened["clearerr_unlocked"]["cases"][1]["error"] = 1
    hardened["fclose"]["cases"][0]["closed"] = True  # JSON booleans are not integer evidence.
    hardened.pop("ferror")
    assert dag.errno_failures(arms, digest, {}) == {
        "fread": {"glibc": "case 0 symbol mismatch"},
        "fread_unlocked": {"glibc": "case 0 symbol mismatch"},
        "fileno": {"glibc": "wrong host provider"},
        "feof": {"strict": "case 1 step mismatch"},
        "fflush": {"strict": "case 1 buffer mismatch"},
        "fwrite": {"strict": "case 1 count mismatch"},
        "fdopen": {"strict": "case 1 access mismatch"},
        "ungetc": {"hardened": "case 0 readback mismatch"},
        "clearerr_unlocked": {"hardened": "case 1 error mismatch"},
        "fclose": {"hardened": "case 0 closed mismatch"},
        "ferror": {"hardened": "absent or incomplete execution"},
    }


def test_live_pthread_barriers():
    import errno

    names = {"pthread_barrier_init", "pthread_barrier_wait", "pthread_barrier_destroy"}
    assert dag.PTHREAD_BARRIER_SYMBOLS == names
    reference = checked_live_cases(names, 24)
    init = reference["pthread_barrier_init"]["cases"]
    for seed in (0, 7777):
        assert [(row["count"], row["result"], row["changed"], row["errno"])
                for row in init if row["seed"] == seed] == [
            (0, errno.EINVAL, 0, seed), (1, 0, 1, seed), (2, 0, 1, seed),
            (2147483646, 0, 1, seed), (2147483647, errno.EINVAL, 0, seed),
            (2147483648, errno.EINVAL, 0, seed), (4294967295, errno.EINVAL, 0, seed),
        ]
    assert [(row["cycle"], row["result"]) for row in reference["pthread_barrier_wait"]["cases"]] == [
        (1, -1), (2, -1), (1, -1), (2, -1)]


def test_barrier_replay_rejects_bad_inputs_and_stores_per_symbol(bundle):
    arms = bundle["errno_observations"]
    digest = bundle["candidate_libc_sha256"]
    host = arms["glibc"]["symbols"]
    strict = arms["strict"]["symbols"]
    hardened = arms["hardened"]["symbols"]
    host["pthread_barrier_init"]["cases"][4]["count"] -= 1
    strict["pthread_barrier_init"]["cases"][11]["changed"] = 1
    hardened["pthread_barrier_init"]["cases"][12]["errno"] = 0
    host["pthread_barrier_wait"]["provider_sha256"] = digest
    strict["pthread_barrier_wait"]["cases"][1]["cycle"] = 1
    hardened["pthread_barrier_wait"]["cases"][0]["result"] = 0
    host["pthread_barrier_destroy"]["cases"][1]["guard"] = ""
    strict.pop("pthread_barrier_destroy")
    assert dag.errno_failures(arms, digest, {}) == {
        "pthread_barrier_init": {"glibc": "case 4 count mismatch", "strict": "case 11 changed mismatch",
                                 "hardened": "case 12 errno mismatch"},
        "pthread_barrier_wait": {"glibc": "wrong host provider", "strict": "case 1 cycle mismatch",
                                 "hardened": "case 0 result mismatch"},
        "pthread_barrier_destroy": {"glibc": "case 1 guard mismatch", "strict": "absent or incomplete execution"},
    }


def test_live_pthread_synchronization():
    import errno

    reference = checked_live_cases(dag.PTHREAD_SYNC_SYMBOLS, 154)
    names = {name for name in reference if name.startswith(
        ("pthread_mutex_", "pthread_rwlock_", "pthread_spin_", "pthread_cond_"))}
    assert len(names) == 29
    assert names == dag.PTHREAD_SYNC_SYMBOLS

    def outcomes(name):
        return [row["result"] for row in reference["pthread_" + name]["cases"] if row["seed"] == 7777]

    assert outcomes("mutex_timedlock") == [errno.ETIMEDOUT, 0, 0, errno.EDEADLK]
    assert outcomes("mutex_unlock")[-1] == errno.EPERM
    assert outcomes("rwlock_trywrlock") == [errno.EBUSY, errno.EBUSY, 0]
    assert outcomes("spin_trylock") == [0, errno.EBUSY, errno.EBUSY]
    assert outcomes("mutex_trylock") == [errno.EBUSY, errno.EBUSY, 0, 0, errno.EBUSY, errno.EBUSY, errno.EBUSY]
    assert outcomes("cond_clockwait") == [errno.ETIMEDOUT, errno.EINVAL, errno.EINVAL]
    assert all(row["post_unlock"] == 0 for row in reference["pthread_cond_clockwait"]["cases"])


def test_sync_receipts_reject_cross_family_substitutions_and_operand_changes(bundle):
    arms = bundle["errno_observations"]
    digest = bundle["candidate_libc_sha256"]
    strict = arms["strict"]["symbols"]
    hardened = arms["hardened"]["symbols"]
    host = arms["glibc"]["symbols"]
    # These opaque destroy operations have the same schema and direct result.
    left, right = "pthread_spin_destroy", "pthread_rwlock_destroy"
    host[left], host[right] = host[right], host[left]
    host["pthread_rwlock_rdlock"]["provider_sha256"] = digest
    host["pthread_mutex_init"]["cases"][1]["kind"] = 0
    strict["pthread_spin_init"]["cases"][0]["pshared"] = 1
    hardened["pthread_spin_trylock"]["cases"][2]["peer"] = 0
    strict["pthread_mutex_trylock"]["cases"][0]["held"] = 0
    strict["pthread_rwlock_trywrlock"]["cases"][1]["state"] = "two_readers"
    strict["pthread_cond_clockwait"]["cases"][0]["post_unlock"] = 1
    strict["pthread_rwlock_clockwrlock"]["cases"][1]["clock"] = 1
    hardened["pthread_cond_timedwait"]["cases"][2]["mutex_guard"] = ""
    hardened["pthread_mutex_clocklock"]["cases"][0]["deadline_changed"] = 1
    hardened["pthread_rwlock_timedrdlock"]["cases"][1]["nsec"] -= 1
    hardened["pthread_mutex_unlock"]["cases"][-1]["errno"] = 1
    hardened.pop("pthread_cond_broadcast")
    assert dag.errno_failures(arms, digest, {}) == {
        left: {"glibc": "case 0 symbol mismatch"}, right: {"glibc": "case 0 symbol mismatch"},
        "pthread_rwlock_rdlock": {"glibc": "wrong host provider"},
        "pthread_mutex_init": {"glibc": "case 1 kind mismatch"},
        "pthread_spin_init": {"strict": "case 0 pshared mismatch"},
        "pthread_spin_trylock": {"hardened": "case 2 peer mismatch"},
        "pthread_mutex_trylock": {"strict": "case 0 held mismatch"},
        "pthread_rwlock_trywrlock": {"strict": "case 1 state mismatch"},
        "pthread_cond_clockwait": {"strict": "case 0 post_unlock mismatch"},
        "pthread_rwlock_clockwrlock": {"strict": "case 1 clock mismatch"},
        "pthread_cond_timedwait": {"hardened": "case 2 mutex_guard mismatch"},
        "pthread_mutex_clocklock": {"hardened": "case 0 deadline_changed mismatch"},
        "pthread_rwlock_timedrdlock": {"hardened": "case 1 nsec mismatch"},
        "pthread_mutex_unlock": {"hardened": "case 19 errno mismatch"},
        "pthread_cond_broadcast": {"hardened": "absent or incomplete execution"},
    }


def test_live_pthread_attributes():
    import errno

    reference = checked_live_cases(dag.PTHREAD_ATTR_SYMBOLS, 412)
    names = {name for name in reference if name.startswith("pthread_") and "attr_" in name}
    assert len(dag.PTHREAD_ATTR_SYMBOLS) == 38
    assert len(names) == 40
    assert names == dag.PTHREAD_ATTR_SYMBOLS | dag.SIGNAL_ATTR_SYMBOLS
    scope = reference["pthread_attr_setscope"]["cases"]
    assert [(row["input"], row["result"], row["readback"]) for row in scope[:2]] == [
        (1, errno.ENOTSUP, 0), (2, errno.EINVAL, 0)]
    assert all(row["errno"] == row["seed"] for row in scope)


def test_pthread_attribute_evidence_is_per_symbol(bundle):
    arms = bundle["errno_observations"]
    host = arms["glibc"]["symbols"]
    strict = arms["strict"]["symbols"]
    hardened = arms["hardened"]["symbols"]
    # Identical signatures and values cannot make two pshared getters interchangeable.
    left, right = "pthread_condattr_getpshared", "pthread_barrierattr_getpshared"
    host[left], host[right] = host[right], host[left]
    host["pthread_rwlockattr_getkind_np"]["provider_sha256"] = bundle["candidate_libc_sha256"]
    strict["pthread_mutexattr_settype"]["cases"][3]["readback"] = 0
    strict["pthread_mutexattr_gettype"]["cases"][-1]["output_guard"] = ""
    hardened["pthread_attr_getschedpolicy"]["cases"][6]["value"] = 0
    hardened["pthread_attr_setdetachstate"]["cases"][0]["input"] = 2
    hardened["pthread_barrierattr_destroy"]["cases"][0]["guard"] = ""
    hardened.pop("pthread_attr_init")
    assert dag.errno_failures(arms, bundle["candidate_libc_sha256"], {}) == {
        left: {"glibc": "case 0 symbol mismatch"}, right: {"glibc": "case 0 symbol mismatch"},
        "pthread_rwlockattr_getkind_np": {"glibc": "wrong host provider"},
        "pthread_mutexattr_settype": {"strict": "case 3 readback mismatch"},
        "pthread_mutexattr_gettype": {"strict": "case 15 output_guard mismatch"},
        "pthread_attr_getschedpolicy": {"hardened": "case 6 value mismatch"},
        "pthread_attr_setdetachstate": {"hardened": "case 0 input mismatch"},
        "pthread_barrierattr_destroy": {"hardened": "case 0 guard mismatch"},
        "pthread_attr_init": {"hardened": "absent or incomplete execution"},
    }


def test_live_signal_membership():
    import errno

    host = checked_live_cases({"sigaddset", "sigdelset", "sigismember"}, 56)
    for symbol in ("sigaddset", "sigdelset", "sigismember"):
        reserved = [r for r in host[symbol]["cases"] if r["signum"] in (32, 33)]
        assert len(reserved) == 4
        for row in reserved:
            assert row["input"] == row["output"]
            assert (row["result"], row["errno"]) == (
                (1, row["seed"]) if symbol == "sigismember" else (-1, errno.EINVAL))


def test_live_signal_sets():
    names = {"sigemptyset", "sigfillset", "sigisemptyset", "sigandset", "sigorset"}
    assert names | {"sigaddset", "sigdelset", "sigismember"} == dag.SIGNAL_SET_SYMBOLS
    host = checked_live_cases(names, 16)
    for name in names:
        assert all(r["tail"] == "a5" * 120 for r in host[name]["cases"])
    empty = host["sigisemptyset"]["cases"][-1]
    assert (empty["input"], empty["result"]) == (0, 1)


def test_live_signal_masks():
    import errno

    assert dag.SIGNAL_MASK_SYMBOLS == {"pthread_sigmask", "sigprocmask"}
    host = checked_live_cases(dag.SIGNAL_MASK_SYMBOLS, 20)
    for name in dag.SIGNAL_MASK_SYMBOLS:
        block, query, unblock, invalid, clear = host[name]["cases"][5:]
        assert (block["output"], query["output"], unblock["output"]) == (0, 2**63 + 512, 2**63 + 512)
        assert unblock["blocked"] == invalid["blocked"] == clear["output"] == 2**63
        assert clear["blocked"] == 0
        assert (invalid["result"], invalid["errno"]) == (
            (errno.EINVAL, 7777) if name == "pthread_sigmask" else (-1, errno.EINVAL))


def test_live_signal_attributes():
    assert dag.SIGNAL_ATTR_SYMBOLS == {"pthread_attr_setsigmask_np", "pthread_attr_getsigmask_np"}
    host = checked_live_cases(dag.SIGNAL_ATTR_SYMBOLS, 14)
    default, selected, empty, cleared = host["pthread_attr_getsigmask_np"]["cases"][4:]
    assert (default["result"], selected["result"], empty["result"], cleared["result"]) == (-1, 0, 0, -1)
    assert selected["mask_output"] == (1 << 63) + 512
    assert default["mask_output"] == empty["mask_output"] == cleared["mask_output"] == 0
    assert cleared["mask_tail"] == default["mask_tail"] != empty["mask_tail"]


def test_signal_replay_rejects_only_affected_observations(bundle):
    arms = bundle["errno_observations"]
    digest = bundle["candidate_libc_sha256"]
    host, strict, hardened = (arms[key]["symbols"] for key in ("glibc", "strict", "hardened"))
    host["sigemptyset"]["provider_sha256"] = digest
    host["sigfillset"]["cases"] = strict["sigfillset"]["cases"]
    del host["sigismember"]
    strict["sigaddset"]["cases"][0]["signum"] = 0
    strict["sigandset"]["cases"][2]["tail"] = "00" * 120
    strict["sigorset"]["cases"][0]["inputs_intact"] = 0
    strict["sigisemptyset"]["cases"][3]["result"] = 0
    strict["pthread_sigmask"]["cases"][8]["errno"] = 22
    strict["sigprocmask"]["cases"][2]["blocked"] = 0
    strict["pthread_attr_setsigmask_np"]["cases"][0]["readback_tail"] = "77" * 120
    hardened["pthread_attr_getsigmask_np"]["cases"][7]["mask_output"] = 0x55
    # The successful calls have identical operands, output bytes and errno.
    left, right = (hardened[name]["cases"] for name in ("sigprocmask", "pthread_sigmask"))
    left[0], right[0] = right[0], left[0]
    assert dag.errno_failures(arms, digest, {}) == {
        "sigemptyset": {"glibc": "wrong host provider"},
        "sigfillset": {"glibc": "case 0 mode mismatch"},
        "sigismember": {"glibc": "absent or incomplete execution"},
        "sigaddset": {"strict": "case 0 signum mismatch"},
        "sigandset": {"strict": "case 2 tail mismatch"},
        "sigorset": {"strict": "case 0 inputs_intact mismatch"},
        "sigisemptyset": {"strict": "case 3 result mismatch"},
        "pthread_sigmask": {"strict": "case 8 errno mismatch", "hardened": "case 0 symbol mismatch"},
        "sigprocmask": {"strict": "case 2 blocked mismatch", "hardened": "case 0 symbol mismatch"},
        "pthread_attr_setsigmask_np": {"strict": "case 0 readback_tail mismatch"},
        "pthread_attr_getsigmask_np": {"hardened": "case 7 mask_output mismatch"},
    }


def test_live_calendar_conversions():
    names = {"gmtime", "gmtime_r", "__gmtime_r", "localtime", "localtime_r",
             "timegm", "mktime", "timelocal", "difftime"}
    assert names | {"asctime", "asctime_r", "ctime", "ctime_r"} == dag.CALENDAR_SYMBOLS
    assert dag.CALENDAR_SYMBOLS <= dag.ERRNO_SYMBOLS
    host = checked_live_cases(names, 104)
    times = host["localtime_r"]["cases"]
    assert [(r["hour"], r["min"], r["zone"], r["gmtoff"]) for r in times if r["seed"] and r["tz"] != "UTC0"] == [
        (1, 59, "EST", -18000), (3, 0, "EDT", -14400)]
    for symbol in ("mktime", "timelocal"):
        before, leap, daylight, standard = host[symbol]["cases"][1::2]
        assert (before["result"], before["errno"]) == (-1, 7777)
        assert (leap["mon"], leap["mday"], leap["yday"]) == (2, 1, 60)
        assert standard["result"] - daylight["result"] == 3600


def test_live_calendar_formatting():
    import errno

    host = checked_live_cases({"asctime", "asctime_r", "ctime", "ctime_r"}, 52)
    for name in ("ctime", "ctime_r"):
        def at(epoch):
            return next(row for row in host[name]["cases"] if row["epoch"] == epoch and row["seed"])

        assert at(2**63 - 1)["errno"] == errno.EINVAL
        assert at(67767976233532800)["errno"] == errno.EOVERFLOW
        wide = at(253402300800)
        if name == "ctime":
            assert bytes.fromhex(wide["text"]) == b"Sat Jan  1 00:00:00 10000\n\0"
        else:
            assert (wide["result"], wide["errno"], wide["guard"]) == (0, errno.EOVERFLOW, "a5" * 16)


def test_calendar_replay_rejects_only_affected_observations(bundle):
    arms = bundle["errno_observations"]
    digest = bundle["candidate_libc_sha256"]
    host, strict, hardened = (arms[key]["symbols"] for key in ("glibc", "strict", "hardened"))
    host["gmtime"]["provider_sha256"] = digest
    host["ctime_r"]["cases"][7]["errno"] = 7777
    del host["difftime"]
    strict["mktime"]["cases"][4]["in_isdst"] = 0
    strict["localtime_r"]["cases"][-1]["gmtoff"] = -18000
    strict["asctime_r"]["cases"][2]["guard"] = "00" * 16
    # Even identical UTC values from the alias cannot stand in for the call.
    hardened["gmtime_r"], hardened["__gmtime_r"] = hardened["__gmtime_r"], hardened["gmtime_r"]
    hardened["timegm"]["cases"][1]["result"] = 0
    hardened["ctime"]["cases"][0]["text"] = hardened["ctime"]["cases"][2]["text"]
    assert dag.errno_failures(arms, digest, {}) == {
        "gmtime": {"glibc": "wrong host provider"},
        "ctime_r": {"glibc": "case 7 errno mismatch"},
        "difftime": {"glibc": "absent or incomplete execution"},
        "mktime": {"strict": "case 4 in_isdst mismatch"},
        "localtime_r": {"strict": "case 13 gmtoff mismatch"},
        "asctime_r": {"strict": "case 2 guard mismatch"},
        "gmtime_r": {"hardened": "case 0 symbol mismatch"},
        "__gmtime_r": {"hardened": "case 0 symbol mismatch"},
        "timegm": {"hardened": "case 1 result mismatch"},
        "ctime": {"hardened": "case 0 text mismatch"},
    }
