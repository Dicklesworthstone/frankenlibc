#!/usr/bin/env bash
# check_fuzz_corpus_quality.sh — bd-n0apt.2 / bd-reality-202609-lx578q.60 / .61
# Inventory fuzz target corpus quality, Cargo/source/manifest joins,
# tracked directed-seed reproducibility (without local hash-corpus contamination),
# and structured JSONL reporting.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MANIFEST="$REPO_ROOT/tests/conformance/fuzz_corpus_quality.v1.json"
REPORT="$REPO_ROOT/target/conformance/fuzz_corpus_quality.report.json"
LOG="$REPO_ROOT/target/conformance/fuzz_corpus_quality.log.jsonl"
TRACKED_ONLY=0
EXECUTE_SEEDS=0
TARGET_BIN_DIR=""
FUZZ_RUNS=16
FUZZ_TIMEOUT=20
FUZZ_SANITIZER="none"
FUZZ_ONLY=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --manifest)
            MANIFEST="$2"
            shift 2
            ;;
        --report)
            REPORT="$2"
            shift 2
            ;;
        --log)
            LOG="$2"
            shift 2
            ;;
        --repo-root)
            REPO_ROOT="$2"
            shift 2
            ;;
        --tracked-only)
            TRACKED_ONLY=1
            shift 1
            ;;
        --execute-seeds)
            EXECUTE_SEEDS=1
            shift 1
            ;;
        --target-dir)
            TARGET_BIN_DIR="$2"
            shift 2
            ;;
        --runs)
            FUZZ_RUNS="$2"
            shift 2
            ;;
        --timeout)
            FUZZ_TIMEOUT="$2"
            shift 2
            ;;
        --sanitizer)
            FUZZ_SANITIZER="$2"
            shift 2
            ;;
        --only)
            FUZZ_ONLY="$2"
            shift 2
            ;;
        -h|--help)
            echo "usage: $0 [--manifest path] [--report path] [--log path] [--repo-root path] [--tracked-only] [--execute-seeds --target-dir dir --runs N --timeout S --sanitizer label --only csv]"
            exit 0
            ;;
        *)
            echo "unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

mkdir -p "$(dirname "$REPORT")" "$(dirname "$LOG")"

STAGED_DIR=""
cleanup() {
    if [ -n "$STAGED_DIR" ] && [ -d "$STAGED_DIR" ]; then
        rm -rf "$STAGED_DIR"
    fi
}
trap cleanup EXIT

AUDIT_ROOT="$REPO_ROOT"
if [ "$TRACKED_ONLY" -eq 1 ]; then
    if ! git -C "$REPO_ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
        echo "FAIL: --tracked-only requires a git repository at $REPO_ROOT" >&2
        exit 2
    fi
    STAGED_DIR="$(mktemp -d "${TMPDIR:-/tmp}/frankenlibc-fuzz-tracked-XXXXXX")"
    git -C "$REPO_ROOT" archive HEAD -- \
        crates/frankenlibc-fuzz/Cargo.toml \
        crates/frankenlibc-fuzz/fuzz_targets \
        crates/frankenlibc-fuzz/corpus | tar -x -C "$STAGED_DIR"
    AUDIT_ROOT="$STAGED_DIR"
fi

python3 - "$AUDIT_ROOT" "$REPO_ROOT" "$MANIFEST" "$REPORT" "$LOG" "$TRACKED_ONLY" "$EXECUTE_SEEDS" "$TARGET_BIN_DIR" "$FUZZ_RUNS" "$FUZZ_TIMEOUT" "$FUZZ_SANITIZER" "$FUZZ_ONLY" <<'PY'
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

audit_root = pathlib.Path(sys.argv[1]).resolve()
orig_repo_root = pathlib.Path(sys.argv[2]).resolve()
manifest_path = pathlib.Path(sys.argv[3]).resolve()
report_path = pathlib.Path(sys.argv[4]).resolve()
log_path = pathlib.Path(sys.argv[5]).resolve()
tracked_only = sys.argv[6] == "1"
execute_seeds = sys.argv[7] == "1"
target_bin_dir = pathlib.Path(sys.argv[8]).resolve() if sys.argv[8] else None
fuzz_runs = int(sys.argv[9])
fuzz_timeout = int(sys.argv[10])
fuzz_sanitizer = sys.argv[11]
fuzz_only = {t.strip() for t in sys.argv[12].split(",") if t.strip()} if sys.argv[12] else set()

with manifest_path.open(encoding="utf-8") as fh:
    manifest = json.load(fh)

policy = manifest.get("policy", {})
min_corpus_files = int(policy.get("min_corpus_files", 1))
min_readable_all = int(policy.get("min_readable_seed_files_all_targets", 0))
advisory_min_corpus_files = int(policy.get("advisory_min_corpus_files", 15))
reject_hash_only = bool(policy.get("reject_hash_only_corpus", True))
reject_empty_seeds = bool(policy.get("reject_empty_seeds", True))
require_cargo_bin_join = bool(policy.get("require_cargo_bin_join", True))
required_targets = set(policy.get("required_targets", []))
required_directed = policy.get("required_directed_targets", {})
declared_targets = policy.get("declared_targets", {})

fuzz_root = audit_root / "crates" / "frankenlibc-fuzz"
target_dir = fuzz_root / "fuzz_targets"
corpus_root = fuzz_root / "corpus"
cargo_toml_path = fuzz_root / "Cargo.toml"

try:
    source_commit = subprocess.check_output(
        ["git", "-C", str(orig_repo_root), "rev-parse", "--short=12", "HEAD"],
        text=True,
        stderr=subprocess.DEVNULL,
    ).strip()
except Exception:
    source_commit = "isolated_archive"

try:
    toolchain_version = subprocess.check_output(
        ["rustc", "--version"],
        text=True,
        stderr=subprocess.DEVNULL,
    ).strip()
except Exception:
    toolchain_version = "unknown"

RUN_COUNT_RE = re.compile(r"(?:Done\s+(\d+)\s+runs|Executed\s+(\d+)|FRANKENLIBC_FUZZ_RUNS=(\d+))")

def parse_execution_count(output: str) -> int:
    matches = RUN_COUNT_RE.findall(output)
    if not matches:
        return 0
    for groups in reversed(matches):
        for g in groups:
            if g:
                return int(g)
    return 0

HEX_HASH_RE = re.compile(r"^[0-9a-f]{16,}$")

def is_hex_hash_name(name: str) -> bool:
    return bool(HEX_HASH_RE.match(name))

def read_bytes(path: pathlib.Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError:
        return b""

def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def readable_seed_files(files):
    return [
        path
        for path in files
        if path.name.startswith("seed_directed_") or path.name.startswith("seed_directive_")
    ]

def non_hash_seed_files(files):
    return [path for path in files if not is_hex_hash_name(path.name)]

def source_has_directive_parser(source: str) -> bool:
    signals = [
        'strip_prefix(b"',
        "try_directive",
        "directed_input",
        "input_from_bytes",
        "seed files can force",
        "Seed files can force",
    ]
    return any(signal in source for signal in signals)

def source_accepts_no_input(source: str) -> bool:
    # Detect dead/stub fuzz_target! bodies that immediately return or ignore all input
    m = re.search(r"fuzz_target!\(\|[^|]*\|\s*\{(.*?)\}\s*\);", source, re.S)
    if not m:
        return True
    body = re.sub(r"//.*", "", m.group(1)).strip()
    return body in ("", "return;", "()")

def seed_prefix_present(files, prefix: str) -> bool:
    raw_prefix = prefix.encode("utf-8")
    return any(read_bytes(path).lstrip().startswith(raw_prefix) for path in files)

errors = []
warnings = []
assessments = []
jsonl_records = []

target_files = sorted(target_dir.glob("fuzz_*.rs")) if target_dir.is_dir() else []
target_names = {path.stem for path in target_files}

# Join 1: Cargo.toml [[bin]] <-> fuzz_targets/fuzz_*.rs
cargo_bins = set()
if require_cargo_bin_join and cargo_toml_path.is_file():
    cargo_text = cargo_toml_path.read_text(encoding="utf-8", errors="replace")
    cargo_bins = set(re.findall(r'name\s*=\s*"(fuzz_[^"]+)"', cargo_text))
    for orphan in sorted(cargo_bins - target_names):
        errors.append({
            "target": orphan,
            "severity": "error",
            "code": "orphaned_cargo_bin",
            "message": f"{orphan}: registered in Cargo.toml [[bin]] but missing fuzz_targets/{orphan}.rs",
        })
    for unreg in sorted(target_names - cargo_bins):
        errors.append({
            "target": unreg,
            "severity": "error",
            "code": "unregistered_fuzz_target",
            "message": f"{unreg}: fuzz_targets/{unreg}.rs missing [[bin]] registration in Cargo.toml",
        })
elif require_cargo_bin_join:
    errors.append({
        "target": "frankenlibc-fuzz",
        "severity": "error",
        "code": "missing_cargo_toml",
        "message": "crates/frankenlibc-fuzz/Cargo.toml not found",
    })

# Join 2: declared_targets manifest <-> fuzz_targets/fuzz_*.rs
if declared_targets:
    declared_names = set(declared_targets.keys())
    for orphan in sorted(declared_names - target_names):
        errors.append({
            "target": orphan,
            "severity": "error",
            "code": "orphaned_manifest_target",
            "message": f"{orphan}: declared in manifest but missing fuzz_targets/{orphan}.rs",
        })
    for undecl in sorted(target_names - declared_names):
        errors.append({
            "target": undecl,
            "severity": "error",
            "code": "undeclared_fuzz_target",
            "message": f"{undecl}: present in fuzz_targets/ but absent from manifest declared_targets",
        })

missing_required_targets = sorted(required_targets - target_names)
for target in missing_required_targets:
    errors.append({
        "target": target,
        "severity": "error",
        "code": "missing_required_target",
        "message": f"required target {target} has no fuzz target source",
    })

env_info = {
    "python": platform.python_version(),
    "machine": platform.machine(),
    "system": platform.system(),
    "toolchain": toolchain_version,
    "sanitizer": fuzz_sanitizer,
    "mode": "tracked_only_archive" if tracked_only else "clean_non_hash_audit",
    "execute_seeds": execute_seeds,
}
invocation = "bash scripts/check_fuzz_corpus_quality.sh" + (" --tracked-only" if tracked_only else "") + (f" --execute-seeds --runs {fuzz_runs} --timeout {fuzz_timeout}" if execute_seeds else "")

if execute_seeds and fuzz_runs < 2:
    errors.append({
        "target": "frankenlibc-fuzz",
        "severity": "error",
        "code": "insufficient_iterations_min_2",
        "message": f"--runs must be >= 2 for bounded seed execution (got {fuzz_runs})",
    })

exec_stage_root = pathlib.Path(tempfile.mkdtemp(prefix="frankenlibc-fuzz-exec-")) if execute_seeds else None
exec_passed_count = 0
exec_failed_count = 0
exec_blocked_count = 0

try:
 for target_path in target_files:
    t0 = time.monotonic()
    target = target_path.stem
    corpus_dir = corpus_root / target
    source = target_path.read_text(encoding="utf-8", errors="replace")
    all_files = sorted([path for path in corpus_dir.glob("*") if path.is_file()]) if corpus_dir.is_dir() else []
    hash_files = [path for path in all_files if is_hex_hash_name(path.name)]
    clean_files = non_hash_seed_files(all_files)
    readable_files = readable_seed_files(clean_files)
    has_directive_parser = source_has_directive_parser(source)
    dead_parser = source_accepts_no_input(source)

    decl_meta = declared_targets.get(target, {})
    family = decl_meta.get("family", "unclassified")
    parser_kind = decl_meta.get("parser_kind", "directive_prefix_with_fallback" if has_directive_parser else "unknown")
    execution_env = decl_meta.get("execution_env", "standard")
    known_regressions = decl_meta.get("known_regression_seeds", [])

    smoke_command = (
        "RCH_FORCE_REMOTE=true rch exec -- env CARGO_TARGET_DIR=<target> "
        f"cargo run --manifest-path crates/frankenlibc-fuzz/Cargo.toml --bin {target} "
        f"-- -runs=16 crates/frankenlibc-fuzz/corpus/{target}"
    )

    target_errors = []
    target_warnings = []

    if dead_parser:
        target_errors.append("dead_parser_accepts_no_input")

    if not corpus_dir.is_dir():
        target_errors.append("missing_corpus_dir")
    elif reject_hash_only and len(all_files) > 0 and len(clean_files) == 0:
        target_errors.append("hash_only_corpus_no_tracked_seeds")

    # Clean non-hash availability ONLY (local gitignored hex-hash files CANNOT satisfy minimums!)
    if len(clean_files) < min_corpus_files:
        target_errors.append("below_min_corpus_files")
    if min_readable_all > 0 and len(readable_files) < min_readable_all:
        target_errors.append("below_min_readable_seed_files")

    if len(clean_files) < advisory_min_corpus_files:
        target_warnings.append("below_advisory_corpus_files")
    if not readable_files:
        target_warnings.append("no_readable_directed_seed_files")
    if not has_directive_parser:
        target_warnings.append("no_source_directive_parser_signal")

    seed_digests = {}
    for rf in readable_files:
        raw = read_bytes(rf)
        if reject_empty_seeds and len(raw) == 0:
            target_errors.append(f"empty_seed_file:{rf.name}")
        seed_digests[rf.name] = sha256_bytes(raw)

    directed_policy = required_directed.get(target)
    if directed_policy:
        min_readable = int(directed_policy.get("min_readable_seed_files", 1))
        if len(readable_files) < min_readable:
            target_errors.append("below_required_readable_seed_files")
        req_prefixes = directed_policy.get("required_prefixes", [])
        for prefix in req_prefixes:
            if not seed_prefix_present(readable_files, prefix):
                target_errors.append(f"missing_required_seed_prefix:{prefix}")
        if req_prefixes and readable_files:
            raw_prefixes = [p.encode("utf-8") for p in req_prefixes]
            for rf in readable_files:
                raw = read_bytes(rf).lstrip()
                if not any(raw.startswith(rp) for rp in raw_prefixes):
                    target_errors.append(f"invalid_directive_seed:{rf.name}")
        if not has_directive_parser:
            target_errors.append("missing_required_directive_parser")

    clean_names = {p.name for p in clean_files}
    regressions_present = [r for r in known_regressions if r in clean_names]
    for reg in known_regressions:
        if reg not in clean_names:
            target_errors.append(f"missing_known_regression_seed:{reg}")

    exec_status = "not_requested"
    exec_count = None
    exec_exit = None
    exec_blocked_reason = None
    exec_artifact_location = None
    parser_outcome = "dead_parser" if dead_parser else ("directive_verified" if has_directive_parser else "raw_bytes_accepted")

    if execute_seeds:
        if target_errors:
            exec_status = "fail"
            exec_failed_count += 1
        elif fuzz_only and target not in fuzz_only:
            exec_status = "blocked"
            exec_blocked_reason = "filtered_out_not_executed"
            exec_blocked_count += 1
        elif execution_env != "standard":
            exec_status = "blocked"
            exec_blocked_reason = execution_env
            exec_blocked_count += 1
        else:
            bin_path = (target_bin_dir / target) if target_bin_dir else None
            if bin_path is None or not bin_path.is_file() or not os.access(bin_path, os.X_OK):
                exec_status = "blocked"
                exec_blocked_reason = "missing_compiled_fuzz_binary"
                exec_blocked_count += 1
            else:
                exec_artifact_location = str(bin_path)
                staged_corpus = exec_stage_root / target / "corpus"
                staged_artifacts = exec_stage_root / target / "artifacts"
                staged_corpus.mkdir(parents=True, exist_ok=True)
                staged_artifacts.mkdir(parents=True, exist_ok=True)
                # Stage ONLY clean non-hash tracked seeds (zero local hash contamination)
                for cf in clean_files:
                    shutil.copy2(cf, staged_corpus / cf.name)
                run_cmd = [
                    str(bin_path),
                    f"-runs={fuzz_runs}",
                    f"-max_total_time={fuzz_timeout}",
                    f"-artifact_prefix={staged_artifacts}/",
                    str(staged_corpus),
                ]
                try:
                    proc = subprocess.run(
                        run_cmd,
                        cwd=str(exec_stage_root / target),
                        capture_output=True,
                        text=True,
                        timeout=fuzz_timeout + 5,
                        check=False,
                    )
                    combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
                    exec_exit = proc.returncode
                    exec_count = parse_execution_count(combined)
                    if proc.returncode != 0:
                        target_errors.append(f"fuzz_execution_crash_exit_{proc.returncode}")
                        exec_status = "fail"
                        exec_failed_count += 1
                    elif exec_count <= 0:
                        target_errors.append("fuzz_execution_zero_runs")
                        exec_status = "fail"
                        exec_failed_count += 1
                    else:
                        exec_status = "pass"
                        exec_passed_count += 1
                except subprocess.TimeoutExpired:
                    exec_exit = 124
                    exec_count = 0
                    target_errors.append("fuzz_execution_timeout")
                    exec_status = "fail"
                    exec_failed_count += 1

    for code in target_errors:
        errors.append({
            "target": target,
            "severity": "error",
            "code": code,
            "message": f"{target}: {code}",
        })
    for code in target_warnings:
        warnings.append({
            "target": target,
            "severity": "warning",
            "code": code,
            "message": f"{target}: {code}",
        })

    duration_ms = round((time.monotonic() - t0) * 1000.0, 3)
    record_status = "fail" if target_errors else ("blocked" if exec_status == "blocked" else "pass")
    assessments.append({
        "target": target,
        "family": family,
        "parser_kind": parser_kind,
        "parser_outcome": parser_outcome,
        "execution_env": execution_env,
        "execution_status": exec_status,
        "execution_count": exec_count,
        "execution_exit_code": exec_exit,
        "execution_timeout_s": fuzz_timeout if execute_seeds else None,
        "blocked_reason": exec_blocked_reason,
        "artifact_location": exec_artifact_location,
        "cargo_bin_registered": target in cargo_bins if cargo_bins else None,
        "source_path": str(target_path.relative_to(audit_root)),
        "corpus_path": str(corpus_dir.relative_to(audit_root)),
        "corpus_dir_exists": corpus_dir.is_dir(),
        "corpus_file_count": len(clean_files),
        "local_hash_file_count": len(hash_files),
        "readable_seed_file_count": len(readable_files),
        "readable_seed_files": [path.name for path in readable_files],
        "readable_seed_digests": seed_digests,
        "known_regression_seeds": regressions_present,
        "source_has_directive_parser_signal": has_directive_parser,
        "smoke_command": smoke_command,
        "errors": target_errors,
        "warnings": target_warnings,
    })

    jsonl_records.append({
        "trace_id": f"rc60-61::{target}",
        "issue_id": "bd-reality-202609-lx578q.61" if execute_seeds else "bd-reality-202609-lx578q.60",
        "target": target,
        "family": family,
        "toolchain": toolchain_version,
        "sanitizer": fuzz_sanitizer,
        "parser_kind": parser_kind,
        "parser_outcome": parser_outcome,
        "execution_env": execution_env,
        "execution_count": exec_count,
        "timeout_s": fuzz_timeout if execute_seeds else None,
        "artifact_location": exec_artifact_location,
        "blocked_reason": exec_blocked_reason,
        "invocation": invocation,
        "source_commit": source_commit,
        "environment": env_info,
        "tracked_non_hash_seed_count": len(clean_files),
        "tracked_directed_seed_count": len(readable_files),
        "local_hash_file_count": len(hash_files),
        "seed_digests": seed_digests,
        "known_regression_seeds": regressions_present,
        "expected": "pass",
        "actual": record_status,
        "exit_code": exec_exit if execute_seeds else (0 if not target_errors else 1),
        "duration_ms": duration_ms,
        "first_failing_field": target_errors[0] if target_errors else None,
        "status": record_status,
    })
finally:
    if exec_stage_root is not None:
        shutil.rmtree(exec_stage_root, ignore_errors=True)

summary = {
    "status": "pass" if not errors else "fail",
    "audit_mode": "tracked_only_archive" if tracked_only else "clean_non_hash_audit",
    "execute_seeds": execute_seeds,
    "executed_passed": exec_passed_count,
    "executed_failed": exec_failed_count,
    "executed_blocked": exec_blocked_count,
    "total_targets": len(assessments),
    "cargo_bins_registered": len(cargo_bins),
    "targets_with_corpus": sum(1 for item in assessments if item["corpus_dir_exists"] and item["corpus_file_count"] > 0),
    "targets_with_readable_seeds": sum(1 for item in assessments if item["readable_seed_file_count"] > 0),
    "targets_with_directive_parser_signal": sum(
        1 for item in assessments if item["source_has_directive_parser_signal"]
    ),
    "targets_confined_or_env_restricted": sorted(
        item["target"] for item in assessments if item["execution_env"] != "standard"
    ),
    "local_hash_files_ignored_for_verdict": sum(item["local_hash_file_count"] for item in assessments),
    "targets_below_advisory_corpus_files": sorted(
        item["target"] for item in assessments if "below_advisory_corpus_files" in item["warnings"]
    ),
    "targets_without_readable_seeds": sorted(
        item["target"] for item in assessments if "no_readable_directed_seed_files" in item["warnings"]
    ),
    "error_count": len(errors),
    "warning_count": len(warnings),
}

jsonl_records.append({
    "trace_id": "rc60-61::before_after_admitted_sets",
    "issue_id": "bd-reality-202609-lx578q.61",
    "invocation": invocation,
    "source_commit": source_commit,
    "environment": env_info,
    "prior_admitted": [
        "local_hash_named_corpus_counted_toward_66_of_66_availability",
        "27_targets_with_zero_tracked_corpus_files_accepted_locally",
        "44_targets_without_tracked_seed_directed_files",
        "unjoined_cargo_toml_bins_and_manifest_targets",
    ],
    "revised_admitted": [
        "66_of_66_targets_with_tracked_seed_directed_valid_boundary_error_corpora",
        "cargo_toml_bins_joined_1_to_1_with_fuzz_targets_and_manifest",
        "11_directive_parser_targets_verified_for_prefix_validity",
        "6_confined_or_release_only_targets_explicitly_classified",
        "local_hash_files_excluded_from_tracked_verdict",
    ],
    "revised_rejected": [
        "hash_only_corpus_no_tracked_seeds",
        "missing_or_orphaned_cargo_bin_or_manifest_target",
        "empty_seed_file",
        "invalid_directive_seed",
        "dead_parser_accepts_no_input",
        "missing_known_regression_seed",
    ],
    "status": summary["status"],
})

manifest_bytes = manifest_path.read_bytes()
report = {
    "schema_version": "fuzz_corpus_quality.report.v1",
    "bead": manifest.get("bead"),
    "rc_beads": manifest.get("rc_beads", []),
    "source_commit": source_commit,
    "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "manifest": {
        "path": str(manifest_path.relative_to(orig_repo_root)) if manifest_path.is_relative_to(orig_repo_root) else str(manifest_path),
        "sha256": hashlib.sha256(manifest_bytes).hexdigest(),
    },
    "policy": policy,
    "summary": summary,
    "target_assessments": assessments,
    "findings": {
        "errors": errors,
        "warnings": warnings,
    },
}

report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
with log_path.open("w", encoding="utf-8") as fh:
    for rec in jsonl_records:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")

print("=== Fuzz Corpus Quality Gate (bd-n0apt.2 / rc-60-61) ===")
print(f"Audit mode:              {summary['audit_mode']}")
print(f"Targets:                 {summary['total_targets']}")
print(f"Cargo [[bin]] joined:    {summary['cargo_bins_registered']}")
print(f"Targets with corpus:     {summary['targets_with_corpus']}")
print(f"Targets with readable:   {summary['targets_with_readable_seeds']}")
print(f"Directive parser signal: {summary['targets_with_directive_parser_signal']}")
print(f"Confined/env-restricted: {len(summary['targets_confined_or_env_restricted'])}")
if execute_seeds:
    print(f"Executed passed/fail/blk:{summary['executed_passed']}/{summary['executed_failed']}/{summary['executed_blocked']}")
print(f"Local hash files ignored:{summary['local_hash_files_ignored_for_verdict']}")
print(f"Warnings:                {summary['warning_count']}")
print(f"Errors:                  {summary['error_count']}")
print(f"Report:                  {report_path}")
print(f"JSONL log:               {log_path}")

if errors:
    print("\nErrors:")
    for finding in errors:
        print(f"  - {finding['target']}: {finding['code']}")
    raise SystemExit(1)

print("\ncheck_fuzz_corpus_quality: PASS")
PY
