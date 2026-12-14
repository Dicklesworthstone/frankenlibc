use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_json(path: &Path) -> serde_json::Value {
    let content = fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&content)
        .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", path.display()))
}

fn temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let path = std::env::temp_dir().join(format!("frankenlibc-{label}-{nanos}"));
    fs::create_dir_all(&path).expect("create temp dir");
    path
}

fn run_checker(manifest: &Path, report: &Path) -> std::process::Output {
    let root = repo_root();
    Command::new("bash")
        .arg(root.join("scripts/check_fuzz_corpus_quality.sh"))
        .args(["--manifest", manifest.to_str().unwrap()])
        .args(["--report", report.to_str().unwrap()])
        .current_dir(&root)
        .output()
        .expect("run fuzz corpus quality checker")
}

#[test]
fn manifest_binds_checker_policy_and_validation_commands() {
    let root = repo_root();
    let manifest = load_json(&root.join("tests/conformance/fuzz_corpus_quality.v1.json"));

    assert_eq!(
        manifest["schema_version"].as_str(),
        Some("fuzz_corpus_quality.v1")
    );
    assert_eq!(manifest["bead"].as_str(), Some("bd-n0apt.2"));
    assert_eq!(
        manifest["artifacts"]["checker"].as_str(),
        Some("scripts/check_fuzz_corpus_quality.sh")
    );
    assert_eq!(
        manifest["policy"]["required_directed_targets"]["fuzz_ctype"]["min_readable_seed_files"]
            .as_u64(),
        Some(7)
    );

    let commands = manifest["validation"]["commands"].as_array().unwrap();
    assert!(commands.iter().any(|cmd| {
        cmd.as_str()
            .is_some_and(|cmd| cmd.contains("check_fuzz_corpus_quality.sh"))
    }));
    assert!(commands.iter().any(|cmd| {
        cmd.as_str()
            .is_some_and(|cmd| cmd.contains("rch exec") && cmd.contains("fuzz_corpus_quality_test"))
    }));
}

#[test]
fn checker_accepts_current_inventory_and_reports_gaps() {
    let root = repo_root();
    let temp = temp_dir("fuzz-corpus-quality-pass");
    let report = temp.join("report.json");
    let output = run_checker(
        &root.join("tests/conformance/fuzz_corpus_quality.v1.json"),
        &report,
    );

    assert!(
        output.status.success(),
        "checker should accept current inventory\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let report_json = load_json(&report);
    assert_eq!(
        report_json["schema_version"].as_str(),
        Some("fuzz_corpus_quality.report.v1")
    );
    assert_eq!(report_json["summary"]["status"].as_str(), Some("pass"));
    assert!(
        report_json["summary"]["total_targets"].as_u64().unwrap() >= 60,
        "scanner should inventory the full fuzz target surface"
    );

    let targets = report_json["target_assessments"].as_array().unwrap();
    let ctype = targets
        .iter()
        .find(|target| target["target"].as_str() == Some("fuzz_ctype"))
        .expect("fuzz_ctype assessment");
    assert!(ctype["corpus_dir_exists"].as_bool().unwrap());
    assert!(ctype["corpus_file_count"].as_u64().unwrap() >= 22);
    assert!(ctype["readable_seed_file_count"].as_u64().unwrap() >= 7);
    assert!(
        ctype["source_has_directive_parser_signal"]
            .as_bool()
            .unwrap()
    );
    assert!(
        ctype["smoke_command"]
            .as_str()
            .is_some_and(|cmd| cmd.contains("RCH_FORCE_REMOTE=true") && cmd.contains("fuzz_ctype"))
    );
}

#[test]
fn checker_rejects_missing_required_target() {
    let root = repo_root();
    let temp = temp_dir("fuzz-corpus-quality-missing-target");
    let manifest_path = temp.join("manifest.json");
    let report = temp.join("report.json");
    let mut manifest = load_json(&root.join("tests/conformance/fuzz_corpus_quality.v1.json"));
    manifest["policy"]["required_targets"]
        .as_array_mut()
        .unwrap()
        .push(json!("fuzz_missing_required_target"));
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("write mutated manifest");

    let output = run_checker(&manifest_path, &report);
    assert!(
        !output.status.success(),
        "checker should reject missing required target"
    );

    let report_json = load_json(&report);
    let errors = report_json["findings"]["errors"].as_array().unwrap();
    assert!(errors.iter().any(|error| {
        error["code"].as_str() == Some("missing_required_target")
            && error["target"].as_str() == Some("fuzz_missing_required_target")
    }));
}

#[test]
fn checker_rejects_required_directed_seed_shortfall() {
    let root = repo_root();
    let temp = temp_dir("fuzz-corpus-quality-directed-shortfall");
    let manifest_path = temp.join("manifest.json");
    let report = temp.join("report.json");
    let mut manifest = load_json(&root.join("tests/conformance/fuzz_corpus_quality.v1.json"));
    manifest["policy"]["required_directed_targets"]["fuzz_ctype"]["min_readable_seed_files"] =
        json!(999);
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .expect("write mutated manifest");

    let output = run_checker(&manifest_path, &report);
    assert!(
        !output.status.success(),
        "checker should reject impossible directed seed threshold"
    );

    let report_json = load_json(&report);
    let errors = report_json["findings"]["errors"].as_array().unwrap();
    assert!(errors.iter().any(|error| {
        error["target"].as_str() == Some("fuzz_ctype")
            && error["code"].as_str() == Some("below_required_readable_seed_files")
    }));
}

fn run_checker_with_args(
    repo_root_override: &Path,
    manifest: &Path,
    report: &Path,
    log: &Path,
) -> std::process::Output {
    let root = repo_root();
    Command::new("bash")
        .arg(root.join("scripts/check_fuzz_corpus_quality.sh"))
        .args(["--repo-root", repo_root_override.to_str().unwrap()])
        .args(["--manifest", manifest.to_str().unwrap()])
        .args(["--report", report.to_str().unwrap()])
        .args(["--log", log.to_str().unwrap()])
        .current_dir(&root)
        .output()
        .expect("run fuzz corpus quality checker with args")
}

#[test]
fn checker_validates_all_66_targets_directed_seeds_regressions_and_jsonl() {
    let root = repo_root();
    let temp = temp_dir("fuzz-corpus-quality-66-full");
    let report = temp.join("report.json");
    let log = temp.join("log.jsonl");
    let output = run_checker_with_args(
        &root,
        &root.join("tests/conformance/fuzz_corpus_quality.v1.json"),
        &report,
        &log,
    );
    assert!(
        output.status.success(),
        "checker must pass all 66 targets\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let report_json = load_json(&report);
    let summary = &report_json["summary"];
    assert_eq!(summary["total_targets"].as_u64(), Some(66));
    assert_eq!(summary["cargo_bins_registered"].as_u64(), Some(66));
    assert_eq!(summary["targets_with_corpus"].as_u64(), Some(66));
    assert_eq!(summary["targets_with_readable_seeds"].as_u64(), Some(66));
    assert!(
        summary["targets_with_directive_parser_signal"]
            .as_u64()
            .unwrap()
            >= 27
    );
    assert_eq!(summary["error_count"].as_u64(), Some(0));

    let targets = report_json["target_assessments"].as_array().unwrap();
    for priority_target in [
        "fuzz_pthread_mutex",
        "fuzz_pthread_cond",
        "fuzz_pthread_rwlock",
        "fuzz_pthread_sync_misc",
        "fuzz_dlfcn",
        "fuzz_setjmp",
        "fuzz_locale",
        "fuzz_signal",
        "fuzz_c11threads",
        "fuzz_ctype",
        "fuzz_wchar",
    ] {
        let entry = targets
            .iter()
            .find(|t| t["target"].as_str() == Some(priority_target))
            .unwrap_or_else(|| panic!("missing assessment for {priority_target}"));
        assert!(
            entry["readable_seed_file_count"].as_u64().unwrap() >= 3,
            "{priority_target} must have >= 3 directed seeds"
        );
        assert!(
            entry["source_has_directive_parser_signal"]
                .as_bool()
                .unwrap(),
            "{priority_target} must have directive parser signal"
        );
        assert!(
            !entry["readable_seed_digests"]
                .as_object()
                .unwrap()
                .is_empty(),
            "{priority_target} must record per-seed sha256 digests"
        );
    }

    // Known regression seeds preserved on fuzz_malloc and fuzz_pathname
    let malloc_entry = targets
        .iter()
        .find(|t| t["target"].as_str() == Some("fuzz_malloc"))
        .unwrap();
    assert!(
        malloc_entry["known_regression_seeds"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some("leak-fda3fea5664e1bcade667a36be834ed30b83bc54.regression"))
    );
    let setjmp_entry = targets
        .iter()
        .find(|t| t["target"].as_str() == Some("fuzz_setjmp"))
        .unwrap();
    assert_eq!(
        setjmp_entry["execution_env"].as_str(),
        Some("release_without_debug_assertions_required")
    );

    // Structured JSONL log has 66 per-target records + 1 before_after_admitted_sets record
    let log_text = fs::read_to_string(&log).expect("read jsonl log");
    let lines: Vec<serde_json::Value> = log_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid jsonl line"))
        .collect();
    assert_eq!(lines.len(), 67);
    assert!(lines.iter().all(|r| r["status"].as_str() == Some("pass")));
    assert!(
        lines
            .iter()
            .any(|r| r["trace_id"].as_str() == Some("rc60-61::before_after_admitted_sets"))
    );
}

#[test]
fn checker_rejects_hash_only_corpus_orphaned_bins_invalid_directives_empty_seeds_and_dead_parser() {
    let temp = temp_dir("fuzz-corpus-quality-negatives");
    let fuzz_dir = temp.join("crates/frankenlibc-fuzz");
    let targets_dir = fuzz_dir.join("fuzz_targets");
    let corpus_dir = fuzz_dir.join("corpus");
    fs::create_dir_all(&targets_dir).unwrap();
    fs::create_dir_all(&corpus_dir).unwrap();

    // Cargo.toml has fuzz_good, fuzz_hash_only, fuzz_bad_dir, fuzz_dead, and orphaned fuzz_ghost
    fs::write(
        fuzz_dir.join("Cargo.toml"),
        r#"[package]
name = "frankenlibc-fuzz"
version = "0.0.0"

[[bin]]
name = "fuzz_good"
path = "fuzz_targets/fuzz_good.rs"

[[bin]]
name = "fuzz_hash_only"
path = "fuzz_targets/fuzz_hash_only.rs"

[[bin]]
name = "fuzz_bad_dir"
path = "fuzz_targets/fuzz_bad_dir.rs"

[[bin]]
name = "fuzz_dead"
path = "fuzz_targets/fuzz_dead.rs"

[[bin]]
name = "fuzz_ghost"
path = "fuzz_targets/fuzz_ghost.rs"
"#,
    )
    .unwrap();

    // 1. fuzz_good: valid directive parser + 1 valid directed seed + 1 invented hash file (must be ignored!)
    fs::write(
        targets_dir.join("fuzz_good.rs"),
        r#"fn directed_input(d: &[u8]) -> Option<&[u8]> { d.strip_prefix(b"good:") }
fuzz_target!(|data: &[u8]| { let _ = directed_input(data); });
"#,
    )
    .unwrap();
    fs::create_dir_all(corpus_dir.join("fuzz_good")).unwrap();
    fs::write(
        corpus_dir.join("fuzz_good/seed_directed_ok"),
        b"good:valid\n",
    )
    .unwrap();
    // Invented local hash-named file MUST NOT count toward corpus_file_count
    fs::write(
        corpus_dir.join("fuzz_good/0123456789abcdef0123456789abcdef01234567"),
        b"junk_local_hash",
    )
    .unwrap();

    // 2. fuzz_hash_only: ONLY a hex-hash file, zero tracked seed_* files
    fs::write(
        targets_dir.join("fuzz_hash_only.rs"),
        "fuzz_target!(|data: &[u8]| { let _ = data.len(); });\n",
    )
    .unwrap();
    fs::create_dir_all(corpus_dir.join("fuzz_hash_only")).unwrap();
    fs::write(
        corpus_dir.join("fuzz_hash_only/deadbeef0123456789abcdef0123456789abcdef"),
        b"only_hash",
    )
    .unwrap();

    // 3. fuzz_bad_dir: invalid directive prefix + empty seed file
    fs::write(
        targets_dir.join("fuzz_bad_dir.rs"),
        r#"fn directed_input(d: &[u8]) -> Option<&[u8]> { d.strip_prefix(b"bad:") }
fuzz_target!(|data: &[u8]| { let _ = directed_input(data); });
"#,
    )
    .unwrap();
    fs::create_dir_all(corpus_dir.join("fuzz_bad_dir")).unwrap();
    fs::write(
        corpus_dir.join("fuzz_bad_dir/seed_directed_wrong_prefix"),
        b"wrong_prefix:abc\n",
    )
    .unwrap();
    fs::write(corpus_dir.join("fuzz_bad_dir/seed_directed_empty"), b"").unwrap();

    // 4. fuzz_dead: dead parser that accepts no input
    fs::write(
        targets_dir.join("fuzz_dead.rs"),
        "fuzz_target!(|_data: &[u8]| {});\n",
    )
    .unwrap();
    fs::create_dir_all(corpus_dir.join("fuzz_dead")).unwrap();
    fs::write(corpus_dir.join("fuzz_dead/seed_directed_one"), b"abc").unwrap();

    // 5. fuzz_unregistered: source exists but missing from Cargo.toml and declared_targets
    fs::write(
        targets_dir.join("fuzz_unregistered.rs"),
        "fuzz_target!(|data: &[u8]| { let _ = data.len(); });\n",
    )
    .unwrap();
    fs::create_dir_all(corpus_dir.join("fuzz_unregistered")).unwrap();
    fs::write(
        corpus_dir.join("fuzz_unregistered/seed_directed_one"),
        b"abc",
    )
    .unwrap();

    let manifest = json!({
        "schema_version": "fuzz_corpus_quality.v1",
        "bead": "bd-n0apt.2",
        "policy": {
            "min_corpus_files": 1,
            "min_readable_seed_files_all_targets": 1,
            "reject_hash_only_corpus": true,
            "reject_empty_seeds": true,
            "require_cargo_bin_join": true,
            "required_targets": ["fuzz_good"],
            "required_directed_targets": {
                "fuzz_good": { "min_readable_seed_files": 1, "required_prefixes": ["good:"] },
                "fuzz_bad_dir": { "min_readable_seed_files": 1, "required_prefixes": ["bad:"] }
            },
            "declared_targets": {
                "fuzz_good": { "family": "test", "parser_kind": "directive_prefix_with_fallback", "execution_env": "standard", "known_regression_seeds": ["missing.regression"] },
                "fuzz_hash_only": { "family": "test", "parser_kind": "raw_bytes_structured", "execution_env": "standard", "known_regression_seeds": [] },
                "fuzz_bad_dir": { "family": "test", "parser_kind": "directive_prefix_with_fallback", "execution_env": "standard", "known_regression_seeds": [] },
                "fuzz_dead": { "family": "test", "parser_kind": "raw_bytes_structured", "execution_env": "standard", "known_regression_seeds": [] },
                "fuzz_manifest_orphan": { "family": "test", "parser_kind": "raw_bytes_structured", "execution_env": "standard", "known_regression_seeds": [] }
            }
        }
    });
    let manifest_path = temp.join("manifest.json");
    let report_path = temp.join("report.json");
    let log_path = temp.join("log.jsonl");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let output = run_checker_with_args(&temp, &manifest_path, &report_path, &log_path);
    assert!(
        !output.status.success(),
        "negative control suite must fail with non-zero exit"
    );
    let report = load_json(&report_path);
    let errors = report["findings"]["errors"].as_array().unwrap();
    let has_err = |target: &str, code_prefix: &str| {
        errors.iter().any(|e| {
            e["target"].as_str() == Some(target)
                && e["code"]
                    .as_str()
                    .is_some_and(|c| c.starts_with(code_prefix))
        })
    };

    assert!(has_err("fuzz_ghost", "orphaned_cargo_bin"));
    assert!(has_err("fuzz_unregistered", "unregistered_fuzz_target"));
    assert!(has_err("fuzz_unregistered", "undeclared_fuzz_target"));
    assert!(has_err("fuzz_manifest_orphan", "orphaned_manifest_target"));
    assert!(has_err(
        "fuzz_hash_only",
        "hash_only_corpus_no_tracked_seeds"
    ));
    assert!(has_err(
        "fuzz_bad_dir",
        "empty_seed_file:seed_directed_empty"
    ));
    assert!(has_err(
        "fuzz_bad_dir",
        "invalid_directive_seed:seed_directed_wrong_prefix"
    ));
    assert!(has_err("fuzz_dead", "dead_parser_accepts_no_input"));
    assert!(has_err(
        "fuzz_good",
        "missing_known_regression_seed:missing.regression"
    ));

    // Confirm invented local hash file in fuzz_good did NOT inflate corpus_file_count (remains 1, local_hash_file_count == 1)
    let good = report["target_assessments"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["target"].as_str() == Some("fuzz_good"))
        .unwrap();
    assert_eq!(good["corpus_file_count"].as_u64(), Some(1));
    assert_eq!(good["local_hash_file_count"].as_u64(), Some(1));
}

#[test]
fn checker_execute_seeds_verifies_pass_crash_zero_runs_blocked_and_staged_isolation() {
    use std::os::unix::fs::PermissionsExt;

    let root = repo_root();
    let temp = temp_dir("fuzz-corpus-quality-exec-seeds");
    let fuzz_dir = temp.join("crates/frankenlibc-fuzz");
    let targets_dir = fuzz_dir.join("fuzz_targets");
    let corpus_dir = fuzz_dir.join("corpus");
    let bin_dir = temp.join("bins");
    fs::create_dir_all(&targets_dir).unwrap();
    fs::create_dir_all(&corpus_dir).unwrap();
    fs::create_dir_all(&bin_dir).unwrap();

    fs::write(
        fuzz_dir.join("Cargo.toml"),
        r#"[package]
name = "frankenlibc-fuzz"
version = "0.0.0"

[[bin]]
name = "fuzz_ok"
path = "fuzz_targets/fuzz_ok.rs"

[[bin]]
name = "fuzz_crash"
path = "fuzz_targets/fuzz_crash.rs"

[[bin]]
name = "fuzz_zero"
path = "fuzz_targets/fuzz_zero.rs"

[[bin]]
name = "fuzz_confined"
path = "fuzz_targets/fuzz_confined.rs"
"#,
    )
    .unwrap();

    for name in ["fuzz_ok", "fuzz_crash", "fuzz_zero", "fuzz_confined"] {
        fs::write(
            targets_dir.join(format!("{name}.rs")),
            "fuzz_target!(|data: &[u8]| { let _ = data.len(); });\n",
        )
        .unwrap();
        let cdir = corpus_dir.join(name);
        fs::create_dir_all(&cdir).unwrap();
        fs::write(cdir.join("seed_directed_valid"), b"hello").unwrap();
        // Local hash file MUST NOT be copied into the staged execution corpus!
        fs::write(
            cdir.join("0123456789abcdef0123456789abcdef01234567"),
            b"local_contamination",
        )
        .unwrap();
    }

    // Executable fuzz_ok verifies ONLY tracked non-hash seed is present in staged dir
    let ok_bin = bin_dir.join("fuzz_ok");
    fs::write(
        &ok_bin,
        "#!/usr/bin/env bash\nset -euo pipefail\ncorpus=\"${@: -1}\"\nif [ -e \"$corpus/0123456789abcdef0123456789abcdef01234567\" ]; then echo CONTAMINATED >&2; exit 99; fi\nif [ ! -f \"$corpus/seed_directed_valid\" ]; then echo MISSING_SEED >&2; exit 98; fi\necho 'Done 16 runs in 0 second(s)' >&2\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&ok_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let crash_bin = bin_dir.join("fuzz_crash");
    fs::write(
        &crash_bin,
        "#!/usr/bin/env bash\necho 'ERROR: libFuzzer: deadly signal' >&2\nexit 77\n",
    )
    .unwrap();
    fs::set_permissions(&crash_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let zero_bin = bin_dir.join("fuzz_zero");
    fs::write(
        &zero_bin,
        "#!/usr/bin/env bash\necho 'Done 0 runs in 0 second(s)' >&2\nexit 0\n",
    )
    .unwrap();
    fs::set_permissions(&zero_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let manifest = json!({
        "schema_version": "fuzz_corpus_quality.v1",
        "bead": "bd-n0apt.2",
        "policy": {
            "min_corpus_files": 1,
            "min_readable_seed_files_all_targets": 1,
            "reject_hash_only_corpus": true,
            "reject_empty_seeds": true,
            "require_cargo_bin_join": true,
            "required_targets": ["fuzz_ok"],
            "required_directed_targets": {},
            "declared_targets": {
                "fuzz_ok": { "family": "test", "parser_kind": "raw_bytes_structured", "execution_env": "standard", "known_regression_seeds": [] },
                "fuzz_crash": { "family": "test", "parser_kind": "raw_bytes_structured", "execution_env": "standard", "known_regression_seeds": [] },
                "fuzz_zero": { "family": "test", "parser_kind": "raw_bytes_structured", "execution_env": "standard", "known_regression_seeds": [] },
                "fuzz_confined": { "family": "test", "parser_kind": "raw_bytes_structured", "execution_env": "unprivileged_sandbox_confined_eperm_or_enosys", "known_regression_seeds": [] }
            }
        }
    });
    let manifest_path = temp.join("manifest.json");
    let report_path = temp.join("exec_report.json");
    let log_path = temp.join("exec_log.jsonl");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();

    let out = Command::new("bash")
        .arg(root.join("scripts/check_fuzz_corpus_quality.sh"))
        .args(["--repo-root", temp.to_str().unwrap()])
        .args(["--manifest", manifest_path.to_str().unwrap()])
        .args(["--report", report_path.to_str().unwrap()])
        .args(["--log", log_path.to_str().unwrap()])
        .args([
            "--execute-seeds",
            "--target-dir",
            bin_dir.to_str().unwrap(),
            "--runs",
            "16",
            "--timeout",
            "10",
            "--sanitizer",
            "none",
        ])
        .current_dir(&root)
        .output()
        .expect("run --execute-seeds checker");
    assert!(!out.status.success(), "crash + zero-runs must fail");

    let report = load_json(&report_path);
    assert_eq!(report["summary"]["executed_passed"].as_u64(), Some(1));
    assert_eq!(report["summary"]["executed_failed"].as_u64(), Some(2));
    assert_eq!(report["summary"]["executed_blocked"].as_u64(), Some(1));

    let targets = report["target_assessments"].as_array().unwrap();
    let ok_rec = targets
        .iter()
        .find(|t| t["target"].as_str() == Some("fuzz_ok"))
        .unwrap();
    assert_eq!(ok_rec["execution_status"].as_str(), Some("pass"));
    assert_eq!(ok_rec["execution_count"].as_u64(), Some(16));

    let conf_rec = targets
        .iter()
        .find(|t| t["target"].as_str() == Some("fuzz_confined"))
        .unwrap();
    assert_eq!(conf_rec["execution_status"].as_str(), Some("blocked"));
    assert_eq!(
        conf_rec["blocked_reason"].as_str(),
        Some("unprivileged_sandbox_confined_eperm_or_enosys")
    );

    let errors = report["findings"]["errors"].as_array().unwrap();
    assert!(errors.iter().any(|e| {
        e["target"].as_str() == Some("fuzz_crash")
            && e["code"].as_str() == Some("fuzz_execution_crash_exit_77")
    }));
    assert!(errors.iter().any(|e| {
        e["target"].as_str() == Some("fuzz_zero")
            && e["code"].as_str() == Some("fuzz_execution_zero_runs")
    }));
}
