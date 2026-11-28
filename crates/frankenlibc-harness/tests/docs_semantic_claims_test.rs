//! Integration test: README/FEATURE_PARITY semantic claim gate (bd-bp8fl.1.4)
//!
//! Verifies that docs separate support taxonomy from semantic parity and fail
//! closed when prose tries to advance unsupported replacement claims.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const REQUIRED_FIELDS: &[&str] = &[
    "symbol_status",
    "semantic_parity_status",
    "oracle_kind",
    "replacement_level",
    "evidence_artifact",
    "freshness_state",
    "known_limitation",
    "user_recommendation",
];

const REQUIRED_LOG_FIELDS: &[&str] = &[
    "trace_id",
    "bead_id",
    "doc_surface",
    "symbol_or_section",
    "previous_claim",
    "generated_claim",
    "evidence_refs",
    "source_commit",
    "failure_signature",
];

fn lock_gate_mutex() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn workspace_root() -> PathBuf {
    let manifest = env!("CARGO_MANIFEST_DIR");
    Path::new(manifest)
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn unique_temp_path(name: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("frankenlibc-{name}-{stamp}-{}", std::process::id()))
}

fn load_json(path: &Path) -> serde_json::Value {
    let content = std::fs::read_to_string(path).expect("json should be readable");
    serde_json::from_str(&content).expect("json should parse")
}

fn parse_stdout_report(output: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let parsed: Result<serde_json::Value, _> = serde_json::from_str(&stdout);
    assert!(
        parsed.is_ok(),
        "failed to parse gate stdout as JSON: {}\nstdout={stdout}\nstderr={stderr}",
        parsed.err().unwrap()
    );
    serde_json::from_str(&stdout).expect("gate stdout JSON parse was checked above")
}

fn run_gate_with_env(envs: &[(&str, &Path)]) -> Output {
    let root = workspace_root();
    let script = root.join("scripts/check_docs_semantic_claims.sh");
    let mut command = Command::new(&script);
    command.current_dir(&root);
    for (key, value) in envs {
        command.env(key, value);
    }
    command
        .output()
        .expect("failed to run docs semantic claims gate")
}

#[test]
fn artifact_declares_claim_fields_inputs_replays_and_log_contract() {
    let root = workspace_root();
    let artifact = load_json(&root.join("tests/conformance/docs_semantic_claims.v1.json"));
    assert_eq!(artifact["schema_version"].as_str(), Some("v1"));
    assert_eq!(artifact["bead"].as_str(), Some("bd-bp8fl.1.4"));

    for key in [
        "readme",
        "feature_parity",
        "support_matrix",
        "support_semantic_overlay",
        "semantic_contract_inventory",
        "semantic_contract_symbol_join",
        "oracle_precedence",
        "replacement_levels",
    ] {
        let rel = artifact["inputs"][key].as_str().expect("input path");
        assert!(root.join(rel).exists(), "missing input {key}: {rel}");
    }

    let fields: HashSet<_> = artifact["required_claim_fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(fields, REQUIRED_FIELDS.iter().copied().collect());

    let log_fields: Vec<_> = artifact["required_log_fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|field| field.as_str().unwrap())
        .collect();
    assert_eq!(log_fields, REQUIRED_LOG_FIELDS);

    let replay_kinds: HashSet<_> = artifact["replay_cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| case["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        replay_kinds,
        [
            "clean",
            "forbidden_claim",
            "missing_field",
            "stale_artifact"
        ]
        .into_iter()
        .collect()
    );
}

#[test]
fn gate_passes_current_docs_and_emits_report_and_log() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let script = root.join("scripts/check_docs_semantic_claims.sh");
    assert!(script.exists(), "missing {}", script.display());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::metadata(&script).unwrap().permissions();
        assert!(
            perms.mode() & 0o111 != 0,
            "check_docs_semantic_claims.sh must be executable"
        );
    }

    let output = run_gate_with_env(&[]);
    assert!(
        output.status.success(),
        "docs semantic claims gate failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let report = parse_stdout_report(&output);
    assert_eq!(report["status"].as_str(), Some("pass"));
    assert_eq!(
        report["summary"]["required_claim_field_count"].as_u64(),
        Some(8)
    );
    assert_eq!(
        report["summary"]["semantic_parity_blocker_count"].as_u64(),
        Some(19)
    );
    assert_eq!(
        report["summary"]["taxonomy_semantic_conflict_count"].as_u64(),
        Some(19)
    );
    assert_eq!(report["summary"]["forbidden_claim_count"].as_u64(), Some(0));

    let log_path = root.join("target/conformance/docs_semantic_claims.log.jsonl");
    assert!(log_path.exists(), "missing {}", log_path.display());
    let log_line = std::fs::read_to_string(&log_path)
        .expect("log should be readable")
        .lines()
        .find(|line| !line.trim().is_empty())
        .expect("log should contain at least one row")
        .to_string();
    let event: serde_json::Value = serde_json::from_str(&log_line).expect("log row should parse");
    for key in REQUIRED_LOG_FIELDS {
        assert!(event.get(*key).is_some(), "log row missing {key}");
    }
}

#[test]
fn missing_claim_field_fails() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join("README.md")).unwrap();
    let mutated = source.replace("| `user_recommendation` |", "| `user_guidance` |");
    let readme = unique_temp_path("docs-semantic-missing-field.md");
    std::fs::write(&readme, mutated).expect("failed to write README fixture");

    let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_README", &readme)]);
    assert!(
        !output.status.success(),
        "missing claim field should fail:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_stdout_report(&output);
    assert_eq!(report["checks"]["docs_claim_fields"].as_str(), Some("fail"));
    assert!(report["errors"].as_array().unwrap().iter().any(|error| {
        error
            .as_str()
            .unwrap_or_default()
            .contains("user_recommendation")
    }));
}

#[test]
fn forbidden_full_replacement_claim_fails() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join("FEATURE_PARITY.md")).unwrap();
    let mutated = format!("{source}\n\nStub: 0 proves full standalone replacement today.\n");
    let feature = unique_temp_path("docs-semantic-forbidden-claim.md");
    std::fs::write(&feature, mutated).expect("failed to write FEATURE fixture");

    let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_FEATURE_PARITY", &feature)]);
    assert!(
        !output.status.success(),
        "forbidden replacement claim should fail:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_stdout_report(&output);
    assert_eq!(
        report["checks"]["forbidden_claim_patterns"].as_str(),
        Some("fail")
    );
    assert!(
        report["summary"]["forbidden_claim_count"].as_u64().unwrap() >= 1,
        "forbidden claim fixture should produce at least one finding"
    );
}

#[test]
fn stale_semantic_join_fails() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let canonical = root.join("tests/conformance/semantic_contract_symbol_join.v1.json");
    let mut join = load_json(&canonical);
    join["summary"]["semantic_parity_blocker_count"] = serde_json::json!(0);
    let stale = unique_temp_path("docs-semantic-stale-join.json");
    std::fs::write(&stale, serde_json::to_string_pretty(&join).unwrap() + "\n")
        .expect("failed to write stale join fixture");

    let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_JOIN", &stale)]);
    assert!(
        !output.status.success(),
        "stale semantic join should fail:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_stdout_report(&output);
    assert_eq!(
        report["checks"]["semantic_evidence_freshness"].as_str(),
        Some("fail")
    );
}

#[test]
fn stale_overlay_taxonomy_counts_fails() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let canonical = root.join("tests/conformance/support_semantic_overlay.v1.json");
    let mut overlay = load_json(&canonical);
    let current = overlay["support_matrix_snapshot"]["status_counts"]["Implemented"]
        .as_u64()
        .unwrap_or(0);
    overlay["support_matrix_snapshot"]["status_counts"]["Implemented"] =
        serde_json::json!(current + 1);
    let stale = unique_temp_path("docs-semantic-stale-overlay.json");
    std::fs::write(
        &stale,
        serde_json::to_string_pretty(&overlay).unwrap() + "\n",
    )
    .expect("failed to write stale overlay fixture");

    let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_OVERLAY", &stale)]);
    // Retain the adversarial fixture with the gate evidence.
    assert!(
        !output.status.success(),
        "stale semantic overlay status_counts should fail:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_stdout_report(&output);
    assert_eq!(
        report["checks"]["numeric_claim_freshness"].as_str(),
        Some("fail")
    );
    assert!(report["errors"].as_array().unwrap().iter().any(|error| {
        error
            .as_str()
            .unwrap_or_default()
            .contains("does not match support_matrix.json")
    }));
}

#[test]
fn declared_source_identity_survives_a_worker_without_matching_git_metadata() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let absent_git = unique_temp_path("docs-semantic-absent-git");
    let source = "6188b9db38dd0a6bf8673fc40e70b0a90a531cf5";
    for declared in [source.to_string(), format!("{source}-dirty")] {
        let output = Command::new(root.join("scripts/check_docs_semantic_claims.sh"))
            .current_dir(&root)
            .env("GIT_DIR", &absent_git)
            .env("RCH_BUILD_SOURCE", &declared)
            .output()
            .expect("docs gate should execute");
        let report = parse_stdout_report(&output);
        assert!(output.status.success(), "{declared}: {report}");
        assert_eq!(report["checks"]["source_identity"], "pass");
        assert_eq!(report["source_commit"], source);
        let events =
            std::fs::read_to_string(root.join("target/conformance/docs_semantic_claims.log.jsonl"))
                .unwrap();
        for event in events.lines() {
            let event: serde_json::Value = serde_json::from_str(event).unwrap();
            assert_eq!(event["source_commit"], source);
        }
    }
}

#[test]
fn malformed_declared_source_fails_instead_of_using_worker_head() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    for declared in [
        "",
        "6188b9db",
        "g188b9db38dd0a6bf8673fc40e70b0a90a531cf5",
        "6188b9db38dd0a6bf8673fc40e70b0a90a531cf5-dirty-dirty",
    ] {
        let output = Command::new(root.join("scripts/check_docs_semantic_claims.sh"))
            .current_dir(&root)
            .env("RCH_BUILD_SOURCE", declared)
            .output()
            .expect("docs gate should execute");
        let report = parse_stdout_report(&output);
        assert_eq!(output.status.code(), Some(1), "{declared}: {report}");
        assert_eq!(report["checks"]["source_identity"], "fail");
        assert_eq!(report["source_commit"], "unknown");
    }
}

#[test]
fn undeclared_source_requires_an_observed_git_head() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let head = Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&root)
        .output()
        .expect("git should execute");
    let (expected_head, fallback_git_dir) = if head.status.success() {
        (
            String::from_utf8_lossy(&head.stdout).trim().to_string(),
            None,
        )
    } else {
        let git_dir = unique_temp_path("docs-semantic-temp-git");
        let status = Command::new("git")
            .args(["init", "--bare"])
            .arg(&git_dir)
            .status()
            .expect("git init should execute");
        assert!(status.success());
        let tree = Command::new("git")
            .arg("--git-dir")
            .arg(&git_dir)
            .args(["write-tree"])
            .output()
            .expect("git write-tree should execute");
        assert!(tree.status.success());
        let tree_sha = String::from_utf8_lossy(&tree.stdout).trim().to_string();
        let commit = Command::new("git")
            .arg("--git-dir")
            .arg(&git_dir)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .args(["commit-tree", &tree_sha, "-m", "init"])
            .output()
            .expect("git commit-tree should execute");
        assert!(commit.status.success());
        let commit_sha = String::from_utf8_lossy(&commit.stdout).trim().to_string();
        let update = Command::new("git")
            .arg("--git-dir")
            .arg(&git_dir)
            .args(["update-ref", "HEAD", &commit_sha])
            .status()
            .expect("git update-ref should execute");
        assert!(update.success());
        (commit_sha, Some(git_dir))
    };
    let mut cmd = Command::new(root.join("scripts/check_docs_semantic_claims.sh"));
    cmd.current_dir(&root).env_remove("RCH_BUILD_SOURCE");
    if let Some(git_dir) = &fallback_git_dir {
        cmd.env("GIT_DIR", git_dir);
    }
    let output = cmd.output().expect("docs gate should execute");
    let report = parse_stdout_report(&output);
    assert!(output.status.success(), "{report}");
    assert_eq!(report["checks"]["source_identity"], "pass");
    assert_eq!(
        report["source_commit"].as_str(),
        Some(expected_head.as_str())
    );

    let output = Command::new(root.join("scripts/check_docs_semantic_claims.sh"))
        .current_dir(&root)
        .env_remove("RCH_BUILD_SOURCE")
        .env("GIT_DIR", unique_temp_path("docs-semantic-absent-git"))
        .output()
        .expect("docs gate should execute");
    let report = parse_stdout_report(&output);
    assert_eq!(output.status.code(), Some(1), "{report}");
    assert_eq!(report["checks"]["source_identity"], "fail");
    assert_eq!(report["source_commit"], "unknown");
}

#[test]
fn operator_guides_reject_planted_l1_and_stale_claims() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let cases = [
        (
            "FLC_DOCS_SEMANTIC_DEPLOYMENT",
            "DEPLOYMENT.md",
            "Current Level: L2 standalone replacement ready for production.",
        ),
        (
            "FLC_DOCS_SEMANTIC_COMPATIBILITY",
            "docs/planning/COMPATIBILITY.md",
            "Canonical Declared Level: L2 standalone replacement.",
        ),
        (
            "FLC_DOCS_SEMANTIC_PARITY_COVERAGE",
            "docs/planning/PARITY-COVERAGE.md",
            "100% of targeted user-space APIs are implemented and scripts/run_aarch64_smoke.sh Currently runs a static system-libc program.",
        ),
        (
            "FLC_DOCS_SEMANTIC_SECURITY",
            "SECURITY.md",
            "Every exported ABI entrypoint runs the full TSM validation pipeline unconditionally.",
        ),
    ];

    for (env_key, rel_path, planted_claim) in cases {
        let source = std::fs::read_to_string(root.join(rel_path)).unwrap();
        let mutated = format!("{source}\n\n{planted_claim}\n");
        let temp = unique_temp_path("docs-semantic-operator-planted.md");
        std::fs::write(&temp, mutated).expect("failed to write operator guide fixture");

        let output = run_gate_with_env(&[(env_key, &temp)]);
        assert!(
            !output.status.success(),
            "planted claim in {rel_path} should fail:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report = parse_stdout_report(&output);
        assert_eq!(
            report["checks"]["forbidden_claim_patterns"].as_str(),
            Some("fail"),
            "{rel_path}: {report}"
        );
    }
}

#[test]
fn operator_guides_reject_missing_l0_scope_phrase() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join("DEPLOYMENT.md")).unwrap();
    let mutated = source.replace(
        "Current declared level: `L1`",
        "Current declared scope: interpose",
    );
    let temp = unique_temp_path("docs-semantic-deployment-missing-l1.md");
    std::fs::write(&temp, mutated).expect("failed to write DEPLOYMENT fixture");

    let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_DEPLOYMENT", &temp)]);
    assert!(
        !output.status.success(),
        "missing L1 phrase in DEPLOYMENT.md should fail:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report = parse_stdout_report(&output);
    assert_eq!(
        report["checks"]["operator_guides_surface"].as_str(),
        Some("fail")
    );
}

#[test]
fn readme_rejects_planted_stale_dns_nss_build_allocator_and_fingerprint_claims() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join("README.md")).unwrap();
    let planted_lines = [
        "The resolver only talks to local files. A full NSS / DNS backend is a future milestone.",
        "Modules that export only tuple-based `gethostbyname4_r` are not supported.",
        "Native-thread cleanup/unwind and stdio/poll cancellation are not implemented.",
        "LTO, codegen-units=1 and strip are untried tuning.",
        "The header layout is [hash:8][generation:4] at p - 12.",
        "The deployed malloc calls the core slab allocator directly.",
        "The checked baseline meets the < 20 ns strict and < 200 ns hardened budget.",
    ];

    for planted in planted_lines {
        let mutated = format!("{source}\n\n{planted}\n");
        let temp = unique_temp_path("docs-semantic-readme-planted.md");
        std::fs::write(&temp, mutated).expect("failed to write README fixture");

        let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_README", &temp)]);
        assert!(
            !output.status.success(),
            "planted README contradiction `{planted}` should fail:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report = parse_stdout_report(&output);
        assert_eq!(
            report["checks"]["forbidden_claim_patterns"].as_str(),
            Some("fail"),
            "planted `{planted}`: {report}"
        );
    }
}

#[test]
fn readme_rejects_removal_of_required_semantic_architecture_facts() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join("README.md")).unwrap();
    for needle in [
        "build_elf.rs",
        "version_scripts/fromfp.map",
        "[hash:8][generation:8][size:8]",
        "tries `gethostbyname4_r` first (`nss_module.rs`)",
    ] {
        let mutated = source.replace(needle, "removed_architecture_fact_placeholder");
        let temp = unique_temp_path("docs-semantic-readme-missing-fact.md");
        std::fs::write(&temp, mutated).expect("failed to write README fixture");

        let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_README", &temp)]);
        assert!(
            !output.status.success(),
            "removing `{needle}` from README should fail:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let report = parse_stdout_report(&output);
        assert_eq!(
            report["checks"]["semantic_architecture_facts"].as_str(),
            Some("fail"),
            "missing `{needle}`: {report}"
        );
    }
}

#[test]
fn dated_historical_snapshots_remain_permitted() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join("README.md")).unwrap();
    let mutated = format!(
        "{source}\n\nHistorical snapshot note (2026-05-04): former [hash:8][generation:4] header at p - 12 and old 2,829 native count are historical and not current.\n"
    );
    let temp = unique_temp_path("docs-semantic-readme-dated-history.md");
    std::fs::write(&temp, mutated).expect("failed to write README fixture");

    let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_README", &temp)]);
    let report = parse_stdout_report(&output);
    assert!(
        output.status.success(),
        "dated historical reference should remain permitted:\n{report}"
    );
    assert_eq!(report["status"].as_str(), Some("pass"));
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).expect("create_dir_all should succeed");
    for entry in std::fs::read_dir(src).expect("read_dir should succeed") {
        let entry = entry.expect("dir entry");
        let ty = entry.file_type().expect("file_type");
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else if ty.is_file() {
            std::fs::copy(entry.path(), &dst_path).expect("copy file");
        }
    }
}

fn assert_log_contains_failure_signature(root: &Path, expected_sig: &str) {
    let log_content =
        std::fs::read_to_string(root.join("target/conformance/docs_semantic_claims.log.jsonl"))
            .expect("docs semantic claims log should exist");
    let found = log_content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .any(|line| {
            let row: serde_json::Value = serde_json::from_str(line).expect("valid jsonl row");
            row["status"].as_str() == Some("fail")
                && row["failure_signature"].as_str() == Some(expected_sig)
        });
    assert!(
        found,
        "expected failure_signature={expected_sig} in docs_semantic_claims.log.jsonl, got:\n{log_content}"
    );
}

#[test]
fn deployment_and_plan_reject_stale_smoke_and_stub_claims() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();

    // (a.1) Inject stale Sept `189 pass / 1 xfail` (`a8a4110b`) line into DEPLOYMENT.md
    let dep_src = std::fs::read_to_string(root.join("DEPLOYMENT.md")).unwrap();
    let dep_mutated = format!(
        "{dep_src}\n\nSecondary summary: Sept 24 snapshot at `a8a4110b` recorded 189 pass / 0 fail / 4 optional skips and 1 xfail.\n"
    );
    let dep_temp = unique_temp_path("docs-semantic-deployment-stale-sept.md");
    std::fs::write(&dep_temp, dep_mutated).expect("write DEPLOYMENT fixture");

    let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_DEPLOYMENT", &dep_temp)]);
    let report = parse_stdout_report(&output);
    assert!(!output.status.success(), "{report}");
    assert_eq!(
        report["checks"]["multi_guide_consistency"].as_str(),
        Some("fail"),
        "{report}"
    );
    assert_log_contains_failure_signature(&root, "cross_guide_smoke_drift");

    // (a.2) Inject stale `44 Stub` rollup into PLAN_TO_PORT_GLIBC_TO_RUST.md
    let support = load_json(&root.join("support_matrix.json"));
    let stub_count = support["summary"]["stub"].as_u64().expect("stub count");
    let expected_stub_phrase = format!("{stub_count} Stub");
    let plan_src = std::fs::read_to_string(root.join("PLAN_TO_PORT_GLIBC_TO_RUST.md")).unwrap();
    assert!(
        plan_src.contains(&expected_stub_phrase),
        "PLAN_TO_PORT_GLIBC_TO_RUST.md must contain `{expected_stub_phrase}`"
    );
    let plan_mutated = plan_src.replace(&expected_stub_phrase, "44 Stub");
    let plan_temp = unique_temp_path("docs-semantic-plan-stale-stub.md");
    std::fs::write(&plan_temp, plan_mutated).expect("write PLAN fixture");

    let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_PLAN", &plan_temp)]);
    let report = parse_stdout_report(&output);
    assert!(!output.status.success(), "{report}");
    assert_eq!(
        report["checks"]["multi_guide_consistency"].as_str(),
        Some("fail"),
        "{report}"
    );
    assert_log_contains_failure_signature(&root, "cross_guide_taxonomy_drift");
}

#[test]
fn readme_rejects_duplicate_contradictory_loc_table() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join("README.md")).unwrap();
    let mutated = format!(
        "{source}\n\n| Dimension | Status |\n|---|---|\n| `crates/frankenlibc-abi/src/` | 99 Rust files, 123,456 lines |\n"
    );
    let temp = unique_temp_path("docs-semantic-readme-dup-loc.md");
    std::fs::write(&temp, mutated).expect("write README dup LOC fixture");

    let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_README", &temp)]);
    let report = parse_stdout_report(&output);
    assert!(!output.status.success(), "{report}");
    assert_eq!(
        report["checks"]["multi_occurrence_loc_consistency"].as_str(),
        Some("fail"),
        "{report}"
    );
    assert_log_contains_failure_signature(&root, "duplicate_contradictory_loc_claim");
}

#[test]
fn readme_rejects_closed_bead_cited_as_open() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let source = std::fs::read_to_string(root.join("README.md")).unwrap();
    let mutated = source.replace(
        "### Known broken or not yet freshly evidenced under preload\n\n",
        "### Known broken or not yet freshly evidenced under preload\n\n- Legacy regression still open (`bd-rc0923-epic-eeuy4f.4`).\n",
    );
    let readme_temp = unique_temp_path("docs-semantic-readme-closed-bead.md");
    std::fs::write(&readme_temp, mutated).expect("write README closed-bead fixture");

    let beads_temp = unique_temp_path("docs-semantic-beads.jsonl");
    let synthetic_beads = concat!(
        "{\"id\":\"bd-rc0923-epic-eeuy4f.4\",\"status\":\"closed\"}\n",
        "{\"id\":\"bd-rc0923-epic-eeuy4f.26\",\"status\":\"blocked\"}\n",
        "{\"id\":\"bd-rc0923-epic-eeuy4f.25\",\"status\":\"closed\"}\n",
        "{\"id\":\"bd-rc0923-epic-eeuy4f.3\",\"status\":\"closed\"}\n",
        "{\"id\":\"bd-reality-202609-lx578q.6.1\",\"status\":\"in_progress\"}\n",
        "{\"id\":\"bd-rc0923-epic-eeuy4f.24\",\"status\":\"in_progress\"}\n",
        "{\"id\":\"bd-rc0923-epic-eeuy4f.37\",\"status\":\"in_progress\"}\n"
    );
    std::fs::write(&beads_temp, synthetic_beads).expect("write synthetic beads jsonl");

    let output = run_gate_with_env(&[
        ("FLC_DOCS_SEMANTIC_README", &readme_temp),
        ("FLC_DOCS_SEMANTIC_BEADS_JSONL", &beads_temp),
    ]);
    let report = parse_stdout_report(&output);
    assert!(!output.status.success(), "{report}");
    assert_eq!(
        report["checks"]["bead_status_consistency"].as_str(),
        Some("fail"),
        "{report}"
    );
    assert_log_contains_failure_signature(&root, "closed_bead_cited_as_open");
}

#[test]
fn core_rejects_unapproved_unsafe_code_allow_module() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let temp_core_src = unique_temp_path("docs-semantic-core-src");
    copy_dir_recursive(&root.join("crates/frankenlibc-core/src"), &temp_core_src);
    std::fs::write(
        temp_core_src.join("unapproved_unsafe_probe.rs"),
        "#[allow(unsafe_code)]\npub unsafe fn forbidden_probe() {}\n",
    )
    .expect("write unapproved unsafe module");

    let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_CORE_SRC_DIR", &temp_core_src)]);
    let report = parse_stdout_report(&output);
    assert!(!output.status.success(), "{report}");
    assert_eq!(
        report["checks"]["core_unsafe_allow_budget"].as_str(),
        Some("fail"),
        "{report}"
    );
    assert_log_contains_failure_signature(&root, "unapproved_core_unsafe_allow");
}

#[test]
fn feature_parity_rejects_orphaned_source_commit_sha() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();

    // (e.1) Mutate FEATURE_PARITY.md to cite orphaned SHA `b70205895`
    let support = load_json(&root.join("support_matrix.json"));
    let source_commit = support["source_commit"]
        .as_str()
        .expect("support_matrix source_commit");
    let current_sha_needle = format!("(`{}`)", &source_commit[..9]);
    let fp_src = std::fs::read_to_string(root.join("FEATURE_PARITY.md")).unwrap();
    assert!(
        fp_src.contains(&current_sha_needle),
        "FEATURE_PARITY.md must cite current short SHA `{current_sha_needle}`"
    );
    let fp_mutated = fp_src.replace(&current_sha_needle, "(`b70205895`)");
    let fp_temp = unique_temp_path("docs-semantic-feature-orphaned-sha.md");
    std::fs::write(&fp_temp, fp_mutated).expect("write FEATURE_PARITY fixture");

    let output = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_FEATURE_PARITY", &fp_temp)]);
    let report = parse_stdout_report(&output);
    assert!(!output.status.success(), "{report}");
    assert_eq!(
        report["checks"]["source_commit_provenance"].as_str(),
        Some("fail"),
        "{report}"
    );
    assert_log_contains_failure_signature(&root, "orphaned_source_commit_sha");

    // (e.2) Verify git-object existence check rejects an orphaned 40-hex commit in git
    let bare_repo = unique_temp_path("docs-semantic-orphaned-git");
    let init_status = Command::new("git")
        .args(["init", "--bare"])
        .arg(&bare_repo)
        .status()
        .expect("git init --bare");
    assert!(init_status.success());

    let output = Command::new(root.join("scripts/check_docs_semantic_claims.sh"))
        .current_dir(&root)
        .env("FLC_DOCS_SEMANTIC_VERIFY_GIT_OBJECTS", "1")
        .env("FLC_DOCS_SEMANTIC_GIT_REPO", &bare_repo)
        .output()
        .expect("run gate with bare repo");
    let report = parse_stdout_report(&output);
    assert!(!output.status.success(), "{report}");
    assert_eq!(
        report["checks"]["source_commit_provenance"].as_str(),
        Some("fail"),
        "{report}"
    );
    assert_log_contains_failure_signature(&root, "orphaned_source_commit_sha");
}

#[test]
fn closure_gate_rejects_ephemeral_data_tmp_receipt_and_companion_gates_pass() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();

    // Verify semantic drift and claim reconciliation gates pass cleanly
    for gate_rel in [
        "scripts/check_semantic_contract_drift.sh",
        "scripts/check_claim_reconciliation.sh",
    ] {
        let out = Command::new("bash")
            .arg(root.join(gate_rel))
            .current_dir(&root)
            .output()
            .expect("companion gate should execute");
        assert!(
            out.status.success(),
            "{gate_rel} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Verify check_closure_gate.sh rejects an unmounted/ephemeral `/data/tmp/...` receipt path
    let bad_bead_id = "bd-ephemeral-tmp-receipt-probe";
    let beads_temp = unique_temp_path("closure-ephemeral-beads.jsonl");
    std::fs::write(
        &beads_temp,
        format!(
            "{{\"id\":\"{bad_bead_id}\",\"status\":\"closed\",\"issue_type\":\"task\",\"labels\":[\"verification\"],\"created_at\":\"2026-11-11T00:00:00Z\",\"updated_at\":\"2026-11-12T00:00:00Z\",\"closed_at\":\"2026-11-12T00:00:00Z\",\"acceptance_criteria\":\"must fail on /data/tmp\"}}\n"
        ),
    )
    .expect("write synthetic beads jsonl");

    let matrix_temp = unique_temp_path("closure-ephemeral-matrix.json");
    let synthetic_matrix = serde_json::json!({
        "entries": [{
            "bead_id": bad_bead_id,
            "status": "closed",
            "labels": ["verification"],
            "coverage_summary": { "overall": "complete" },
            "row": {
                "unit_cmds": ["cargo test"],
                "e2e_cmds": [],
                "artifact_paths": ["README.md"],
                "close_blockers": [],
                "result_receipts": ["/data/tmp/unmounted-ephemeral-worker-dir/receipt.json"],
                "closure_evidence": {
                    "behavior": "probe",
                    "acceptance_sha256": "e4847a3ca8ac1965571211fb1e2a0a672ba3fb473026249a385f99df5f00cb6b",
                    "claim_class": "executed_unit",
                    "evidence_class": "executed_unit",
                    "behavior_paths": ["README.md"],
                    "test_paths": ["crates/frankenlibc-harness/tests/docs_semantic_claims_test.rs"],
                    "source": { "commit": "0000000000000000000000000000000000000000", "files": {} },
                    "configuration": { "architecture": "x86_64", "mode": "strict", "profile": "test", "features": ["default"] },
                    "not_before": "2026-11-11T00:00:00Z",
                    "gate": { "command": ["/bin/true"], "environment": {}, "artifacts": [], "result_format": "libtest", "required_tests": ["t"] }
                }
            }
        }]
    });
    std::fs::write(
        &matrix_temp,
        serde_json::to_string_pretty(&synthetic_matrix).unwrap() + "\n",
    )
    .expect("write synthetic matrix");

    let out = Command::new("bash")
        .arg(root.join("scripts/check_closure_gate.sh"))
        .current_dir(&root)
        .env("FRANKENLIBC_BEADS_JSONL", &beads_temp)
        .env("FRANKENLIBC_CLOSURE_MATRIX", &matrix_temp)
        .output()
        .expect("check_closure_gate.sh should execute");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !out.status.success() && stdout.contains("POST_FAIL=1"),
        "expected ephemeral /data/tmp receipt to fail closed, got:\nstdout={stdout}\nstderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Verify undated "earlier " prose cannot smuggle stale smoke counts past multi_guide_consistency.
    let deploy_src = std::fs::read_to_string(root.join("DEPLOYMENT.md")).unwrap();
    let mutated_deploy =
        format!("{deploy_src}\n\nNote: earlier smoke run observed 189 pass and 1 xfail.\n");
    let temp_deploy = unique_temp_path("docs-semantic-undated-earlier.md");
    std::fs::write(&temp_deploy, mutated_deploy).expect("write undated earlier deployment fixture");
    let undated_out = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_DEPLOYMENT", &temp_deploy)]);
    assert!(
        !undated_out.status.success(),
        "undated 'earlier ' line with stale smoke counts must fail multi_guide_consistency"
    );
    let undated_report = parse_stdout_report(&undated_out);
    assert_eq!(
        undated_report["checks"]["multi_guide_consistency"].as_str(),
        Some("fail"),
        "{undated_report}"
    );
}

#[test]
fn cross_section_anti_drift_rejects_all_five_contradiction_classes() {
    let _guard = lock_gate_mutex();
    let root = workspace_root();
    let readme_src = std::fs::read_to_string(root.join("README.md")).unwrap();
    let agents_src = std::fs::read_to_string(root.join("AGENTS.md")).unwrap();

    // 1. Stale C integration fixture count in README prose
    let bad_fixture = readme_src.replace(
        "138 source fixtures at this snapshot",
        "107 source fixtures at this snapshot",
    );
    assert_ne!(bad_fixture, readme_src);
    let f_fixture = unique_temp_path("docs-drift-fixture-count.md");
    std::fs::write(&f_fixture, bad_fixture).unwrap();
    let out = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_README", &f_fixture)]);
    let rep = parse_stdout_report(&out);
    assert!(!out.status.success(), "{rep}");
    assert_eq!(
        rep["checks"]["cross_section_doc_consistency"].as_str(),
        Some("fail")
    );
    assert_log_contains_failure_signature(&root, "stale_integration_fixture_count");

    // 2. Stale owned_unwind_abi.rs size (~3 KB vs ~164 KB)
    let bad_unwind = readme_src.replace(
        "| `owned_unwind_abi.rs` | ~164 KB |",
        "| `owned_unwind_abi.rs` | ~3 KB |",
    );
    assert_ne!(bad_unwind, readme_src);
    let f_unwind = unique_temp_path("docs-drift-unwind-size.md");
    std::fs::write(&f_unwind, bad_unwind).unwrap();
    let out = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_README", &f_unwind)]);
    let rep = parse_stdout_report(&out);
    assert!(!out.status.success(), "{rep}");
    assert_eq!(
        rep["checks"]["cross_section_doc_consistency"].as_str(),
        Some("fail")
    );
    assert_log_contains_failure_signature(&root, "stale_module_size_claim");

    // 3. Stale AGENTS.md core unsafe allow attribute count
    let bad_agents = agents_src.replace(
        "`417` `#[allow(unsafe_code)]`",
        "`406` `#[allow(unsafe_code)]`",
    );
    assert_ne!(bad_agents, agents_src);
    let f_agents = unique_temp_path("docs-drift-agents-unsafe.md");
    std::fs::write(&f_agents, bad_agents).unwrap();
    let out = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_AGENTS", &f_agents)]);
    let rep = parse_stdout_report(&out);
    assert!(!out.status.success(), "{rep}");
    assert_eq!(
        rep["checks"]["core_unsafe_allow_budget"].as_str(),
        Some("fail")
    );
    assert_log_contains_failure_signature(&root, "agents_core_unsafe_drift");

    // 4. False "**Never** for function calls" claim on `libc` crate row
    let bad_libc = readme_src.replace(
        "| `libc` | C ABI type definitions",
        "| `libc` | **Never** for function calls; C ABI type definitions",
    );
    assert_ne!(bad_libc, readme_src);
    let f_libc = unique_temp_path("docs-drift-libc-never.md");
    std::fs::write(&f_libc, bad_libc).unwrap();
    let out = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_README", &f_libc)]);
    let rep = parse_stdout_report(&out);
    assert!(!out.status.success(), "{rep}");
    assert_eq!(
        rep["checks"]["cross_section_doc_consistency"].as_str(),
        Some("fail")
    );
    assert_log_contains_failure_signature(&root, "false_never_libc_call_claim");

    // 5. Stale "small static bump arena" bootstrap prose
    let bad_bump = readme_src.replace(
        "lazy `PROT_NONE` + `MAP_NORESERVE` bump arena",
        "small static bump arena",
    );
    assert_ne!(bad_bump, readme_src);
    let f_bump = unique_temp_path("docs-drift-bump-arena.md");
    std::fs::write(&f_bump, bad_bump).unwrap();
    let out = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_README", &f_bump)]);
    let rep = parse_stdout_report(&out);
    assert!(!out.status.success(), "{rep}");
    assert_eq!(
        rep["checks"]["cross_section_doc_consistency"].as_str(),
        Some("fail")
    );
    assert_log_contains_failure_signature(&root, "stale_bump_arena_prose");

    // 6. Deleted claim anchors and unbolded wording must still fail closed (no silent bypass)
    let missing_agents = agents_src.replace(
        "`417` `#[allow(unsafe_code)]` / `#![allow(unsafe_code)]` attributes across `11`",
        "unsafe attributes removed",
    );
    assert_ne!(missing_agents, agents_src);
    let f_missing_agents = unique_temp_path("docs-drift-missing-agents.md");
    std::fs::write(&f_missing_agents, missing_agents).unwrap();
    let out = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_AGENTS", &f_missing_agents)]);
    let rep = parse_stdout_report(&out);
    assert!(!out.status.success(), "{rep}");
    assert_eq!(
        rep["checks"]["core_unsafe_allow_budget"].as_str(),
        Some("fail")
    );
    assert_log_contains_failure_signature(&root, "agents_core_unsafe_drift");

    let unbolded_libc = readme_src.replace(
        "| `libc` | C ABI type definitions",
        "| `libc` | Never for function calls; C ABI type definitions",
    );
    assert_ne!(unbolded_libc, readme_src);
    let f_unbolded_libc = unique_temp_path("docs-drift-unbolded-libc.md");
    std::fs::write(&f_unbolded_libc, unbolded_libc).unwrap();
    let out = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_README", &f_unbolded_libc)]);
    let rep = parse_stdout_report(&out);
    assert!(!out.status.success(), "{rep}");
    assert_eq!(
        rep["checks"]["cross_section_doc_consistency"].as_str(),
        Some("fail")
    );
    assert_log_contains_failure_signature(&root, "false_never_libc_call_claim");

    let missing_unwind = readme_src.replace(
        "| `owned_unwind_abi.rs` | ~164 KB |",
        "| `owned_unwind_abi.rs` | size omitted |",
    );
    assert_ne!(missing_unwind, readme_src);
    let f_missing_unwind = unique_temp_path("docs-drift-missing-unwind.md");
    std::fs::write(&f_missing_unwind, missing_unwind).unwrap();
    let out = run_gate_with_env(&[("FLC_DOCS_SEMANTIC_README", &f_missing_unwind)]);
    let rep = parse_stdout_report(&out);
    assert!(!out.status.success(), "{rep}");
    assert_eq!(
        rep["checks"]["cross_section_doc_consistency"].as_str(),
        Some("fail")
    );
    assert_log_contains_failure_signature(&root, "stale_module_size_claim");
}

#[test]
fn release_gate_rejects_unexecuted_feature_parity_claims() {
    let root = workspace_root();
    let script = root.join("scripts/check_release_gate.sh");
    let fp_src = std::fs::read_to_string(root.join("FEATURE_PARITY.md")).unwrap();

    // Positive control: current FEATURE_PARITY.md must pass the release gate cleanly.
    let ok_out = Command::new("bash")
        .arg(&script)
        .current_dir(&root)
        .output()
        .expect("run scripts/check_release_gate.sh");
    assert!(
        ok_out.status.success(),
        "check_release_gate.sh failed on live FEATURE_PARITY.md:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&ok_out.stdout),
        String::from_utf8_lossy(&ok_out.stderr)
    );

    // Negative controls: unexecuted disclaimers without an open BLOCKED(bug-id)
    // must fail closed.
    for (tag, line) in [
        (
            "pending",
            "- Synthetic feature: candidate execution remains pending after executor loss.\n",
        ),
        (
            "uncompiled",
            "- Synthetic feature: candidate regressions remain uncompiled.\n",
        ),
        (
            "unresolved",
            "- Synthetic feature: crash attribution remains unresolved.\n",
        ),
    ] {
        let mutated = format!("{fp_src}\n{line}");
        let tmp = unique_temp_path(&format!("release-gate-fp-{tag}.md"));
        std::fs::write(&tmp, mutated).unwrap();
        let neg_out = Command::new("bash")
            .arg(&script)
            .env("FLC_RELEASE_GATE_FEATURE_PARITY", &tmp)
            .current_dir(&root)
            .output()
            .expect("run scripts/check_release_gate.sh negative control");
        assert!(
            !neg_out.status.success(),
            "check_release_gate.sh unexpectedly accepted {tag} unexecuted claim"
        );
        let stderr = String::from_utf8_lossy(&neg_out.stderr);
        assert!(
            stderr.contains("lacks open BLOCKED(bug-id)"),
            "missing failure diagnostic for {tag}: {stderr}"
        );
    }
}
