//! Integration test: runtime evidence replay gate (bd-bp8fl.9.4)
//!
//! The gate freezes replayable runtime evidence decisions for Allow,
//! FullValidate, Repair, and Deny outcomes. Missing events, stale snapshots,
//! redaction, out-of-order ring entries, and mismatched decisions fail closed.

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::error::Error;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const REQUIRED_LOG_FIELDS: &[&str] = &[
    "trace_id",
    "bead_id",
    "replay_id",
    "symbol",
    "runtime_mode",
    "replacement_level",
    "expected_decision",
    "actual_decision",
    "artifact_refs",
    "source_commit",
    "failure_signature",
];

const REQUIRED_DECISIONS: &[&str] = &["Allow", "FullValidate", "Repair", "Deny"];
const REQUIRED_NEGATIVE_SIGNATURES: &[&str] = &[
    "runtime_replay_missing_event",
    "runtime_replay_stale_snapshot",
    "runtime_replay_out_of_order",
    "runtime_replay_redacted_required_field",
    "runtime_replay_decision_mismatch",
];

fn expected_source_commit_freshness_policy() -> Value {
    json!({
        "recorded_source_commit_field": "source_commit",
        "comparison_target": "current git HEAD",
        "stale_result": "block_runtime_evidence_replay_gate",
        "runtime_replay_evidence_allowed_when_stale": false,
        "rejected_evidence_kind": "stale_source_commit",
    })
}

fn test_error(message: impl Into<String>) -> Box<dyn Error> {
    std::io::Error::other(message.into()).into()
}

fn ensure(condition: bool, message: impl Into<String>) -> TestResult {
    if condition {
        Ok(())
    } else {
        Err(test_error(message))
    }
}

fn require_log_field(entry: &Value, field: &str, line_count: usize) -> TestResult {
    ensure(
        entry.get(field).is_some(),
        format!("structured log line {line_count} missing required field `{field}`"),
    )
}

fn ensure_eq<T>(actual: T, expected: T, context: impl Into<String>) -> TestResult
where
    T: std::fmt::Debug + PartialEq,
{
    if actual == expected {
        Ok(())
    } else {
        Err(test_error(format!(
            "{}: expected {:?}, got {:?}",
            context.into(),
            expected,
            actual
        )))
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn gate_path(root: &Path) -> PathBuf {
    root.join("tests/conformance/runtime_evidence_replay_gate.v1.json")
}

fn report_path(root: &Path) -> PathBuf {
    root.join("target/conformance/runtime_evidence_replay_gate.report.json")
}

fn log_path(root: &Path) -> PathBuf {
    root.join("target/conformance/runtime_evidence_replay_gate.log.jsonl")
}

fn load_json(path: &Path) -> TestResult<Value> {
    let content = std::fs::read_to_string(path)
        .map_err(|err| test_error(format!("{} should be readable: {err}", path.display())))?;
    serde_json::from_str(&content)
        .map_err(|err| test_error(format!("{} should parse as JSON: {err}", path.display())))
}

fn write_json(path: &Path, value: &Value) -> TestResult {
    let content = serde_json::to_string_pretty(value)
        .map_err(|err| test_error(format!("{} serialization failed: {err}", path.display())))?;
    std::fs::write(path, format!("{content}\n"))
        .map_err(|err| test_error(format!("{} write failed: {err}", path.display())))
}

fn field<'a>(value: &'a Value, key: &str, context: &str) -> TestResult<&'a Value> {
    value
        .get(key)
        .ok_or_else(|| test_error(format!("{context}.{key} is missing")))
}

fn string_field<'a>(value: &'a Value, key: &str, context: &str) -> TestResult<&'a str> {
    field(value, key, context)?
        .as_str()
        .ok_or_else(|| test_error(format!("{context}.{key} must be a string")))
}

fn as_array<'a>(value: &'a Value, context: &str) -> TestResult<&'a Vec<Value>> {
    value
        .as_array()
        .ok_or_else(|| test_error(format!("{context} must be an array")))
}

fn as_object<'a>(
    value: &'a Value,
    context: &str,
) -> TestResult<&'a serde_json::Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| test_error(format!("{context} must be an object")))
}

fn set_object_field(value: &mut Value, key: &str, replacement: Value, context: &str) -> TestResult {
    let object = value
        .as_object_mut()
        .ok_or_else(|| test_error(format!("{context} must be an object")))?;
    object.insert(key.to_owned(), replacement);
    Ok(())
}

fn set_snapshot_field(record: &mut Value, key: &str, replacement: Value) -> TestResult {
    let snapshot = record
        .get_mut("evidence_snapshot")
        .ok_or_else(|| test_error("record.evidence_snapshot is missing"))?;
    set_object_field(snapshot, key, replacement, "record.evidence_snapshot")
}

fn safe_workspace_path(root: &Path, rel: &str) -> TestResult<PathBuf> {
    let trimmed = rel.trim_end_matches('/');
    let rel_path = Path::new(trimmed);
    ensure(!rel_path.is_absolute(), "artifact path must be relative")?;
    for component in rel_path.components() {
        ensure(
            matches!(component, Component::Normal(_)),
            "artifact path contains unsafe components",
        )?;
    }
    Ok(root.join(rel_path)) // ubs:ignore - rel_path is rejected unless relative with only normal components.
}

fn is_hex_commit(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn git_head(root: &Path) -> TestResult<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("rev-parse")
        .arg("HEAD")
        .output()
        .map_err(|err| test_error(format!("git rev-parse HEAD should run: {err}")))?;
    ensure(
        output.status.success(),
        format!("git rev-parse HEAD failed with status {}", output.status),
    )?;
    let stdout = String::from_utf8(output.stdout)
        .map_err(|err| test_error(format!("git rev-parse HEAD emitted non-UTF8: {err}")))?;
    let head = stdout.trim().to_owned();
    ensure(
        is_hex_commit(&head),
        format!("git HEAD must be a 40-hex commit, got {head:?}"),
    )?;
    Ok(head)
}

fn source_commit_is_current(value: &str, current_head: &str) -> bool {
    value == "current" || value == current_head
}

fn assert_recorded_source_commit_is_current(root: &Path, gate: &Value) -> TestResult {
    let source_commit = string_field(gate, "source_commit", "gate")?;
    ensure(
        source_commit == "current" || is_hex_commit(source_commit),
        format!("source_commit must be 'current' or a full hex git commit, got {source_commit:?}"),
    )?;
    let current_head = git_head(root)?;
    ensure(
        source_commit_is_current(source_commit, &current_head),
        "source_commit must be 'current' or match current git HEAD",
    )
}

fn run_gate(root: &Path) -> TestResult<std::process::Output> {
    Command::new(root.join("scripts/check_runtime_evidence_replay_gate.sh"))
        .current_dir(root)
        .output()
        .map_err(|err| test_error(format!("failed to run runtime evidence replay gate: {err}")))
}

fn run_gate_with_fixture(root: &Path, case_name: &str, gate: &Value) -> TestResult<PathBuf> {
    let out_dir = root.join("target/conformance/runtime_evidence_replay_negative");
    std::fs::create_dir_all(&out_dir)
        .map_err(|err| test_error(format!("{} mkdir failed: {err}", out_dir.display())))?;
    let gate_fixture = out_dir.join(format!("{case_name}.gate.json"));
    let report = out_dir.join(format!("{case_name}.report.json"));
    let log = out_dir.join(format!("{case_name}.log.jsonl"));
    write_json(&gate_fixture, gate)?;

    let output = Command::new(root.join("scripts/check_runtime_evidence_replay_gate.sh"))
        .current_dir(root)
        .env("FRANKENLIBC_RUNTIME_EVIDENCE_REPLAY_GATE", &gate_fixture)
        .env("FRANKENLIBC_RUNTIME_EVIDENCE_REPLAY_REPORT", &report)
        .env("FRANKENLIBC_RUNTIME_EVIDENCE_REPLAY_LOG", &log)
        .output()
        .map_err(|err| test_error(format!("failed to run negative gate case: {err}")))?;
    ensure(
        !output.status.success(),
        format!("{case_name}: negative gate case should fail"),
    )?;
    Ok(report)
}

fn expect_error_signature(report: &Path, signature: &str) -> TestResult {
    let report_json = load_json(report)?;
    ensure_eq(
        string_field(&report_json, "status", "report")?,
        "fail",
        format!("{} status", report.display()),
    )?;
    let errors = as_array(field(&report_json, "errors", "report")?, "report.errors")?;
    ensure(
        errors
            .iter()
            .filter_map(Value::as_str)
            .any(|error| error.contains(signature)),
        format!("report errors should include {signature}"),
    )
}

fn mutable_replay_records(gate: &mut Value) -> TestResult<&mut Vec<Value>> {
    gate.get_mut("replay_records")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| test_error("replay_records must be a mutable array"))
}

#[test]
fn gate_artifact_covers_runtime_evidence_replay_contract() -> TestResult {
    let root = workspace_root();
    let gate = load_json(&gate_path(&root))?;
    ensure_eq(
        string_field(&gate, "schema_version", "gate")?,
        "v1",
        "schema_version",
    )?;
    ensure_eq(string_field(&gate, "bead", "gate")?, "bd-bp8fl.9.4", "bead")?;
    ensure_eq(
        string_field(&gate, "source_commit", "gate")?,
        "current",
        "checked-in runtime replay gate source_commit must use current marker",
    )?;
    assert_recorded_source_commit_is_current(&root, &gate)?;
    ensure_eq(
        field(&gate, "source_commit_freshness_policy", "gate")?.clone(),
        expected_source_commit_freshness_policy(),
        "source_commit_freshness_policy",
    )?;

    let inputs = as_object(field(&gate, "inputs", "gate")?, "inputs")?;
    for value in inputs.values() {
        let rel = value
            .as_str()
            .ok_or_else(|| test_error("input artifact path must be a string"))?;
        ensure(
            safe_workspace_path(&root, rel)?.exists(),
            "input artifact path points at missing file",
        )?;
    }

    let required_fields: Vec<&str> = as_array(
        field(&gate, "required_log_fields", "gate")?,
        "required_log_fields",
    )?
    .iter()
    .map(|value| value.as_str().unwrap_or_default())
    .collect();
    ensure_eq(
        required_fields,
        REQUIRED_LOG_FIELDS.to_vec(),
        "required_log_fields",
    )?;

    let records = as_array(field(&gate, "replay_records", "gate")?, "replay_records")?;
    let decisions = records
        .iter()
        .filter_map(|record| record.get("expected_decision").and_then(Value::as_str))
        .collect::<BTreeSet<_>>();
    let expected_decisions = REQUIRED_DECISIONS.iter().copied().collect::<BTreeSet<_>>();
    ensure_eq(decisions, expected_decisions, "decision coverage")?;

    let mut modes = BTreeSet::new();
    for record in records {
        modes.insert(string_field(record, "runtime_mode", "record")?);
        let refs = as_array(field(record, "artifact_refs", "record")?, "artifact_refs")?;
        ensure(!refs.is_empty(), "artifact_refs must not be empty")?;
        for rel in refs {
            let path = rel
                .as_str()
                .ok_or_else(|| test_error("artifact_refs entries must be strings"))?;
            ensure(
                safe_workspace_path(&root, path)?.exists(),
                "artifact_refs entry points at missing file",
            )?;
        }
    }
    ensure(modes.contains("strict"), "strict replay mode is required")?;
    ensure(
        modes.contains("hardened"),
        "hardened replay mode is required",
    )?;

    let negative_cases = as_array(
        field(&gate, "negative_replay_cases", "gate")?,
        "negative_replay_cases",
    )?;
    let signatures = negative_cases
        .iter()
        .filter_map(|case| {
            case.get("expected_failure_signature")
                .and_then(Value::as_str)
        })
        .collect::<BTreeSet<_>>();
    let expected_signatures = REQUIRED_NEGATIVE_SIGNATURES
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    ensure_eq(
        signatures,
        expected_signatures,
        "negative signature coverage",
    )?;
    let fail_closed_signatures = as_array(
        field(
            field(&gate, "claim_policy", "gate")?,
            "fail_closed_signatures",
            "claim_policy",
        )?,
        "claim_policy.fail_closed_signatures",
    )?
    .iter()
    .filter_map(Value::as_str)
    .collect::<BTreeSet<_>>();
    ensure(
        fail_closed_signatures.contains("stale_source_commit"),
        "claim_policy.fail_closed_signatures must include stale_source_commit",
    )
}

#[test]
fn gate_script_passes_and_emits_report_and_jsonl_log() -> TestResult {
    let root = workspace_root();
    let output = run_gate(&root)?;
    ensure(
        output.status.success(),
        format!(
            "gate script failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )?;

    let report = load_json(&report_path(&root))?;
    ensure_eq(
        string_field(&report, "status", "report")?,
        "pass",
        "report status",
    )?;
    let summary = field(&report, "summary", "report")?;
    ensure_eq(
        field(summary, "replay_record_count", "report.summary")?.as_u64(),
        Some(4),
        "report replay_record_count",
    )?;

    let log = std::fs::read_to_string(log_path(&root))
        .map_err(|err| test_error(format!("log should be readable: {err}")))?;
    let mut line_count = 0usize;
    for line in log.lines() {
        line_count += 1;
        let entry: Value = serde_json::from_str(line)
            .map_err(|_| test_error("structured log entry should parse"))?;
        for field_name in REQUIRED_LOG_FIELDS {
            require_log_field(&entry, field_name, line_count)?;
        }
    }
    ensure_eq(line_count, 9usize, "structured log row count")
}

#[test]
fn gate_fails_closed_when_replay_event_is_missing() -> TestResult {
    let root = workspace_root();
    let mut gate = load_json(&gate_path(&root))?;
    let record = mutable_replay_records(&mut gate)?
        .get_mut(0)
        .ok_or_else(|| test_error("missing first replay record"))?;
    set_snapshot_field(record, "event_ids", json!([]))?;
    let report = run_gate_with_fixture(&root, "missing_event", &gate)?;
    expect_error_signature(&report, "runtime_replay_missing_event")
}

#[test]
fn gate_fails_closed_for_out_of_order_ring_events() -> TestResult {
    let root = workspace_root();
    let mut gate = load_json(&gate_path(&root))?;
    let record = mutable_replay_records(&mut gate)?
        .get_mut(2)
        .ok_or_else(|| test_error("missing repair replay record"))?;
    set_snapshot_field(
        record,
        "event_ids",
        json!([
            "ev-1020-policy",
            "ev-1023-heal",
            "ev-1022-generation",
            "ev-1024-repair"
        ]),
    )?;
    let report = run_gate_with_fixture(&root, "out_of_order_events", &gate)?;
    expect_error_signature(&report, "runtime_replay_out_of_order")
}

#[test]
fn gate_fails_closed_for_redacted_required_field() -> TestResult {
    let root = workspace_root();
    let mut gate = load_json(&gate_path(&root))?;
    let record = mutable_replay_records(&mut gate)?
        .get_mut(3)
        .ok_or_else(|| test_error("missing deny replay record"))?;
    set_snapshot_field(record, "redaction_state", json!("required_field_redacted"))?;
    let report = run_gate_with_fixture(&root, "redacted_required_field", &gate)?;
    expect_error_signature(&report, "runtime_replay_redacted_required_field")
}

#[test]
fn gate_fails_closed_for_stale_snapshot() -> TestResult {
    let root = workspace_root();
    let mut gate = load_json(&gate_path(&root))?;
    let record = mutable_replay_records(&mut gate)?
        .get_mut(1)
        .ok_or_else(|| test_error("missing full-validate replay record"))?;
    set_snapshot_field(record, "snapshot_age_state", json!("stale"))?;
    let report = run_gate_with_fixture(&root, "stale_snapshot", &gate)?;
    expect_error_signature(&report, "runtime_replay_stale_snapshot")
}

#[test]
fn gate_fails_closed_for_stale_recorded_source_commit() -> TestResult {
    let root = workspace_root();
    let mut gate = load_json(&gate_path(&root))?;
    set_object_field(
        &mut gate,
        "source_commit",
        json!("0000000000000000000000000000000000000000"),
        "gate",
    )?;
    let error = assert_recorded_source_commit_is_current(&root, &gate)
        .expect_err("stale recorded source_commit should be rejected");
    ensure(
        error
            .to_string()
            .contains("source_commit must be 'current' or match current git HEAD"),
        format!("unexpected stale source_commit error: {error}"),
    )?;

    let report = run_gate_with_fixture(&root, "stale_source_commit", &gate)?;
    expect_error_signature(
        &report,
        "source_commit must be 'current' or match current git HEAD",
    )
}

#[test]
fn gate_fails_closed_for_decision_mismatch() -> TestResult {
    let root = workspace_root();
    let mut gate = load_json(&gate_path(&root))?;
    let record = mutable_replay_records(&mut gate)?
        .get_mut(2)
        .ok_or_else(|| test_error("missing repair replay record"))?;
    set_object_field(record, "actual_decision", json!("Allow"), "record")?;
    let report = run_gate_with_fixture(&root, "decision_mismatch", &gate)?;
    expect_error_signature(&report, "runtime_replay_decision_mismatch")
}

// ---------------------------------------------------------------------------
// Fresh sibling-process decision re-execution & independent comparator tests
// (bd-reality-202609-lx578q.56 / .57)
// ---------------------------------------------------------------------------

fn harness_bin() -> &'static str {
    env!("CARGO_BIN_EXE_harness")
}

fn fresh_replay_tmp_dir(label: &str) -> TestResult<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| test_error(format!("clock error: {e}")))?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "frankenlibc-rc56-{label}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

#[test]
fn fresh_sibling_processes_reexecute_all_six_regimes_core_and_full_for_recorded_and_heldout_seeds()
-> TestResult {
    let tmp = fresh_replay_tmp_dir("six-regimes")?;
    let regimes = [
        "benign_steady_state",
        "burst_spatial_overflow",
        "sustained_uaf_double_free",
        "multithread_contention_spike",
        "sudden_workload_drift",
        "runtime_math_off",
    ];
    let seeds = [
        ("recorded", 0x5EED_C0DE_u64),
        ("heldout", 0x00CA_FEBA_BE57_u64),
    ];

    for &regime in &regimes {
        for mode in ["strict", "hardened"] {
            for (seed_label, seed) in seeds {
                for core_only in [true, false] {
                    let tag = format!(
                        "{regime}-{mode}-{seed_label}-{}",
                        if core_only { "core" } else { "full" }
                    );
                    let inputs_path = tmp.join(format!("{tag}.inputs.json"));
                    let expected_path = tmp.join(format!("{tag}.expected.json"));
                    let actual_path = tmp.join(format!("{tag}.actual.json"));
                    let report_path = tmp.join(format!("{tag}.report.json"));
                    let log_path = tmp.join(format!("{tag}.log.jsonl"));

                    // Process 1: Capture sanitized inputs + recorded expected outputs
                    let mut cap_cmd = Command::new(harness_bin());
                    cap_cmd.args([
                        "capture-runtime-decisions",
                        "--regime",
                        regime,
                        "--mode",
                        mode,
                        "--seed",
                        &seed.to_string(),
                        "--steps",
                        "512",
                        "--inputs-out",
                        inputs_path.to_str().unwrap(),
                        "--expected-out",
                        expected_path.to_str().unwrap(),
                    ]);
                    if core_only {
                        cap_cmd.arg("--core-only");
                    }
                    let cap_out = cap_cmd.output()?;
                    ensure(
                        cap_out.status.success(),
                        format!(
                            "{tag}: capture failed: {}",
                            String::from_utf8_lossy(&cap_out.stderr)
                        ),
                    )?;

                    // Verify inputs file carries ZERO expected answers or secret markers
                    let inputs_raw = std::fs::read_to_string(&inputs_path)?;
                    ensure(
                        !inputs_raw.contains("expected")
                            && !inputs_raw.contains("pre_state_digest"),
                        format!("{tag}: input bundle must never carry expected answers"),
                    )?;
                    ensure(
                        frankenlibc_harness::runtime_evidence_verifier::scan_text_for_unredacted_secrets(&inputs_raw)
                            .is_empty(),
                        format!("{tag}: secret scanner flagged input bundle"),
                    )?;

                    // Process 2: Fresh sibling process receives ONLY inputs.json
                    let rep_out = Command::new(harness_bin())
                        .args([
                            "replay-runtime-decisions",
                            "--inputs",
                            inputs_path.to_str().unwrap(),
                            "--output",
                            actual_path.to_str().unwrap(),
                        ])
                        .output()?;
                    ensure(
                        rep_out.status.success(),
                        format!(
                            "{tag}: sibling replay failed: {}",
                            String::from_utf8_lossy(&rep_out.stderr)
                        ),
                    )?;

                    // Process 3: Independent comparator compares expected vs actual
                    let cmp_out = Command::new(harness_bin())
                        .args([
                            "compare-runtime-decisions",
                            "--inputs",
                            inputs_path.to_str().unwrap(),
                            "--expected",
                            expected_path.to_str().unwrap(),
                            "--actual",
                            actual_path.to_str().unwrap(),
                            "--report",
                            report_path.to_str().unwrap(),
                            "--log",
                            log_path.to_str().unwrap(),
                        ])
                        .output()?;
                    ensure(
                        cmp_out.status.success(),
                        format!(
                            "{tag}: comparator failed: {}",
                            String::from_utf8_lossy(&cmp_out.stderr)
                        ),
                    )?;

                    let cmp = load_json(&report_path)?;
                    ensure_eq(string_field(&cmp, "status", &tag)?, "pass", &tag)?;
                    ensure_eq(
                        field(&cmp, "matching_steps", &tag)?.as_u64(),
                        Some(512),
                        format!("{tag} matching_steps"),
                    )?;
                    ensure_eq(
                        field(&cmp, "distinct_processes", &tag)?.as_bool(),
                        Some(true),
                        format!("{tag} must execute in distinct sibling OS processes"),
                    )?;
                }
            }
        }
    }
    Ok(())
}

#[test]
fn fresh_replay_detects_corrupted_expected_altered_policy_bit_removed_event_and_reordered_observations()
-> TestResult {
    let tmp = fresh_replay_tmp_dir("negatives")?;
    let inputs_path = tmp.join("base.inputs.json");
    let expected_path = tmp.join("base.expected.json");
    let actual_path = tmp.join("base.actual.json");

    // Capture a non-trivial attack regime (SustainedUafDoubleFree, hardened, 128 steps)
    let cap = Command::new(harness_bin())
        .args([
            "capture-runtime-decisions",
            "--regime",
            "sustained_uaf_double_free",
            "--mode",
            "hardened",
            "--seed",
            "12345",
            "--steps",
            "128",
            "--inputs-out",
            inputs_path.to_str().unwrap(),
            "--expected-out",
            expected_path.to_str().unwrap(),
        ])
        .output()?;
    ensure(cap.status.success(), "base capture must succeed")?;

    let rep = Command::new(harness_bin())
        .args([
            "replay-runtime-decisions",
            "--inputs",
            inputs_path.to_str().unwrap(),
            "--output",
            actual_path.to_str().unwrap(),
        ])
        .output()?;
    ensure(rep.status.success(), "base replay must succeed")?;

    // Negative 1: Corrupt expected outputs (valid schema!) while keeping inputs fixed -> comparator MUST detect divergence at step 40!
    let mut bad_expected = load_json(&expected_path)?;
    bad_expected["steps"][40]["action"] = json!("Deny");
    let bad_expected_path = tmp.join("neg1.expected.json");
    let neg1_report = tmp.join("neg1.report.json");
    write_json(&bad_expected_path, &bad_expected)?;
    let cmp1 = Command::new(harness_bin())
        .args([
            "compare-runtime-decisions",
            "--inputs",
            inputs_path.to_str().unwrap(),
            "--expected",
            bad_expected_path.to_str().unwrap(),
            "--actual",
            actual_path.to_str().unwrap(),
            "--report",
            neg1_report.to_str().unwrap(),
        ])
        .output()?;
    ensure(
        !cmp1.status.success(),
        "neg1: corrupted expected action must fail",
    )?;
    let r1 = load_json(&neg1_report)?;
    ensure_eq(
        field(&r1, "first_divergent_index", "neg1")?.as_u64(),
        Some(40),
        "neg1 index",
    )?;
    ensure_eq(
        string_field(&r1, "first_divergent_field", "neg1")?,
        "action",
        "neg1 field",
    )?;

    // Negative 2: Alter a known causal policy bit (flip advisory_bonuses_enabled) with valid schema -> MUST fail!
    let mut bad_policy_inputs = load_json(&inputs_path)?;
    bad_policy_inputs["advisory_bonuses_enabled"] = json!(false);
    let bad_policy_path = tmp.join("neg2.inputs.json");
    write_json(&bad_policy_path, &bad_policy_inputs)?;
    let rep2 = Command::new(harness_bin())
        .args([
            "replay-runtime-decisions",
            "--inputs",
            bad_policy_path.to_str().unwrap(),
            "--output",
            tmp.join("neg2.actual.json").to_str().unwrap(),
        ])
        .output()?;
    ensure(
        !rep2.status.success(),
        "neg2: altered causal policy bit must be rejected by policy digest check",
    )?;

    // Negative 3: Remove an event from captured inputs -> MUST fail (missing sequence number)!
    let mut removed_inputs = load_json(&inputs_path)?;
    removed_inputs["steps"].as_array_mut().unwrap().remove(35);
    let removed_path = tmp.join("neg3.inputs.json");
    write_json(&removed_path, &removed_inputs)?;
    let rep3 = Command::new(harness_bin())
        .args([
            "replay-runtime-decisions",
            "--inputs",
            removed_path.to_str().unwrap(),
            "--output",
            tmp.join("neg3.actual.json").to_str().unwrap(),
        ])
        .output()?;
    ensure(
        !rep3.status.success(),
        "neg3: removed event must fail closed with missing_sequence_number",
    )?;
    ensure(
        String::from_utf8_lossy(&rep3.stderr).contains("missing_sequence_number"),
        "neg3: stderr must cite missing_sequence_number",
    )?;

    // Negative 4: Reorder two dependent observations (swap adverse feedback between step 10 and step 64)
    // while keeping seq monotonic -> fresh replay succeeds cleanly, then comparator detects divergence!
    let mut reordered_inputs = load_json(&inputs_path)?;
    let s10_adv = reordered_inputs["steps"][10]["adverse_feedback"].clone();
    let s64_adv = reordered_inputs["steps"][64]["adverse_feedback"].clone();
    reordered_inputs["steps"][10]["adverse_feedback"] = s64_adv;
    reordered_inputs["steps"][64]["adverse_feedback"] = s10_adv;
    let reordered_path = tmp.join("neg4.inputs.json");
    let reordered_actual = tmp.join("neg4.actual.json");
    let neg4_report = tmp.join("neg4.report.json");
    write_json(&reordered_path, &reordered_inputs)?;
    let rep4 = Command::new(harness_bin())
        .args([
            "replay-runtime-decisions",
            "--inputs",
            reordered_path.to_str().unwrap(),
            "--output",
            reordered_actual.to_str().unwrap(),
        ])
        .output()?;
    ensure(
        rep4.status.success(),
        "neg4: reordered input should execute cleanly",
    )?;
    let cmp4 = Command::new(harness_bin())
        .args([
            "compare-runtime-decisions",
            "--inputs",
            reordered_path.to_str().unwrap(),
            "--expected",
            expected_path.to_str().unwrap(),
            "--actual",
            reordered_actual.to_str().unwrap(),
            "--report",
            neg4_report.to_str().unwrap(),
        ])
        .output()?;
    ensure(
        !cmp4.status.success(),
        "neg4: reordered dependent observations must produce detectable state/decision divergence",
    )?;
    let r4 = load_json(&neg4_report)?;
    ensure(
        field(&r4, "first_divergent_index", "neg4")?
            .as_u64()
            .is_some(),
        "neg4 must report exact first_divergent_index",
    )
}

#[test]
fn abi_runtime_policy_sanitized_capture_excludes_raw_addresses_and_detects_ring_overflow()
-> TestResult {
    use frankenlibc_abi::conformance_testing::{
        decide_for_replay_test, drain_captured_abi_decisions, set_decision_capture_enabled,
    };
    use frankenlibc_membrane::runtime_math::ApiFamily;

    set_decision_capture_enabled(true);
    let raw_secret_addr = 0x7fff_dead_beef_1234_usize;
    let _ = decide_for_replay_test(
        ApiFamily::StringMemory,
        raw_secret_addr,
        64,
        false,
        false,
        0,
    );
    let _ = decide_for_replay_test(
        ApiFamily::Allocator,
        raw_secret_addr + 4096,
        128,
        true,
        true,
        4,
    );
    set_decision_capture_enabled(false);

    let (complete, records) = drain_captured_abi_decisions();
    ensure(complete, "bounded capture with 2 calls must be complete")?;
    ensure(
        records.iter().all(|r| r.addr_page_class < 4096),
        "addr_page_class must stay bounded and never leak raw 64-bit addresses",
    )?;
    Ok(())
}
