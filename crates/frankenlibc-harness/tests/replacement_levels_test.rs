//! Integration test: Replacement levels maturity model (bd-2bu)
//!
//! Validates that:
//! 1. The replacement levels JSON exists and is valid.
//! 2. All four levels (L0–L3) are defined with required fields.
//! 3. Current assessment matches support_matrix.json counts.
//! 4. Status progression is monotonically non-decreasing.
//! 5. Gate criteria monotonically tighten across levels.
//! 6. Transition requirements reference consecutive levels.
//! 7. The CI gate script exists and is executable.
//! 8. README replacement-level claim matches current_level.
//! 9. Release tag policy is aligned with current_level.
//! 10. README smoke-readiness prose does not outrun replacement-level blockers or red smoke evidence.
//!
//! Run: cargo test -p frankenlibc-harness --test replacement_levels_test

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn workspace_root() -> PathBuf {
    let manifest = env!("CARGO_MANIFEST_DIR");
    Path::new(manifest)
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn load_levels() -> serde_json::Value {
    let path = workspace_root().join("tests/conformance/replacement_levels.json");
    let content = std::fs::read_to_string(&path).expect("replacement_levels.json should exist");
    serde_json::from_str(&content).expect("replacement_levels.json should be valid JSON")
}

fn load_matrix() -> serde_json::Value {
    let path = workspace_root().join("support_matrix.json");
    let content = std::fs::read_to_string(&path).expect("support_matrix.json should exist");
    serde_json::from_str(&content).expect("support_matrix.json should be valid JSON")
}

fn load_readme() -> String {
    let path = workspace_root().join("README.md");
    std::fs::read_to_string(&path).expect("README.md should exist")
}

fn load_l1_crt_startup_tls_matrix() -> serde_json::Value {
    let path = workspace_root().join("tests/conformance/l1_crt_startup_tls_proof_matrix.v1.json");
    let content =
        std::fs::read_to_string(&path).expect("l1_crt_startup_tls_proof_matrix should exist");
    serde_json::from_str(&content).expect("l1_crt_startup_tls_proof_matrix should be valid JSON")
}

fn load_smoke_summary() -> serde_json::Value {
    let path = workspace_root().join("tests/conformance/ld_preload_smoke_summary.v1.json");
    let content = std::fs::read_to_string(&path).expect("ld_preload_smoke_summary should exist");
    serde_json::from_str(&content).expect("ld_preload_smoke_summary should be valid JSON")
}

fn unique_temp_path(prefix: &str, suffix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock drifted before unix epoch")
        .as_nanos();
    std::env::temp_dir().join(format!("{prefix}-{}-{nanos}{suffix}", std::process::id()))
}

const L1_CRT_REQUIRED_LOG_FIELDS: &[&str] = &[
    "trace_id",
    "bead_id",
    "proof_row_id",
    "runtime_mode",
    "replacement_level",
    "expected_order",
    "actual_order",
    "expected_status",
    "actual_status",
    "artifact_refs",
    "source_commit",
    "target_dir",
    "failure_signature",
];

const L1_CRT_REQUIRED_ROWS: &[&str] = &[
    "process_startup",
    "argc_argv_envp_handoff",
    "tls_initialization",
    "pthread_tls_keys",
    "constructors",
    "destructors",
    "atexit_on_exit",
    "init_fini_arrays",
    "errno_tls_isolation",
    "secure_mode",
    "failure_diagnostics",
];

fn is_full_git_commit(value: &str) -> bool {
    value.len() == 40 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn source_commit_is_current(value: &str, current_head: &str) -> bool {
    value == "current" || value == current_head
}

fn git_head(root: &Path) -> Result<String, String> {
    if let Ok(output) = Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("rev-parse")
        .arg("HEAD")
        .output()
        && output.status.success()
        && let Ok(stdout) = String::from_utf8(output.stdout)
    {
        let head = stdout.trim().to_owned();
        if is_full_git_commit(&head) {
            return Ok(head);
        }
    }
    if let Ok(rch_source) = std::env::var("RCH_BUILD_SOURCE") {
        let trimmed = rch_source.trim().trim_end_matches("-dirty");
        if is_full_git_commit(trimmed) {
            return Ok(trimmed.to_owned());
        }
    }
    Err("git rev-parse HEAD failed and RCH_BUILD_SOURCE did not carry a 40-hex commit".to_owned())
}

fn l1_crt_startup_tls_source_commit_policy(
    matrix: &serde_json::Value,
) -> Option<&serde_json::Value> {
    matrix
        .as_object()
        .and_then(|object| object.get("source_commit_freshness_policy"))
}

fn json_string_array(value: &serde_json::Value, field: &str) -> Result<Vec<String>, Vec<String>> {
    value[field]
        .as_array()
        .ok_or_else(|| vec![format!("{field} must be an array")])?
        .iter()
        .map(|item| {
            item.as_str()
                .map(str::to_owned)
                .ok_or_else(|| vec![format!("{field} must contain only strings")])
        })
        .collect()
}

fn parse_date_ordinal(timestamp: &str) -> Result<i64, String> {
    let date = timestamp
        .split_once('T')
        .map(|(date, _)| date)
        .ok_or_else(|| format!("timestamp missing T separator: {timestamp}"))?;
    let mut parts = date.split('-');
    let year: i64 = parts
        .next()
        .ok_or_else(|| format!("timestamp missing year: {timestamp}"))?
        .parse()
        .map_err(|err| format!("timestamp year did not parse: {timestamp}: {err}"))?;
    let month: usize = parts
        .next()
        .ok_or_else(|| format!("timestamp missing month: {timestamp}"))?
        .parse()
        .map_err(|err| format!("timestamp month did not parse: {timestamp}: {err}"))?;
    let day: i64 = parts
        .next()
        .ok_or_else(|| format!("timestamp missing day: {timestamp}"))?
        .parse()
        .map_err(|err| format!("timestamp day did not parse: {timestamp}: {err}"))?;
    if !(1..=12).contains(&month) {
        return Err(format!("timestamp month out of range: {timestamp}"));
    }
    let month_offsets = [0_i64, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    let leap_days = year / 4 - year / 100 + year / 400;
    Ok(year * 365 + leap_days + month_offsets[month - 1] + day)
}

fn validate_l1_crt_startup_tls_matrix(matrix: &serde_json::Value) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();

    if matrix["schema_version"].as_str() != Some("v1") {
        errors.push("schema_version must be v1".to_string());
    }
    if matrix["bead"].as_str() != Some("bd-bp8fl.6.3") {
        errors.push("bead must be bd-bp8fl.6.3".to_string());
    }
    if matrix["claim_policy"]["replacement_level"].as_str() != Some("L1") {
        errors.push("claim_policy.replacement_level must be L1".to_string());
    }
    let current_head = match git_head(&workspace_root()) {
        Ok(head) => head,
        Err(err) => {
            errors.push(format!(
                "git HEAD must be readable for source_commit freshness: {err}"
            ));
            String::new()
        }
    };
    match matrix["source_commit"].as_str() {
        Some("current") => {}
        Some(source_commit)
            if is_full_git_commit(source_commit)
                && source_commit_is_current(source_commit, &current_head) => {}
        Some(source_commit) if is_full_git_commit(source_commit) => {
            errors.push("source_commit must be 'current' or match current git HEAD".to_string())
        }
        Some(source_commit) => errors.push(format!(
            "source_commit must be 'current' or a 40-hex git commit, got {source_commit:?}"
        )),
        None => errors.push("source_commit must be present".to_string()),
    }

    match l1_crt_startup_tls_source_commit_policy(matrix).and_then(|policy| policy.as_object()) {
        Some(policy) => {
            for (field, expected) in [
                ("recorded_source_commit_field", "source_commit"),
                ("comparison_target", "current git HEAD"),
                (
                    "stale_result",
                    "block_l1_crt_startup_tls_proof_matrix_evidence",
                ),
                ("rejected_evidence_kind", "stale_source_commit"),
            ] {
                if policy.get(field).and_then(|value| value.as_str()) != Some(expected) {
                    errors.push(format!(
                        "source_commit_freshness_policy.{field} must be {expected}"
                    ));
                }
            }
            if policy
                .get("startup_tls_matrix_evidence_allowed_when_stale")
                .and_then(|value| value.as_bool())
                != Some(false)
            {
                errors.push(
                    "source_commit_freshness_policy.startup_tls_matrix_evidence_allowed_when_stale must be false"
                        .to_string(),
                );
            }
        }
        None => errors.push("source_commit_freshness_policy must be an object".to_string()),
    }

    let log_fields = json_string_array(matrix, "required_log_fields").unwrap_or_else(|errs| {
        errors.extend(errs);
        Vec::new()
    });
    let expected_log_fields: Vec<String> = L1_CRT_REQUIRED_LOG_FIELDS
        .iter()
        .map(|field| (*field).to_string())
        .collect();
    if log_fields != expected_log_fields {
        errors.push(format!(
            "required_log_fields mismatch: expected {expected_log_fields:?}, got {log_fields:?}"
        ));
    }

    let required_ids = json_string_array(matrix, "required_proof_row_ids").unwrap_or_else(|errs| {
        errors.extend(errs);
        Vec::new()
    });
    let expected_required_ids: Vec<String> = L1_CRT_REQUIRED_ROWS
        .iter()
        .map(|row| (*row).to_string())
        .collect();
    if required_ids != expected_required_ids {
        errors.push(format!(
            "required_proof_row_ids mismatch: expected {expected_required_ids:?}, got {required_ids:?}"
        ));
    }

    let generated_at = matrix["generated_at_utc"].as_str().unwrap_or("");
    let generated_ordinal = match parse_date_ordinal(generated_at) {
        Ok(value) => value,
        Err(err) => {
            errors.push(format!("generated_at_utc invalid: {err}"));
            0
        }
    };
    let max_age_days = matrix["claim_policy"]["max_evidence_age_days"]
        .as_i64()
        .unwrap_or(0);
    if max_age_days <= 0 {
        errors.push("claim_policy.max_evidence_age_days must be positive".to_string());
    }

    let rows = matrix["proof_rows"].as_array().unwrap_or_else(|| {
        errors.push("proof_rows must be an array".to_string());
        static EMPTY: Vec<serde_json::Value> = Vec::new();
        &EMPTY
    });
    let mut seen_rows = HashSet::new();
    let allowed_statuses: HashSet<&str> = ["pass", "blocked", "required"].into_iter().collect();
    let allowed_decisions: HashSet<&str> = ["satisfied", "claim_blocked"].into_iter().collect();

    for row in rows {
        let id = row["id"].as_str().unwrap_or("<missing>");
        if !seen_rows.insert(id.to_string()) {
            errors.push(format!("duplicate proof row id {id}"));
        }
        if row["replacement_level"].as_str() != Some("L1") {
            errors.push(format!("{id}: replacement_level must be L1"));
        }

        let modes = row["runtime_modes"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str())
                    .collect::<HashSet<_>>()
            })
            .unwrap_or_default();
        if !modes.contains("strict") || !modes.contains("hardened") {
            errors.push(format!(
                "{id}: runtime_modes must include strict and hardened"
            ));
        }

        for field in [
            "expected_order",
            "actual_order",
            "artifact_refs",
            "check_commands",
            "symbols",
        ] {
            if !row[field].is_array() {
                errors.push(format!("{id}: {field} must be an array"));
            }
        }
        if row["artifact_refs"]
            .as_array()
            .map(|items| items.is_empty())
            .unwrap_or(true)
        {
            errors.push(format!("{id}: artifact_refs must not be empty"));
        }
        if row["check_commands"]
            .as_array()
            .map(|items| items.is_empty())
            .unwrap_or(true)
        {
            errors.push(format!("{id}: check_commands must not be empty"));
        }
        if row["failure_signature"]
            .as_str()
            .map(|text| text.is_empty())
            .unwrap_or(true)
        {
            errors.push(format!("{id}: failure_signature must be non-empty"));
        }

        let expected_status = row["expected_status"].as_str().unwrap_or("<missing>");
        let actual_status = row["actual_status"].as_str().unwrap_or("<missing>");
        let promotion_decision = row["promotion_decision"].as_str().unwrap_or("<missing>");
        if !allowed_statuses.contains(expected_status) {
            errors.push(format!(
                "{id}: expected_status {expected_status:?} is invalid"
            ));
        }
        if !allowed_statuses.contains(actual_status) {
            errors.push(format!("{id}: actual_status {actual_status:?} is invalid"));
        }
        if !allowed_decisions.contains(promotion_decision) {
            errors.push(format!(
                "{id}: promotion_decision {promotion_decision:?} is invalid"
            ));
        }
        let satisfied = promotion_decision == "satisfied";
        if (actual_status == "pass") != satisfied {
            errors.push(format!(
                "{id}: actual_status={actual_status} contradicts promotion_decision={promotion_decision}"
            ));
        }

        if satisfied {
            match row["evidence_generated_at_utc"].as_str() {
                Some(evidence_at) => match parse_date_ordinal(evidence_at) {
                    Ok(evidence_ordinal) => {
                        if generated_ordinal > 0
                            && max_age_days > 0
                            && generated_ordinal - evidence_ordinal > max_age_days
                        {
                            errors.push(format!(
                                "{id}: evidence is stale by {} days",
                                generated_ordinal - evidence_ordinal
                            ));
                        }
                    }
                    Err(err) => errors.push(format!("{id}: evidence timestamp invalid: {err}")),
                },
                None => errors.push(format!(
                    "{id}: satisfied rows must include evidence_generated_at_utc"
                )),
            }
        }
    }

    for required in L1_CRT_REQUIRED_ROWS {
        if !seen_rows.contains(*required) {
            errors.push(format!("missing required proof row {required}"));
        }
    }

    let negative_tests = matrix["negative_claim_tests"]
        .as_array()
        .unwrap_or_else(|| {
            errors.push("negative_claim_tests must be an array".to_string());
            static EMPTY: Vec<serde_json::Value> = Vec::new();
            &EMPTY
        });
    if negative_tests.len() < 3 {
        errors.push("negative_claim_tests must include at least three cases".to_string());
    }
    for test in negative_tests {
        let id = test["id"].as_str().unwrap_or("<missing>");
        if test["expected_result"].as_str() != Some("claim_blocked") {
            errors.push(format!(
                "{id}: negative claim expected_result must be claim_blocked"
            ));
        }
        if test["failure_signature"]
            .as_str()
            .map(|text| text.is_empty())
            .unwrap_or(true)
        {
            errors.push(format!("{id}: negative claim missing failure_signature"));
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

#[test]
fn levels_exists_and_valid() {
    let lvl = load_levels();
    assert!(lvl["schema_version"].is_number(), "Missing schema_version");
    assert!(lvl["levels"].is_array(), "Missing levels array");
    assert!(
        lvl["current_assessment"].is_object(),
        "Missing current_assessment"
    );
    assert!(lvl["current_level"].is_string(), "Missing current_level");
    assert!(
        lvl["transition_requirements"].is_object(),
        "Missing transition_requirements"
    );
}

#[test]
fn all_four_levels_defined() {
    let lvl = load_levels();
    let levels = lvl["levels"].as_array().unwrap();

    assert_eq!(levels.len(), 4, "Expected exactly 4 levels");

    let expected = ["L0", "L1", "L2", "L3"];
    let found: Vec<&str> = levels.iter().filter_map(|l| l["level"].as_str()).collect();
    assert_eq!(found, expected, "Levels must be L0, L1, L2, L3 in order");

    let required_fields = [
        "level",
        "name",
        "description",
        "deployment",
        "host_glibc_required",
        "gate_criteria",
        "status",
    ];

    for entry in levels {
        let lid = entry["level"].as_str().unwrap_or("?");
        for field in &required_fields {
            assert!(
                !entry[field].is_null(),
                "{lid}: missing required field \"{field}\""
            );
        }

        // Gate criteria sub-fields
        let gc = &entry["gate_criteria"];
        for gf in [
            "max_callthrough_pct",
            "max_stub_pct",
            "min_implemented_pct",
            "e2e_smoke_required",
        ] {
            assert!(!gc[gf].is_null(), "{lid}: gate_criteria missing \"{gf}\"");
        }
    }
}

#[test]
fn assessment_matches_support_matrix() {
    let lvl = load_levels();
    let matrix = load_matrix();

    let symbols = matrix["symbols"].as_array().unwrap();
    let assessment = &lvl["current_assessment"];

    // Count statuses from matrix
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut module_counts: HashMap<(String, String), usize> = HashMap::new();

    for sym in symbols {
        let status = sym["status"].as_str().unwrap_or("Unknown").to_string();
        let module = sym["module"].as_str().unwrap_or("unknown").to_string();
        *counts.entry(status.clone()).or_default() += 1;
        *module_counts.entry((status, module)).or_default() += 1;
    }

    let matrix_total = symbols.len();
    let implemented_count = *counts.get("Implemented").unwrap_or(&0);
    let raw_syscall_count = *counts.get("RawSyscall").unwrap_or(&0);
    let wraps_host_count = *counts.get("WrapsHostLibc").unwrap_or(&0);
    let glibc_callthrough_count = *counts.get("GlibcCallThrough").unwrap_or(&0);
    let host_backed_count = wraps_host_count + glibc_callthrough_count;
    let native_count = implemented_count + raw_syscall_count;
    let claimed_total = assessment["total_symbols"].as_u64().unwrap() as usize;
    assert_eq!(
        claimed_total, matrix_total,
        "total_symbols mismatch: claimed={claimed_total} matrix={matrix_total}"
    );

    for (json_key, actual) in [
        ("implemented", implemented_count),
        ("raw_syscall", raw_syscall_count),
        ("native", native_count),
        ("wraps_host_libc", wraps_host_count),
        ("glibc_callthrough", glibc_callthrough_count),
        ("callthrough", host_backed_count),
        ("stub", *counts.get("Stub").unwrap_or(&0)),
    ] {
        let claimed = assessment[json_key].as_u64().unwrap() as usize;
        assert_eq!(
            claimed, actual,
            "{json_key}: claimed={claimed} matrix={actual}"
        );
    }

    // Check host-backed callthrough breakdowns.
    let ct_breakdown = assessment["callthrough_breakdown"].as_object().unwrap();
    for (module, claimed_val) in ct_breakdown {
        let claimed = claimed_val.as_u64().unwrap() as usize;
        let actual = module_counts
            .get(&("WrapsHostLibc".to_string(), module.clone()))
            .copied()
            .unwrap_or(0)
            + module_counts
                .get(&("GlibcCallThrough".to_string(), module.clone()))
                .copied()
                .unwrap_or(0);
        assert_eq!(
            claimed, actual,
            "callthrough_breakdown.{module}: claimed={claimed} matrix={actual}"
        );
    }

    let wraps_breakdown = assessment["wraps_host_libc_breakdown"].as_object().unwrap();
    for (module, claimed_val) in wraps_breakdown {
        let claimed = claimed_val.as_u64().unwrap() as usize;
        let actual = *module_counts
            .get(&("WrapsHostLibc".to_string(), module.clone()))
            .unwrap_or(&0);
        assert_eq!(
            claimed, actual,
            "wraps_host_libc_breakdown.{module}: claimed={claimed} matrix={actual}"
        );
    }

    let glibc_breakdown = assessment["glibc_callthrough_breakdown"]
        .as_object()
        .unwrap();
    for (module, claimed_val) in glibc_breakdown {
        let claimed = claimed_val.as_u64().unwrap() as usize;
        let actual = *module_counts
            .get(&("GlibcCallThrough".to_string(), module.clone()))
            .unwrap_or(&0);
        assert_eq!(
            claimed, actual,
            "glibc_callthrough_breakdown.{module}: claimed={claimed} matrix={actual}"
        );
    }

    // Check stub breakdown
    let stub_breakdown = assessment["stub_breakdown"].as_object().unwrap();
    for (module, claimed_val) in stub_breakdown {
        let claimed = claimed_val.as_u64().unwrap() as usize;
        let actual = *module_counts
            .get(&("Stub".to_string(), module.clone()))
            .unwrap_or(&0);
        assert_eq!(
            claimed, actual,
            "stub_breakdown.{module}: claimed={claimed} matrix={actual}"
        );
    }
}

#[test]
fn status_progression_consistent() {
    let lvl = load_levels();
    let levels = lvl["levels"].as_array().unwrap();

    let status_order: HashMap<&str, usize> = [
        ("achieved", 0),
        ("in_progress", 1),
        ("planned", 2),
        ("roadmap", 3),
    ]
    .into_iter()
    .collect();

    let valid_statuses: HashSet<&str> = ["achieved", "in_progress", "planned", "roadmap"]
        .into_iter()
        .collect();

    let mut prev_order: Option<usize> = None;
    let mut prev_level = "";

    for entry in levels {
        let lid = entry["level"].as_str().unwrap_or("?");
        let status = entry["status"].as_str().unwrap_or("unknown");

        assert!(
            valid_statuses.contains(status),
            "{lid}: invalid status \"{status}\""
        );

        let order = status_order[status];
        if let Some(po) = prev_order {
            assert!(
                order >= po,
                "{lid} ({status}) is less mature than {prev_level} — status should be monotonically non-decreasing"
            );
        }
        prev_order = Some(order);
        prev_level = lid;
    }

    // current_level must have status "achieved"
    let current = lvl["current_level"].as_str().unwrap_or("");
    let current_entry = levels.iter().find(|e| e["level"].as_str() == Some(current));
    assert!(
        current_entry.is_some(),
        "current_level={current} not found in levels"
    );
    assert_eq!(
        current_entry.unwrap()["status"].as_str().unwrap_or(""),
        "achieved",
        "current_level={current} must have status \"achieved\""
    );
}

#[test]
fn gate_criteria_monotonically_tighten() {
    let lvl = load_levels();
    let levels = lvl["levels"].as_array().unwrap();

    let mut prev_callthrough: Option<(String, u64)> = None;
    let mut prev_stub: Option<(String, u64)> = None;
    let mut prev_implemented: Option<(String, u64)> = None;

    for entry in levels {
        let lid = entry["level"].as_str().unwrap_or("?").to_string();
        let gc = &entry["gate_criteria"];

        if let Some(val) = gc["max_callthrough_pct"].as_u64() {
            if let Some((ref prev_lid, prev_val)) = prev_callthrough {
                assert!(
                    val <= prev_val,
                    "max_callthrough_pct: {lid}={val} > {prev_lid}={prev_val} (should be non-increasing)"
                );
            }
            prev_callthrough = Some((lid.clone(), val));
        }

        if let Some(val) = gc["max_stub_pct"].as_u64() {
            if let Some((ref prev_lid, prev_val)) = prev_stub {
                assert!(
                    val <= prev_val,
                    "max_stub_pct: {lid}={val} > {prev_lid}={prev_val} (should be non-increasing)"
                );
            }
            prev_stub = Some((lid.clone(), val));
        }

        if let Some(val) = gc["min_implemented_pct"].as_u64() {
            if let Some((ref prev_lid, prev_val)) = prev_implemented {
                assert!(
                    val >= prev_val,
                    "min_implemented_pct: {lid}={val} < {prev_lid}={prev_val} (should be non-decreasing)"
                );
            }
            prev_implemented = Some((lid.clone(), val));
        }
    }
}

#[test]
fn transition_requirements_reference_consecutive_levels() {
    let lvl = load_levels();
    let transitions = lvl["transition_requirements"].as_object().unwrap();

    let expected_keys = ["L0_to_L1", "L1_to_L2", "L2_to_L3"];
    for key in &expected_keys {
        assert!(
            transitions.contains_key(*key),
            "Missing transition_requirements.{key}"
        );
        let reqs = transitions[*key].as_array().unwrap();
        assert!(!reqs.is_empty(), "transition_requirements.{key} is empty");
        for req in reqs {
            assert!(
                req.is_string() && !req.as_str().unwrap().is_empty(),
                "transition_requirements.{key}: each requirement must be a non-empty string"
            );
        }
    }
}

#[test]
fn percentages_consistent() {
    let lvl = load_levels();
    let assessment = &lvl["current_assessment"];

    let total = assessment["total_symbols"].as_u64().unwrap() as f64;
    assert!(total > 0.0, "total_symbols must be > 0");

    let implemented = assessment["implemented"].as_u64().unwrap() as f64;
    let raw_syscall = assessment["raw_syscall"].as_u64().unwrap() as f64;
    let native = assessment["native"].as_u64().unwrap() as f64;
    let wraps_host_libc = assessment["wraps_host_libc"].as_u64().unwrap() as f64;
    let glibc_callthrough = assessment["glibc_callthrough"].as_u64().unwrap() as f64;
    let callthrough = assessment["callthrough"].as_u64().unwrap() as f64;
    let stub = assessment["stub"].as_u64().unwrap() as f64;

    assert_eq!(
        native as u64,
        (implemented + raw_syscall) as u64,
        "native count must equal implemented + raw_syscall"
    );
    assert_eq!(
        callthrough as u64,
        (wraps_host_libc + glibc_callthrough) as u64,
        "callthrough count must equal WrapsHostLibc + GlibcCallThrough"
    );

    // Counts must sum to total
    let sum = implemented + raw_syscall + callthrough + stub;
    assert_eq!(
        sum as u64, total as u64,
        "Status counts ({sum}) don't sum to total ({total})"
    );

    // Percentages must be roughly correct (within 1% due to rounding)
    let check_pct = |name: &str, count: f64, claimed_pct: u64| {
        let actual_pct = (count * 100.0 / total).round() as u64;
        let diff = actual_pct.abs_diff(claimed_pct);
        assert!(
            diff <= 1,
            "{name}_pct: claimed={claimed_pct} computed={actual_pct} (diff={diff} > 1)"
        );
    };

    check_pct(
        "implemented",
        implemented,
        assessment["implemented_pct"].as_u64().unwrap(),
    );
    check_pct(
        "raw_syscall",
        raw_syscall,
        assessment["raw_syscall_pct"].as_u64().unwrap(),
    );
    check_pct("native", native, assessment["native_pct"].as_u64().unwrap());
    check_pct(
        "wraps_host_libc",
        wraps_host_libc,
        assessment["wraps_host_libc_pct"].as_u64().unwrap(),
    );
    check_pct(
        "glibc_callthrough",
        glibc_callthrough,
        assessment["glibc_callthrough_pct"].as_u64().unwrap(),
    );
    check_pct(
        "callthrough",
        callthrough,
        assessment["callthrough_pct"].as_u64().unwrap(),
    );
    check_pct("stub", stub, assessment["stub_pct"].as_u64().unwrap());
}

#[test]
fn claim_drift_guard_consistent_with_readme_and_release_policy() {
    let lvl = load_levels();
    let readme = load_readme();

    let levels = lvl["levels"].as_array().unwrap();
    let current = lvl["current_level"].as_str().unwrap_or("");
    let current_entry = levels
        .iter()
        .find(|e| e["level"].as_str() == Some(current))
        .expect("current_level must exist in levels[]");
    let current_name = current_entry["name"]
        .as_str()
        .expect("current level must have a name");

    let expected_claim =
        format!("Declared replacement level claim: **{current} — {current_name}**.");
    assert!(
        readme.contains(&expected_claim),
        "README replacement-level claim line missing/stale: {expected_claim}"
    );
    assert_eq!(
        readme
            .matches("Declared replacement level claim: **")
            .count(),
        1,
        "README must contain exactly one replacement-level claim line"
    );

    let policy = lvl["release_tag_policy"]
        .as_object()
        .expect("release_tag_policy must be an object");
    assert!(
        policy.contains_key("tag_format")
            && policy["tag_format"]
                .as_str()
                .map(|s| !s.is_empty())
                .unwrap_or(false),
        "release_tag_policy.tag_format must be a non-empty string"
    );

    let suffixes = policy["level_tag_suffix"]
        .as_object()
        .expect("release_tag_policy.level_tag_suffix must be an object");
    for lid in ["L0", "L1", "L2", "L3"] {
        let expected = format!("-{lid}");
        let actual = suffixes
            .get(lid)
            .and_then(|v| v.as_str())
            .unwrap_or("<missing>");
        assert_eq!(
            actual, expected,
            "release_tag_policy.level_tag_suffix.{lid} must equal {expected}"
        );
    }

    let claimed_release_level = policy["current_release_level"].as_str().unwrap_or("");
    assert_eq!(
        claimed_release_level, current,
        "release_tag_policy.current_release_level must match current_level"
    );

    let example = policy["current_release_tag_example"].as_str().unwrap_or("");
    assert!(
        !example.is_empty(),
        "release_tag_policy.current_release_tag_example must be non-empty"
    );
    assert!(
        example.ends_with(&format!("-{current}")),
        "current_release_tag_example must end with -{current}, got {example}"
    );
}

#[test]
fn readme_smoke_claims_do_not_outrun_replacement_level_blockers() {
    let lvl = load_levels();
    let readme = load_readme().to_ascii_lowercase();
    let smoke = load_smoke_summary();

    let levels = lvl["levels"].as_array().unwrap();
    let l1 = levels
        .iter()
        .find(|entry| entry["level"].as_str() == Some("L1"))
        .expect("L1 level must exist");

    let blockers = l1["blockers"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(|value| value.as_str())
                .collect::<Vec<_>>()
                .join(" ")
                .to_ascii_lowercase()
        })
        .unwrap_or_default();

    let hardened_smoke_incomplete =
        blockers.contains("hardened-mode e2e smoke") && blockers.contains("incomplete");
    let smoke_red = smoke["summary"]["overall_failed"].as_bool().unwrap_or(true)
        || smoke["modes"]["strict"]["status"].as_str() != Some("green")
        || smoke["modes"]["hardened"]["status"].as_str() != Some("green");

    if hardened_smoke_incomplete || smoke_red {
        assert!(
            !readme.contains("latest broad preload smoke run is **fully green**"),
            "README must not claim broad preload smoke is fully green while L1 hardened smoke remains blocked"
        );
        assert!(
            !readme.contains("both strict and hardened modes pass all workloads"),
            "README must not claim paired strict+hardened smoke closure while L1 hardened smoke remains blocked"
        );
        assert!(
            !readme.contains("green strict + hardened smoke runs"),
            "README must not claim strict+hardened smoke is green while the checked smoke artifact is red"
        );
        assert!(
            !readme.contains(
                "curated preload smoke battery is green in both strict and hardened modes"
            ),
            "README must not claim curated smoke is green while the checked smoke artifact is red"
        );
    }
}

#[test]
fn blocker_text_does_not_reference_resolved_numeric_counts() {
    let lvl = load_levels();
    let assessment = &lvl["current_assessment"];
    let stub_count = assessment["stub"].as_u64().unwrap_or(0);
    let callthrough_count = assessment["callthrough"].as_u64().unwrap_or(0);

    let mut texts = Vec::new();
    for entry in lvl["levels"].as_array().unwrap() {
        if let Some(blockers) = entry["blockers"].as_array() {
            for blocker in blockers {
                if let Some(text) = blocker.as_str() {
                    texts.push(text.to_lowercase());
                }
            }
        }
    }
    for (_, requirements) in lvl["transition_requirements"].as_object().unwrap() {
        for requirement in requirements.as_array().unwrap() {
            if let Some(text) = requirement.as_str() {
                texts.push(text.to_lowercase());
            }
        }
    }

    if stub_count == 0 {
        assert!(
            texts.iter().all(|text| !text.contains("6 stub symbols")),
            "replacement_levels.json must not keep stale stub-count blockers once stub=0"
        );
    }

    if callthrough_count == 0 {
        assert!(
            texts.iter().all(|text| {
                !text.contains("call-throughs (")
                    && !text.contains("callthroughs (")
                    && !text.contains(" call-through symbols")
            }),
            "replacement_levels.json must not keep stale non-zero call-through blockers once callthrough=0"
        );
    }
}

#[test]
fn gate_script_exists_and_executable() {
    let root = workspace_root();
    let script = root.join("scripts/check_replacement_levels.sh");
    assert!(
        script.exists(),
        "scripts/check_replacement_levels.sh must exist"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = std::fs::metadata(&script).unwrap().permissions();
        assert!(
            perms.mode() & 0o111 != 0,
            "check_replacement_levels.sh must be executable"
        );
    }
}

#[test]
fn l1_objective_gate_consumes_current_crt_startup_tls_matrix() {
    let levels = load_levels();
    let matrix = load_l1_crt_startup_tls_matrix();
    let smoke = load_smoke_summary();
    let l1 = levels["levels"]
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .find(|entry| entry["level"].as_str() == Some("L1"))
        })
        .expect("L1 level entry should exist");
    let objective_gate = &l1["objective_gate"];
    let obligations = objective_gate["obligations"]
        .as_array()
        .expect("L1 objective gate obligations should be an array");
    let crt_obligation = obligations
        .iter()
        .find(|entry| entry["id"].as_str() == Some("crt_startup_tls_proof_matrix"))
        .expect("L1 objective gate should bind the CRT/startup/TLS proof matrix");
    let summary = &matrix["summary"];

    assert_eq!(
        crt_obligation["expected"]["current_gate_status"].as_str(),
        Some("pass")
    );
    assert_eq!(
        crt_obligation["expected"]["blocked_row_count"].as_u64(),
        Some(0)
    );
    assert_eq!(
        crt_obligation["actual"]["current_gate_status"].as_str(),
        summary["current_gate_status"].as_str(),
        "replacement_levels.json should consume the proof matrix current_gate_status"
    );
    assert_eq!(
        crt_obligation["actual"]["blocked_row_count"].as_u64(),
        summary["blocked_row_count"].as_u64(),
        "replacement_levels.json should consume the proof matrix blocked_row_count"
    );
    assert_eq!(
        crt_obligation["outcome"].as_str(),
        Some("pass"),
        "CRT/startup/TLS proof matrix must not remain an L1 blocker after all rows pass"
    );
    let smoke_obligation = obligations
        .iter()
        .find(|entry| entry["id"].as_str() == Some("hardened_smoke_battery"))
        .expect("L1 objective gate should bind the checked preload smoke summary");
    assert_eq!(
        smoke_obligation["actual"]["run_id"].as_str(),
        smoke["run_id"].as_str(),
        "replacement_levels.json should consume the current smoke run id"
    );
    assert_eq!(
        smoke_obligation["actual"]["overall_failed"].as_bool(),
        smoke["summary"]["overall_failed"].as_bool(),
        "replacement_levels.json should consume the current smoke overall status"
    );
    assert_eq!(
        smoke_obligation["actual"]["strict_status"].as_str(),
        smoke["modes"]["strict"]["status"].as_str(),
        "replacement_levels.json should consume strict smoke status"
    );
    assert_eq!(
        smoke_obligation["actual"]["hardened_status"].as_str(),
        smoke["modes"]["hardened"]["status"].as_str(),
        "replacement_levels.json should consume hardened smoke status"
    );
    assert_eq!(
        smoke_obligation["actual"]["perf_failures"].as_u64(),
        smoke["summary"]["perf_failures"].as_u64(),
        "replacement_levels.json should consume smoke perf failure count"
    );
    assert_eq!(
        smoke_obligation["actual"]["signature_guard_failures"].as_u64(),
        smoke["summary"]["signature_guard_failures"].as_u64(),
        "replacement_levels.json should consume smoke signature-guard failure count"
    );
    assert_eq!(
        smoke_obligation["actual"]["xfails"].as_u64(),
        Some(smoke["summary"]["xfails"].as_u64().unwrap_or(0)),
        "replacement_levels.json should consume the smoke tracked-known-failure count"
    );
    for field in ["enforce_perf_modes", "source_report_sha256", "lib_sha256"] {
        assert_eq!(smoke_obligation["actual"][field], smoke[field]);
    }
    let both = serde_json::json!(["strict", "hardened"]);
    assert_eq!(smoke_obligation["expected"]["enforce_perf_modes"], both);
    let timed = smoke["enforce_perf_modes"] == both
        || smoke["enforce_perf_modes"] == serde_json::json!(["hardened", "strict"]);
    let smoke_green = timed
        && smoke["summary"]["overall_failed"].as_bool() == Some(false)
        && smoke["modes"]["strict"]["status"].as_str() == Some("green")
        && smoke["modes"]["hardened"]["status"].as_str() == Some("green")
        && smoke["summary"]["perf_failures"].as_u64() == Some(0)
        && smoke["summary"]["signature_guard_failures"].as_u64() == Some(0)
        && smoke["summary"]["xfails"].as_u64().unwrap_or(0) == 0;
    assert_eq!(
        smoke_obligation["outcome"].as_str(),
        Some(if smoke_green { "pass" } else { "blocked" }),
        "the L1 smoke obligation must pass exactly for green smoke evidence without tracked failures"
    );

    let blocked_obligations: Vec<_> = obligations
        .iter()
        .filter(|entry| entry["outcome"].as_str() == Some("blocked"))
        .filter_map(|entry| entry["id"].as_str())
        .collect();
    let current_level = levels["current_level"]
        .as_str()
        .expect("current_level should be a string");
    assert!(
        matches!(current_level, "L0" | "L1"),
        "expected current_level to be L0 (pre-promotion) or L1 (promoted), got {current_level:?}"
    );
    let promotion_promoted = current_level == "L1";
    let mut expected_blocked = Vec::new();
    if !smoke_green {
        expected_blocked.push("hardened_smoke_battery");
    }
    if !promotion_promoted {
        expected_blocked.push("promotion_claim_control");
    }
    assert_eq!(
        blocked_obligations, expected_blocked,
        "L1 objective gate may be blocked only by non-green smoke evidence or pre-promotion L0 claim control"
    );
    let promotion_obligation = obligations
        .iter()
        .find(|entry| entry["id"].as_str() == Some("promotion_claim_control"))
        .expect("L1 objective gate should bind explicit promotion control");
    assert_eq!(
        promotion_obligation["outcome"].as_str(),
        Some(if promotion_promoted {
            "pass"
        } else {
            "blocked"
        })
    );
    assert_eq!(
        promotion_obligation["actual"]["current_level"].as_str(),
        Some(current_level)
    );
    assert_eq!(
        promotion_obligation["actual"]["release_tag_policy.current_release_level"].as_str(),
        Some(current_level)
    );
    assert_eq!(
        objective_gate["status"].as_str(),
        Some(if smoke_green && promotion_promoted {
            "pass"
        } else {
            "blocked"
        }),
        "the L1 objective gate passes iff smoke is green and promotion_claim_control is L1"
    );
    assert_eq!(
        levels["release_tag_policy"]["current_release_level"].as_str(),
        Some(current_level)
    );
}

#[test]
fn l1_crt_startup_tls_proof_matrix_validates_required_rows() {
    let matrix = load_l1_crt_startup_tls_matrix();
    let errors = match validate_l1_crt_startup_tls_matrix(&matrix) {
        Ok(()) => Vec::new(),
        Err(errors) => errors,
    };
    assert!(
        errors.is_empty(),
        "L1 CRT/startup/TLS proof matrix should validate: {errors:?}"
    );
}

#[test]
fn l1_crt_startup_tls_proof_matrix_rejects_missing_required_row() {
    let mut matrix = load_l1_crt_startup_tls_matrix();
    let rows = matrix["proof_rows"].as_array_mut().unwrap();
    rows.retain(|row| row["id"].as_str() != Some("secure_mode"));

    let errors = validate_l1_crt_startup_tls_matrix(&matrix)
        .expect_err("matrix missing a required proof row must fail");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("missing required proof row secure_mode")),
        "missing-row error not found: {errors:?}"
    );
}

#[test]
fn l1_crt_startup_tls_proof_matrix_rejects_stale_evidence() {
    let mut matrix = load_l1_crt_startup_tls_matrix();
    let rows = matrix["proof_rows"].as_array_mut().unwrap();
    let startup = rows
        .iter_mut()
        .find(|row| row["id"].as_str() == Some("process_startup"))
        .expect("process_startup row must exist");
    startup["evidence_generated_at_utc"] = serde_json::json!("2000-01-01T00:00:00Z");

    let errors = validate_l1_crt_startup_tls_matrix(&matrix)
        .expect_err("stale evidence must fail validation");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("evidence is stale")),
        "stale-evidence error not found: {errors:?}"
    );
}

#[test]
fn l1_crt_startup_tls_proof_matrix_rejects_contradictory_evidence() {
    let mut matrix = load_l1_crt_startup_tls_matrix();
    let rows = matrix["proof_rows"].as_array_mut().unwrap();
    let startup = rows
        .iter_mut()
        .find(|row| row["id"].as_str() == Some("process_startup"))
        .expect("process_startup row must exist");
    startup["promotion_decision"] = serde_json::json!("claim_blocked");

    let errors = validate_l1_crt_startup_tls_matrix(&matrix)
        .expect_err("contradictory evidence must fail validation");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("contradicts promotion_decision")),
        "contradictory-evidence error not found: {errors:?}"
    );
}

#[test]
fn l1_crt_startup_tls_proof_matrix_rejects_missing_source_commit_policy() {
    let mut matrix = load_l1_crt_startup_tls_matrix();
    matrix
        .as_object_mut()
        .unwrap()
        .remove("source_commit_freshness_policy");

    let errors = validate_l1_crt_startup_tls_matrix(&matrix)
        .expect_err("matrix without source_commit_freshness_policy must fail validation");
    assert!(
        errors
            .iter()
            .any(|error| error.contains("source_commit_freshness_policy must be an object")),
        "missing source-commit policy error not found: {errors:?}"
    );
}

#[test]
fn l1_crt_startup_tls_proof_matrix_rejects_policy_that_allows_stale_evidence() {
    let mut matrix = load_l1_crt_startup_tls_matrix();
    matrix["source_commit_freshness_policy"]["startup_tls_matrix_evidence_allowed_when_stale"] =
        serde_json::json!(true);

    let errors = validate_l1_crt_startup_tls_matrix(&matrix)
        .expect_err("matrix policy that allows stale source commits must fail validation");
    assert!(
        errors.iter().any(|error| error.contains(
            "source_commit_freshness_policy.startup_tls_matrix_evidence_allowed_when_stale must be false"
        )),
        "stale-policy allowance error not found: {errors:?}"
    );
}

#[test]
fn stale_source_commit_policy_blocks_l1_crt_startup_tls_matrix_evidence() {
    let matrix = load_l1_crt_startup_tls_matrix();
    let source_commit = matrix["source_commit"]
        .as_str()
        .expect("source_commit must be present");
    assert!(
        source_commit == "current" || is_full_git_commit(source_commit),
        "source_commit must be current or a 40-hex commit, got {source_commit:?}"
    );
    let current_head = git_head(&workspace_root()).expect("git HEAD should be readable");
    let policy = l1_crt_startup_tls_source_commit_policy(&matrix)
        .expect("source_commit_freshness_policy must be present");
    if !source_commit_is_current(source_commit, &current_head) {
        assert_eq!(
            policy["stale_result"].as_str(),
            Some("block_l1_crt_startup_tls_proof_matrix_evidence"),
            "stale source commits must block L1 CRT/startup/TLS matrix evidence",
        );
        assert_eq!(
            policy["startup_tls_matrix_evidence_allowed_when_stale"].as_bool(),
            Some(false),
            "stale source commits must not allow L1 CRT/startup/TLS matrix evidence",
        );
        assert_eq!(
            policy["rejected_evidence_kind"].as_str(),
            Some("stale_source_commit"),
            "stale source commits must use the stale_source_commit rejection kind",
        );
    }
}

#[test]
fn l1_crt_startup_tls_proof_matrix_rejects_stale_recorded_source_commit() {
    let mut matrix = load_l1_crt_startup_tls_matrix();
    matrix["source_commit"] = serde_json::json!("0000000000000000000000000000000000000000");

    let errors = validate_l1_crt_startup_tls_matrix(&matrix)
        .expect_err("stale matrix source_commit must fail validation");
    assert!(
        errors.iter().any(|error| {
            error.contains("source_commit must be 'current' or match current git HEAD")
        }),
        "stale source_commit error not found: {errors:?}"
    );
}

#[test]
fn gate_script_rejects_stale_l1_crt_startup_tls_source_commit() {
    let root = workspace_root();
    let script = root.join("scripts/check_replacement_levels.sh");
    let mut matrix = load_l1_crt_startup_tls_matrix();
    matrix["source_commit"] = serde_json::json!("0000000000000000000000000000000000000000");
    let matrix_path = unique_temp_path("l1-crt-startup-tls-stale-source", ".json");
    std::fs::write(
        &matrix_path,
        serde_json::to_string_pretty(&matrix).expect("matrix should serialize"),
    )
    .expect("stale matrix fixture should be writable");
    let report_path = unique_temp_path("replacement-levels-stale-source-report", ".json");
    let log_path = unique_temp_path("replacement-levels-stale-source-log", ".jsonl");

    let output = Command::new(&script)
        .env("FLC_L1_CRT_MATRIX_PATH", &matrix_path)
        .env("FLC_REPLACEMENT_LEVELS_REPORT_PATH", &report_path)
        .env("FLC_REPLACEMENT_LEVELS_LOG_PATH", &log_path)
        .output()
        .expect("replacement-level script should run");

    assert!(
        !output.status.success(),
        "stale matrix source_commit should fail replacement-level gate"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("source_commit must be 'current' or match current git HEAD"),
        "stale source_commit failure should be reported in stdout:\n{stdout}"
    );
}

#[test]
fn gate_script_propagates_late_validation_errors_and_distinguishes_blockers()
-> Result<(), Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;

    #[derive(Clone, serde::Deserialize, serde::Serialize)]
    struct Executable {
        index: usize,
        #[serde(default)]
        sha256: String,
    }

    #[derive(Clone, serde::Deserialize, serde::Serialize)]
    struct PlannedCommand {
        argv: Vec<String>,
        executables: Vec<Executable>,
        helpers: std::collections::BTreeMap<String, String>,
    }

    fn sha256(bytes: &[u8]) -> String {
        let mut hex = String::with_capacity(64);
        for byte in Sha256::digest(bytes) {
            write!(hex, "{byte:02x}").unwrap();
        }
        hex
    }

    let root = workspace_root();
    let run_dir = "/remote fixture/isolated-run";
    let hostname = "fixture-host";
    let output = Command::new("python3")
        .arg("-B")
        .arg(root.join("scripts/startup_workload.py"))
        .args(["plan", run_dir, hostname])
        .output()?;
    if !output.status.success() {
        return Err(format!("cannot read startup command plan: {output:?}").into());
    }
    let mut plan: HashMap<String, HashMap<String, PlannedCommand>> =
        serde_json::from_slice(&output.stdout)?;
    for command in plan.values_mut().flat_map(HashMap::values_mut) {
        for executable in &mut command.executables {
            let program = command
                .argv
                .get(executable.index)
                .ok_or("invalid executable index")?;
            executable.sha256 = sha256(program.as_bytes());
        }
        for (program, digest) in &mut command.helpers {
            *digest = sha256(program.as_bytes());
        }
    }
    for scenario in [
        "consistent",
        "blocked",
        "release_match",
        "release_wrong",
        "release_missing",
        "release_blocked",
        "swapped",
        "missing",
        "malformed",
        "report_swap",
        "library_swap",
        "library_rebound",
        "sample_rebound",
        "changed_library",
        "stale_sample",
        "stale_executable",
        "changed_argv",
        "both_replaced",
        "hardened_replaced",
        "stress_replaced",
        "short_stress",
        "long_stress",
        "mixed_program",
        "missing_compressor",
        "mixed_tar",
        "missing_plugin",
        "failed_confirmation",
        "stream_mismatch",
        "stream_digest",
        "wrong_selected_sample",
        "missing_pair",
        "wrong_median",
        "wrong_range",
        "bad_provenance",
        "strict_only",
        "timing_disabled",
        "ratio_forged",
        "duplicate",
        "partial",
        "substitution",
        "altered_scope",
        "retagged",
    ] {
        let dir = unique_temp_path("replacement-levels-isolated", "");
        let data = dir.join("tests/conformance");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir(dir.join("scripts")).unwrap();
        for path in [
            "scripts/check_replacement_levels.sh",
            "scripts/ld_preload_smoke.sh",
            "scripts/startup_workload.py",
            "scripts/check_provenance_dag.py",
            "tests/conformance/semantic_promotion_receipts.v1.json",
            "support_matrix.json",
            "README.md",
            "tests/conformance/l1_crt_startup_tls_proof_matrix.v1.json",
        ] {
            std::fs::copy(root.join(path), dir.join(path)).unwrap();
        }
        let mut levels = load_levels();
        let mut smoke = load_smoke_summary();
        smoke["run_id"] = "isolated-run".into();
        smoke["enforce_perf_modes"] = serde_json::json!(["strict", "hardened"]);
        // This synthetic input exercises the validator only. It cannot certify
        // the production corpus or substitute for an executed smoke run.
        let subject = b"isolated test subject";
        std::fs::write(dir.join("subject"), subject).unwrap();
        smoke["lib_path"] = "subject".into();
        smoke["lib_sha256"] = sha256(subject).into();
        smoke["source_report_path"] = "raw.json".into();
        smoke["summary"]["skips"] = 0.into();
        let scope = &levels["levels"][1]["objective_gate"]["obligations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "hardened_smoke_battery")
            .unwrap()["required_startup_cases"];
        let mut cases = Vec::new();
        for (mode, count) in [("hardened", 175), ("strict", 177)] {
            let start = cases.len();
            let mut probes = vec!["canary_case_intact", "errno_fenv_transparency"];
            if mode == "hardened" {
                probes.extend([
                    "canary_case_corrupt_legacy_fold",
                    "canary_case_corrupt_symmetric_pair",
                    "canary_case_corrupt_header",
                    "canary_case_corrupt_after_warm_tls_write",
                    "canary_case_corrupt_header_after_warm_tls",
                    "canary_case_fork_preserves_canary_exec_reseeds",
                ]);
            }
            let names = scope["both"]
                .as_array()
                .unwrap()
                .iter()
                .chain(scope[mode].as_array().unwrap());
            assert_eq!(names.clone().count(), count);
            for name in names.take(if scenario == "partial" { 2 } else { count }) {
                let first_hardened = mode == "hardened" && cases.len() == start;
                let label = name.as_str().ok_or("non-string required workload")?;
                let mut startup_command = plan
                    .get(mode)
                    .and_then(|commands| commands.get(label))
                    .cloned()
                    .ok_or_else(|| format!("no planned command for {mode}/{label}"))?;
                // Rebind every sample to the modified command. Agreement across
                // both modes alone must not qualify a substituted workload.
                match (scenario, label) {
                    ("changed_argv", _) if first_hardened => {
                        startup_command.argv.push("changed".into());
                    }
                    ("both_replaced", "coreutils_echo")
                    | ("hardened_replaced", "hardened_uaf_heal")
                    | ("stress_replaced", "stress_link_5") => {
                        startup_command.argv = vec!["/bin/true".into()];
                        startup_command.executables = vec![Executable {
                            index: 0,
                            sha256: sha256(b"/bin/true"),
                        }];
                    }
                    ("missing_compressor", "tar_xz_roundtrip") => {
                        startup_command.helpers.remove("xz").ok_or("missing xz")?;
                    }
                    ("mixed_tar", "tar_xz_roundtrip") => {
                        startup_command
                            .helpers
                            .insert("tar".into(), sha256(b"other tar"));
                    }
                    ("missing_plugin", "dlopen_ctor_threads") => {
                        let plugin = startup_command.argv.get(1).ok_or("missing plugin")?;
                        startup_command
                            .helpers
                            .remove(plugin)
                            .ok_or("unbound plugin")?;
                    }
                    ("mixed_program", "coreutils_wc_fixture") => {
                        let env = startup_command
                            .executables
                            .first_mut()
                            .ok_or("missing env")?;
                        env.sha256 = sha256(b"other env");
                    }
                    _ => {}
                }
                let workload_sha256 = sha256(&serde_json::to_vec(&startup_command)?);
                if first_hardened && scenario == "stale_executable" {
                    let exe = startup_command
                        .executables
                        .first_mut()
                        .ok_or("missing executable")?;
                    exe.sha256 = sha256(b"other command");
                }
                // The first pair exceeds the budget. The selected median
                // must still come from a complete, successful triplet.
                let samples = [(1, 210), (2, 150), (3, 140)].map(|(index, pre)| {
                    serde_json::json!({
                        "sample":index, "run_id":smoke["run_id"], "mode":mode, "case":name,
                        "workload_sha256":workload_sha256,
                        "lib_sha256":smoke["lib_sha256"], "baseline_latency_ns":100,
                        "preload_latency_ns":pre, "latency_ratio_ppm":pre * 10000,
                        "baseline_rc":0, "preload_rc":0, "stdout_match":true, "stderr_match":true,
                        "baseline_stdout_sha256":sha256(b"ok"), "preload_stdout_sha256":sha256(b"ok"),
                        "baseline_stderr_sha256":sha256(b""), "preload_stderr_sha256":sha256(b"")
                    })
                });
                cases.push(serde_json::json!({
                    "mode":mode, "case":name, "status":"pass",
                    "signature_guard_triggered":false, "parity_required":true,
                    "parity_pass":true, "perf_required":true, "perf_pass":true,
                    "baseline_rc":0, "preload_rc":0, "stdout_match":true, "stderr_match":true,
                    "baseline_latency_ns":100, "preload_latency_ns":150, "latency_ratio_ppm":1500000,
                    "startup_command":startup_command, "selected_sample":2,
                    "startup_samples":samples, "latency_ratio_range_ppm":[1400000,2100000],
                    "valgrind_pass":true
                }));
            }
            for probe in probes {
                cases.push(serde_json::json!({
                    "mode":mode, "case":probe, "status":"pass", "preload_rc":0,
                    "signature_guard_triggered":false, "valgrind_pass":true
                }));
            }
            smoke["modes"][mode]["total_cases"] = (cases.len() - start).into();
            smoke["modes"][mode]["passes"] = (cases.len() - start).into();
            smoke["modes"][mode]["skips"] = 0.into();
        }
        smoke["summary"]["total_cases"] = cases.len().into();
        smoke["summary"]["passes"] = cases.len().into();
        let mut raw = serde_json::json!({
            "run_id":"isolated-run", "lib_path":"subject", "perf_ratio_max_ppm":2000000,
            "startup_run_dir":run_dir, "startup_hostname":hostname,
            "lib_sha256":smoke["lib_sha256"], "lib_sha256_after":smoke["lib_sha256"],
            "summary":smoke["summary"], "stress_iters":smoke["stress_iters"],
            "timeout_seconds":smoke["timeout_seconds"],
            "enforce_perf_modes":["strict","hardened"], "enforce_parity_modes":["strict","hardened"],
            "cases":cases
        });
        match scenario {
            "short_stress" | "long_stress" => {
                let count = if scenario == "short_stress" { 4 } else { 6 };
                for report in [&mut raw, &mut smoke] {
                    *report
                        .get_mut("stress_iters")
                        .ok_or("missing stress count")? = count.into();
                }
            }
            "strict_only" => raw["enforce_perf_modes"] = serde_json::json!(["strict"]),
            "timing_disabled" => raw["cases"][1]["perf_required"] = false.into(),
            "ratio_forged" => raw["cases"][1]["preload_latency_ns"] = 300.into(),
            "duplicate" => raw["cases"][1]["case"] = raw["cases"][0]["case"].clone(),
            "substitution" => raw["cases"][0]["case"] = "unknown_replacement".into(),
            "library_swap" => std::fs::write(dir.join("subject"), b"other subject").unwrap(),
            "library_rebound" | "sample_rebound" => {
                std::fs::write(dir.join("subject"), b"replacement").unwrap();
                smoke["lib_sha256"] = sha256(b"replacement").into();
                if scenario == "sample_rebound" {
                    raw["lib_sha256"] = smoke["lib_sha256"].clone();
                    raw["lib_sha256_after"] = smoke["lib_sha256"].clone();
                }
            }
            "changed_library" => raw["lib_sha256_after"] = sha256(b"changed").into(),
            "stale_sample" => {
                raw["cases"][0]["startup_samples"][1]["run_id"] = "previous-run".into();
            }
            "failed_confirmation" => {
                raw["cases"][0]["startup_samples"][2]["preload_rc"] = 23.into();
            }
            "stream_mismatch" => {
                raw["cases"][0]["startup_samples"][2]["stdout_match"] = false.into();
            }
            "stream_digest" => {
                *raw.pointer_mut("/cases/0/startup_samples/0/preload_stderr_sha256")
                    .ok_or("missing first stderr digest")? = sha256(b"unexpected").into();
            }
            "wrong_selected_sample" => {
                *raw.pointer_mut("/cases/0/selected_sample")
                    .ok_or("missing selected sample")? = 1.into();
            }
            "missing_pair" => raw["cases"][0]["startup_samples"] = serde_json::Value::Null,
            "wrong_median" => {
                raw["cases"][0]["latency_ratio_ppm"] = 1400000.into();
                raw["cases"][0]["preload_latency_ns"] = 140.into();
            }
            "wrong_range" => raw["cases"][0]["latency_ratio_range_ppm"][1] = 1500000.into(),
            "bad_provenance" => {
                std::fs::write(data.join("semantic_promotion_receipts.v1.json"), b"{}").unwrap();
            }
            _ => {}
        }
        let bytes = serde_json::to_vec(&raw)?;
        smoke["source_report_sha256"] = sha256(&bytes).into();
        std::fs::write(dir.join("raw.json"), bytes).unwrap();
        if scenario == "report_swap" {
            std::fs::write(dir.join("raw.json"), b"{}").unwrap();
        }
        let gate = &mut levels["levels"][1]["objective_gate"];
        gate["status"] = "pass".into();
        let obligations = gate["obligations"].as_array_mut().unwrap();
        let battery = obligations
            .iter_mut()
            .find(|row| row["id"] == "hardened_smoke_battery")
            .unwrap();
        battery["outcome"] = "pass".into();
        for field in [
            "run_id",
            "enforce_perf_modes",
            "source_report_sha256",
            "lib_sha256",
        ] {
            battery["actual"][field] = smoke[field].clone();
        }
        match scenario {
            "altered_scope" => battery["required_startup_cases"]["both"][0] = "unknown".into(),
            "retagged" => battery["actual"]["source_report_sha256"] = "0".repeat(64).into(),
            "blocked" | "release_blocked" => {
                smoke["summary"]["xfails"] = 1.into();
                battery["actual"]["xfails"] = 1.into();
                battery["outcome"] = "blocked".into();
                gate["status"] = "blocked".into();
            }
            "swapped" => smoke["run_id"] = "other-run".into(),
            "missing" => obligations.retain(|row| row["id"] != "perf_budget_alignment"),
            "malformed" => {
                let crt = obligations
                    .iter_mut()
                    .find(|row| row["id"] == "crt_startup_tls_proof_matrix")
                    .unwrap();
                crt["actual"]["blocked_row_count"] = "invalid".into();
            }
            _ => {}
        }
        for (file, value) in [
            ("replacement_levels.json", levels),
            ("ld_preload_smoke_summary.v1.json", smoke),
        ] {
            std::fs::write(data.join(file), value.to_string()).unwrap();
        }
        let report_path = dir.join("report.json");
        let log_path = dir.join("log.jsonl");
        let mut command = Command::new("bash");
        command.arg(dir.join("scripts/check_replacement_levels.sh"));
        if scenario.starts_with("release_") {
            let candidate = dir.join("release candidate.so");
            if scenario == "release_wrong" {
                std::fs::write(&candidate, b"different release").unwrap();
            } else if scenario != "release_missing" {
                std::fs::write(&candidate, subject).unwrap();
            }
            command.arg("--release-library").arg(candidate);
        }
        let output = command
            .env("FLC_REPLACEMENT_LEVELS_REPORT_PATH", &report_path)
            .env("FLC_REPLACEMENT_LEVELS_LOG_PATH", &log_path)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&output.stdout);
        let valid = matches!(scenario, "consistent" | "blocked" | "release_match");
        assert_eq!(output.status.success(), valid, "{scenario}: {text}");
        let outcome = if valid { "PASS" } else { "FAILED" };
        assert!(
            text.trim_end()
                .ends_with(&format!("check_replacement_levels: {outcome}"))
        );
        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(report_path).unwrap()).unwrap();
        assert_eq!(report["status"], if valid { "pass" } else { "fail" });
        if scenario == "blocked" {
            assert_eq!(report["objective_gate_status"], "blocked");
        } else if valid {
            assert_eq!(report["objective_gate_status"], "pass");
        } else {
            assert_eq!(report["objective_gate_status"], "fail");
        }
        let checks = report["script_checks"].as_array().unwrap();
        let log = std::fs::read_to_string(log_path).unwrap();
        let rows: Vec<serde_json::Value> = log
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .filter(|row: &serde_json::Value| row["source"] == "script_check")
            .collect();
        assert_eq!(checks.len(), rows.len());
        assert_eq!(checks.iter().all(|c| c["outcome"] == "pass"), valid);
        for (check, row) in checks.iter().zip(rows) {
            assert_eq!(check["id"], row["obligation_id"]);
            assert_eq!(check["outcome"], row["outcome"]);
        }
        if scenario == "malformed" {
            assert!(text.contains("validation_error") && text.contains("check_coverage"));
        }
        let rejection = match scenario {
            "release_wrong" => "release library SHA-256 differs from paired startup evidence",
            "release_missing" => "missing release library",
            "release_blocked" => "L1 release blocked by hardened_smoke_battery",
            "report_swap" => "source report SHA-256 mismatch",
            "library_swap" => "library SHA-256 mismatch",
            "library_rebound" | "changed_library" => "measured library SHA-256 mismatch",
            "sample_rebound" => "sample 1 lib_sha256 mismatch",
            "stale_sample" => "sample 2 run_id mismatch",
            "stale_executable" => "sample 1 workload SHA-256 mismatch",
            "changed_argv" => "startup command differs between modes",
            "both_replaced" => "strict/coreutils_echo: startup command differs from workload plan",
            "hardened_replaced" => {
                "hardened/hardened_uaf_heal: startup command differs from workload plan"
            }
            "stress_replaced" => "strict/stress_link_5: startup command differs from workload plan",
            "short_stress" | "long_stress" => "workload rows disagree with stress_iters",
            "mixed_program" => {
                "strict/coreutils_wc_fixture: startup executable '/usr/bin/env' differs"
            }
            "missing_compressor" | "missing_plugin" => "missing or invalid startup helper identity",
            "mixed_tar" => "strict/tar_xz_roundtrip: startup executable 'tar' differs",
            "failed_confirmation" => "sample 3 invalid preload_rc",
            "stream_mismatch" => "sample 3 stream mismatch",
            "stream_digest" => "sample 1 stderr digest mismatch",
            "missing_pair" => "expected three startup pairs",
            "wrong_median" | "wrong_selected_sample" => {
                "selected startup pair is not the measured median"
            }
            "wrong_range" => "startup ratio range mismatch",
            "bad_provenance" => "shell_validation",
            "strict_only" => "enforce_perf_modes",
            "timing_disabled" | "ratio_forged" => "paired smoke measurements at hardened/",
            "duplicate" => "duplicate smoke case",
            "partial" => "incomplete startup coverage",
            "substitution" => {
                "incomplete startup coverage for hardened: missing 1, first aa_features_abi_unknown_option"
            }
            "altered_scope" => "hardened_smoke_battery.required_startup_cases changed",
            "retagged" => "hardened_smoke_battery.actual.source_report_sha256",
            _ => continue,
        };
        assert!(text.contains(rejection), "{scenario}: {text}");
    }
    Ok(())
}

#[test]
fn gate_script_refreshes_l1_objective_gate_artifacts() {
    let root = workspace_root();
    let script = root.join("scripts/check_replacement_levels.sh");
    let report_path = unique_temp_path("replacement-levels-report", ".json");
    let log_path = unique_temp_path("replacement-levels-log", ".jsonl");

    let output = Command::new(&script)
        .env("FLC_REPLACEMENT_LEVELS_REPORT_PATH", &report_path)
        .env("FLC_REPLACEMENT_LEVELS_LOG_PATH", &log_path)
        .current_dir(&root)
        .output()
        .expect("failed to run check_replacement_levels.sh");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "check_replacement_levels.sh should pass\nstdout={stdout}\nstderr={stderr}"
    );
    assert!(
        stdout.contains("PASS: Structured L1 objective gate artifacts refreshed"),
        "gate script should report refreshed L1 artifacts\nstdout={stdout}"
    );
    assert!(
        report_path.exists(),
        "replacement-level report was not written to {:?}",
        report_path
    );
    assert!(
        log_path.exists(),
        "replacement-level log was not written to {:?}",
        log_path
    );

    let report: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&report_path).expect("failed to read replacement-level report"),
    )
    .expect("replacement-level report is not valid JSON");
    assert_eq!(
        report["bead_id"].as_str(),
        Some("bd-gtf.4"),
        "L1 gate report must be attributed to bd-gtf.4"
    );
    assert_eq!(
        report["gate_id"].as_str(),
        Some("replacement_levels_l1_gate"),
        "unexpected gate_id in replacement-level report"
    );
    assert_eq!(
        report["status"].as_str(),
        Some("pass"),
        "replacement-level consistency gate should succeed for the checked-in artifacts"
    );
    let levels: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(
            workspace_root().join("tests/conformance/replacement_levels.json"),
        )
        .expect("failed to read replacement_levels.json"),
    )
    .expect("replacement_levels.json is not valid JSON");
    let l1_objective_status = levels["levels"]
        .as_array()
        .and_then(|levels| {
            levels
                .iter()
                .find(|level| level["level"].as_str() == Some("L1"))
        })
        .and_then(|level| level["objective_gate"]["status"].as_str())
        .map(str::to_owned);
    assert_eq!(
        report["objective_gate_status"].as_str().map(str::to_owned),
        l1_objective_status,
        "replacement-level report should surface the L1 objective gate status"
    );
    let script_checks = report["script_checks"]
        .as_array()
        .expect("report.script_checks must be an array");
    assert_eq!(
        script_checks.len(),
        8,
        "expected eight script checks in report"
    );
    assert!(
        script_checks
            .iter()
            .all(|check| check["outcome"].as_str() == Some("pass")),
        "all script checks should pass for the checked-in replacement-level artifacts"
    );

    let log_lines =
        std::fs::read_to_string(&log_path).expect("failed to read replacement-level log");
    let rows: Vec<serde_json::Value> = log_lines
        .lines()
        .map(|line| serde_json::from_str(line).expect("replacement-level log row is invalid JSON"))
        .collect();
    assert!(
        !rows.is_empty(),
        "replacement-level log should contain at least one structured row"
    );
    let mut saw_l1_crt_matrix_row = false;
    for row in rows {
        if row["source"].as_str() == Some("l1_crt_startup_tls_proof_matrix") {
            saw_l1_crt_matrix_row = true;
            assert_eq!(row["bead_id"].as_str(), Some("bd-bp8fl.6.3"));
            for field in L1_CRT_REQUIRED_LOG_FIELDS {
                assert!(
                    row.get(*field).is_some(),
                    "L1 CRT proof row missing required log field {field}: {row:?}"
                );
            }
        } else {
            assert_eq!(row["bead_id"].as_str(), Some("bd-gtf.4"));
        }
        assert!(
            row["trace_id"].as_str().is_some(),
            "log row missing trace_id"
        );
        assert!(
            row["artifact_ref"].as_str().is_some(),
            "log row missing artifact_ref"
        );
    }
    assert!(
        saw_l1_crt_matrix_row,
        "replacement-level log should include L1 CRT/startup/TLS proof matrix rows"
    );

    let _ = std::fs::remove_file(report_path);
    let _ = std::fs::remove_file(log_path);
}
