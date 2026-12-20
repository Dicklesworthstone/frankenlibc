//! Loader edges conformance test suite.
//!
//! Validates ELF loader edge cases: dlopen, dlsym, dlclose, dladdr, dlinfo.
//! Run: cargo test -p frankenlibc-harness --test loader_edges_conformance_test

use frankenlibc_fixture_exec::{
    ErrorChannel, HostReference, ObservedExecution, execute_observed_fixture_case,
};
use frankenlibc_harness::conformance_matrix::{
    CaseExecution, ConformanceMatrixReport, MatrixMode, build_conformance_matrix_with_executor,
};
use frankenlibc_harness::report::ErrnoEdgeCaseReport;
use frankenlibc_harness::{FixtureSet, TestRunner};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn repo_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = manifest_dir
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", manifest_dir.display()))?;
    let repo_root = crates_dir
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", crates_dir.display()))?;
    Ok(repo_root.to_path_buf())
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct FixtureFile {
    version: String,
    family: String,
    #[serde(default)]
    captured_at: String,
    #[serde(default)]
    description: String,
    cases: Vec<FixtureCase>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct FixtureCase {
    name: String,
    function: String,
    spec_section: String,
    inputs: serde_json::Value,
    #[serde(default)]
    expected_output: Option<serde_json::Value>,
    #[serde(default)]
    expected_errno: i32,
    mode: String,
    #[serde(default)]
    note: String,
}

fn load_fixture(name: &str) -> Result<FixtureFile, String> {
    let path = repo_root()?.join(format!("tests/conformance/fixtures/{name}.json"));
    let content = std::fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    serde_json::from_str(&content)
        .map_err(|err| format!("invalid JSON in {}: {err}", path.display()))
}

#[test]
fn loader_edges_fixture_exists() -> Result<(), String> {
    let path = repo_root()?.join("tests/conformance/fixtures/loader_edges.json");
    assert!(path.exists(), "loader_edges.json fixture must exist");
    Ok(())
}

#[test]
fn loader_edges_fixture_valid_schema() -> Result<(), String> {
    let fixture = load_fixture("loader_edges")?;
    assert_eq!(fixture.version, "v1");
    assert_eq!(fixture.family, "loader_edges");
    assert!(!fixture.cases.is_empty(), "Must have test cases");
    for case in &fixture.cases {
        assert!(!case.name.is_empty(), "Case name must not be empty");
        assert!(!case.function.is_empty(), "Function must not be empty");
    }
    Ok(())
}

#[test]
fn loader_edges_covers_dlopen() -> Result<(), String> {
    let fixture = load_fixture("loader_edges")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("dlopen")),
        "Missing test coverage for dlopen"
    );
    Ok(())
}

#[test]
fn loader_edges_covers_dlsym() -> Result<(), String> {
    let fixture = load_fixture("loader_edges")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("dlsym")),
        "Missing test coverage for dlsym"
    );
    Ok(())
}

#[test]
fn loader_edges_covers_dlclose() -> Result<(), String> {
    let fixture = load_fixture("loader_edges")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("dlclose")),
        "Missing test coverage for dlclose"
    );
    Ok(())
}

#[test]
fn loader_edges_covers_dladdr() -> Result<(), String> {
    let fixture = load_fixture("loader_edges")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("dladdr")),
        "Missing test coverage for dladdr"
    );
    Ok(())
}

#[test]
fn loader_edges_covers_dlinfo() -> Result<(), String> {
    let fixture = load_fixture("loader_edges")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("dlinfo")),
        "Missing test coverage for dlinfo"
    );
    Ok(())
}

#[test]
fn loader_edges_has_strict_and_hardened() -> Result<(), String> {
    let fixture = load_fixture("loader_edges")?;
    let strict_count = fixture.cases.iter().filter(|c| c.mode == "strict").count();
    let hardened_count = fixture
        .cases
        .iter()
        .filter(|c| c.mode == "hardened")
        .count();
    assert!(
        strict_count >= 1,
        "loader_edges needs at least 1 strict mode case"
    );
    assert!(
        hardened_count >= 1,
        "loader_edges needs at least 1 hardened mode case"
    );
    Ok(())
}

#[test]
fn loader_edges_modes_valid() -> Result<(), String> {
    let fixture = load_fixture("loader_edges")?;
    for case in &fixture.cases {
        assert!(
            case.mode == "both" || case.mode == "strict" || case.mode == "hardened",
            "Case {} has invalid mode: {}",
            case.name,
            case.mode
        );
    }
    Ok(())
}

#[test]
fn loader_edges_case_count_stable() -> Result<(), String> {
    let fixture = load_fixture("loader_edges")?;
    assert!(
        fixture.cases.len() >= 5,
        "loader_edges fixture has {} cases, expected at least 5",
        fixture.cases.len()
    );
    eprintln!(
        "loader_edges fixture has {} test cases",
        fixture.cases.len()
    );
    Ok(())
}

#[test]
fn loader_edges_has_spec_references() -> Result<(), String> {
    let fixture = load_fixture("loader_edges")?;
    for case in &fixture.cases {
        assert!(
            case.spec_section.contains("POSIX") || case.spec_section.contains("GNU"),
            "Case {} spec_section should reference POSIX or GNU: {}",
            case.name,
            case.spec_section
        );
    }
    Ok(())
}

/// Normalize a fixture's `expected_output` JSON value (which may be a
/// string, number, or boolean) to the string form the differential
/// executor emits, so the comparison matches across case types.
fn expected_output_to_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn check_result(case: &FixtureCase, mode: &str, row: &ObservedExecution) -> Result<(), String> {
    row.validate_host_observation(&case.function, &case.inputs, mode)?;
    let expected = case
        .expected_output
        .as_ref()
        .map(expected_output_to_string)
        .ok_or_else(|| format!("case {} missing expected_output", case.name))?;
    assert_eq!(row.run.impl_output, expected, "{} ({mode})", case.name);
    if case.function == "dlclose" && case.inputs["handle"] == "already_closed_handle" {
        assert_eq!(row.symbol_host_parity(), None);
        assert_eq!(
            HostReference::from_output(&row.run.host_output),
            HostReference::CandidateOnly
        );
        assert_eq!(
            row.observation.unwrap().channel,
            ErrorChannel::Dlerror { pending: false }
        );
        assert!(
            row.run
                .note
                .as_deref()
                .is_some_and(|s| s.contains("policy"))
        );
    } else {
        assert_eq!(
            row.symbol_host_parity(),
            Some(true),
            "{} ({mode}): {row:?}",
            case.name
        );
    }
    Ok(())
}

#[test]
fn loader_edges_fixture_cases_match_execute_fixture_case() -> Result<(), String> {
    // The ABI policy is process-wide. Run each mode in a pristine test process.
    const CHILD: &str = "FRANKENLIBC_LOADER_EDGES_TEST_MODE";
    let Ok(mode) = std::env::var(CHILD) else {
        for mode in ["strict", "hardened"] {
            let child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "loader_edges_fixture_cases_match_execute_fixture_case",
                ])
                .env(CHILD, mode)
                .env("FRANKENLIBC_MODE", mode)
                .output()
                .map_err(|e| e.to_string())?;
            let stdout = String::from_utf8_lossy(&child.stdout);
            assert!(
                child.status.success() && stdout.contains("test result: ok. 1 passed;"),
                "{mode}: {stdout}\n{}",
                String::from_utf8_lossy(&child.stderr)
            );
        }
        return Ok(());
    };
    let fixture = load_fixture("loader_edges")?;
    for case in &fixture.cases {
        if case.mode == mode || case.mode == "both" {
            let row = execute_observed_fixture_case(&case.function, &case.inputs, &mode)?;
            check_result(case, &mode, &row)?;
        }
    }
    // Both execution orders must retain the successful one-close control.
    let mut sets = Vec::new();
    for file in ["loader_edges", "dlfcn_ops"] {
        let path = repo_root()?.join(format!("tests/conformance/fixtures/{file}.json"));
        let mut set = FixtureSet::from_file(&path).map_err(|e| e.to_string())?;
        set.cases
            .retain(|c| c.function == "dlclose" && c.mode == mode);
        assert_eq!(set.cases.len(), 1);
        sets.push(set);
    }
    let runner = TestRunner::new("loader", &mode);
    for _ in 0..2 {
        for set in &sets {
            let mut row = runner.run(set).pop().unwrap();
            assert!(row.passed, "{row:?}");
            if set.family == "loader_edges" {
                assert_eq!(row.observed_host_parity(), None);
                row.host_parity = Some(true);
                row.host_output = Some("0".into());
                assert_eq!(row.observed_host_parity(), None);
            } else {
                assert_eq!(row.observed_host_parity(), Some(true));
            }
        }
        sets.reverse();
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Isolated harness subprocess coverage (bd-k2d8)
// ---------------------------------------------------------------------------
//
// Each fixture case is also dispatched through the
// `harness conformance-matrix-case` subprocess that the CI conformance
// matrix uses, so packaging/dispatch regressions surface here even when
// the in-process executor still passes.

#[derive(Debug, Deserialize)]
struct MatrixCaseEnvelope {
    kind: String,
    #[serde(default)]
    run: Option<ObservedExecution>,
    #[serde(default)]
    error: Option<String>,
}

fn execute_case_via_harness(
    function: &str,
    inputs: &serde_json::Value,
    mode: &str,
) -> Result<ObservedExecution, String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_harness"))
        .env("FRANKENLIBC_MODE", mode)
        .arg("conformance-matrix-case")
        .arg("--function")
        .arg(function)
        .arg("--mode")
        .arg(mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to spawn harness subprocess: {err}"))?;

    let payload =
        serde_json::to_vec(inputs).map_err(|err| format!("failed to serialize inputs: {err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin
            .write_all(&payload)
            .map_err(|err| format!("failed to write subprocess stdin: {err}"))?;
    }

    let child_id = child.id();
    let output = child
        .wait_with_output()
        .map_err(|err| format!("failed to wait on harness subprocess: {err}"))?;
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        return Err(format!(
            "harness subprocess exited with status {:?}: {}",
            output.status.code(),
            stderr
        ));
    }

    let envelope: MatrixCaseEnvelope = serde_json::from_slice(&output.stdout)
        .map_err(|err| format!("invalid harness subprocess payload: {err}"))?;
    match envelope.kind.as_str() {
        "ok" => {
            let row = envelope.run.ok_or("missing child result")?;
            let process = row.runtime_mode.as_deref().ok_or("missing child mode")?;
            assert_eq!(process.pid, child_id);
            assert!(process.matches(mode));
            row.validate_host_observation(function, inputs, mode)?;
            Ok(row)
        }
        "error" => Err(envelope
            .error
            .unwrap_or_else(|| String::from("missing error payload from harness subprocess"))),
        other => Err(format!("unknown harness subprocess payload kind: {other}")),
    }
}

#[test]
fn loader_edges_fixture_executes_with_host_parity_via_harness_matrix() -> Result<(), String> {
    let fixture = load_fixture("loader_edges")?;

    for case in &fixture.cases {
        let modes: &[&str] = if case.mode.eq_ignore_ascii_case("both") {
            &["strict", "hardened"]
        } else {
            &[case.mode.as_str()]
        };

        for mode in modes {
            let result =
                execute_case_via_harness(&case.function, &case.inputs, mode).map_err(|err| {
                    format!(
                        "loader_edges case {} ({mode}) failed to execute via harness: {err}",
                        case.name
                    )
                })?;
            check_result(case, mode, &result)?;
        }
    }
    Ok(())
}

#[test]
fn dlclose_policy_rows_survive_the_matrix_without_claiming_host_parity() -> Result<(), String> {
    let path = repo_root()?.join("tests/conformance/fixtures/loader_edges.json");
    let mut set = FixtureSet::from_file(&path).map_err(|e| e.to_string())?;
    set.cases.retain(|case| case.function == "dlclose");
    let sets = [set];
    let mut matrix = build_conformance_matrix_with_executor(
        &sets,
        MatrixMode::Both,
        "loader",
        |name, inputs, mode| match execute_case_via_harness(name, inputs, mode) {
            Ok(row) => CaseExecution::Completed(row),
            Err(error) => CaseExecution::Error(error),
        },
    );
    assert_eq!(matrix.cases.len(), 2);
    for mode in ["strict", "hardened"] {
        let row = matrix.cases.iter().find(|r| r.mode == mode).unwrap();
        assert!(row.passed, "{row:?}");
        assert_eq!(row.host_parity, None);
        assert_eq!(row.host_output.as_deref(), Some("SKIP"));
    }
    let report = |m: &ConformanceMatrixReport| {
        ErrnoEdgeCaseReport::from_inputs(
            r#"{"symbols":[]}"#,
            &sets,
            &serde_json::to_string(m).unwrap(),
        )
    };
    assert_eq!(report(&matrix)?.summary.covered_edge_cases, 2);
    matrix.cases[0].host_output = Some("0".into());
    matrix.cases[0].host_parity = Some(true);
    let forged = report(&matrix)?;
    assert_eq!(forged.summary.covered_edge_cases, 1);
    let affected = forged
        .rows
        .iter()
        .find(|r| r.trace_id == matrix.cases[0].trace_id)
        .unwrap();
    assert_eq!(affected.failure_kind, "inconsistent_execution");
    Ok(())
}
