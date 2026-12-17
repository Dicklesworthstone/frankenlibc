//! Setjmp nested edges conformance test suite.
//!
//! Validates nested and edge non-local jump scenarios.
//! Run: cargo test -p frankenlibc-harness --test setjmp_nested_edges_conformance_test

use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

type TestResult = Result<(), String>;

fn repo_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| {
            format!(
                "failed to derive workspace root from {}",
                manifest_dir.display()
            )
        })?;
    Ok(root.to_path_buf())
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct FixtureFile {
    version: String,
    #[serde(default)]
    schema_version: String,
    #[serde(default)]
    bead: String,
    family: String,
    #[serde(default)]
    captured_at: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    seed: String,
    program_scenarios: Vec<ProgramScenario>,
    #[serde(default)]
    unsupported_scenarios: Vec<UnsupportedScenario>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ProgramScenario {
    scenario_id: String,
    source: String,
    jump_depth: i32,
    mask_state: String,
    expected: ExpectedOutcome,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ExpectedOutcome {
    strict: ModeExpectation,
    hardened: ModeExpectation,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct ModeExpectation {
    exit_code: i32,
    stdout_contains: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
struct UnsupportedScenario {
    scenario_id: String,
    modes: Vec<String>,
    jump_depth: i32,
    mask_state: String,
    expected_outcome: String,
    expected_errno: String,
    documented_semantics: String,
}

#[derive(Deserialize)]
struct Execution {
    source: String,
    mode: String,
    exit_code: i32,
    stdout: String,
    library_sha256: String,
}

fn program_expectation<'a>(
    scenario: &'a ProgramScenario,
    mode: &str,
) -> Result<&'a ModeExpectation, String> {
    match mode {
        "strict" => Ok(&scenario.expected.strict),
        "hardened" => Ok(&scenario.expected.hardened),
        other => Err(format!("unexpected mode {other}")),
    }
}

fn check_executions(scenarios: &[ProgramScenario], log: &str, pin: Option<String>) -> TestResult {
    let mut runs = BTreeMap::new();
    let mut library = pin;
    for line in log.lines() {
        let run: Execution = serde_json::from_str(line).map_err(|err| err.to_string())?;
        if run.library_sha256.len() != 64
            || !run.library_sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || library
                .as_ref()
                .is_some_and(|sha| sha != &run.library_sha256)
        {
            return Err("invalid or inconsistent setjmp library digest".into());
        }
        library = Some(run.library_sha256);
        let key = (run.source, run.mode);
        if runs.insert(key, (run.exit_code, run.stdout)).is_some() {
            return Err("duplicate setjmp execution".into());
        }
    }
    for scenario in scenarios {
        for mode in ["strict", "hardened"] {
            let expected = program_expectation(scenario, mode)?;
            let (code, stdout) = runs
                .remove(&(scenario.source.clone(), mode.to_owned()))
                .ok_or_else(|| format!("missing {} ({mode})", scenario.source))?;
            if code != expected.exit_code || !stdout.contains(&expected.stdout_contains) {
                return Err(format!(
                    "{} ({mode}) expected {} and {:?}, got {code} and {stdout:?}",
                    scenario.scenario_id, expected.exit_code, expected.stdout_contains
                ));
            }
        }
    }
    if !runs.is_empty() || scenarios.is_empty() {
        return Err("unexpected setjmp execution set".into());
    }
    Ok(())
}

fn load_fixture(name: &str) -> Result<FixtureFile, String> {
    let path = repo_root()?.join(format!("tests/conformance/fixtures/{name}.json"));
    let content = std::fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    serde_json::from_str(&content)
        .map_err(|err| format!("invalid JSON in {}: {err}", path.display()))
}

#[test]
fn setjmp_nested_edges_fixture_exists() -> TestResult {
    let path = repo_root()?.join("tests/conformance/fixtures/setjmp_nested_edges.json");
    assert!(path.exists(), "setjmp_nested_edges.json fixture must exist");
    Ok(())
}

#[test]
fn setjmp_nested_edges_fixture_valid_schema() -> TestResult {
    let fixture = load_fixture("setjmp_nested_edges")?;
    assert_eq!(fixture.version, "v1");
    assert_eq!(fixture.family, "setjmp_nested_edges");
    assert!(
        !fixture.program_scenarios.is_empty(),
        "Must have program scenarios"
    );
    for scenario in &fixture.program_scenarios {
        assert!(
            !scenario.scenario_id.is_empty(),
            "Scenario ID must not be empty"
        );
        assert!(!scenario.source.is_empty(), "Source must not be empty");
    }
    Ok(())
}

#[test]
fn setjmp_nested_edges_covers_nested_longjmp() -> TestResult {
    let fixture = load_fixture("setjmp_nested_edges")?;
    let scenario_ids: Vec<&str> = fixture
        .program_scenarios
        .iter()
        .map(|s| s.scenario_id.as_str())
        .collect();
    assert!(
        scenario_ids.iter().any(|id| id.contains("nested")),
        "Missing test coverage for nested longjmp"
    );
    Ok(())
}

#[test]
fn setjmp_nested_edges_covers_sigmask() -> TestResult {
    let fixture = load_fixture("setjmp_nested_edges")?;
    let scenario_ids: Vec<&str> = fixture
        .program_scenarios
        .iter()
        .map(|s| s.scenario_id.as_str())
        .collect();
    assert!(
        scenario_ids
            .iter()
            .any(|id| id.contains("sigmask") || id.contains("mask")),
        "Missing test coverage for sigmask handling"
    );
    Ok(())
}

#[test]
fn setjmp_nested_edges_has_depth_variants() -> TestResult {
    let fixture = load_fixture("setjmp_nested_edges")?;
    let depths: Vec<i32> = fixture
        .program_scenarios
        .iter()
        .map(|s| s.jump_depth)
        .collect();
    let has_depth_one = depths.contains(&1);
    let has_depth_two = depths.contains(&2);
    assert!(
        has_depth_one && has_depth_two,
        "Need scenarios with jump depth 1 and 2"
    );
    Ok(())
}

#[test]
fn setjmp_nested_edges_documents_unsupported() -> TestResult {
    let fixture = load_fixture("setjmp_nested_edges")?;
    assert!(
        !fixture.unsupported_scenarios.is_empty(),
        "Should document unsupported scenarios"
    );
    for scenario in &fixture.unsupported_scenarios {
        assert!(
            !scenario.documented_semantics.is_empty(),
            "Unsupported scenario {} must have documented semantics",
            scenario.scenario_id
        );
    }
    Ok(())
}

#[test]
fn setjmp_nested_edges_unsupported_covers_cross_thread() -> TestResult {
    let fixture = load_fixture("setjmp_nested_edges")?;
    let scenario_ids: Vec<&str> = fixture
        .unsupported_scenarios
        .iter()
        .map(|s| s.scenario_id.as_str())
        .collect();
    assert!(
        scenario_ids.iter().any(|id| id.contains("cross_thread")),
        "Should document cross-thread longjmp as unsupported"
    );
    Ok(())
}

#[test]
fn setjmp_nested_edges_both_modes_expected() -> TestResult {
    let fixture = load_fixture("setjmp_nested_edges")?;
    for scenario in &fixture.program_scenarios {
        assert!(
            scenario.expected.strict.exit_code == 0,
            "Scenario {} strict mode should expect success",
            scenario.scenario_id
        );
        assert!(
            scenario.expected.hardened.exit_code == 0,
            "Scenario {} hardened mode should expect success",
            scenario.scenario_id
        );
    }
    Ok(())
}

#[test]
fn setjmp_nested_edges_program_scenarios_execute_with_expected_profiles() -> TestResult {
    let fixture = load_fixture("setjmp_nested_edges")?;
    let root = repo_root()?;
    let output = Command::new(root.join("scripts/check_setjmp_native.sh"))
        .current_dir(root)
        .arg("--jsonl")
        .output()
        .map_err(|err| format!("starting native setjmp gate: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "native setjmp gate failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let log = String::from_utf8(output.stdout).map_err(|err| err.to_string())?;
    let scenarios = &fixture.program_scenarios;
    let pin = std::env::var("E2E_EXPECTED_LIBRARY_SHA256").ok();
    check_executions(scenarios, &log, pin)?;
    let (_, partial) = log.split_once('\n').ok_or("missing setjmp observations")?;
    assert!(check_executions(scenarios, partial, None).is_err());
    assert!(check_executions(scenarios, &log.repeat(2), None).is_err());
    assert!(check_executions(scenarios, &log, Some("0".repeat(64))).is_err());
    Ok(())
}

#[test]
fn setjmp_nested_edges_unsupported_modes_are_explicitly_documented() -> TestResult {
    let fixture = load_fixture("setjmp_nested_edges")?;

    for scenario in &fixture.unsupported_scenarios {
        assert!(
            !scenario.modes.is_empty(),
            "unsupported scenario {} must list modes",
            scenario.scenario_id
        );
        for mode in &scenario.modes {
            assert!(
                mode == "strict" || mode == "hardened",
                "unsupported scenario {} has invalid mode {}",
                scenario.scenario_id,
                mode
            );
        }
        assert_eq!(
            scenario.expected_outcome, "unsupported_deferred",
            "unsupported scenario {} should stay explicitly deferred",
            scenario.scenario_id
        );
        assert!(
            !scenario.expected_errno.is_empty(),
            "unsupported scenario {} must document expected_errno",
            scenario.scenario_id
        );
    }
    Ok(())
}

#[test]
fn setjmp_nested_edges_scenario_count_stable() -> TestResult {
    let fixture = load_fixture("setjmp_nested_edges")?;
    let total_scenarios = fixture.program_scenarios.len() + fixture.unsupported_scenarios.len();
    assert!(
        total_scenarios >= 3,
        "setjmp_nested_edges fixture has {} scenarios, expected at least 3",
        total_scenarios
    );
    eprintln!(
        "setjmp_nested_edges fixture has {} program + {} unsupported scenarios",
        fixture.program_scenarios.len(),
        fixture.unsupported_scenarios.len()
    );
    Ok(())
}

#[test]
fn setjmp_nested_edges_has_bead_reference() -> TestResult {
    let fixture = load_fixture("setjmp_nested_edges")?;
    assert!(
        !fixture.bead.is_empty(),
        "setjmp_nested_edges should reference a bead"
    );
    Ok(())
}
