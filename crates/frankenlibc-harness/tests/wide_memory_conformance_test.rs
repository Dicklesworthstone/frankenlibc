//! Wide memory conformance test suite.
//!
//! Validates ISO C wide memory functions: wmemcpy, wmemmove, wmemset, wmemcmp, wmemchr.
//!
//! Two execution paths are exercised against `wide_memory.json`:
//!   1. The in-process `frankenlibc_fixture_exec::execute_fixture_case` helper.
//!   2. The isolated harness subprocess (`harness conformance-matrix-case`),
//!      which mirrors how the conformance matrix runs each case for crash /
//!      timeout containment in CI.
//!
//! Run: cargo test -p frankenlibc-harness --test wide_memory_conformance_test

use frankenlibc_fixture_exec::{
    ErrorChannel, ErrorProvider, ObservedExecution, execute_fixture_case,
};
use frankenlibc_harness::conformance_matrix::{
    CaseExecution, ConformanceMatrixReport, MatrixMode, build_conformance_matrix,
    build_conformance_matrix_with_executor,
};
use frankenlibc_harness::report::ErrnoEdgeCaseReport;
use frankenlibc_harness::verify::{ErrnoCheck, ErrorVerdict, FailureField};
use frankenlibc_harness::{FixtureSet, TestRunner};
use serde::Deserialize;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn repo_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().ok_or_else(|| {
        format!(
            "harness manifest directory has no parent: {}",
            manifest_dir.display()
        )
    })?;
    let repo_root = workspace_root.parent().ok_or_else(|| {
        format!(
            "workspace root has no repository parent: {}",
            workspace_root.display()
        )
    })?;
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
    expected_output: Option<String>,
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
            let result = envelope.run.ok_or("missing wide memory child result")?;
            let process = result.runtime_mode.as_deref().ok_or("missing child mode")?;
            assert_eq!(process.pid, child_id);
            assert_eq!(process.environment.as_deref(), Some(mode));
            result.validate_host_observation(function, inputs, mode)?;
            Ok(result)
        }
        "error" => Err(envelope
            .error
            .unwrap_or_else(|| String::from("missing error payload from harness subprocess"))),
        other => Err(format!("unknown harness subprocess payload kind: {other}")),
    }
}

#[test]
fn wide_memory_fixture_exists() -> Result<(), String> {
    let path = repo_root()?.join("tests/conformance/fixtures/wide_memory.json");
    assert!(path.exists(), "wide_memory.json fixture must exist");
    Ok(())
}

#[test]
fn wide_memory_fixture_valid_schema() -> Result<(), String> {
    let fixture = load_fixture("wide_memory")?;
    assert_eq!(fixture.version, "v1");
    assert_eq!(fixture.family, "string/wide_memory");
    assert!(!fixture.cases.is_empty(), "Must have test cases");
    for case in &fixture.cases {
        assert!(!case.name.is_empty(), "Case name must not be empty");
        assert!(!case.function.is_empty(), "Function must not be empty");
        assert!(
            case.expected_output.is_some(),
            "Case {} must have expected_output",
            case.name
        );
    }
    Ok(())
}

#[test]
fn wide_memory_covers_wmemcpy() -> Result<(), String> {
    let fixture = load_fixture("wide_memory")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("wmemcpy")),
        "Missing test coverage for wmemcpy"
    );
    Ok(())
}

#[test]
fn wide_memory_covers_wmemmove() -> Result<(), String> {
    let fixture = load_fixture("wide_memory")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("wmemmove")),
        "Missing test coverage for wmemmove"
    );
    Ok(())
}

#[test]
fn wide_memory_covers_wmemset() -> Result<(), String> {
    let fixture = load_fixture("wide_memory")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("wmemset")),
        "Missing test coverage for wmemset"
    );
    Ok(())
}

#[test]
fn wide_memory_covers_wmemcmp() -> Result<(), String> {
    let fixture = load_fixture("wide_memory")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().filter(|n| n.contains("wmemcmp")).count() >= 2,
        "wmemcmp needs at least 2 test cases"
    );
    Ok(())
}

#[test]
fn wide_memory_covers_wmemchr() -> Result<(), String> {
    let fixture = load_fixture("wide_memory")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("wmemchr")),
        "Missing test coverage for wmemchr"
    );
    Ok(())
}

#[test]
fn wide_memory_modes_valid() -> Result<(), String> {
    let fixture = load_fixture("wide_memory")?;
    for case in &fixture.cases {
        assert!(
            matches!(case.mode.as_str(), "both" | "strict" | "hardened"),
            "Case {} has invalid mode: {}",
            case.name,
            case.mode
        );
    }
    Ok(())
}

#[test]
fn wide_memory_case_count_stable() -> Result<(), String> {
    let fixture = load_fixture("wide_memory")?;
    assert!(
        fixture.cases.len() >= 5,
        "wide_memory fixture has {} cases, expected at least 5",
        fixture.cases.len()
    );
    eprintln!("wide_memory fixture has {} test cases", fixture.cases.len());
    Ok(())
}

#[test]
fn wide_memory_has_spec_references() -> Result<(), String> {
    let fixture = load_fixture("wide_memory")?;
    for case in &fixture.cases {
        assert!(
            case.spec_section.contains("ISO C"),
            "Case {} spec_section should reference ISO C: {}",
            case.name,
            case.spec_section
        );
    }
    Ok(())
}

#[test]
fn wide_memory_error_codes_valid() -> Result<(), String> {
    let fixture = load_fixture("wide_memory")?;

    // Wide memory functions don't set errno
    for case in &fixture.cases {
        assert_eq!(
            case.expected_errno, 0,
            "Case {} has unexpected errno {} (wide memory functions don't set errno)",
            case.name, case.expected_errno
        );
    }
    Ok(())
}

#[test]
fn wide_memory_fixture_cases_match_execute_fixture_case() -> Result<(), String> {
    // In-process oracle: catches divergence directly from the test
    // process via the shared `frankenlibc_fixture_exec` helper.
    let fixture = load_fixture("wide_memory")?;

    for case in &fixture.cases {
        let expected_output = case
            .expected_output
            .as_deref()
            .ok_or_else(|| format!("case {} missing expected_output", case.name))?;
        let modes: &[&str] = if case.mode.eq_ignore_ascii_case("both") {
            &["strict", "hardened"]
        } else {
            &[case.mode.as_str()]
        };

        for mode in modes {
            let result =
                execute_fixture_case(&case.function, &case.inputs, mode).map_err(|err| {
                    format!(
                        "fixture case {} ({mode}) failed to execute: {err}",
                        case.name
                    )
                })?;
            assert_eq!(
                result.impl_output, expected_output,
                "fixture expected_output mismatch for {} ({mode})",
                case.name
            );
            assert!(
                result.host_parity,
                "defined host behavior diverged for {} ({mode}): host={}, impl={}",
                case.name, result.host_output, result.impl_output
            );
        }
    }

    Ok(())
}

#[test]
fn wide_memory_fixture_executes_with_host_parity_via_harness_matrix() -> Result<(), String> {
    // Isolated harness subprocess (bd-s1ew): mirrors the CI conformance
    // matrix's case dispatch path, so packaging/dispatch regressions
    // surface here even when the in-process executor passes.
    let fixture = load_fixture("wide_memory")?;

    for case in &fixture.cases {
        let expected_output = case
            .expected_output
            .as_deref()
            .ok_or_else(|| format!("case {} missing expected_output", case.name))?;
        let modes: &[&str] = if case.mode.eq_ignore_ascii_case("both") {
            &["strict", "hardened"]
        } else {
            &[case.mode.as_str()]
        };

        for mode in modes {
            let result =
                execute_case_via_harness(&case.function, &case.inputs, mode).map_err(|err| {
                    format!(
                        "wide_memory case {} ({mode}) failed to execute via harness: {err}",
                        case.name
                    )
                })?;
            assert!(
                result.run.host_parity,
                "wide_memory case {} ({mode}) lost host parity via harness: host_output={}, impl_output={}",
                case.name, result.run.host_output, result.run.impl_output
            );
            assert_eq!(
                result.run.impl_output, expected_output,
                "wide_memory case {} ({mode}) mismatched fixture output via harness",
                case.name
            );
        }
    }

    Ok(())
}

#[test]
fn wmem_replay_binds_the_call_and_its_complete_destination() -> Result<(), String> {
    let inputs = json!({"src": [11, 12, 13], "dst_len": 4, "n": 2, "preset_errno": 77});
    let valid = execute_case_via_harness("wmemcpy", &inputs, "strict")?;
    let verify =
        |row: &ObservedExecution| row.validate_host_observation("wmemcpy", &inputs, "strict");
    assert_eq!(valid.run.impl_output, "[11, 12, 0, 0]");
    assert_eq!(valid.observation.unwrap().return_value, Some(1));
    for field in [
        "library",
        "version",
        "symbol",
        "provider",
        "mode",
        "count",
        "source",
        "return",
        "seed",
        "errno",
        "host_errno",
        "tail",
        "copied",
        "missing",
    ] {
        let mut row = valid.clone();
        let call = row.host_observation.as_mut().unwrap();
        let data = call.wmem.as_mut().unwrap();
        let abi = row.observation.as_mut().unwrap();
        match field {
            "library" => call.library = "libfrankenlibc_abi.so".into(),
            "version" => call.symbol_version = "GLIBC_0".into(),
            "symbol" => call.symbol = "wmemmove".into(),
            "provider" => abi.provider = ErrorProvider::RustCore,
            "mode" => row.runtime_mode.as_mut().unwrap().before = Some("hardened".into()),
            "count" => call.input += 1,
            "source" => data.source[2] ^= 1,
            "return" => abi.return_value = Some(0),
            "seed" => abi.errno_before = Some(0),
            "errno" => abi.errno_after = Some(0),
            "host_errno" => data.host_errno_after = 0,
            "tail" => data.candidate_destination[3] = 9,
            "copied" => {
                data.candidate_destination[0] = 9;
                data.host_destination
                    .clone_from(&data.candidate_destination);
                row.run.impl_output = "[9, 12, 0, 0]".into();
                row.run.host_output.clone_from(&row.run.impl_output);
            }
            "missing" => row.host_observation = None,
            _ => unreachable!(),
        }
        assert!(verify(&row).is_err(), "{field}");
    }

    // A real disagreement is reportable, even if both destinations look right.
    let mut mismatch = valid;
    mismatch.observation.as_mut().unwrap().return_value = Some(0);
    mismatch.run.host_parity = false;
    verify(&mismatch)?;
    assert_eq!(mismatch.symbol_host_parity(), Some(false));
    Ok(())
}

fn wide_sets(mode: &str, seed: i32) -> Result<Vec<FixtureSet>, String> {
    let mut sets = Vec::new();
    for file in ["wide_string", "wide_memory"] {
        let path = repo_root()?.join(format!("tests/conformance/fixtures/{file}.json"));
        let mut set = FixtureSet::from_file(&path).map_err(|e| e.to_string())?;
        set.cases.retain(|case| {
            case.function.starts_with("wmem") && (case.mode == "both" || case.mode == mode)
        });
        for case in &mut set.cases {
            case.mode = mode.into();
            case.inputs["preset_errno"] = json!(seed);
            case.expected_errno = seed;
            case.expectations.expected_errno = Some(seed);
        }
        if !set.cases.is_empty() {
            sets.push(set);
        }
    }
    Ok(sets)
}

#[test]
fn wmem_direct_and_isolated_matrix_replay_both_errno_seeds() -> Result<(), String> {
    const CHILD: &str = "FRANKENLIBC_WMEM_TEST_MODE";
    let Ok(mode) = std::env::var(CHILD) else {
        for mode in ["strict", "hardened"] {
            let child = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "wmem_direct_and_isolated_matrix_replay_both_errno_seeds",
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
    let selected = MatrixMode::from_str_loose(&mode).unwrap();
    let runner = TestRunner::new("wmem", &mode);
    for seed in [0, 77] {
        let mut sets = wide_sets(&mode, seed)?;
        let direct: Vec<_> = sets.iter().flat_map(|set| runner.run(set)).collect();
        assert!(direct.len() >= if mode == "strict" { 19 } else { 13 });
        let matrix = build_conformance_matrix_with_executor(
            &sets,
            selected,
            "wmem",
            |name, inputs, mode| match execute_case_via_harness(name, inputs, mode) {
                Ok(row) => CaseExecution::Completed(row),
                Err(error) => CaseExecution::Error(error),
            },
        );
        assert_eq!(matrix.cases.len(), direct.len());
        for row in &direct {
            assert!(row.passed, "{row:?}");
            assert_eq!(row.observed_host_parity(), Some(true));
            let child = matrix
                .cases
                .iter()
                .find(|c| c.trace_id == row.trace_id)
                .unwrap();
            assert!(child.passed, "{child:?}");
            assert_eq!(child.host_parity, Some(true));
            assert_eq!(child.host_observation, row.host_observation);
            let call = child.host_observation.as_deref().unwrap();
            assert_eq!(call.symbol, row.symbol);
            let data = call.wmem.as_ref().unwrap();
            assert_eq!(data.host_destination, data.candidate_destination);
            assert_eq!(
                (data.host_errno_before, data.host_errno_after),
                (seed, seed)
            );
            for check in [row.errno_check.unwrap(), child.errno_check.unwrap()] {
                assert_eq!(check.verdict, ErrorVerdict::Matched);
                let abi = check.observation.unwrap();
                assert_eq!(abi.channel, ErrorChannel::Preserved);
                assert_eq!(abi.errno_before, Some(seed));
                assert_eq!(abi.errno_after, Some(seed));
            }
        }
        if mode == "strict" && seed != 0 {
            check_same_named_comparisons(&sets, &matrix)?;
        }

        let case = &mut sets[0].cases[0];
        case.expected_errno += 1;
        case.expectations.expected_errno = Some(case.expected_errno);
        let child = execute_case_via_harness(&case.function, &case.inputs, &mode)?;
        assert_eq!(
            ErrnoCheck::evaluate(case, child.observation).verdict,
            ErrorVerdict::Mismatch
        );
        let bad = runner.run(&sets[0]);
        assert_eq!(bad.iter().filter(|row| !row.passed).count(), 1);
        assert_eq!(bad[0].first_failing_field, Some(FailureField::Errno));
        let replay = build_conformance_matrix(&sets, selected, "wmem");
        assert_eq!(replay.summary.failed, 1);
        assert_eq!(replay.summary.errors, 0);
        let failure = replay.cases.iter().find(|row| !row.passed).unwrap();
        assert_eq!(failure.trace_id, bad[0].trace_id);
        assert_eq!(failure.first_failing_field, Some(FailureField::Errno));
    }
    Ok(())
}

fn check_same_named_comparisons(
    sets: &[FixtureSet],
    matrix: &ConformanceMatrixReport,
) -> Result<(), String> {
    // Both families contain wmemcmp_equal with identical returns and errno.
    // The source arrays distinguish the calls.
    let indices: Vec<_> = matrix
        .cases
        .iter()
        .enumerate()
        .filter(|(_, row)| row.case_name == "wmemcmp_equal")
        .map(|(i, _)| i)
        .collect();
    let [a, b] = indices[..] else {
        return Err("missing paired wmemcmp_equal".into());
    };
    assert_ne!(matrix.cases[a].family, matrix.cases[b].family);
    assert_eq!(matrix.cases[a].actual_output, matrix.cases[b].actual_output);
    let report = |m: &ConformanceMatrixReport| {
        ErrnoEdgeCaseReport::from_inputs(
            r#"{"symbols":[]}"#,
            sets,
            &serde_json::to_string(m).unwrap(),
        )
    };
    let valid = report(matrix)?;
    assert_eq!(
        valid.summary.covered_edge_cases as usize,
        matrix.cases.len()
    );
    for swap in [false, true] {
        let mut changed = matrix.clone();
        if swap {
            let (left, right) = changed.cases.split_at_mut(b);
            std::mem::swap(
                &mut left[a].host_observation,
                &mut right[0].host_observation,
            );
        } else {
            changed.cases[a].host_observation.as_mut().unwrap().library = "other.so".into();
        }
        let rows = report(&changed)?.rows;
        for (index, original) in matrix.cases.iter().enumerate() {
            let saved = rows
                .iter()
                .find(|r| r.trace_id == original.trace_id)
                .unwrap();
            let affected = index == a || (swap && index == b);
            let expected = if affected {
                "inconsistent_execution"
            } else {
                "covered"
            };
            assert_eq!(saved.failure_kind, expected, "{}", original.trace_id);
        }
    }
    Ok(())
}
