//! C23 stdbit.h operation conformance test suite.
//!
//! Validates executable fixture coverage for representative unsigned integer bit operations.
//! Run: cargo test -p frankenlibc-harness --test stdbit_ops_conformance_test

use frankenlibc_fixture_exec::{ErrorChannel, ObservedExecution, execute_observed_fixture_case};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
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
    #[serde(default)]
    spec_reference: String,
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

#[derive(Debug, Deserialize)]
struct MatrixCaseEnvelope {
    kind: String,
    #[serde(default)]
    run: Option<ObservedExecution>,
    #[serde(default)]
    error: Option<String>,
}

fn load_fixture() -> Result<FixtureFile, String> {
    let path = repo_root().join("tests/conformance/fixtures/stdbit_ops.json");
    let content = std::fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    serde_json::from_str(&content)
        .map_err(|err| format!("invalid JSON in {}: {err}", path.display()))
}

fn execute_case_via_harness(
    function: &str,
    inputs: &serde_json::Value,
    mode: &str,
) -> Result<ObservedExecution, String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_harness"))
        .arg("conformance-matrix-case")
        .arg("--function")
        .arg(function)
        .arg("--mode")
        .arg(mode)
        .env("FRANKENLIBC_MODE", mode)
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
        "ok" => envelope
            .run
            .ok_or_else(|| String::from("missing run payload from harness subprocess")),
        "error" => Err(envelope
            .error
            .unwrap_or_else(|| String::from("missing error payload from harness subprocess"))),
        other => Err(format!("unknown harness subprocess payload kind: {other}")),
    }
}

#[test]
fn stdbit_ops_fixture_exists() {
    let path = repo_root().join("tests/conformance/fixtures/stdbit_ops.json");
    assert!(path.exists(), "stdbit_ops.json fixture must exist");
}

#[test]
fn stdbit_ops_fixture_valid_schema() -> Result<(), String> {
    let fixture = load_fixture()?;

    assert_eq!(fixture.version, "v1");
    assert_eq!(fixture.family, "stdbit/ops");
    assert!(
        !fixture.description.is_empty(),
        "fixture should describe its scope"
    );
    assert!(
        fixture.spec_reference.contains("C23"),
        "fixture should cite the C23 stdbit contract"
    );
    assert!(!fixture.cases.is_empty(), "fixture must have test cases");

    for case in &fixture.cases {
        assert!(!case.name.is_empty(), "case name must not be empty");
        assert!(!case.function.is_empty(), "function must not be empty");
        assert!(
            case.function.starts_with("stdc_"),
            "case {} should target a stdbit function",
            case.name
        );
        assert!(
            case.spec_section.contains("C23"),
            "case {} spec_section should reference C23: {}",
            case.name,
            case.spec_section
        );
        assert!(
            case.expected_output.is_some(),
            "case {} must have expected_output",
            case.name
        );
        assert_eq!(case.expected_errno, 0, "stdbit cases do not set errno");
        assert_eq!(case.mode, "both", "stdbit cases should run in both modes");
    }

    Ok(())
}

#[test]
fn stdbit_ops_covers_unsigned_integer_operations() -> Result<(), String> {
    let fixture = load_fixture()?;
    let functions: BTreeSet<&str> = fixture
        .cases
        .iter()
        .map(|case| case.function.as_str())
        .collect();
    let operations = [
        "leading_zeros",
        "leading_ones",
        "trailing_zeros",
        "trailing_ones",
        "first_leading_zero",
        "first_leading_one",
        "first_trailing_zero",
        "first_trailing_one",
        "count_ones",
        "count_zeros",
        "has_single_bit",
        "bit_width",
        "bit_floor",
        "bit_ceil",
    ];
    let suffixes = ["uc", "us", "ui", "ul", "ull"];

    for suffix in suffixes {
        for operation in operations {
            let function = format!("stdc_{operation}_{suffix}");
            assert!(
                functions.contains(function.as_str()),
                "missing stdbit fixture coverage for {function}"
            );
        }
    }

    Ok(())
}

#[test]
fn stdbit_ops_fixture_cases_match_execute_fixture_case() -> Result<(), String> {
    let fixture = load_fixture()?;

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
            let result = execute_observed_fixture_case(&case.function, &case.inputs, mode)
                .map_err(|err| {
                    format!(
                        "fixture case {} ({mode}) failed to execute: {err}",
                        case.name
                    )
                })?;
            assert_eq!(
                result.run.impl_output, expected_output,
                "fixture expected_output mismatch for {} ({mode})",
                case.name
            );
            check_observation(&result, case, mode, expected_output)?;
        }
    }

    Ok(())
}

#[test]
fn stdbit_ops_fixture_cases_match_harness_matrix_execution() -> Result<(), String> {
    let fixture = load_fixture()?;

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
                        "fixture case {} ({mode}) failed harness matrix execution: {err}",
                        case.name
                    )
                })?;
            assert_eq!(
                result.run.impl_output, expected_output,
                "fixture expected_output mismatch through harness matrix for {} ({mode})",
                case.name
            );
            check_observation(&result, case, mode, expected_output)?;
        }
    }

    Ok(())
}

fn check_observation(
    result: &ObservedExecution,
    case: &FixtureCase,
    mode: &str,
    expected: &str,
) -> Result<(), String> {
    result.validate_host_observation(&case.function, &case.inputs, mode)?;
    let host = result.host_observation.as_ref().ok_or("no stdbit host")?;
    assert_eq!(host.symbol, case.function);
    assert_eq!(host.mode, mode);
    assert_eq!(host.symbol_version, "GLIBC_2.39");
    assert!(Path::new(&host.library).ends_with("libc.so.6"));
    assert_eq!(
        host.input,
        i128::from(case.inputs["value"].as_u64().unwrap())
    );
    assert_eq!(host.result.to_string(), expected);
    assert_eq!(result.run.host_output, expected);
    assert_eq!(result.run.observed_host_parity(), Some(true));
    let obs = result.observation.ok_or("no stdbit errno capture")?;
    assert_eq!(obs.channel, ErrorChannel::Preserved);
    assert_eq!(obs.errno_before, Some(0));
    assert_eq!(obs.errno_after, Some(0));
    assert_eq!(
        obs.return_value.map(|v| i128::from(v as u64)),
        Some(host.result)
    );
    Ok(())
}

#[test]
fn host_replay_rejects_a_copied_result_and_wrong_provider() -> Result<(), String> {
    let function = "stdc_bit_floor_ull";
    let inputs = serde_json::json!({"value": u64::MAX, "preset_errno": 123});
    let mut result = execute_observed_fixture_case(function, &inputs, "strict")?;
    let validate = |r: &ObservedExecution| r.validate_host_observation(function, &inputs, "strict");
    validate(&result)?;
    assert_eq!(result.run.host_output, (1_u64 << 63).to_string());
    assert_eq!(result.observation.unwrap().errno_after, Some(123));
    let original = result.host_observation.take().ok_or("missing host")?;
    assert!(validate(&result).is_err());
    let mut foreign = original.clone();
    foreign.library = "libfrankenlibc_abi.so".into();
    result.host_observation = Some(foreign);
    assert!(validate(&result).is_err());
    result.host_observation = Some(original);
    result.run.impl_output = "7".into();
    result.run.host_parity = false;
    assert!(validate(&result).is_err(), "raw return contradicts output");
    result.observation.as_mut().unwrap().return_value = Some(7);
    validate(&result)?;
    assert_eq!(result.run.observed_host_parity(), Some(false));
    result.run.host_output.clone_from(&result.run.impl_output);
    result.run.host_parity = true;
    result.host_observation.as_mut().unwrap().result = 7;
    assert!(validate(&result).is_err());
    Ok(())
}

#[test]
fn bit_ceil_checks_the_last_power_and_overflow_against_glibc() -> Result<(), String> {
    for (suffix, width) in [("uc", 8), ("us", 16), ("ui", 32), ("ul", 64), ("ull", 64)] {
        let function = format!("stdc_bit_ceil_{suffix}");
        let limit = 1_u64 << (width - 1);
        for value in [limit, limit + 1] {
            let inputs = serde_json::json!({"value": value});
            let observed = execute_observed_fixture_case(&function, &inputs, "strict")?;
            observed.validate_host_observation(&function, &inputs, "strict")?;
            let expected = if value == limit { limit } else { 0 };
            assert_eq!(observed.run.impl_output, expected.to_string());
            assert_eq!(observed.run.host_output, expected.to_string());
            assert_eq!(observed.run.observed_host_parity(), Some(true));
        }
        if width < 64 {
            let invalid = serde_json::json!({"value": 1_u64 << width});
            assert!(execute_observed_fixture_case(&function, &invalid, "strict").is_err());
        }
    }
    Ok(())
}
