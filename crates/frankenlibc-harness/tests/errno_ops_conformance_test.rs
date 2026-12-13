//! errno operations conformance test suite.
//!
//! Validates errno operations: __errno_location, strerror, strerror_r, perror.
//! Run: cargo test -p frankenlibc-harness --test errno_ops_conformance_test

use serde::Deserialize;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn repo_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crate_dir = manifest_dir
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", manifest_dir.display()))?;
    let workspace_dir = crate_dir
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", crate_dir.display()))?;
    Ok(workspace_dir.to_path_buf())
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
    expected_return: Option<i32>,
    expected_errno: i32,
    mode: String,
    #[serde(default)]
    notes: String,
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
    run: Option<DifferentialExecution>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DifferentialExecution {
    host_output: String,
    impl_output: String,
    host_parity: bool,
}

fn execute_case_via_harness(
    function: &str,
    inputs: &serde_json::Value,
    mode: &str,
) -> Result<DifferentialExecution, String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_harness"))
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

fn expected_contract_text(case: &FixtureCase) -> Result<String, String> {
    case.expected_output
        .clone()
        .or_else(|| case.expected_return.map(|value| value.to_string()))
        .ok_or_else(|| {
            format!(
                "errno_ops case {} must have expected_output or expected_return",
                case.name
            )
        })
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixture structure validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn errno_ops_fixture_exists() -> Result<(), String> {
    let path = repo_root()?.join("tests/conformance/fixtures/errno_ops.json");
    assert!(path.exists(), "errno_ops.json fixture must exist");
    Ok(())
}

#[test]
fn errno_ops_fixture_valid_schema() -> Result<(), String> {
    let fixture = load_fixture("errno_ops")?;

    assert_eq!(fixture.version, "v1");
    assert_eq!(fixture.family, "errno_ops");
    assert!(!fixture.cases.is_empty(), "Must have test cases");

    for case in &fixture.cases {
        assert!(!case.name.is_empty(), "Case name must not be empty");
        assert!(!case.function.is_empty(), "Function must not be empty");
        assert!(
            !case.spec_section.is_empty(),
            "Spec section must not be empty"
        );
        assert!(
            case.expected_output.is_some() || case.expected_return.is_some(),
            "Case {} must have expected_output or expected_return",
            case.name
        );
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Coverage validation: all errno operations have test cases
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn errno_ops_covers_errno_location() -> Result<(), String> {
    let fixture = load_fixture("errno_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    let patterns = [
        "errno_location_nonnull",
        "errno_initially_zero",
        "errno_set_read",
        "errno_thread_local",
    ];

    for pattern in patterns {
        assert!(
            case_names.iter().any(|name| name.contains(pattern)),
            "Missing test coverage for __errno_location pattern: {}",
            pattern
        );
    }
    Ok(())
}

#[test]
fn errno_ops_covers_strerror() -> Result<(), String> {
    let fixture = load_fixture("errno_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    let patterns = [
        "strerror_einval",
        "strerror_enoent",
        "strerror_eacces",
        "strerror_zero",
        "strerror_unknown",
        "strerror_negative",
    ];

    for pattern in patterns {
        assert!(
            case_names.iter().any(|name| name.contains(pattern)),
            "Missing test coverage for strerror pattern: {}",
            pattern
        );
    }
    Ok(())
}

#[test]
fn errno_ops_covers_strerror_r() -> Result<(), String> {
    let fixture = load_fixture("errno_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    let patterns = [
        "strerror_r_success",
        "strerror_r_buffer_too_small",
        "strerror_r_null",
    ];

    for pattern in patterns {
        assert!(
            case_names.iter().any(|name| name.contains(pattern)),
            "Missing test coverage for strerror_r pattern: {}",
            pattern
        );
    }
    Ok(())
}

#[test]
fn errno_ops_covers_perror() -> Result<(), String> {
    let fixture = load_fixture("errno_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    let patterns = ["perror_prefix", "perror_null", "perror_empty"];

    for pattern in patterns {
        assert!(
            case_names.iter().any(|name| name.contains(pattern)),
            "Missing test coverage for perror pattern: {}",
            pattern
        );
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Error code validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn errno_ops_error_codes_valid() -> Result<(), String> {
    let fixture = load_fixture("errno_ops")?;

    // Valid POSIX/Linux error codes that should appear
    let valid_errno_values = [
        0,  // Success
        2,  // ENOENT
        13, // EACCES
        17, // EEXIST
        22, // EINVAL
        34, // ERANGE
        42, // Custom test value
    ];

    for case in &fixture.cases {
        if case.function == "strerror" {
            let unknown = matches!(case.inputs["errnum"].as_i64(), Some(-1 | 9999));
            if unknown {
                assert_eq!(case.inputs["preset_errno"], 123, "{}", case.name);
            }
            assert_eq!(case.expected_errno, if unknown { 123 } else { 0 });
            continue;
        }
        assert!(
            valid_errno_values.contains(&case.expected_errno),
            "Case {} has unexpected errno value: {} (expected one of {:?})",
            case.name,
            case.expected_errno,
            valid_errno_values
        );
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Function grouping validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn errno_ops_function_distribution() -> Result<(), String> {
    let fixture = load_fixture("errno_ops")?;

    let mut errno_location_count = 0;
    let mut strerror_count = 0;
    let mut strerror_r_count = 0;
    let mut strerror_l_count = 0;
    let mut perror_count = 0;
    let mut constants_count = 0;
    let mut preservation_count = 0;

    for case in &fixture.cases {
        match case.function.as_str() {
            "__errno_location" => errno_location_count += 1,
            "strerror" => strerror_count += 1,
            "strerror_r" => strerror_r_count += 1,
            "strerror_l" => strerror_l_count += 1,
            "perror" => perror_count += 1,
            "errno_constants" => constants_count += 1,
            "errno_preservation" => preservation_count += 1,
            function => return Err(format!("unexpected function in fixture: {function}")),
        }
    }

    // Ensure reasonable coverage for each function
    assert!(
        errno_location_count >= 4,
        "__errno_location needs more test cases (have {})",
        errno_location_count
    );
    assert!(
        strerror_count >= 8,
        "strerror needs more test cases (have {})",
        strerror_count
    );
    assert!(
        strerror_r_count >= 2,
        "strerror_r needs more test cases (have {})",
        strerror_r_count
    );
    assert!(
        perror_count >= 2,
        "perror needs more test cases (have {})",
        perror_count
    );

    eprintln!(
        "errno_ops coverage: errno_location={}, strerror={}, strerror_r={}, strerror_l={}, perror={}, constants={}, preservation={}",
        errno_location_count,
        strerror_count,
        strerror_r_count,
        strerror_l_count,
        perror_count,
        constants_count,
        preservation_count
    );
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Mode validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn errno_ops_modes_valid() -> Result<(), String> {
    let fixture = load_fixture("errno_ops")?;

    for case in &fixture.cases {
        assert!(
            matches!(case.mode.as_str(), "both" | "strict" | "hardened"),
            "Case {} has invalid mode: {} (expected 'both', 'strict', or 'hardened')",
            case.name,
            case.mode
        );
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Case count stability
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn errno_ops_case_count_stable() -> Result<(), String> {
    let fixture = load_fixture("errno_ops")?;

    // This test ensures we don't accidentally remove test cases
    // Update this count when intentionally adding/removing cases
    const EXPECTED_MIN_CASES: usize = 20;

    assert!(
        fixture.cases.len() >= EXPECTED_MIN_CASES,
        "errno_ops fixture has {} cases, expected at least {}. \
         If cases were intentionally removed, update EXPECTED_MIN_CASES.",
        fixture.cases.len(),
        EXPECTED_MIN_CASES
    );

    eprintln!("errno_ops fixture has {} test cases", fixture.cases.len());
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Spec reference validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn errno_ops_has_spec_references() -> Result<(), String> {
    let fixture = load_fixture("errno_ops")?;

    assert!(
        !fixture.spec_reference.is_empty(),
        "errno_ops fixture must have a spec_reference"
    );

    for case in &fixture.cases {
        assert!(
            !case.spec_section.is_empty(),
            "Case {} must have a spec_section",
            case.name
        );
    }
    Ok(())
}

#[test]
fn errno_ops_fixture_executes_via_harness() -> Result<(), String> {
    let fixture = load_fixture("errno_ops")?;

    for case in &fixture.cases {
        let expected_output = expected_contract_text(case)?;
        let modes: &[&str] = if case.mode.eq_ignore_ascii_case("both") {
            &["strict", "hardened"]
        } else {
            &[case.mode.as_str()]
        };

        for mode in modes {
            let result =
                execute_case_via_harness(&case.function, &case.inputs, mode).map_err(|err| {
                    format!(
                        "errno_ops case {} ({mode}) failed to execute via harness: {err}",
                        case.name
                    )
                })?;
            assert_eq!(
                result.impl_output, expected_output,
                "fixture contract mismatch for {} ({mode})",
                case.name
            );
            assert_eq!(
                result.host_output, "SKIP",
                "errno_ops executor should stay deterministic instead of mutating host errno/stderr"
            );
            assert!(
                result.host_parity,
                "errno_ops symbolic execution should mark fixture contract parity"
            );
        }
    }
    Ok(())
}
