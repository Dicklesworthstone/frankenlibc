//! Internet address operations conformance test suite.
//!
//! Validates POSIX arpa/inet.h functions: htons, htonl, ntohs, ntohl, inet_addr, inet_pton, inet_ntop.
//! Run: cargo test -p frankenlibc-harness --test inet_ops_conformance_test

use frankenlibc_fixture_exec::{ErrorChannel, ObservedExecution, execute_observed_fixture_case};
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

fn load_fixture(name: &str) -> Result<FixtureFile, String> {
    let path = repo_root()?.join(format!("tests/conformance/fixtures/{name}.json"));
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
            let run = envelope.run.ok_or("missing child result")?;
            let process = run.runtime_mode.as_deref().ok_or("missing child mode")?;
            assert_eq!(process.pid, child_id);
            assert_eq!(process.environment.as_deref(), Some(mode));
            run.validate_host_observation(function, inputs, mode)?;
            Ok(run)
        }
        "error" => Err(envelope
            .error
            .unwrap_or_else(|| String::from("missing error payload from harness subprocess"))),
        other => Err(format!("unknown harness subprocess payload kind: {other}")),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixture structure validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn inet_ops_fixture_exists() -> Result<(), String> {
    let path = repo_root()?.join("tests/conformance/fixtures/inet_ops.json");
    assert!(path.exists(), "inet_ops.json fixture must exist");
    Ok(())
}

#[test]
fn inet_ops_fixture_valid_schema() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;

    assert_eq!(fixture.version, "v1");
    assert_eq!(fixture.family, "inet");
    assert!(
        !fixture.description.is_empty(),
        "fixture should describe its scope"
    );
    assert!(
        !fixture.spec_reference.is_empty(),
        "fixture should include top-level spec reference"
    );
    assert!(!fixture.cases.is_empty(), "Must have test cases");

    for case in &fixture.cases {
        assert!(!case.name.is_empty(), "Case name must not be empty");
        assert!(!case.function.is_empty(), "Function must not be empty");
        assert!(
            !case.spec_section.is_empty(),
            "Spec section must not be empty"
        );
        assert!(
            case.expected_output.is_some(),
            "Case {} must have expected_output",
            case.name
        );
    }

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Coverage validation: byte order macros
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn inet_ops_covers_htons() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    assert!(
        case_names.iter().filter(|n| n.contains("htons")).count() >= 2,
        "htons needs at least 2 test cases"
    );

    Ok(())
}

#[test]
fn inet_ops_covers_htonl() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    assert!(
        case_names.iter().any(|name| name.contains("htonl")),
        "Missing test coverage for htonl"
    );

    Ok(())
}

#[test]
fn inet_ops_covers_ntohs() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    assert!(
        case_names.iter().any(|name| name.contains("ntohs")),
        "Missing test coverage for ntohs"
    );

    Ok(())
}

#[test]
fn inet_ops_covers_ntohl() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    assert!(
        case_names.iter().any(|name| name.contains("ntohl")),
        "Missing test coverage for ntohl"
    );

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Coverage validation: address conversion functions
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn inet_ops_covers_inet_addr() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    assert!(
        case_names
            .iter()
            .filter(|n| n.contains("inet_addr"))
            .count()
            >= 2,
        "inet_addr needs at least 2 test cases"
    );

    Ok(())
}

#[test]
fn inet_ops_covers_inet_pton() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    assert!(
        case_names
            .iter()
            .filter(|n| n.contains("inet_pton"))
            .count()
            >= 2,
        "inet_pton needs at least 2 test cases (v4 and v6)"
    );

    Ok(())
}

#[test]
fn inet_ops_covers_inet_ntop() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    assert!(
        case_names.iter().any(|name| name.contains("inet_ntop")),
        "Missing test coverage for inet_ntop"
    );

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// IPv4/IPv6 coverage
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn inet_ops_covers_ipv4_and_ipv6() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    assert!(
        case_names.iter().any(|n| n.contains("v4")),
        "inet_ops must test IPv4 addresses"
    );
    assert!(
        case_names.iter().any(|n| n.contains("v6")),
        "inet_ops must test IPv6 addresses"
    );

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Error code validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn inet_ops_error_codes_valid() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;

    // inet functions generally don't set errno
    let valid_errno_values = [0];

    for case in &fixture.cases {
        assert!(
            valid_errno_values.contains(&case.expected_errno),
            "Case {} has unexpected errno value: {} (inet functions don't set errno)",
            case.name,
            case.expected_errno,
        );
    }

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Mode validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn inet_ops_modes_valid() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;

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
fn inet_ops_case_count_stable() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;

    const EXPECTED_MIN_CASES: usize = 12;

    assert!(
        fixture.cases.len() >= EXPECTED_MIN_CASES,
        "inet_ops fixture has {} cases, expected at least {}",
        fixture.cases.len(),
        EXPECTED_MIN_CASES
    );

    eprintln!("inet_ops fixture has {} test cases", fixture.cases.len());

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Error path coverage
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn inet_ops_covers_error_paths() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    assert!(
        case_names.iter().any(|n| n.contains("invalid")),
        "inet_ops must test invalid address parsing"
    );

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Spec compliance
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn inet_ops_has_posix_references() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;

    for case in &fixture.cases {
        assert!(
            case.spec_section.contains("POSIX"),
            "Case {} spec_section should reference POSIX: {}",
            case.name,
            case.spec_section
        );
    }

    Ok(())
}

#[test]
fn inet_ops_fixture_executes_via_isolated_harness() -> Result<(), String> {
    let fixture = load_fixture("inet_ops")?;

    for case in fixture.cases {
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
                        "fixture case {} ({mode}) failed to execute through harness: {err}",
                        case.name
                    )
                })?;
            assert_eq!(
                result.run.impl_output, expected_output,
                "fixture expected_output mismatch for {} ({mode})",
                case.name
            );
            assert!(
                result.run.host_parity,
                "executor reported parity failure for {} ({mode})",
                case.name
            );
            let error = result.observation.ok_or("no ABI error measurement")?;
            assert_eq!(error.errno_after, Some(case.expected_errno));
            let host = result.host_observation.ok_or("no host measurement")?;
            let inet = host.inet.ok_or("no inet effects")?;
            assert_eq!(inet.host_destination, inet.candidate_destination);
            match case.name.as_str() {
                "inet_pton_v4_loopback" => assert_eq!(inet.host_destination, [127, 0, 0, 1]),
                "inet_pton_v4_invalid" => assert_eq!(inet.host_destination, [0xa5; 4]),
                "inet_pton_v6_loopback" => {
                    assert_eq!(inet.host_destination, 1u128.to_be_bytes());
                }
                _ => {}
            }
        }
    }

    Ok(())
}

#[test]
fn inet_replay_rejects_substituted_results_even_with_equal_return_codes() -> Result<(), String> {
    let inputs = json!({"af": 2, "src": "127.0.0.1", "preset_errno": 77});
    let valid = execute_case_via_harness("inet_pton", &inputs, "strict")?;
    let verify =
        |row: &ObservedExecution| row.validate_host_observation("inet_pton", &inputs, "strict");
    let mut wrong = valid.clone();
    wrong.host_observation = None;
    assert!(verify(&wrong).is_err());
    for field in [
        "library",
        "version",
        "source",
        "host",
        "candidate",
        "both",
        "errno",
        "mode",
    ] {
        let mut row = valid.clone();
        let call = row.host_observation.as_mut().unwrap();
        let bytes = call.inet.as_mut().unwrap();
        match field {
            "library" => call.library = "libfrankenlibc_abi.so".into(),
            "version" => call.symbol_version = "GLIBC_0".into(),
            "source" => bytes.source[0] = b'9',
            "host" => bytes.host_destination[0] ^= 1,
            "candidate" => bytes.candidate_destination[0] ^= 1,
            "both" => {
                bytes.candidate_destination[0] ^= 1;
                bytes
                    .host_destination
                    .clone_from(&bytes.candidate_destination);
            }
            "errno" => row.observation.as_mut().unwrap().errno_after = Some(0),
            "mode" => row.runtime_mode.as_mut().unwrap().before = Some("hardened".into()),
            _ => unreachable!(),
        }
        assert!(verify(&row).is_err(), "{field}");
    }
    let other = json!({"af": 2, "src": "127.0.0.2", "preset_errno": 77});
    let swapped = execute_case_via_harness("inet_pton", &other, "strict")?;
    assert_eq!(swapped.run.impl_output, valid.run.impl_output);
    assert!(verify(&swapped).is_err());
    let order = execute_case_via_harness("htons", &json!({"v": 80}), "strict")?;
    assert!(
        order
            .validate_host_observation("ntohs", &json!({"v": 80}), "strict")
            .is_err()
    );
    Ok(())
}

#[test]
fn inet_direct_isolated_and_matrix_agree_in_each_process_mode() -> Result<(), String> {
    const CHILD: &str = "FRANKENLIBC_INET_TEST_MODE";
    let Ok(mode) = std::env::var(CHILD) else {
        for mode in ["strict", "hardened"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "inet_direct_isolated_and_matrix_agree_in_each_process_mode",
                ])
                .env(CHILD, mode)
                .env("FRANKENLIBC_MODE", mode)
                .output()
                .map_err(|e| e.to_string())?;
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("test result: ok. 1 passed;"),
                "{mode}: {stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        return Ok(());
    };
    let selected = MatrixMode::from_str_loose(&mode).unwrap();
    let raw = include_str!("../../../tests/conformance/fixtures/inet_ops.json");
    check_saved_inet_matrix(raw, selected)?;
    let runner = TestRunner::new("inet", &mode);
    for seed in [0, 77] {
        let mut fixture: serde_json::Value = serde_json::from_str(raw).unwrap();
        let cases = fixture["cases"].as_array_mut().unwrap();
        for case in cases.iter_mut() {
            case["inputs"]["preset_errno"] = json!(seed);
            case["expected_errno"] = json!(seed);
        }
        for (name, function, args, expected, errno) in [
            (
                "bad_af",
                "inet_pton",
                json!({"af": -1, "src": "127.0.0.1"}),
                "-1",
                97, // Linux EAFNOSUPPORT
            ),
            (
                "short",
                "inet_ntop",
                json!({"af": 2, "src": [127,0,0,1], "size": 9}),
                "NULL",
                28, // Linux ENOSPC
            ),
            (
                "exact",
                "inet_ntop",
                json!({"af": 2, "src": [127,0,0,1], "size": 10}),
                "127.0.0.1",
                seed,
            ),
            (
                "v6",
                "inet_ntop",
                json!({"af": 10, "src": 1u128.to_be_bytes()}),
                "::1",
                seed,
            ),
        ] {
            let mut case = json!({"name": name, "function": function, "inputs": args, "mode": "both",
                "expected_output": expected, "expected_errno": errno, "spec_section": "POSIX inet"});
            case["inputs"]["preset_errno"] = json!(seed);
            cases.push(case);
        }
        let set = FixtureSet::from_json(&fixture.to_string()).map_err(|e| e.to_string())?;
        let direct = runner.run(&set);
        assert_eq!(direct.len(), set.cases.len());
        let matrix = build_conformance_matrix_with_executor(
            std::slice::from_ref(&set),
            selected,
            "inet",
            |name, inputs, mode| match execute_case_via_harness(name, inputs, mode) {
                Ok(row) => CaseExecution::Completed(row),
                Err(error) => CaseExecution::Error(error),
            },
        );
        assert_eq!(matrix.cases.len(), direct.len());
        for (case, row) in set.cases.iter().zip(&direct) {
            assert!(row.passed, "{row:?}");
            assert_eq!(row.observed_host_parity(), Some(true));
            let isolated = matrix
                .cases
                .iter()
                .find(|r| r.trace_id == row.trace_id)
                .unwrap();
            assert!(isolated.passed, "{isolated:?}");
            assert_eq!(isolated.host_observation, row.host_observation);
            assert_eq!(isolated.host_parity, Some(true));
            let check = isolated.errno_check.unwrap();
            assert_eq!(check.verdict, ErrorVerdict::Matched);
            let observed = check.observation.unwrap();
            assert_eq!(observed.errno_before, Some(seed));
            assert_eq!(observed.errno_after, Some(case.expected_errno));
            assert_eq!(
                observed.channel,
                if matches!(case.name.as_str(), "bad_af" | "short") {
                    ErrorChannel::Errno
                } else {
                    ErrorChannel::Preserved
                }
            );
        }

        // Change just the expectation, leaving every operand intact.
        fixture["cases"][0]["expected_errno"] = json!(seed + 1);
        let changed = FixtureSet::from_json(&fixture.to_string()).map_err(|e| e.to_string())?;
        let bad = runner.run(&changed);
        assert_eq!(bad.iter().filter(|row| !row.passed).count(), 1);
        assert_eq!(bad[0].first_failing_field, Some(FailureField::Errno));
        let only = &changed.cases[0];
        let child = execute_case_via_harness(&only.function, &only.inputs, &mode)?;
        assert_eq!(
            ErrnoCheck::evaluate(only, child.observation).verdict,
            ErrorVerdict::Mismatch
        );
        let replay = build_conformance_matrix(&[changed], selected, "inet");
        assert_eq!(replay.summary.failed, 1);
        assert_eq!(replay.summary.errors, 0);
        let failed = replay.cases.iter().find(|r| !r.passed).unwrap();
        assert_eq!(failed.trace_id, bad[0].trace_id);
        assert_eq!(failed.first_failing_field, Some(FailureField::Errno));
    }
    for (name, bad) in [
        ("htons", json!({"v": 65536})),
        ("inet_ntop", json!({"af": 2, "src": [127]})),
        ("inet_ntop", json!({"af": 10, "src": [0,0,0,0]})),
        ("inet_pton", json!({"af": 2, "src": "x\0y"})),
    ] {
        assert!(execute_observed_fixture_case(name, &bad, &mode).is_err());
    }
    Ok(())
}

// Each family has the same case name, return code and errno. Only the
// operands and the bytes written distinguish these three successful parses.
fn check_saved_inet_matrix(raw: &str, mode: MatrixMode) -> Result<(), String> {
    let mut template = FixtureSet::from_json(raw).map_err(|e| e.to_string())?;
    template.cases.retain(|c| c.name == "inet_pton_v4_loopback");
    assert_eq!(template.cases.len(), 1);
    let sets = [1, 2, 3].map(|last| {
        let mut set = template.clone();
        set.family = format!("inet_{last}");
        set.cases[0].mode = mode.as_str().into();
        set.cases[0].inputs["src"] = json!(format!("127.0.0.{last}"));
        set
    });
    let matrix = build_conformance_matrix(&sets, mode, "inet");
    let report = |m: &ConformanceMatrixReport| {
        ErrnoEdgeCaseReport::from_inputs(
            r#"{"symbols":[]}"#,
            &sets,
            &serde_json::to_string(m).unwrap(),
        )
    };
    assert_eq!(report(&matrix)?.summary.covered_edge_cases, 3);
    for field in ["swap", "provider", "mode", "missing"] {
        let mut changed = matrix.clone();
        let (first, rest) = changed.cases.split_first_mut().unwrap();
        match field {
            "swap" => std::mem::swap(&mut first.host_observation, &mut rest[0].host_observation),
            "provider" => first.host_observation.as_mut().unwrap().library = "other.so".into(),
            "mode" => first.runtime_mode = None,
            "missing" => first.host_observation = None,
            _ => unreachable!(),
        }
        let result = report(&changed)?;
        assert_eq!(result.rows.len(), 3);
        for (index, original) in matrix.cases.iter().enumerate() {
            let row = result
                .rows
                .iter()
                .find(|r| r.trace_id == original.trace_id)
                .unwrap();
            let affected = index == 0 || (index == 1 && field == "swap");
            let kind = if affected {
                "inconsistent_execution"
            } else {
                "covered"
            };
            assert_eq!(row.failure_kind, kind, "{field} {}", original.trace_id);
        }
    }
    Ok(())
}
