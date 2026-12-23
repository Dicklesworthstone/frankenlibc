//! Memory operations conformance test suite.
//!
//! Validates memcpy, memmove, memset, memcmp, memchr and GNU memrchr.
//! Run: cargo test -p frankenlibc-harness --test memory_ops_conformance_test

use frankenlibc_fixture_exec::{
    ErrorChannel, ErrorProvider, ObservedExecution, execute_fixture_case, resolve_process_mode,
};
use frankenlibc_harness::conformance_matrix::{
    CaseExecution, MatrixMode, build_conformance_matrix, build_conformance_matrix_with_executor,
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

fn load_fixture(name: &str) -> Result<FixtureFile, String> {
    let path = repo_root()?.join(format!("tests/conformance/fixtures/{name}.json"));
    let content = std::fs::read_to_string(&path)
        .map_err(|err| format!("failed to read {}: {err}", path.display()))?;
    serde_json::from_str(&content)
        .map_err(|err| format!("invalid JSON in {}: {err}", path.display()))
}

// ─────────────────────────────────────────────────────────────────────────────
// Fixture structure validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn memory_ops_fixture_exists() -> Result<(), String> {
    let path = repo_root()?.join("tests/conformance/fixtures/memory_ops.json");
    assert!(path.exists(), "memory_ops.json fixture must exist");
    Ok(())
}

#[test]
fn memory_ops_fixture_valid_schema() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;

    assert_eq!(fixture.version, "v1");
    assert_eq!(fixture.family, "memory_ops");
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
// Coverage validation: memory operations have test cases
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn memory_ops_covers_memcpy() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    let patterns = ["memcpy_basic", "memcpy_zero"];

    for pattern in patterns {
        assert!(
            case_names.iter().any(|name| name.contains(pattern)),
            "Missing test coverage for memcpy pattern: {}",
            pattern
        );
    }
    Ok(())
}

#[test]
fn memory_ops_covers_memmove() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    assert!(
        case_names.iter().any(|name| name.contains("memmove")),
        "Missing test coverage for memmove"
    );
    Ok(())
}

#[test]
fn memory_ops_covers_memset() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    assert!(
        case_names.iter().any(|name| name.contains("memset")),
        "Missing test coverage for memset"
    );
    Ok(())
}

#[test]
fn memory_ops_covers_memcmp() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    let patterns = ["memcmp_equal", "memcmp_less", "memcmp_greater"];

    for pattern in patterns {
        assert!(
            case_names.iter().any(|name| name.contains(pattern)),
            "Missing test coverage for memcmp pattern: {}",
            pattern
        );
    }
    Ok(())
}

#[test]
fn memory_ops_covers_memchr() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();

    let patterns = ["memchr_found", "memchr_not_found"];

    for pattern in patterns {
        assert!(
            case_names.iter().any(|name| name.contains(pattern)),
            "Missing test coverage for memchr pattern: {}",
            pattern
        );
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Error code validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn memory_ops_error_codes_valid() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;

    // Memory ops generally don't set errno on success
    let valid_errno_values = [0];

    for case in &fixture.cases {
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
fn memory_ops_function_distribution() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;

    let mut memcpy_count = 0;
    let mut memmove_count = 0;
    let mut memset_count = 0;
    let mut memcmp_count = 0;
    let mut memchr_count = 0;

    for case in &fixture.cases {
        match case.function.as_str() {
            "memcpy" => memcpy_count += 1,
            "memmove" => memmove_count += 1,
            "memset" => memset_count += 1,
            "memcmp" => memcmp_count += 1,
            "memchr" => memchr_count += 1,
            f => return Err(format!("unexpected function in fixture: {f}")),
        }
    }

    // Ensure at least basic coverage
    assert!(
        memcpy_count >= 2,
        "memcpy needs more test cases (have {})",
        memcpy_count
    );
    assert!(
        memmove_count >= 1,
        "memmove needs test cases (have {})",
        memmove_count
    );
    assert!(
        memset_count >= 2,
        "memset needs more test cases (have {})",
        memset_count
    );
    assert!(
        memcmp_count >= 2,
        "memcmp needs more test cases (have {})",
        memcmp_count
    );
    assert!(
        memchr_count >= 2,
        "memchr needs more test cases (have {})",
        memchr_count
    );

    eprintln!(
        "memory_ops coverage: memcpy={}, memmove={}, memset={}, memcmp={}, memchr={}",
        memcpy_count, memmove_count, memset_count, memcmp_count, memchr_count
    );
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Mode validation
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn memory_ops_modes_valid() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;

    for case in &fixture.cases {
        assert!(
            case.mode == "both" || case.mode == "strict" || case.mode == "hardened",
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
fn memory_ops_case_count_stable() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;

    const EXPECTED_MIN_CASES: usize = 10;

    assert!(
        fixture.cases.len() >= EXPECTED_MIN_CASES,
        "memory_ops fixture has {} cases, expected at least {}",
        fixture.cases.len(),
        EXPECTED_MIN_CASES
    );

    eprintln!("memory_ops fixture has {} test cases", fixture.cases.len());
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Spec reference validation: all cases reference C11 spec
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn memory_ops_has_c11_references() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;

    for case in &fixture.cases {
        assert!(
            case.spec_section.contains("C11") || case.spec_section.contains("7.24"),
            "Case {} spec_section should reference C11 standard: {}",
            case.name,
            case.spec_section
        );
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Mode coverage: both strict and hardened are tested
// ─────────────────────────────────────────────────────────────────────────────

#[test]
fn memory_ops_covers_both_modes() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;

    let has_strict = fixture.cases.iter().any(|c| c.mode == "strict");
    let has_hardened = fixture.cases.iter().any(|c| c.mode == "hardened");

    assert!(has_strict, "memory_ops must have strict mode test cases");
    assert!(
        has_hardened,
        "memory_ops must have hardened mode test cases"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Execution coverage (bd-rw7a)
// ---------------------------------------------------------------------------
//
// Dispatch every fixture case through both the in-process
// `frankenlibc_fixture_exec::execute_fixture_case` helper and the
// isolated `harness conformance-matrix-case` subprocess used by the
// CI conformance matrix.

// The ABI publishes its mode once. Start each direct run in a fresh process.
fn memory_test_mode(test: &str) -> Result<Option<String>, String> {
    const CHILD: &str = "FLC_MEMORY_TEST_MODE";
    let Ok(mode) = std::env::var(CHILD) else {
        for mode in ["strict", "hardened"] {
            let output = Command::new(std::env::current_exe().map_err(|e| e.to_string())?)
                .args(["--exact", test])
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
        return Ok(None);
    };
    assert_eq!(resolve_process_mode(), Some(mode.as_str()));
    Ok(Some(mode))
}

#[test]
fn memory_ops_fixture_cases_match_execute_fixture_case() -> Result<(), String> {
    let Some(mode) = memory_test_mode("memory_ops_fixture_cases_match_execute_fixture_case")?
    else {
        return Ok(());
    };
    let fixture = load_fixture("memory_ops")?;
    assert!(fixture.cases.iter().any(|case| case.mode == mode));
    for case in &fixture.cases {
        if case.mode != mode && !case.mode.eq_ignore_ascii_case("both") {
            continue;
        }
        let result = execute_fixture_case(&case.function, &case.inputs, &mode)?;
        assert_eq!(
            Some(result.impl_output.as_str()),
            case.expected_output.as_deref(),
            "fixture expected_output mismatch for {} ({mode})",
            case.name
        );
        assert!(result.host_parity, "{} ({mode}): {result:?}", case.name);
    }
    Ok(())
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
            let result = envelope.run.ok_or("missing memory child result")?;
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
fn memory_ops_fixture_executes_with_host_parity_via_harness_matrix() -> Result<(), String> {
    let fixture = load_fixture("memory_ops")?;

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
                        "memory_ops case {} ({mode}) failed to execute via harness: {err}",
                        case.name
                    )
                })?;
            let result = result.run;
            assert!(
                result.host_parity,
                "memory_ops case {} ({mode}) lost host parity via harness: host_output={}, impl_output={}",
                case.name, result.host_output, result.impl_output
            );
            assert_eq!(
                result.impl_output, expected_output,
                "memory_ops case {} ({mode}) mismatched fixture output via harness",
                case.name
            );
        }
    }
    Ok(())
}

fn byte_memory_sets(mode: &str, seed: i32) -> Result<Vec<FixtureSet>, String> {
    let root = repo_root()?.join("tests/conformance/fixtures");
    let mut sets = Vec::new();
    for file in [
        "memcpy_strict",
        "memory_ops",
        "string_ops",
        "string_memory_full",
        "membrane_mode_split",
    ] {
        let path = root.join(format!("{file}.json"));
        let mut set = FixtureSet::from_file(&path).map_err(|e| e.to_string())?;
        set.cases.retain(|case| {
            matches!(
                case.function.as_str(),
                "memcpy" | "memmove" | "memset" | "memcmp" | "memchr" | "memrchr"
            ) && (case.mode == "both" || case.mode == mode)
        });
        if set.cases.is_empty() {
            continue;
        }
        if file != "membrane_mode_split" {
            for case in &mut set.cases {
                case.inputs["preset_errno"] = json!(seed);
                case.expected_errno = seed;
                case.expectations.expected_errno = Some(seed);
            }
        }
        sets.push(set);
    }
    Ok(sets)
}

fn isolated_memory_case(name: &str, inputs: &serde_json::Value, mode: &str) -> CaseExecution {
    match execute_case_via_harness(name, inputs, mode) {
        Ok(row) => CaseExecution::Completed(row),
        Err(error) => CaseExecution::Error(error),
    }
}

#[test]
fn byte_memory_direct_and_isolated_matrix_replay() -> Result<(), String> {
    let Some(mode) = memory_test_mode("byte_memory_direct_and_isolated_matrix_replay")? else {
        return Ok(());
    };
    let selected = MatrixMode::from_str_loose(&mode).ok_or("invalid child mode")?;
    let runner = TestRunner::new("bytes", &mode);
    for seed in [0, 7777] {
        let mut sets = byte_memory_sets(&mode, seed)?;
        let direct: Vec<_> = sets.iter().flat_map(|set| runner.run(set)).collect();
        let matrix =
            build_conformance_matrix_with_executor(&sets, selected, "bytes", isolated_memory_case);
        assert_eq!(matrix.cases.len(), direct.len());
        let mut defined = 0;
        for row in &direct {
            let child = matrix
                .cases
                .iter()
                .find(|c| c.trace_id == row.trace_id)
                .ok_or("missing isolated row")?;
            assert!(row.passed, "{row:?}");
            assert!(child.passed, "{child:?}");
            assert_eq!(row.actual, child.actual_output);
            assert_eq!(row.host_observation, child.host_observation);
            let checks = [
                row.errno_check.ok_or("missing direct check")?,
                child.errno_check.ok_or("missing isolated check")?,
            ];
            if row.family == "membrane/mode-split" {
                assert_eq!(row.observed_host_parity(), None);
                assert_eq!(child.host_parity, None);
                assert_eq!(child.host_output.as_deref(), Some("UB"));
                assert!(child.host_observation.is_none());
                for check in checks {
                    assert!(check.observation.is_none());
                    assert_eq!(check.verdict, ErrorVerdict::Unspecified);
                }
                continue;
            }
            defined += 1;
            assert_eq!(row.observed_host_parity(), Some(true));
            assert_eq!(child.host_parity, Some(true));
            let call = child
                .host_observation
                .as_deref()
                .ok_or("missing reference")?;
            assert_eq!(call.symbol, row.symbol);
            let bytes = call.memory.as_ref().ok_or("missing byte buffers")?;
            assert_eq!(bytes.host_destination, bytes.candidate_destination);
            assert_eq!(
                (bytes.host_errno_before, bytes.host_errno_after),
                (seed, seed)
            );
            for check in checks {
                assert_eq!(check.verdict, ErrorVerdict::Matched);
                let abi = check.observation.ok_or("missing ABI result")?;
                assert_eq!(abi.provider, ErrorProvider::FrankenlibcAbi);
                assert_eq!(abi.channel, ErrorChannel::Preserved);
                assert_eq!(abi.errno_before, Some(seed));
                assert_eq!(abi.errno_after, Some(seed));
            }
        }
        assert_eq!(defined, if mode == "strict" { 25 } else { 6 });
        assert_eq!(direct.len(), defined + 1);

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
        let changed = build_conformance_matrix(&sets, selected, "bytes");
        assert_eq!(changed.summary.failed, 1);
        assert_eq!(changed.summary.errors, 0);
        let failure = changed
            .cases
            .iter()
            .find(|row| !row.passed)
            .ok_or("no failure")?;
        assert_eq!(failure.trace_id, bad[0].trace_id);
        assert_eq!(failure.first_failing_field, Some(FailureField::Errno));
    }
    Ok(())
}

#[test]
fn byte_memory_report_rejects_only_substituted_observations() -> Result<(), String> {
    let mut sets = byte_memory_sets("strict", 77)?;
    // Exercise a name collision across families. Both calls return zero and
    // preserve errno, with different three-byte operands.
    for case in sets.iter_mut().flat_map(|set| &mut set.cases) {
        if case.name == "strict_memcmp_equal" {
            case.name = "memcmp_equal".into();
        }
    }
    let matrix = build_conformance_matrix_with_executor(
        &sets,
        MatrixMode::Strict,
        "collision",
        isolated_memory_case,
    );
    assert!(matrix.all_passed(), "{:?}", matrix.summary);
    let indices: Vec<_> = matrix
        .cases
        .iter()
        .enumerate()
        .filter(|(_, row)| row.case_name == "memcmp_equal")
        .map(|(i, _)| i)
        .collect();
    let [a, b] = indices[..] else {
        return Err("missing paired memcmp_equal".into());
    };
    assert_ne!(matrix.cases[a].family, matrix.cases[b].family);
    assert_eq!(matrix.cases[a].actual_output, matrix.cases[b].actual_output);
    for swap in [false, true] {
        let mut changed = matrix.clone();
        let (left, right) = changed.cases.split_at_mut(b);
        if swap {
            std::mem::swap(
                &mut left[a].host_observation,
                &mut right[0].host_observation,
            );
        } else {
            let host = left[a]
                .host_observation
                .as_mut()
                .ok_or("missing provider")?;
            host.library = "other.so".into();
        }
        let report = ErrnoEdgeCaseReport::from_inputs(
            r#"{"symbols":[]}"#,
            &sets,
            &serde_json::to_string(&changed).map_err(|e| e.to_string())?,
        )?;
        for (index, original) in matrix.cases.iter().enumerate() {
            if original.family == "membrane/mode-split" {
                continue;
            }
            let saved = report
                .rows
                .iter()
                .find(|r| r.trace_id == original.trace_id)
                .ok_or("missing replayed result")?;
            let expected = if index == a || (swap && index == b) {
                "inconsistent_execution"
            } else {
                "covered"
            };
            assert_eq!(saved.failure_kind, expected, "{}", original.trace_id);
        }
    }
    Ok(())
}

#[test]
fn byte_memory_replay_checks_raw_effects_and_absent_calls() -> Result<(), String> {
    let inputs = json!({"src":[11,12,13], "n":2, "dst_len":4, "preset_errno":77});
    let good = execute_case_via_harness("memcpy", &inputs, "strict")?;
    assert_eq!(good.symbol_host_parity(), Some(true));
    assert_eq!(good.run.impl_output, "[11, 12, 0, 0]");
    let wire = serde_json::to_value(&good).map_err(|e| e.to_string())?;
    for (field, replacement) in [
        ("/host_observation", json!(null)),
        ("/host_observation/symbol_version", json!("GLIBC_FAKE")),
        ("/host_observation/symbol", json!("memmove")),
        ("/host_observation/input", json!(3)),
        ("/host_observation/result", json!(0)),
        ("/host_observation/memory/source/2", json!(14)),
        ("/host_observation/memory/host_destination/3", json!(1)),
        ("/host_observation/memory/candidate_destination/3", json!(1)),
        ("/host_observation/memory/host_errno_before", json!(0)),
        ("/host_observation/memory/host_errno_after", json!(0)),
        ("/observation", json!(null)),
        ("/observation/provider", json!(ErrorProvider::RustCore)),
        ("/observation/return_value", json!(0)),
        ("/observation/errno_before", json!(0)),
        ("/observation/errno_after", json!(0)),
        ("/runtime_mode/after", json!("hardened")),
    ] {
        let mut altered = wire.clone();
        *altered.pointer_mut(field).ok_or(field)? = replacement;
        let row: ObservedExecution = serde_json::from_value(altered).map_err(|e| e.to_string())?;
        assert!(
            row.validate_host_observation("memcpy", &inputs, "strict")
                .is_err(),
            "accepted changed field {field}"
        );
    }

    // A real disagreement can be reported, but copying its bytes into the
    // reference arm cannot certify it on replay.
    let mut mismatch = good.clone();
    let host = mismatch.host_observation.as_mut().ok_or("missing host")?;
    let memory = host.memory.as_mut().ok_or("missing bytes")?;
    memory.candidate_destination[3] = 9;
    mismatch.run.impl_output = "[11, 12, 0, 9]".into();
    mismatch.run.host_parity = false;
    mismatch.validate_host_observation("memcpy", &inputs, "strict")?;
    let host = mismatch.host_observation.as_mut().ok_or("missing host")?;
    let memory = host.memory.as_mut().ok_or("missing bytes")?;
    memory
        .host_destination
        .clone_from(&memory.candidate_destination);
    mismatch
        .run
        .host_output
        .clone_from(&mismatch.run.impl_output);
    mismatch.run.host_parity = true;
    assert!(
        mismatch
            .validate_host_observation("memcpy", &inputs, "strict")
            .is_err()
    );

    let invalid = json!({"src":[11,12,13], "n":4, "dst_len":4});
    let mut absent = execute_case_via_harness("memcpy", &invalid, "strict")?;
    assert_eq!(absent.symbol_host_parity(), None);
    assert!(absent.observation.is_none() && absent.host_observation.is_none());
    absent.host_observation = good.host_observation;
    assert!(
        absent
            .validate_host_observation("memcpy", &invalid, "strict")
            .is_err()
    );
    Ok(())
}

#[test]
fn byte_memory_preserves_literals_and_overlap_offsets() -> Result<(), String> {
    let mode = resolve_process_mode().ok_or("missing ABI mode")?;
    let mut sets = byte_memory_sets(mode, 0)?;
    let set = &mut sets[0];
    set.cases.truncate(1);
    for literal in ["UB", "SKIP", "-nan", "UNSUPPORTED_HOST_ORACLE"] {
        set.cases[0].inputs = json!({"src":literal, "n":literal.len()});
        set.cases[0].expected_output = literal.into();
        let rows = TestRunner::new("literal", mode).run(set);
        assert_eq!(rows.len(), 1);
        assert!(rows[0].passed);
        assert_eq!(rows[0].host_output.as_deref(), Some(literal));
        assert_eq!(rows[0].observed_host_parity(), Some(true));
    }
    for (src, dst, n, expected) in [(2, 0, 4, "cdefef"), (6, 6, 0, "abcdef")] {
        let inputs = json!({"buffer":"abcdef", "src_offset":src, "dst_offset":dst, "n":n});
        let row = execute_case_via_harness("memmove", &inputs, mode)?;
        assert_eq!(row.symbol_host_parity(), Some(true));
        assert_eq!(row.run.impl_output, expected);
        let host = row.host_observation.ok_or("missing memmove host")?;
        assert_eq!(
            host.memory.ok_or("missing memory")?.offsets,
            Some((src, dst))
        );
    }
    Ok(())
}
