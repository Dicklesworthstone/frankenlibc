//! Conformance gate for the hidden harness binary
//! `conformance-matrix-case` subprocess entrypoint.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

type TestResult<T = ()> = Result<T, String>;

fn workspace_root() -> TestResult<PathBuf> {
    let manifest = env!("CARGO_MANIFEST_DIR");
    Path::new(manifest)
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .ok_or_else(|| format!("could not derive workspace root from {manifest}"))
}

fn manifest_path(root: &Path) -> PathBuf {
    root.join("tests")
        .join("conformance")
        .join("conformance_matrix_case_cli_contract.v1.json")
}

fn load_json(path: &Path) -> TestResult<Value> {
    let content = std::fs::read_to_string(path).map_err(|err| format!("read {path:?}: {err}"))?;
    serde_json::from_str(&content).map_err(|err| format!("parse {path:?}: {err}"))
}

fn require(condition: bool, message: impl Into<String>) -> TestResult {
    if condition {
        Ok(())
    } else {
        Err(message.into())
    }
}

fn json_string<'a>(value: &'a Value, field: &str) -> TestResult<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing or non-string `{field}`"))
}

fn json_bool(value: &Value, field: &str) -> TestResult<bool> {
    value
        .get(field)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("missing or non-bool `{field}`"))
}

fn json_array<'a>(value: &'a Value, field: &str) -> TestResult<&'a Vec<Value>> {
    value
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing or non-array `{field}`"))
}

fn cargo_target_dir_for_bin() -> PathBuf {
    if let Ok(p) = std::env::var("CARGO_TARGET_DIR") {
        PathBuf::from(p)
    } else if let Ok(p) = std::env::var("CARGO_MANIFEST_DIR") {
        Path::new(&p)
            .parent()
            .and_then(Path::parent)
            .map(|root| root.join("target"))
            .unwrap_or_else(|| PathBuf::from("target"))
    } else {
        PathBuf::from("target")
    }
}

fn find_harness_binary() -> TestResult<PathBuf> {
    if let Some(bin) = std::env::var_os("FRANKENLIBC_HARNESS_BIN") {
        return Ok(PathBuf::from(bin));
    }
    if let Some(bin) = option_env!("CARGO_BIN_EXE_harness") {
        return Ok(PathBuf::from(bin));
    }
    let root = cargo_target_dir_for_bin();
    for prof in ["debug", "release"] {
        let candidate = root.join(prof).join("harness");
        if candidate.exists() {
            return Ok(candidate);
        }
    }
    Err("harness binary not built; this gate cannot pass without execution".into())
}

fn run_case(
    bin: &Path,
    function: &str,
    mode: &str,
    stdin_body: &[u8],
    env_mode: Option<&str>,
) -> TestResult<(u32, Output)> {
    let mut cmd = Command::new(bin);
    cmd.arg("conformance-matrix-case")
        .arg("--function")
        .arg(function)
        .arg("--mode")
        .arg(mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(env_mode) = env_mode {
        cmd.env("FRANKENLIBC_MODE", env_mode);
    } else {
        cmd.env_remove("FRANKENLIBC_MODE");
    }

    let mut child = cmd.spawn().map_err(|err| format!("spawn case: {err}"))?;
    child
        .stdin
        .take()
        .ok_or_else(|| "missing child stdin".to_string())?
        .write_all(stdin_body)
        .map_err(|err| format!("write stdin: {err}"))?;
    let pid = child.id();
    child
        .wait_with_output()
        .map(|output| (pid, output))
        .map_err(|err| format!("wait case: {err}"))
}

fn parse_stdout_json(output: &Output) -> TestResult<Value> {
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_slice(&output.stdout)
        .map_err(|err| format!("parse stdout JSON: {err}; stdout={stdout:?}"))
}

#[test]
fn manifest_anchors_hidden_case_subprocess() -> TestResult {
    let root = workspace_root()?;
    let m = load_json(&manifest_path(&root))?;
    require(
        json_string(&m, "manifest_id")? == "conformance-matrix-case-cli-contract",
        "manifest_id",
    )?;
    require(
        json_string(&m, "subcommand_name")? == "conformance-matrix-case",
        "subcommand_name",
    )?;
    require(
        json_string(&m, "visibility")? == "hidden_subprocess_entrypoint",
        "visibility",
    )?;
    let required_flags: Vec<&str> = json_array(&m, "required_flags")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    require(required_flags == ["--function", "--mode"], "required_flags")
}

#[test]
fn manifest_policy_pins_case_runner_invariants() -> TestResult {
    let root = workspace_root()?;
    let m = load_json(&manifest_path(&root))?;
    let policy = m
        .get("policy")
        .ok_or_else(|| "missing policy".to_string())?;
    for (field, message) in [
        (
            "must_remain_registered_even_though_hidden",
            "must_remain_registered_even_though_hidden must be true",
        ),
        (
            "must_accept_case_inputs_from_stdin",
            "must_accept_case_inputs_from_stdin must be true",
        ),
        (
            "must_emit_success_envelope_for_supported_fixture",
            "must_emit_success_envelope_for_supported_fixture must be true",
        ),
        (
            "must_emit_error_envelope_for_unsupported_fixture",
            "must_emit_error_envelope_for_unsupported_fixture must be true",
        ),
        (
            "must_record_startup_mode_evidence",
            "must_record_startup_mode_evidence must be true",
        ),
        (
            "invalid_stdin_must_fail_closed_without_json_envelope",
            "invalid_stdin_must_fail_closed_without_json_envelope must be true",
        ),
    ] {
        require(json_bool(policy, field)?, message)?;
    }

    let output = m
        .get("output_contract")
        .ok_or_else(|| "missing output_contract".to_string())?;
    let success_fields: Vec<&str> = json_array(output, "success_required_fields")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for (field, message) in [
        ("kind", "success_required_fields missing kind"),
        ("run", "success_required_fields missing run"),
        (
            "startup_runtime_mode",
            "success_required_fields missing startup_runtime_mode",
        ),
        (
            "startup_frankenlibc_mode",
            "success_required_fields missing startup_frankenlibc_mode",
        ),
        (
            "startup_mode_matches",
            "success_required_fields missing startup_mode_matches",
        ),
    ] {
        require(success_fields.contains(&field), message)?;
    }
    require(
        output.get("startup_mode_evidence").is_some(),
        "startup_mode_evidence",
    )
}

#[test]
fn cli_emits_ok_envelope_for_supported_fixture() -> TestResult {
    let bin = find_harness_binary()?;
    let stdin =
        serde_json::to_vec(&serde_json::json!({"s": [97, 0]})).map_err(|err| err.to_string())?;
    let (_, output) = run_case(&bin, "strlen", "strict", &stdin, Some("strict"))?;
    require(
        output.status.success(),
        format!(
            "case runner failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
    )?;
    let envelope = parse_stdout_json(&output)?;
    require(
        envelope.get("kind").and_then(Value::as_str) == Some("ok"),
        "kind",
    )?;
    require(
        envelope.get("startup_runtime_mode").and_then(Value::as_str) == Some("strict"),
        "startup_runtime_mode",
    )?;
    require(
        envelope
            .get("startup_frankenlibc_mode")
            .and_then(Value::as_str)
            == Some("strict"),
        "startup_frankenlibc_mode",
    )?;
    require(
        envelope
            .get("startup_mode_matches")
            .and_then(Value::as_bool)
            == Some(true),
        "startup_mode_matches",
    )?;
    let run = envelope
        .get("run")
        .ok_or_else(|| "missing run".to_string())?;
    require(
        run.get("host_output").and_then(Value::as_str) == Some("1"),
        "host_output",
    )?;
    require(
        run.get("impl_output").and_then(Value::as_str) == Some("1"),
        "impl_output",
    )?;
    require(
        run.get("host_parity").and_then(Value::as_bool) == Some(true),
        "host_parity",
    )
}

#[test]
fn cli_emits_error_envelope_for_unsupported_fixture() -> TestResult {
    let bin = find_harness_binary()?;
    let stdin = serde_json::to_vec(&serde_json::json!({})).map_err(|err| err.to_string())?;
    let (_, output) = run_case(&bin, "__missing_fixture_contract", "hardened", &stdin, None)?;
    require(
        output.status.success(),
        "unsupported fixture should still envelope",
    )?;
    let envelope = parse_stdout_json(&output)?;
    require(
        envelope.get("kind").and_then(Value::as_str) == Some("error"),
        "kind",
    )?;
    require(
        envelope.get("run").is_none(),
        "error envelope should omit run",
    )?;
    require(
        envelope
            .get("error")
            .and_then(Value::as_str)
            .is_some_and(|err| err.contains("unsupported function")),
        "error message",
    )?;
    require(
        envelope.get("startup_runtime_mode").and_then(Value::as_str) == Some("hardened"),
        "startup_runtime_mode",
    )?;
    require(
        envelope
            .get("startup_frankenlibc_mode")
            .and_then(Value::as_str)
            == Some("<unset>"),
        "startup_frankenlibc_mode",
    )?;
    require(
        envelope
            .get("startup_mode_matches")
            .and_then(Value::as_bool)
            == Some(false),
        "startup_mode_matches",
    )
}

#[test]
fn invalid_stdin_fails_closed_before_envelope() -> TestResult {
    let bin = find_harness_binary()?;
    let (_, output) = run_case(&bin, "strlen", "strict", b"{not-json", Some("strict"))?;
    require(!output.status.success(), "invalid JSON stdin should fail")?;
    require(
        output.stdout.is_empty(),
        "invalid stdin should not emit envelope",
    )?;
    let stderr = String::from_utf8_lossy(&output.stderr);
    require(
        stderr.contains("invalid case inputs json"),
        format!("unexpected stderr: {stderr}"),
    )
}

fn isolated_fixture(
    bin: &Path,
    symbol: &str,
    inputs: &Value,
    mode: &str,
) -> TestResult<frankenlibc_fixture_exec::ObservedExecution> {
    let stdin = serde_json::to_vec(inputs).map_err(|e| e.to_string())?;
    let (pid, output) = run_case(bin, symbol, mode, &stdin, Some(mode))?;
    if !output.status.success() {
        return Err(format!("{symbol} ({mode}): {output:?}"));
    }
    let mut envelope = parse_stdout_json(&output)?;
    let request = frankenlibc_harness::verify::child_request(pid, 1, true, symbol, inputs, mode);
    if envelope["kind"] != "ok"
        || envelope["pid"] != pid
        || envelope["request"] != serde_json::to_value(&request).map_err(|e| e.to_string())?
        || envelope["startup_mode_matches"] != true
        || envelope["startup_published_mode"] != mode
        || envelope["startup_runtime_mode"] != mode
        || envelope["startup_frankenlibc_mode"] != mode
    {
        return Err(format!("invalid {symbol} ({mode}) reply: {envelope}"));
    }
    let observed: frankenlibc_fixture_exec::ObservedExecution =
        serde_json::from_value(envelope["run"].take()).map_err(|e| e.to_string())?;
    let process = observed.runtime_mode.as_deref().ok_or("missing process")?;
    if process.pid != pid || !process.matches(mode) || process.child.as_ref() != Some(&request) {
        return Err(format!("wrong process or operands for {symbol} ({mode})"));
    }
    Ok(observed)
}

fn check_isolated_family(file: &str, cases: usize) -> TestResult {
    use frankenlibc_fixture_exec::ErrorChannel;
    use frankenlibc_harness::FixtureSet;
    use frankenlibc_harness::conformance_matrix::{
        CaseExecution, MatrixMode, build_conformance_matrix_with_executor,
    };
    use frankenlibc_harness::verify::ErrorVerdict;

    let bin = find_harness_binary()?;
    let path = workspace_root()?
        .join("tests/conformance/fixtures")
        .join(file);
    let set = FixtureSet::from_file(&path).map_err(|e| e.to_string())?;
    assert_eq!(set.cases.len(), cases, "{file}");
    let matrix = build_conformance_matrix_with_executor(
        std::slice::from_ref(&set),
        MatrixMode::Both,
        "isolated",
        |symbol, inputs, mode| match isolated_fixture(&bin, symbol, inputs, mode) {
            Ok(run) => CaseExecution::Completed(run),
            Err(error) => CaseExecution::Error(error),
        },
    );
    assert_eq!(matrix.cases.len(), 2 * cases);
    for mode in ["strict", "hardened"] {
        for case in &set.cases {
            let trace = case.trace_id("isolated", &set.family, mode);
            let row = matrix
                .cases
                .iter()
                .find(|r| r.trace_id == trace)
                .ok_or_else(|| format!("missing {trace}"))?;
            assert!(row.passed, "{row:?}");
            assert_eq!(row.actual_output, case.expected_output, "{trace}");
            // Only strict vsscanf runs both arms. The setjmp pack describes
            // scenarios for a separate C runner, including deferred behavior.
            if case.function == "vsscanf" && mode == "strict" {
                assert_eq!(row.host_parity, Some(true), "{trace}");
                assert_eq!(
                    row.host_output.as_ref(),
                    Some(&case.expected_output),
                    "{trace}"
                );
            } else {
                assert_eq!(row.host_parity, None, "{trace}");
                assert_eq!(row.host_output.as_deref(), Some("SKIP"), "{trace}");
            }
            if matches!(case.function.as_str(), "err" | "verr" | "warn" | "vwarn") {
                let check = row.errno_check.ok_or("missing diagnostic errno")?;
                assert_eq!(check.verdict, ErrorVerdict::Matched, "{trace}");
                let observation = check.observation.ok_or("missing diagnostic child")?;
                assert_eq!(observation.channel, ErrorChannel::Input, "{trace}");
                assert_eq!(
                    observation.errno_before,
                    Some(case.expected_errno),
                    "{trace}"
                );
            }
        }
    }
    assert!(matrix.all_passed(), "{:?}", matrix.summary);
    Ok(())
}

#[test]
fn isolated_diagnostics_preserve_stderr_exit_and_errno_contracts() -> TestResult {
    check_isolated_family("err_ops.json", 12)
}

#[test]
fn isolated_fenv_exercises_rounding_and_exception_state() -> TestResult {
    check_isolated_family("fenv_ops.json", 11)
}

#[test]
fn isolated_isoc_wide_scanf_checks_assignment_and_rejections() -> TestResult {
    check_isolated_family("isoc_wide_scanf_ops.json", 5)
}

#[test]
fn isolated_setjmp_scenarios_remain_outside_host_parity() -> TestResult {
    check_isolated_family("setjmp_nested_edges.json", 5)
}

// The synthetic va_list executor is specific to the x86-64 psABI.
#[cfg(target_arch = "x86_64")]
#[test]
fn isolated_vsscanf_checks_return_and_each_assignment() -> TestResult {
    check_isolated_family("vsscanf_conformance.json", 12)
}
