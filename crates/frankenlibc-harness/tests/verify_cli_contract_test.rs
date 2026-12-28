//! Conformance gate for the harness binary `verify` subcommand.

use std::path::{Path, PathBuf};
use std::process::Command;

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
        .join("verify_cli_contract.v1.json")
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

fn json_u64(value: &Value, field: &str) -> TestResult<u64> {
    value
        .get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing or non-u64 `{field}`"))
}

fn json_array<'a>(value: &'a Value, field: &str) -> TestResult<&'a Vec<Value>> {
    value
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing or non-array `{field}`"))
}

fn json_object<'a>(
    value: &'a Value,
    field: &str,
) -> TestResult<&'a serde_json::Map<String, Value>> {
    value
        .get(field)
        .and_then(Value::as_object)
        .ok_or_else(|| format!("missing or non-object `{field}`"))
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

fn unique_tmp_dir(stem: &str) -> TestResult<PathBuf> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "verify_cli_contract_{stem}_{}_{ts}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir {dir:?}: {e}"))?;
    Ok(dir)
}

fn write_fixture_set(dir: &Path, expected_output: &str) -> TestResult<PathBuf> {
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir fixture dir {dir:?}: {e}"))?;
    let path = dir.join("string_strlen.json");
    let body = format!(
        r#"{{
  "version": "v1",
  "family": "string",
  "captured_at": "2026-05-14T00:00:00Z",
  "cases": [
    {{
      "name": "strlen_one_byte",
      "function": "strlen",
      "spec_section": "POSIX.1-2017 strlen",
      "inputs": {{"s": [65, 0]}},
      "expected_output": "{expected_output}",
      "expected_errno": 0,
      "mode": "both"
    }}
  ]
}}"#
    );
    std::fs::write(&path, body).map_err(|e| format!("write fixture {path:?}: {e}"))?;
    Ok(path)
}

fn run_verify(
    bin: &Path,
    fixture_dir: &Path,
    report: Option<&Path>,
) -> TestResult<std::process::Output> {
    let mut cmd = Command::new(bin);
    cmd.arg("verify")
        .arg("--fixture")
        .arg(fixture_dir)
        .arg("--timestamp")
        .arg("2026-05-14T00:00:00Z");
    if let Some(report) = report {
        cmd.arg("--report").arg(report);
    }
    cmd.output()
        .map_err(|e| format!("spawn harness verify: {e}"))
}

fn validate_success_report(report: &Value) -> TestResult {
    require(
        json_string(report, "title")? == "frankenlibc Conformance Report",
        "title mismatch",
    )?;
    require(
        json_string(report, "mode")? == "strict+hardened",
        "mode mismatch",
    )?;
    require(
        json_string(report, "timestamp")? == "2026-05-14T00:00:00Z",
        "timestamp must preserve CLI input",
    )?;

    let summary = json_object(report, "summary")?;
    require(
        object_u64(summary, "total")? == 2,
        "mode=both fixture must run under strict and hardened",
    )?;
    require(object_u64(summary, "passed")? == 2, "passed count mismatch")?;
    require(object_u64(summary, "failed")? == 0, "failed count mismatch")?;

    let results = summary
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| "summary.results must be an array".to_string())?;
    require(results.len() == 2, "expected exactly two mode results")?;
    let modes = results
        .iter()
        .map(|row| {
            row.get("mode")
                .and_then(Value::as_str)
                .ok_or_else(|| "result.mode must be a string".to_string())
        })
        .collect::<TestResult<Vec<_>>>()?;
    require(
        modes == ["hardened", "strict"] || modes == ["strict", "hardened"],
        format!("unexpected mode results: {modes:?}"),
    )?;
    for row in results {
        require(
            row.get("trace_id")
                .and_then(Value::as_str)
                .is_some_and(|s| s.contains("fixture-verify::string::strlen::")),
            "trace_id must include campaign, family, symbol, and mode",
        )?;
        require(
            row.get("case_name")
                .and_then(Value::as_str)
                .is_some_and(|s| {
                    s == "strlen_one_byte [strict]" || s == "strlen_one_byte [hardened]"
                }),
            "mode=both case names must include execution mode suffix",
        )?;
        require(
            row.get("passed").and_then(Value::as_bool) == Some(true),
            "all sample rows must pass",
        )?;
        require(
            row.get("actual").and_then(Value::as_str) == Some("1"),
            "sample strlen output mismatch",
        )?;
    }
    Ok(())
}

fn object_u64(map: &serde_json::Map<String, Value>, field: &str) -> TestResult<u64> {
    map.get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing or non-u64 `{field}`"))
}

#[test]
fn manifest_anchors_to_verify_subcommand() -> TestResult {
    let root = workspace_root()?;
    let m = load_json(&manifest_path(&root))?;
    require(
        json_string(&m, "manifest_id")? == "verify-cli-contract",
        "manifest_id mismatch",
    )?;
    require(json_string(&m, "bead")? == "bd-yjz2d", "bead mismatch")?;
    require(
        json_string(&m, "subcommand_name")? == "verify",
        "subcommand_name mismatch",
    )?;
    require(
        json_string(&m, "io_pattern")?
            == "fixture_directory_to_markdown_json_and_suite_conformance_report",
        "io_pattern mismatch",
    )
}

#[test]
fn manifest_policy_pins_required_invariants() -> TestResult {
    let root = workspace_root()?;
    let m = load_json(&manifest_path(&root))?;
    let policy = m.get("policy").ok_or("missing policy")?;
    for key in [
        "must_sort_fixture_json_paths",
        "must_reject_malformed_fixture_json_with_diagnostic",
        "must_reject_empty_or_fully_invalid_fixture_directory",
        "must_run_mode_both_cases_under_strict_and_hardened",
        "must_preserve_caller_timestamp",
        "must_write_markdown_report_when_report_flag_is_present",
        "must_write_paired_json_report_when_report_flag_is_present",
        "must_write_asupersync_suite_report_when_feature_enabled",
        "must_emit_nonzero_exit_when_any_case_fails",
        "must_preserve_failure_rows_in_report_before_exit",
    ] {
        require(json_bool(policy, key)?, key)?;
    }
    Ok(())
}

#[test]
fn manifest_underlying_lib_functions_are_pinned() -> TestResult {
    let root = workspace_root()?;
    let m = load_json(&manifest_path(&root))?;
    let functions = json_array(&m, "underlying_lib_functions")?;
    for expected in [
        "frankenlibc_harness::FixtureSet::from_directory",
        "frankenlibc_harness::FixtureSet::from_file",
        "frankenlibc_harness::asupersync_orchestrator::run_fixture_verification",
        "frankenlibc_harness::TestRunner::run",
        "frankenlibc_harness::verify::VerificationSummary::from_results",
        "frankenlibc_harness::ConformanceReport::to_markdown",
        "frankenlibc_harness::ConformanceReport::to_json",
    ] {
        require(
            functions.iter().any(|v| v.as_str() == Some(expected)),
            expected,
        )?;
    }
    Ok(())
}

#[test]
fn harness_source_registers_verify_subcommand() -> TestResult {
    let root = workspace_root()?;
    let src = std::fs::read_to_string(root.join("crates/frankenlibc-harness/src/bin/harness.rs"))
        .map_err(|e| format!("read harness.rs: {e}"))?;
    require(
        src.contains("Command::Verify {"),
        "harness.rs must register Command::Verify match arm",
    )?;
    require(
        src.contains("FixtureSet::from_directory"),
        "verify must use the shared directory validator",
    )?;
    require(
        src.contains("run_fixture_verification"),
        "verify arm must use asupersync orchestration when enabled",
    )?;
    require(
        src.contains("VerificationSummary::from_results"),
        "verify arm must aggregate VerificationSummary",
    )?;
    require(
        src.contains("Conformance verification failed"),
        "verify arm must fail closed when any fixture case fails",
    )
}

#[cfg(all(feature = "asupersync-tooling", target_os = "linux"))]
#[test]
fn cli_shadow_refuses_unreviewed_inputs_and_release_options() -> TestResult {
    let dir = unique_tmp_dir("shadow-rejected")?;
    let report = dir.join("shadow.json");
    let changed = dir.join("fortify_checked_wrapper_wave05.json");
    std::fs::write(&changed, "{}").map_err(|e| e.to_string())?;
    for (flags, expected) in [
        (&[][..], "--isolate"),
        (&["--isolate", "--allow-failures"][..], "--allow-failures"),
        (&["--isolate", "--report", "unused.md"][..], "--report"),
        (&["--isolate"][..], "changed shadow input"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_harness"))
            .args(["verify", "--fixture"])
            .arg(&dir)
            .arg("--shadow-isolation-report")
            .arg(&report)
            .args(flags)
            .output()
            .map_err(|e| e.to_string())?;
        let error = String::from_utf8_lossy(&out.stderr);
        require(
            !out.status.success() && !report.exists() && error.contains(expected),
            format!("expected rejection for {flags:?}, got {error}"),
        )?;
    }
    Ok(())
}

#[cfg(all(feature = "asupersync-tooling", target_os = "linux"))]
#[test]
fn cli_shadow_matches_fresh_children_or_reports_raw_handle_differences() -> TestResult {
    use std::collections::{BTreeMap, BTreeSet};

    let report = unique_tmp_dir("shadow")?.join("comparison.json");
    let out = Command::new(env!("CARGO_BIN_EXE_harness"))
        .args(["verify", "--fixture"])
        .arg(workspace_root()?.join("tests/conformance/fixtures"))
        .args(["--isolate", "--shadow-isolation-report"])
        .arg(&report)
        .output()
        .map_err(|e| e.to_string())?;
    let doc = load_json(&report)?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    require(
        doc["diagnostic_only"] == true && doc["release_eligible"] == false,
        "shadow must never qualify a release",
    )?;
    let trials = json_array(&doc, "trials")?;
    require(trials.len() >= 12, format!("incomplete trials: {stderr}"))?;
    let controls = json_array(&trials[0], "dispatch")?;
    require(
        trials[0]["route"] == "isolated"
            && trials[1]["route"] == "direct"
            && json_array(&trials[1], "dispatch")?.len() == 99
            && controls.len() == 99
            && controls.iter().all(|r| r["passed"] == true)
            && controls.iter().filter(|r| r["mode"] == "strict").count() == 55
            && controls.iter().filter(|r| r["mode"] == "hardened").count() == 44,
        "incomplete isolated reference or grouped comparison",
    )?;
    let mut pairs = BTreeSet::new();
    let mut pids = BTreeSet::new();
    let mut clean = BTreeSet::new();
    let mut failed = BTreeSet::new();
    for trial in trials {
        let isolated = trial["route"] == "isolated";
        let rows = json_array(trial, "dispatch")?;
        let mut streams = BTreeMap::new();
        let mut indices = Vec::new();
        let mut denials = 0;
        let mut opened = 0;
        require(
            rows.len() == json_array(trial, "semantics")?.len(),
            "missing raw results",
        )?;
        for (offset, row) in rows.iter().enumerate() {
            let index = controls
                .iter()
                .position(|r| r["trace_id"] == row["trace_id"])
                .ok_or("unknown dispatch")?;
            indices.push(index);
            let mode = json_string(row, "mode")?;
            let process = &row["runtime_mode"];
            let pid = json_u64(process, "pid")?;
            let (worker, sequence) = streams.entry(mode).or_insert((pid, 0u64));
            *sequence += 1;
            require(
                row["symbol"] != "dlclose"
                    && process["before"] == mode
                    && process["after"] == mode
                    && process["environment"] == mode
                    && process["child"]["isolated"] == isolated
                    && process["child"]["sequence"] == (if isolated { 1 } else { *sequence })
                    && (if isolated || *sequence == 1 {
                        pids.insert(pid)
                    } else {
                        *worker == pid
                    }),
                format!("invalid dispatch for {}", row["trace_id"]),
            )?;
            if row["symbol"] == "iconv" || row["symbol"] == "iconv_open" {
                let observation = &row["errno_check"]["observation"];
                require(
                    pid != 0
                        && observation["thread_id"] == pid
                        && observation["provider"] == "frankenlibc_abi"
                        && trial["semantics"][offset]["observation"]["thread_id"] == 0,
                    "iconv evidence must come from the dispatching child before normalization",
                )?;
            }
            if row["symbol"] == "iconv" && json_string(row, "case_name")?.ends_with("_denied") {
                denials += 1;
                let check = &row["errno_check"];
                require(
                    mode == "hardened"
                        && check["verdict"] == "matched"
                        && check["observation"]["return_value"] == -1
                        && check["observation"]["errno_after"] == 22,
                    "missing hardened denial",
                )?;
            }
            if row["symbol"] == "iconv_open" {
                let raw = &trial["semantics"][offset];
                let handle = &raw["observation"]["return_value"];
                require(
                    *handle == row["errno_check"]["observation"]["return_value"],
                    "lost raw iconv handle",
                )?;
                let life = &raw["iconv_lifetime"];
                if row["actual"] == "VALID_DESCRIPTOR" {
                    opened += 1;
                    require(
                        handle.is_i64()
                            && *handle != -1
                            && *handle != 0
                            && life["registered"] == true
                            && life["close_return"] == 0
                            && life["released"] == true
                            && life["host_close_return"] == 0,
                        "missing descriptor registration or release",
                    )?;
                } else {
                    require(*handle == -1 && life.is_null(), "closed a failed open")?;
                }
            }
        }
        require(
            indices.is_sorted_by(|a, b| a < b),
            "reordered or duplicate dispatch",
        )?;
        require(rows.len() != 99 || denials == 2, "lost a hardened denial")?;
        require(rows.len() != 99 || opened == 2, "lost a successful open")?;
        if !isolated {
            let matches = |j: usize| {
                rows[j]["passed"] == true
                    && trial["semantics"][j] == trials[0]["semantics"][indices[j]]
            };
            if (0..indices.len()).all(matches) {
                clean.insert(indices);
            } else if let Some(last) = indices.len().checked_sub(1)
                && rows[last]["passed"] == false
                && (0..last).all(matches)
            {
                failed.insert(indices);
            }
        }
        if !isolated && let [first, second] = rows.as_slice() {
            pairs.insert((
                json_string(first, "mode")?,
                json_string(first, "symbol")?,
                json_string(second, "mode")?,
                json_string(second, "symbol")?,
            ));
        }
    }
    for mode in ["strict", "hardened"] {
        for (a, b) in [
            ("__printf_chk", "__wprintf_chk"),
            ("__vprintf_chk", "__vwprintf_chk"),
            ("__isoc99_vscanf", "__isoc99_wscanf"),
            ("ctime", "environ"),
            ("ctime_r", "environ"),
        ] {
            require(
                pairs.contains(&(mode, a, mode, b)),
                format!("missing {mode} {a} -> {b}: {stderr}"),
            )?;
        }
    }
    require(
        json_string(&doc, "schedule_sha256")?.len() == 64,
        "missing schedule",
    )?;
    let edges: Vec<Vec<usize>> =
        serde_json::from_value(doc["conflicts"].clone()).map_err(|e| e.to_string())?;
    let singletons: Vec<usize> =
        serde_json::from_value(doc["schedule"]["singletons"].clone()).map_err(|e| e.to_string())?;
    for edge in &edges {
        require(
            edge.len() >= 2
                && failed.contains(edge)
                && edge.iter().any(|v| singletons.contains(v))
                && edge
                    .iter()
                    .all(|&v| controls[v]["mode"] == controls[edge[0]]["mode"]),
            format!("missing same-mode failure or cover for {edge:?}"),
        )?;
        for i in 0..edge.len() {
            let mut subset = edge.clone();
            subset.remove(i);
            require(
                clean.contains(&subset),
                format!("missing clean deletion of {} from {edge:?}", edge[i]),
            )?;
        }
    }
    let mut dispatched = 0;
    for reduction in json_array(&doc, "reductions")? {
        let edge: Vec<usize> =
            serde_json::from_value(reduction["conflict"].clone()).map_err(|e| e.to_string())?;
        require(edges.contains(&edge), "lost a reduced conflict")?;
        for probe in json_array(reduction, "probes")? {
            dispatched += probe.as_array().ok_or("missing deletion trial")?.len() as u64;
        }
    }
    require(
        dispatched <= 4096 && dispatched == json_u64(&doc, "reduction_dispatches")?,
        "invalid reduction budget",
    )?;
    let differences = json_array(&doc, "differences")?;
    if differences.is_empty() {
        require(out.status.success() && doc["fallback"].is_null(), stderr)
    } else {
        // A successful open can return a different descriptor. Do not excuse
        // any other change, even to another field on the same row.
        for id in differences {
            let i = controls
                .iter()
                .position(|r| r["trace_id"] == *id)
                .ok_or("unknown difference")?;
            require(
                controls[i]["symbol"] == "iconv_open"
                    && controls[i]["actual"] == "VALID_DESCRIPTOR",
                format!("unexpected difference {id}"),
            )?;
            let original = &trials[0]["semantics"][i];
            let mut witnessed = false;
            for trial in &trials[2..] {
                for (j, row) in json_array(trial, "dispatch")?.iter().enumerate() {
                    if row["trace_id"] != *id {
                        continue;
                    }
                    let mut raw = trial["semantics"][j].clone();
                    let value = &mut raw["observation"]["return_value"];
                    let reference = &original["observation"]["return_value"];
                    require(value.is_i64() && reference.is_i64(), "missing handle")?;
                    witnessed |= *value != *reference;
                    *value = reference.clone();
                    require(
                        row["passed"] == true && raw == *original,
                        "non-handle drift",
                    )?;
                }
            }
            require(witnessed, "missing raw difference")?;
        }
        require(
            !out.status.success() && doc["fallback"] == "shadow differs from full isolation",
            format!("unexpected shadow differences {differences:?}: {stderr}"),
        )
    }
}

#[test]
fn cli_writes_markdown_json_and_suite_reports_for_passing_fixtures() -> TestResult {
    let bin = find_harness_binary()?;
    let dir = unique_tmp_dir("pass")?;
    let fixture_dir = dir.join("fixtures");
    write_fixture_set(&fixture_dir, "1")?;
    let report_dir = dir.join("reports");
    std::fs::create_dir_all(&report_dir).map_err(|e| format!("mkdir report dir: {e}"))?;
    let report = report_dir.join("verify.current.md");

    let out = run_verify(&bin, &fixture_dir, Some(&report))?;
    if !out.status.success() {
        return Err(format!(
            "verify command failed: status={:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    require(
        stderr.contains("Verifying against fixtures in"),
        "stderr must name fixture directory",
    )?;
    require(
        stderr.contains("Verification complete: total=2, passed=2, failed=0"),
        "stderr must summarize pass totals",
    )?;
    require(report.exists(), "markdown report must be written")?;
    let markdown =
        std::fs::read_to_string(&report).map_err(|e| format!("read markdown report: {e}"))?;
    require(
        markdown.contains("# frankenlibc Conformance Report"),
        "markdown heading mismatch",
    )?;
    require(
        markdown.contains("| `fixture-verify::string::strlen::strict::strlen_one_byte` |"),
        "markdown must include strict trace row",
    )?;
    require(
        markdown.contains("| `fixture-verify::string::strlen::hardened::strlen_one_byte` |"),
        "markdown must include hardened trace row",
    )?;

    let json_report = load_json(&report.with_extension("json"))?;
    validate_success_report(&json_report)?;
    let counts = &json_report["fixture_counts"];
    require(
        *counts
            == serde_json::json!({
                "input_sets": 1, "parsed_sets": 1, "rejected_sets": 0, "input_cases": 1,
                "selected": 2, "skipped": 0, "executed": 2, "failed": 0, "diagnostic_only": false
            }),
        format!("unexpected fixture counts {counts}"),
    )?;

    #[cfg(feature = "asupersync-tooling")]
    {
        let suite = load_json(&report.with_extension("suite.json"))?;
        require(suite["fixture_counts"] == *counts, "suite counts mismatch")?;
        require(
            json_u64(&suite, "total")? == 2,
            "suite report must include both mode executions",
        )?;
        require(json_u64(&suite, "passed")? == 2, "suite passed mismatch")?;
        require(json_u64(&suite, "failed")? == 0, "suite failed mismatch")?;
    }

    Ok(())
}

#[test]
#[cfg(feature = "asupersync-tooling")]
fn cli_suite_evidence_survives_isolation_and_rejects_mutations() -> TestResult {
    use asupersync_conformance::{SuiteResult, TestCategory};
    use frankenlibc_harness::asupersync_orchestrator::validate_suite_evidence;
    use frankenlibc_harness::verify::VerificationResult;

    let bin = find_harness_binary()?;
    let root = unique_tmp_dir("suite_evidence")?;
    let fixtures = root.join("cases");
    std::fs::create_dir(&fixtures).map_err(|e| e.to_string())?;
    let mut time =
        load_json(&workspace_root()?.join("tests/conformance/fixtures/time_clock_wave01.json"))?;
    let cases = time["cases"].as_array_mut().unwrap();
    cases.retain(|case| case["function"] == "difftime");
    assert_eq!(cases.len(), 2);
    cases.push(serde_json::json!({
        "function":"unknown_time_operation", "name":"unavailable", "mode":"strict",
        "inputs":{}, "spec_section":"execution error control", "expected_output":"must fail"
    }));
    std::fs::write(fixtures.join("time.json"), time.to_string()).map_err(|e| e.to_string())?;

    let mut projections = Vec::new();
    for isolated in [false, true] {
        let report = root.join(format!("verify-{isolated}.md"));
        let mut cmd = Command::new(&bin);
        cmd.arg("verify")
            .arg("--fixture")
            .arg(&fixtures)
            .arg("--report")
            .arg(&report);
        if isolated {
            cmd.arg("--isolate");
        }
        let output = cmd.output().map_err(|e| e.to_string())?;
        assert!(!output.status.success(), "unsupported case was accepted");
        let suite: SuiteResult =
            serde_json::from_value(load_json(&report.with_extension("suite.json"))?)
                .map_err(|e| e.to_string())?;
        let mut rows: Vec<VerificationResult> = serde_json::from_value(
            load_json(&report.with_extension("json"))?["summary"]["results"].clone(),
        )
        .map_err(|e| e.to_string())?;
        assert_eq!((suite.total, suite.passed, suite.failed), (3, 2, 1));
        rows.sort_by_key(|r| suite.results.iter().position(|v| v.test_id == r.trace_id));
        validate_suite_evidence(&rows, &suite, isolated)?;
        assert!(validate_suite_evidence(&rows, &suite, !isolated).is_err());
        let mut projection = Vec::new();
        for item in &suite.results {
            assert_eq!(item.category, TestCategory::Time);
            assert_eq!(item.result.checkpoints.len(), 3);
            let outcome = &item.result.checkpoints[2];
            assert_eq!(
                outcome.name,
                if item.result.passed {
                    "execution"
                } else {
                    "execution_error"
                }
            );
            projection.push((
                item.test_id.clone(),
                item.result.passed,
                outcome.name.clone(),
            ));
        }
        projections.push(projection);
        // A matching checkpoint/event pair must still agree with the independent
        // verification row, even when both copies drop a nullable field.
        for (index, field, change) in [
            (0, "case", Some(Value::from("other_case"))),
            (0, "spec_section", Some(Value::from("other_section"))),
            (1, "expected_errno", Some(Value::from(22))),
            (2, "host_output", Some(Value::from("other_output"))),
            (2, "diff", Some(Value::from("other_diff"))),
            (2, "first_failing_field", None),
        ] {
            let mut altered = suite.clone();
            let item = &mut altered.results[0];
            let data = &mut item.result.checkpoints[index].data;
            if let Some(value) = change {
                data[field] = value;
            } else {
                data.as_object_mut()
                    .ok_or("missing execution data")?
                    .remove(field);
            }
            item.events[index + 1].details = data.clone();
            assert!(
                validate_suite_evidence(&rows, &altered, isolated).is_err(),
                "{field}"
            );
        }
        for change in [
            "drop",
            "duplicate",
            "label",
            "checkpoint",
            "category",
            "cause",
            "counts",
            "skipped",
            "message",
        ] {
            let mut altered = suite.clone();
            let item = &mut altered.results[0];
            match change {
                "drop" => {
                    item.events.pop();
                }
                "duplicate" => item.events.push(item.events[1].clone()),
                "label" => item.events[2].name = "fixture.meta".into(),
                "checkpoint" => item.result.checkpoints[1].data["inputs"] = Value::Null,
                "category" => item.category = TestCategory::IO,
                "cause" => {
                    altered.results[2].result.checkpoints[2].data["cause"] = "timeout".into()
                }
                "counts" => {
                    altered.passed -= 1;
                    altered.failed += 1;
                }
                "skipped" => altered.skipped = 1,
                "message" => item.result.message = Some("unrelated result".into()),
                _ => unreachable!(),
            }
            assert!(
                validate_suite_evidence(&rows, &altered, isolated).is_err(),
                "{change}"
            );
        }
    }
    assert_eq!(projections[0], projections[1]);
    Ok(())
}

#[test]
fn cli_empty_fixture_dir_fails_closed() -> TestResult {
    let bin = find_harness_binary()?;
    let dir = unique_tmp_dir("empty")?;
    let fixture_dir = dir.join("fixtures");
    std::fs::create_dir_all(&fixture_dir).map_err(|e| format!("mkdir fixture dir: {e}"))?;

    let out = run_verify(&bin, &fixture_dir, None)?;
    require(!out.status.success(), "empty fixture dir must fail")?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    require(
        stderr.contains("No fixture JSON files found in"),
        "stderr must preserve empty fixture diagnostic",
    )
}

#[test]
fn cli_rejects_empty_sets_and_marks_diagnostic_runs() -> TestResult {
    let bin = find_harness_binary()?;
    let dir = unique_tmp_dir("counts")?;
    let fixture = load_json(&write_fixture_set(&dir.join("control"), "99")?)?;
    for (kind, diagnostic) in [
        ("empty", Some("empty fixture set")),
        ("typo", Some("invalid fixture mode")),
        (" BOTH ", None),
    ] {
        let mut input = fixture.clone();
        if kind == "empty" {
            input["cases"] = serde_json::json!([]);
        } else {
            input["cases"][0]["mode"] = Value::from(kind);
        }
        let fixtures = dir.join(kind);
        std::fs::create_dir(&fixtures).map_err(|e| e.to_string())?;
        std::fs::write(fixtures.join("case.json"), input.to_string()).map_err(|e| e.to_string())?;
        let report = dir.join(format!("{kind}.md"));
        let run = Command::new(&bin)
            .args(["verify", "--allow-failures", "--fixture"])
            .arg(&fixtures)
            .arg("--report")
            .arg(&report)
            .output()
            .map_err(|e| e.to_string())?;
        if let Some(message) = diagnostic {
            require(
                !run.status.success() && String::from_utf8_lossy(&run.stderr).contains(message),
                format!("expected {message}, got {run:?}"),
            )?;
            require(!report.exists(), "invalid inputs published a report")?;
        } else {
            require(run.status.success(), "diagnostic run should finish")?;
            let json = load_json(&report.with_extension("json"))?;
            let counts = &json["fixture_counts"];
            require(
                counts["diagnostic_only"] == true
                    && counts["executed"] == 2
                    && counts["failed"] == 2,
                format!("diagnostic lost failures {counts}"),
            )?;
        }
    }
    Ok(())
}

#[test]
fn cli_malformed_sibling_cannot_earn_a_passing_report() -> TestResult {
    let bin = find_harness_binary()?;
    let dir = unique_tmp_dir("malformed")?;
    let fixture_dir = dir.join("fixtures");
    write_fixture_set(&fixture_dir, "1")?;
    let report_dir = dir.join("reports");
    std::fs::create_dir_all(&report_dir).map_err(|e| format!("mkdir report dir: {e}"))?;
    let control = report_dir.join("control.md");
    let good = run_verify(&bin, &fixture_dir, Some(&control))?;
    require(good.status.success(), "valid sibling alone must pass")?;
    validate_success_report(&load_json(&control.with_extension("json"))?)?;
    std::fs::write(fixture_dir.join("bad.json"), "{not valid json")
        .map_err(|e| format!("write malformed fixture: {e}"))?;
    let report = report_dir.join("verify.current.md");

    for flags in [vec![], vec!["--isolate", "--allow-failures"]] {
        let out = Command::new(&bin)
            .args(["verify", "--fixture"])
            .arg(&fixture_dir)
            .arg("--report")
            .arg(&report)
            .args(flags)
            .output()
            .map_err(|e| format!("verify: {e}"))?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        require(!out.status.success(), "mixed input must fail")?;
        require(
            stderr.contains("1 parsed, 1 rejected") && stderr.contains("bad.json"),
            format!("missing rejected input diagnostic: {stderr}"),
        )?;
        require(
            !report.exists() && !report.with_extension("json").exists(),
            "partial verification must not publish a passing report",
        )?;
    }
    Ok(())
}

#[test]
fn cli_duplicate_cases_fail_before_execution_or_publication() -> TestResult {
    let bin = find_harness_binary()?;
    let dir = unique_tmp_dir("duplicate")?;
    let fixtures = dir.join("fixtures");
    let source = write_fixture_set(&fixtures, "1")?;
    let mut second = load_json(&source)?;
    second["cases"][0]["mode"] = " STRICT ".into();
    std::fs::write(fixtures.join("alias.json"), second.to_string())
        .map_err(|e| format!("write duplicate: {e}"))?;

    for (command, flags) in [
        ("verify", &["--isolate", "--allow-failures"][..]),
        ("conformance-matrix", &["--fail-on-mismatch"][..]),
    ] {
        let report = dir.join(format!("{command}.md"));
        let json = report.with_extension("json");
        let log = report.with_extension("jsonl");
        let mut cmd = Command::new(&bin);
        cmd.arg(command).arg("--fixture").arg(&fixtures).args(flags);
        if command == "verify" {
            cmd.arg("--report").arg(&report);
        } else {
            cmd.arg("--output").arg(&json).arg("--log").arg(&log);
        }
        let out = cmd.output().map_err(|e| format!("{command}: {e}"))?;
        let stderr = String::from_utf8_lossy(&out.stderr);
        require(!out.status.success(), "duplicate traces must fail")?;
        for expected in [
            "duplicate fixture identity",
            "strlen::strict::strlen_one_byte",
            "alias.json",
            "string_strlen.json",
            "0 executed",
        ] {
            require(stderr.contains(expected), format!("{command}: {stderr}"))?;
        }
        require(
            !report.exists() && !json.exists() && !log.exists(),
            "duplicate traces must not publish results",
        )?;
    }
    Ok(())
}

#[test]
fn cli_mismatched_fixture_fails_after_writing_failure_report() -> TestResult {
    let bin = find_harness_binary()?;
    let dir = unique_tmp_dir("fail")?;
    let fixture_dir = dir.join("fixtures");
    write_fixture_set(&fixture_dir, "2")?;
    let report_dir = dir.join("reports");
    std::fs::create_dir_all(&report_dir).map_err(|e| format!("mkdir report dir: {e}"))?;
    let report = report_dir.join("verify.current.md");

    let out = run_verify(&bin, &fixture_dir, Some(&report))?;
    require(!out.status.success(), "mismatched fixture must fail")?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    require(
        stderr.contains("Verification complete: total=2, passed=0, failed=2"),
        "stderr must summarize failing totals",
    )?;
    require(
        stderr.contains("Conformance verification failed"),
        "stderr must preserve fail-closed diagnostic",
    )?;

    let json_report = load_json(&report.with_extension("json"))?;
    let summary = json_object(&json_report, "summary")?;
    require(object_u64(summary, "total")? == 2, "failure total mismatch")?;
    require(
        object_u64(summary, "passed")? == 0,
        "failure passed mismatch",
    )?;
    require(
        object_u64(summary, "failed")? == 2,
        "failure failed mismatch",
    )?;
    let rows = summary
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| "summary.results must be an array".to_string())?;
    require(
        rows.iter()
            .all(|row| row.get("passed").and_then(Value::as_bool) == Some(false)),
        "all mismatch rows must be marked failed",
    )?;
    require(
        rows.iter().all(|row| row.get("diff").is_some()),
        "all mismatch rows must preserve diff evidence",
    )
}
