//! Conformance gate for the harness binary `errno-edge-report` subcommand.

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
        .join("errno_edge_report_cli_contract.v1.json")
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

fn json_value_string<'a>(value: &'a Value, context: &str) -> TestResult<&'a str> {
    value.as_str().ok_or_else(|| context.to_owned())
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
        "errno_edge_report_cli_{stem}_{}_{ts}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).map_err(|e| format!("mkdir {dir:?}: {e}"))?;
    Ok(dir)
}

fn run_errno_edge_report_cli(bin: &Path, output: &Path) -> TestResult<std::process::Output> {
    let root = workspace_root()?;
    Command::new(bin)
        .arg("errno-edge-report")
        .arg("--support-matrix")
        .arg(root.join("support_matrix.json"))
        .arg("--fixture")
        .arg(root.join("tests/conformance/fixtures"))
        .arg("--conformance-matrix")
        .arg(root.join("tests/conformance/conformance_matrix.v1.json"))
        .arg("--output")
        .arg(output)
        .output()
        .map_err(|e| format!("spawn harness errno-edge-report: {e}"))
}

#[test]
fn diagnostics_measure_input_and_exit_in_disposable_children() -> TestResult {
    let root = workspace_root()?;
    let bin = find_harness_binary()?;
    let dir = unique_tmp_dir("diagnostic")?;
    let fixture = dir.join("fixtures");
    std::fs::create_dir(&fixture).map_err(|e| e.to_string())?;
    let mut set = load_json(&root.join("tests/conformance/fixtures/err_ops.json"))?;
    let cases = set["cases"].as_array_mut().ok_or("missing diagnostics")?;
    cases.retain(|case| case["inputs"]["errno"].is_number());
    assert_eq!(cases.len(), 4);
    std::fs::write(fixture.join("err.json"), set.to_string()).map_err(|e| e.to_string())?;
    let matrix = dir.join("matrix.json");
    for isolated in [false, true] {
        let mut cmd = Command::new(&bin);
        cmd.args(["conformance-matrix", "--fail-on-mismatch", "--fixture"])
            .arg(&fixture)
            .arg("--output")
            .arg(&matrix)
            .arg("--log")
            .arg(dir.join("trace.jsonl"));
        if isolated {
            cmd.arg("--isolate");
        }
        let result = cmd.output().map_err(|e| e.to_string())?;
        let report = load_json(&matrix)?;
        let rows = json_array(&report, "cases")?;
        assert_eq!(rows.len(), 8);
        for row in rows {
            let check = &row["errno_check"];
            let obs = &check["observation"];
            assert_eq!(check["verdict"], "matched", "{row}");
            assert_eq!(obs["channel"], "input");
            assert!(obs["thread_id"].as_i64().is_some_and(|tid| tid > 0));
            assert_eq!(obs["errno_before"], check["expected"]);
            let exits = matches!(row["symbol"].as_str(), Some("err" | "verr"));
            assert_eq!(obs["errno_after"].is_null(), exits);
            assert_eq!(row["passed"], true, "{row}");
        }
        assert!(result.status.success(), "{result:?}");
    }
    // A user-supplied format must never cause a variadic argument fetch.
    let invalid = Command::new(&bin)
        .args(["errno-diagnostic", "warn", r#"{"format":"%s","errno":2}"#])
        .output()
        .map_err(|e| e.to_string())?;
    assert!(!invalid.status.success() && invalid.stdout.is_empty());
    Ok(())
}

fn run_contract(
    bin: &Path,
    run: &Path,
    fixture: &Path,
    command: &str,
    isolate: bool,
    expect_mismatch: bool,
) -> TestResult<Value> {
    let matrix = run.join("matrix.json");
    let edges = run.join("edges.json");
    let mut cmd = Command::new(bin);
    cmd.arg(command).arg("--fixture").arg(fixture);
    match command {
        "verify" => cmd.arg("--report").arg(run.join("verify.md")),
        "conformance-matrix" => cmd
            .arg("--output")
            .arg(&matrix)
            .arg("--log")
            .arg(run.join("trace.jsonl"))
            .arg("--fail-on-mismatch"),
        "errno-edge-report" => cmd
            .arg("--support-matrix")
            .arg(workspace_root()?.join("support_matrix.json"))
            .arg("--conformance-matrix")
            .arg(&matrix)
            .arg("--output")
            .arg(&edges),
        _ => unreachable!(),
    };
    let edge = command == "errno-edge-report";
    if isolate && !edge {
        cmd.arg("--isolate");
    }
    let result = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    assert_eq!(
        result.status.code(),
        Some(i32::from(!edge && expect_mismatch)),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    Ok(match command {
        "verify" => load_json(&run.join("verify.json"))?["summary"]["results"].take(),
        "conformance-matrix" => load_json(&matrix)?["cases"].take(),
        _ => load_json(&edges)?["rows"].take(),
    })
}

#[test]
fn return_and_errno_mutations_reach_both_runners_and_edge_report() -> TestResult {
    let root = workspace_root()?;
    let bin = find_harness_binary()?;
    let source = load_json(&root.join("tests/conformance/fixtures/errno_ops.json"))?;
    let roundtrip = source["cases"]
        .as_array()
        .and_then(|cases| {
            cases
                .iter()
                .find(|c| c["name"] == "errno_set_read_roundtrip")
        })
        .ok_or("missing errno roundtrip control")?;
    assert_eq!(roundtrip["inputs"]["set_value"], 22);
    for (name, output, errno, first) in [
        ("valid", "22", 22, None),
        ("errno", "22", 33, Some("errno")),
        ("output", "33", 22, Some("output")),
        ("both", "33", 33, Some("output")),
    ] {
        let dir = unique_tmp_dir(name)?;
        let fixture = dir.join("fixtures");
        std::fs::create_dir(&fixture).map_err(|e| e.to_string())?;
        let mut set = source.clone();
        set["cases"] = serde_json::json!([roundtrip]);
        set["cases"][0]["expected_output"] = output.into();
        set["cases"][0]["expected_errno"] = errno.into();
        std::fs::write(fixture.join("roundtrip.json"), set.to_string())
            .map_err(|e| e.to_string())?;
        for isolate in [false, true] {
            let run = dir.join(if isolate { "isolated" } else { "direct" });
            std::fs::create_dir(&run).map_err(|e| e.to_string())?;
            for command in ["verify", "conformance-matrix", "errno-edge-report"] {
                let edge = command == "errno-edge-report";
                let rows = run_contract(&bin, &run, &fixture, command, isolate, first.is_some())?;
                let rows = rows.as_array().ok_or("expected report rows")?;
                assert_eq!(rows.len(), 2, "{command}");
                #[cfg(target_os = "linux")]
                if isolate && Path::new("/proc/self/exe").is_file() {
                    for entry in std::fs::read_dir(&run).map_err(|e| e.to_string())? {
                        let path = entry.map_err(|e| e.to_string())?.path();
                        assert_ne!(path.extension().and_then(|e| e.to_str()), Some("bin"));
                    }
                }
                if command == "conformance-matrix" {
                    let trace = std::fs::read_to_string(run.join("trace.jsonl"))
                        .map_err(|e| e.to_string())?;
                    let mut count = 0;
                    for line in trace.lines() {
                        let event: Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
                        if event["event"] == "conformance.fixture_execution" {
                            assert_eq!(event["errno"], 22);
                            assert_eq!(event["details"]["first_failing_field"].as_str(), first);
                            count += 1;
                        }
                    }
                    assert_eq!(count, 2);
                }
                for mode in ["strict", "hardened"] {
                    let field = if edge { "runtime_mode" } else { "mode" };
                    let row = rows.iter().find(|r| r[field] == mode).ok_or("lost mode")?;
                    assert_eq!(row["errno_check"]["expected"], errno);
                    let obs = &row["errno_check"]["observation"];
                    assert_eq!(row["first_failing_field"].as_str(), first);
                    assert_eq!(obs["provider"], "frankenlibc_abi");
                    assert!(obs["thread_id"].as_i64().is_some_and(|tid| tid > 0));
                    assert_eq!(obs["errno_after"], 22);
                    assert_eq!(
                        row["errno_check"]["verdict"],
                        if errno == 22 { "matched" } else { "mismatch" }
                    );
                    if edge {
                        assert_eq!(row["status"], if first.is_none() { "pass" } else { "fail" });
                        assert_eq!(row["failure_kind"] == "covered", first.is_none());
                        assert_eq!(row["actual_errno"], 22);
                    } else {
                        assert_eq!(row["passed"], first.is_none());
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn former_errno_expectations_fail_with_identical_outputs() -> TestResult {
    let bin = find_harness_binary()?;
    let source = workspace_root()?.join("tests/conformance/fixtures");
    for stale in [false, true] {
        let dir = unique_tmp_dir("preservation")?;
        let fixture = dir.join("fixtures");
        std::fs::create_dir(&fixture).map_err(|e| e.to_string())?;
        for file in [
            "errno_ops.json",
            "io_internal_ops.json",
            "math_finite_special_wave02.json",
            "math_finite_special_wave03.json",
        ] {
            let mut set = load_json(&source.join(file))?;
            let cases = set["cases"].as_array_mut().ok_or("missing cases")?;
            cases.retain_mut(|case| {
                let old = match case["function"].as_str().unwrap_or_default() {
                    "strerror" if matches!(case["inputs"]["errnum"].as_i64(), Some(-1 | 9999)) => {
                        22
                    }
                    "dlinfo" => 38,
                    "__acos_finite" | "__asin_finite" | "__acoshl_finite" | "__atanhl_finite" => 33,
                    _ => return false,
                };
                if stale {
                    case["expected_errno"] = old.into();
                }
                true
            });
            std::fs::write(fixture.join(file), set.to_string()).map_err(|e| e.to_string())?;
        }
        for isolate in [false, true] {
            let run = dir.join(if isolate { "isolated" } else { "direct" });
            std::fs::create_dir(&run).map_err(|e| e.to_string())?;
            for command in ["verify", "conformance-matrix", "errno-edge-report"] {
                let rows = run_contract(&bin, &run, &fixture, command, isolate, stale)?;
                let rows = rows.as_array().ok_or("missing result rows")?;
                assert_eq!(rows.len(), 14, "{command}");
                let edge = command == "errno-edge-report";
                let mut seen = std::collections::BTreeSet::new();
                for row in rows {
                    let name = json_string(row, if edge { "case_id" } else { "case_name" })?;
                    let mode = json_string(row, if edge { "runtime_mode" } else { "mode" })?;
                    assert!(seen.insert((name, mode)));
                    let native = row["symbol"] == "dlinfo";
                    let check = &row["errno_check"];
                    let obs = &check["observation"];
                    assert_eq!(
                        check["contract"],
                        if native { "exact" } else { "preserved" }
                    );
                    assert_eq!(obs["provider"], "frankenlibc_abi");
                    assert_eq!(obs["errno_before"], if native { 0 } else { 123 });
                    assert_eq!(obs["errno_after"], if native { 22 } else { 123 });
                    assert_eq!(check["verdict"], if stale { "mismatch" } else { "matched" });
                    assert_eq!(
                        row["first_failing_field"].as_str(),
                        stale.then_some("errno")
                    );
                    if command == "verify" {
                        assert_eq!(json_string(row, "expected")?, json_string(row, "actual")?);
                    } else {
                        assert_eq!(row["expected_output"], row["actual_output"]);
                    }
                    if edge {
                        assert_eq!(
                            row["failure_kind"],
                            if stale { "errno_mismatch" } else { "covered" }
                        );
                        assert_eq!(row["actual_errno"], obs["errno_after"]);
                    } else {
                        assert_eq!(row["passed"], !stale);
                    }
                }
                for mode in ["strict", "hardened"] {
                    assert_eq!(seen.iter().filter(|(_, m)| *m == mode).count(), 7);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn manifest_anchors_to_errno_edge_report_subcommand() -> TestResult {
    let root = workspace_root()?;
    let m = load_json(&manifest_path(&root))?;
    require(
        json_string(&m, "manifest_id")? == "errno-edge-report-cli-contract",
        "manifest_id mismatch",
    )?;
    require(json_string(&m, "bead")? == "bd-2tq.5", "bead mismatch")?;
    require(
        json_string(&m, "subcommand_name")? == "errno-edge-report",
        "subcommand_name mismatch",
    )?;
    require(
        json_string(&m, "io_pattern")?
            == "support_matrix_plus_fixture_catalog_plus_conformance_matrix_to_prioritized_errno_edge_json_report",
        "io_pattern mismatch",
    )
}

#[test]
fn manifest_policy_pins_required_invariants() -> TestResult {
    let root = workspace_root()?;
    let m = load_json(&manifest_path(&root))?;
    let policy = m.get("policy").ok_or("missing policy")?;
    for key in [
        "must_create_parent_directories_for_output",
        "must_write_pretty_json_report",
        "must_preserve_bd_2tq_5_report_bead",
        "must_reject_missing_support_matrix_with_nonzero_exit",
        "must_reject_unreadable_fixture_dir_with_nonzero_exit",
        "must_reject_invalid_conformance_matrix_with_nonzero_exit",
        "must_keep_artifact_refs_repo_relative",
        "must_keep_rows_prioritized_by_priority_score",
    ] {
        require(json_bool(policy, key)?, key)?;
    }
    Ok(())
}

#[test]
fn manifest_underlying_lib_functions_are_pinned() -> TestResult {
    let root = workspace_root()?;
    let m = load_json(&manifest_path(&root))?;
    let funcs = m
        .get("underlying_lib_functions")
        .and_then(Value::as_array)
        .ok_or("underlying_lib_functions missing")?;
    let names: Vec<&str> = funcs.iter().filter_map(Value::as_str).collect();
    require(
        names.contains(&"frankenlibc_harness::report::ErrnoEdgeCaseReport::from_paths"),
        "from_paths not pinned",
    )?;
    require(
        names.contains(&"frankenlibc_harness::report::ErrnoEdgeCaseReport::to_json"),
        "to_json not pinned",
    )
}

#[test]
fn harness_source_registers_errno_edge_report_subcommand() -> TestResult {
    let root = workspace_root()?;
    let src = std::fs::read_to_string(root.join("crates/frankenlibc-harness/src/bin/harness.rs"))
        .map_err(|e| format!("read harness.rs: {e}"))?;
    require(
        src.contains("ErrnoEdgeReport {"),
        "harness.rs must declare ErrnoEdgeReport Command variant",
    )?;
    require(
        src.contains("ErrnoEdgeCaseReport::from_paths"),
        "ErrnoEdgeReport arm must call ErrnoEdgeCaseReport::from_paths",
    )?;
    require(
        src.contains("failed generating errno edge report"),
        "ErrnoEdgeReport arm must wrap generation failures",
    )?;
    require(
        src.contains("std::fs::write(&output, report.to_json())"),
        "ErrnoEdgeReport arm must write report.to_json()",
    )
}

#[test]
fn cli_writes_report_with_required_summary_and_rows() -> TestResult {
    let bin = find_harness_binary()?;
    let dir = unique_tmp_dir("ok")?;
    let output_path = dir.join("nested").join("errno_edge_report.json");
    let out = run_errno_edge_report_cli(&bin, &output_path)?;
    require(
        out.status.success(),
        format!(
            "errno-edge-report failed: status={:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        ),
    )?;
    require(output_path.exists(), "report output must exist")?;

    let report = load_json(&output_path)?;
    require(
        json_string(&report, "schema_version")? == "v1",
        "schema_version",
    )?;
    require(json_string(&report, "bead")? == "bd-2tq.5", "bead")?;
    let summary = report.get("summary").ok_or("missing summary")?;
    for field in [
        "tracked_symbols",
        "total_edge_cases",
        "errno_cases",
        "covered_edge_cases",
        "failing_edge_cases",
        "execution_error_cases",
        "missing_execution_cases",
        "symbols_with_failures",
    ] {
        require(summary.get(field).and_then(Value::as_u64).is_some(), field)?;
    }

    let rows = json_array(&report, "rows")?;
    require(!rows.is_empty(), "canonical inputs must produce rows")?;
    let mut previous_score = u64::MAX;
    for row in rows.iter().take(32) {
        let priority = row
            .get("priority_score")
            .and_then(Value::as_u64)
            .ok_or("priority_score must be u64")?;
        require(priority <= previous_score, "rows must be priority sorted")?;
        previous_score = priority;
        for field in [
            "trace_id",
            "symbol",
            "symbol_family",
            "owner",
            "support_status",
            "runtime_mode",
            "case_id",
            "spec_section",
            "edge_class",
            "expected_output",
            "status",
            "failure_kind",
            "diff_ref",
        ] {
            require(row.get(field).and_then(Value::as_str).is_some(), field)?;
        }
        require(
            row.get("expected_errno").and_then(Value::as_i64).is_some(),
            "expected_errno",
        )?;
        require(
            row.get("triage_steps")
                .and_then(Value::as_array)
                .is_some_and(|steps| !steps.is_empty()),
            "triage_steps",
        )?;
        let artifact_refs = row
            .get("artifact_refs")
            .and_then(Value::as_array)
            .ok_or("artifact_refs")?;
        require(!artifact_refs.is_empty(), "artifact_refs must not be empty")?;
        for artifact_ref in artifact_refs {
            let path = json_value_string(artifact_ref, "artifact_ref must be string")?;
            require(
                !Path::new(path).is_absolute(),
                "artifact refs repo-relative",
            )?;
        }
    }
    Ok(())
}

#[test]
fn cli_missing_support_matrix_fails_closed() -> TestResult {
    let bin = find_harness_binary()?;
    let root = workspace_root()?;
    let dir = unique_tmp_dir("bad_input")?;
    let missing = dir.join("missing-support-matrix.json");
    let out = Command::new(&bin)
        .arg("errno-edge-report")
        .arg("--support-matrix")
        .arg(&missing)
        .arg("--fixture")
        .arg(root.join("tests/conformance/fixtures"))
        .arg("--conformance-matrix")
        .arg(root.join("tests/conformance/conformance_matrix.v1.json"))
        .arg("--output")
        .arg(dir.join("bad.json"))
        .output()
        .map_err(|e| format!("spawn harness errno-edge-report: {e}"))?;
    require(!out.status.success(), "missing input must fail closed")?;
    let diagnostic = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    require(
        diagnostic.contains("failed generating errno edge report")
            || diagnostic.contains("missing-support-matrix.json"),
        "missing support matrix diagnostic",
    )
}
