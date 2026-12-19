//! printf conformance test suite.
//!
//! Validates C11/POSIX printf family functions: sprintf, snprintf with all
//! conversion specifiers, flags, width, precision, and length modifiers.
//! Run: cargo test -p frankenlibc-harness --test printf_conformance_conformance_test

use frankenlibc_fixture_exec::execute_fixture_case;
use frankenlibc_harness::conformance_matrix::{MatrixMode, build_conformance_matrix};
use frankenlibc_harness::verify::{ErrorVerdict, FailureField};
use frankenlibc_harness::{FixtureSet, TestRunner};
use serde::Deserialize;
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
    workspace_root
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| {
            format!(
                "workspace root has no repository parent: {}",
                workspace_root.display()
            )
        })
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
    expected_output_bytes: Option<Vec<u8>>,
    #[serde(default)]
    expected_output_pattern: Option<String>,
    #[serde(default)]
    expected_return: Option<i32>,
    #[serde(default)]
    expected_n_value: Option<i32>,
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

fn printf_effect_cases(wrong: bool) -> FixtureSet {
    let mut source: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/fixtures/printf_conformance.json"
    ))
    .unwrap();
    let cases = source["cases"].as_array_mut().unwrap();
    cases.retain(|c| c.get("expected_return").is_some() || c.get("expected_n_value").is_some());
    assert_eq!(cases.len(), 11);
    if wrong {
        for case in cases {
            let key = if case["function"] == "snprintf" {
                "expected_return"
            } else {
                "expected_n_value"
            };
            case[key] = (case[key].as_i64().unwrap() + 1).into();
        }
    }
    let set = FixtureSet::from_json(&source.to_string()).unwrap();
    let serialized = set.to_json().unwrap();
    let saved: serde_json::Value = serde_json::from_str(&serialized).unwrap();
    assert_eq!(source["cases"], saved["cases"]);
    FixtureSet::from_json(&serialized).unwrap()
}

#[test]
fn printf_effects_are_independent_in_runner_and_matrix() {
    for wrong in [false, true] {
        let set = printf_effect_cases(wrong);
        let matrix =
            build_conformance_matrix(std::slice::from_ref(&set), MatrixMode::Both, "probe");
        assert_eq!(matrix.cases.len(), 11);
        for (mode, count, field) in [
            ("strict", 9, FailureField::ReturnValue),
            ("hardened", 2, FailureField::CountWrite),
        ] {
            let rows = TestRunner::new("probe", mode).run(&set);
            assert_eq!(rows.len(), count);
            for row in rows {
                let other = matrix
                    .cases
                    .iter()
                    .find(|r| r.trace_id == row.trace_id)
                    .unwrap();
                assert_eq!(row.passed, !wrong, "{row:?}");
                assert_eq!(row.first_failing_field, wrong.then_some(field));
                assert_eq!(row.errno_check.unwrap().verdict, ErrorVerdict::Matched);
                assert_eq!(other.passed, row.passed);
                assert_eq!(other.first_failing_field, row.first_failing_field);
                assert_eq!(other.printf_check, row.printf_check);
                let check = row.printf_check.unwrap();
                let effects = check.observed.unwrap();
                assert_eq!(effects.host.is_some(), mode == "strict");
                assert_eq!(row.host_parity, (mode == "strict").then_some(true));
                assert_eq!(
                    check.output_matches,
                    (!effects.candidate.null_buffer).then_some(true)
                );
                assert_eq!(check.return_matches, (mode == "strict").then_some(!wrong));
                assert_eq!(check.count_matches, (mode == "hardened").then_some(!wrong));
            }
        }
    }
}

#[test]
fn printf_effects_separate_bounded_comparisons_from_symbol_coverage() {
    use frankenlibc_harness::verify::OutputCheck;
    let set = printf_route_cases("HELLO");
    let rows = TestRunner::new("probe", "strict").run(&set);
    let matrix = build_conformance_matrix(std::slice::from_ref(&set), MatrixMode::Both, "probe");
    assert_eq!(rows.len(), 4);
    assert_eq!(matrix.cases.len(), 4);
    for row in &rows {
        let other = matrix
            .cases
            .iter()
            .find(|r| r.trace_id == row.trace_id)
            .unwrap();
        assert!(row.passed && other.passed, "{row:?}");
        let adapter = row.symbol == "sprintf";
        assert_eq!(row.host_parity, (!adapter).then_some(true));
        assert_eq!(row.observed_host_parity(), row.host_parity);
        assert_eq!(other.host_parity, row.host_parity);
        assert_eq!(other.printf_check, row.printf_check);
        let check = row.printf_check.as_ref().unwrap();
        assert_eq!(check.adapter_parity, adapter.then_some(true));
        assert!(check.requested_format_sha256.is_some());
        assert_eq!(check.executed_format_sha256, check.requested_format_sha256);
        let observed = check.observed.as_ref().unwrap();
        assert_eq!(observed.route.requested_symbol, row.symbol);
        assert_eq!(observed.route.executed_symbol, "snprintf");
        assert_eq!(
            observed.candidate.null_buffer,
            row.inputs.get("buffer").is_some()
        );
    }
    let case = &set.cases[0];
    let row = rows.iter().find(|r| r.inputs["format"] == "HELLO").unwrap();
    let mut observation = row.printf_check.as_ref().unwrap().observed.clone().unwrap();
    observation.host.as_mut().unwrap().stored_bytes = Some(b"HXLLO".to_vec());
    let mismatch = OutputCheck::evaluate(case, "HELLO", Some(observation));
    assert_eq!(
        mismatch.first_failure(row.errno_check.unwrap(), true),
        Some(FailureField::HostParity)
    );
}

fn printf_route_cases(literal: &str) -> FixtureSet {
    let mut source: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/fixtures/printf_conformance.json"
    ))
    .unwrap();
    source["cases"] = serde_json::json!([
        {"name":"literal","function":"sprintf","mode":"strict","spec_section":"C",
         "inputs":{"format":"HELLO","args":[]},"expected_output":literal},
        {"name":"escaped","function":"sprintf","mode":"strict","spec_section":"C",
         "inputs":{"format":"L%%L","args":[]},"expected_output":"L%L"},
        {"name":"null","function":"snprintf","mode":"strict","spec_section":"C",
         "inputs":{"format":"%d","args":[12345],"size":0,"buffer":null},"expected_return":5},
        {"name":"live","function":"snprintf","mode":"strict","spec_section":"C",
         "inputs":{"format":"%d","args":[12345],"size":0},"expected_return":5,"expected_output":""}
    ]);
    FixtureSet::from_json(&source.to_string()).unwrap()
}

#[test]
fn printf_effects_verify_cli_direct_and_isolated() -> Result<(), Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::time::{SystemTime, UNIX_EPOCH};
    let run = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("printf-effects-{}-{run}", std::process::id()));
    std::fs::create_dir(&root)?;
    let mut digest = Sha256::new();
    let mut binary = std::fs::File::open(env!("CARGO_BIN_EXE_harness"))?;
    let mut buf = [0; 8192];
    loop {
        let n = binary.read(&mut buf)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    let build: String = digest
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for literal in ["HELLO", "HEO"] {
        let fixtures = root.join(literal);
        std::fs::create_dir(&fixtures)?;
        std::fs::write(
            fixtures.join("routes.json"),
            printf_route_cases(literal).to_json()?,
        )?;
        for route in ["direct", "isolate"] {
            let report = root.join(format!("{route}-{literal}.md"));
            let mut command = Command::new(env!("CARGO_BIN_EXE_harness"));
            command
                .arg("verify")
                .arg("--fixture")
                .arg(&fixtures)
                .arg("--report")
                .arg(&report);
            if route == "isolate" {
                command.arg("--isolate");
            }
            let output = command.output()?;
            assert_eq!(output.status.success(), literal == "HELLO", "{output:?}");
            let report: serde_json::Value =
                serde_json::from_slice(&std::fs::read(report.with_extension("json"))?)?;
            let rows = report["summary"]["results"].as_array().unwrap();
            assert_eq!(rows.len(), 4);
            for row in rows {
                let adapter = row["symbol"] == "sprintf";
                let check = &row["printf_check"];
                assert_eq!(check["harness_sha256"], build);
                assert_eq!(check["adapter_parity"].as_bool(), adapter.then_some(true));
                assert_eq!(row["host_parity"].as_bool(), (!adapter).then_some(true));
                let effects = &check["observed"];
                assert_eq!(effects["route"]["executed_symbol"], "snprintf");
                assert_eq!(effects["route"]["requested_symbol"], row["symbol"]);
                let wrong = literal == "HEO" && effects["route"]["executed_format"] == "HELLO";
                assert_eq!(row["passed"], !wrong);
                assert_eq!(
                    row["first_failing_field"].as_str(),
                    wrong.then_some("output")
                );
                eprintln!("build={build} route={route} literal={literal} effects={check}");
            }
        }
    }
    for wrong in [false, true] {
        let fixtures = root.join(format!("cases-{wrong}"));
        std::fs::create_dir(&fixtures)?;
        std::fs::write(
            fixtures.join("printf.json"),
            printf_effect_cases(wrong).to_json()?,
        )?;
        for route in ["direct", "isolate"] {
            let report = root.join(format!("{route}-{wrong}.md"));
            let mut command = Command::new(env!("CARGO_BIN_EXE_harness"));
            command
                .arg("verify")
                .arg("--fixture")
                .arg(&fixtures)
                .arg("--report")
                .arg(&report);
            if route == "isolate" {
                command.arg("--isolate");
            }
            let output = command.output()?;
            assert_eq!(output.status.success(), !wrong, "{output:?}");
            let report: serde_json::Value =
                serde_json::from_slice(&std::fs::read(report.with_extension("json"))?)?;
            let summary = &report["summary"];
            assert_eq!(summary["total"], 11);
            assert_eq!(summary["failed"], if wrong { 11 } else { 0 });
            let rows = summary["results"].as_array().unwrap();
            assert_eq!(rows.len(), 11);
            for row in rows {
                let check = &row["printf_check"];
                let (verdict, failure) = if row["symbol"] == "snprintf" {
                    ("return_matches", "return_value")
                } else {
                    ("count_matches", "count_write")
                };
                assert_eq!(check[verdict], !wrong, "{row}");
                assert_eq!(
                    row["first_failing_field"].as_str(),
                    wrong.then_some(failure)
                );
                eprintln!(
                    "build={build} route={route} id={} mode={} effects={} errno={} first={}",
                    row["case_name"],
                    row["mode"],
                    check,
                    row["errno_check"],
                    row["first_failing_field"]
                );
            }
        }
    }
    Ok(())
}

#[test]
fn mode_evidence_cli_executes_literal_in_both_modes() -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::Value;
    use std::time::{SystemTime, UNIX_EPOCH};

    let run = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("printf-mode-{}-{run}", std::process::id()));
    let fixtures = root.join("fixtures");
    std::fs::create_dir_all(&fixtures)?;
    let mut source: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/fixtures/printf_conformance.json"
    ))?;
    let cases = source["cases"].as_array_mut().unwrap();
    cases.retain(|c| c["name"] == "snprintf_exact_fit");
    assert_eq!(cases.len(), 1);
    cases[0]["mode"] = "both".into();
    std::fs::write(fixtures.join("literal.json"), serde_json::to_vec(&source)?)?;

    for ambient in [None, Some("strict"), Some("hardened")] {
        for isolated in [false, true] {
            for command in ["verify", "conformance-matrix"] {
                let stem = format!("{command}-{}-{isolated}", ambient.unwrap_or("unset"));
                let json = root.join(format!("{stem}.json"));
                let log = root.join(format!("{stem}.jsonl"));
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_harness"));
                cmd.arg(command).arg("--fixture").arg(&fixtures);
                cmd.env_remove("FRANKENLIBC_MODE");
                if let Some(value) = ambient {
                    cmd.env("FRANKENLIBC_MODE", value);
                }
                if isolated {
                    cmd.arg("--isolate");
                }
                if command == "verify" {
                    cmd.arg("--report").arg(json.with_extension("md"));
                } else {
                    cmd.args(["--mode", "both", "--fail-on-mismatch", "--output"])
                        .arg(&json)
                        .arg("--log")
                        .arg(&log);
                }
                let output = cmd.output()?;
                let stderr = String::from_utf8_lossy(&output.stderr);
                eprintln!(
                    "{stem} exit={} report={json:?} log={log:?}\n{stderr}",
                    output.status
                );
                assert!(output.status.success(), "{stem} {stderr}");
                let report: Value = serde_json::from_slice(&std::fs::read(&json)?)?;
                let (rows, events) = if command == "verify" {
                    (&report["summary"]["results"], Vec::new())
                } else {
                    let events = std::fs::read_to_string(&log)?
                        .lines()
                        .map(serde_json::from_str::<Value>)
                        .collect::<Result<Vec<_>, _>>()?;
                    (&report["cases"], events)
                };
                let rows = rows.as_array().unwrap();
                assert_eq!(rows.len(), 2);
                let mut pids = std::collections::BTreeSet::new();
                for mode in ["strict", "hardened"] {
                    let row = rows.iter().find(|r| r["mode"] == mode).unwrap();
                    let policy = &row["runtime_mode"];
                    let observed = &row["printf_check"]["observed"];
                    let entry = &observed["abi_entry"];
                    assert_eq!(row["passed"], true, "{row}");
                    assert_eq!(policy["environment"], mode);
                    assert_eq!(policy["before"], mode);
                    assert_eq!(policy["after"], mode);
                    assert_eq!(policy["child"]["isolated"], isolated);
                    assert_eq!(policy["child"]["sequence"], 1);
                    let pid = policy["pid"].as_u64().unwrap();
                    assert!(pid > 0 && pids.insert(pid));
                    assert_eq!(entry["pid"], pid);
                    assert_eq!(entry["mode"], mode);
                    assert_eq!(entry["calls"], 1);
                    assert_eq!(
                        observed["route"]["candidate_provider"],
                        "frankenlibc_abi::stdio_abi::snprintf"
                    );
                    assert_eq!(
                        observed["candidate"]["stored_bytes"],
                        serde_json::json!(b"hello")
                    );
                    assert!(stderr.contains(row["trace_id"].as_str().unwrap()));
                    if command != "verify" {
                        assert!(
                            events.iter().any(|e| {
                                e["event"] == "conformance.runtime_mode_startup"
                                    && e["outcome"] == "pass"
                                    && e["mode"] == mode
                                    && e["details"]["mode_source"] == "child_process_env"
                                    && e["details"]["process_pid"] == pid
                                    && e["details"]["published_mode"] == mode
                            }),
                            "{events:?}"
                        );
                        assert!(events.iter().any(|e| {
                            e["event"] == "conformance.fixture_execution"
                                && e["trace_id"] == row["trace_id"]
                                && e["runtime_mode"] == mode
                                && e["details"]["abi_entry"] == *entry
                        }));
                    }
                }
            }
        }
    }
    Ok(())
}

#[test]
fn printf_effects_challenge_literal_and_mode() -> Result<(), Box<dyn std::error::Error>> {
    use frankenlibc_fixture_exec::ObservedExecution;
    use frankenlibc_harness::conformance_matrix::{
        CaseExecution, build_conformance_matrix_with_executor,
    };
    use frankenlibc_harness::verify::VerificationResult;
    use std::io::Write;

    // This is the actual string rendered by both libraries. Its spelling
    // collides with an old display marker for an unavailable oracle.
    let literal = "UNSUPPORTED_HOST_ORACLE";
    let inputs = serde_json::json!({"format": literal, "size": literal.len() + 1});
    let set = FixtureSet::from_json(
        &serde_json::json!({
            "version":"v1", "family":"stdio/printf", "captured_at":"2026-12-19T00:00:00Z",
            "cases":[{"name":"literal_marker", "function":"snprintf", "mode":"strict",
                "spec_section":"C11 7.21.6.5", "inputs":inputs, "expected_errno":0,
                "expected_return":literal.len(), "expected_output":literal}]
        })
        .to_string(),
    )?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_harness"))
        .args([
            "conformance-matrix-case",
            "--function",
            "snprintf",
            "--mode",
            "strict",
        ])
        .env("FRANKENLIBC_MODE", "strict")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    child
        .stdin
        .take()
        .ok_or("missing fixture child stdin")?
        .write_all(&serde_json::to_vec(&inputs)?)?;
    let output = child.wait_with_output()?;
    assert!(output.status.success());
    let wire: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(wire["pid"], pid);
    assert_eq!(wire["startup_mode_matches"], true);
    let cli: ObservedExecution = serde_json::from_value(wire.get("run").ok_or("no run")?.clone())?;
    assert_eq!(cli.runtime_mode.as_ref().map(|p| p.pid), Some(pid));
    // Route verification binds current_exe. Keep the CLI evidence separate
    // and replay an observation made by this test executable itself.
    let run =
        frankenlibc_fixture_exec::execute_observed_fixture_case("snprintf", &inputs, "strict")?;
    for observation in [&cli, &run] {
        assert_eq!(observation.run.host_output, literal);
        assert_eq!(observation.run.impl_output, literal);
        let printf = observation.printf.as_ref().ok_or("no printf effects")?;
        let process = observation.runtime_mode.as_ref().ok_or("no process mode")?;
        assert!(printf.mode_matches(process, "strict"));
        let host = printf.host.as_ref().ok_or("no host reference")?;
        assert_eq!(host.stored_bytes.as_deref(), Some(literal.as_bytes()));
        assert_eq!(printf.symbol_parity(), Some(true));
    }

    let replay = |observed: &ObservedExecution| {
        let matrix = build_conformance_matrix_with_executor(
            std::slice::from_ref(&set),
            MatrixMode::Strict,
            "printf_challenge",
            |_, _, _| CaseExecution::Completed(observed.clone()),
        );
        let [row] = matrix.cases.as_slice() else {
            panic!("expected one matrix row, got {}", matrix.cases.len());
        };
        row.clone()
    };
    let control = replay(&run);
    assert!(control.passed, "{control:?}");
    assert_eq!(control.host_parity, Some(true));
    let mut changed = run.clone();
    let first = changed
        .printf
        .as_mut()
        .and_then(|p| p.host.as_mut())
        .and_then(|h| h.stored_bytes.as_mut())
        .and_then(|bytes| bytes.first_mut())
        .ok_or("missing reference byte")?;
    *first ^= 1;
    // A stale true bit is inconsistent. Recomputing the dependent bit must
    // instead expose a real disagreement, with the candidate still correct.
    let stale = replay(&changed);
    assert_eq!(stale.error.as_deref(), Some("inconsistent printf effects"));
    changed.run.host_parity = false;
    let disagreement = replay(&changed);
    assert_eq!(disagreement.host_parity, Some(false));
    assert_eq!(
        disagreement.first_failing_field,
        Some(FailureField::HostParity)
    );
    assert!(!disagreement.passed);
    let mut wrong_mode = run.clone();
    let entry = wrong_mode
        .printf
        .as_mut()
        .and_then(|p| p.abi_entry.as_mut())
        .ok_or("missing entry")?;
    entry.mode = Some("hardened".into());
    let rejected = replay(&wrong_mode);
    assert_eq!(
        rejected.error.as_deref(),
        Some("snprintf ABI mode mismatch: expected strict")
    );
    assert!(!rejected.passed && rejected.host_parity.is_none());

    // Independently exercise the verification report reader with identical
    // display fields, including a missing host and a missing entry witness.
    let rows = TestRunner::new("printf_challenge", "strict").run(&set);
    assert_eq!(rows.len(), 1);
    let original = serde_json::to_value(rows.first().ok_or("no verifier result")?)?;
    let read = |value| -> Result<Option<bool>, serde_json::Error> {
        Ok(serde_json::from_value::<VerificationResult>(value)?.observed_host_parity())
    };
    assert_eq!(read(original.clone())?, Some(true));
    for (field, value) in [
        (
            "/printf_check/observed/host/stored_bytes/0",
            serde_json::json!(b'U' ^ 1),
        ),
        ("/printf_check/observed/host", serde_json::Value::Null),
        (
            "/printf_check/observed/abi_entry/mode",
            serde_json::json!("hardened"),
        ),
        ("/printf_check/observed/abi_entry", serde_json::Value::Null),
    ] {
        let mut trial = original.clone();
        *trial.pointer_mut(field).ok_or("missing challenge field")? = value;
        assert_eq!(read(trial)?, None, "{field}");
    }
    assert_eq!(read(original)?, Some(true));
    eprintln!(
        "printf_challenge child={pid} exit={} control={control:?} disagreement={disagreement:?} wrong_mode={rejected:?}",
        output.status
    );
    Ok(())
}

#[test]
fn mode_evidence_opposing_child_reports_actual_entry() -> Result<(), Box<dyn std::error::Error>> {
    use std::io::Write;
    for (ambient, requested) in [("strict", "hardened"), ("hardened", "strict")] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_harness"))
            .args([
                "conformance-matrix-case",
                "--function",
                "snprintf",
                "--mode",
                requested,
            ])
            .env("FRANKENLIBC_MODE", ambient)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let pid = child.id();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(br#"{"size":6,"format":"hello"}"#)?;
        let output = child.wait_with_output()?;
        assert!(output.status.success());
        let wire: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        eprintln!("opposing child exit={} {wire}", output.status);
        assert_eq!(wire["startup_mode_matches"], false);
        assert_eq!(wire["startup_published_mode"], ambient);
        assert_eq!(wire["pid"], pid);
        assert_eq!(wire["run"]["printf"]["abi_entry"]["mode"], ambient);
        assert_eq!(wire["run"]["impl_output"], "hello");
    }
    Ok(())
}

#[test]
fn mode_evidence_stream_failure_preserves_other_mode() -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::json;
    use std::time::{SystemTime, UNIX_EPOCH};

    let run = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let root = std::env::temp_dir().join(format!("mode-stream-{}-{run}", std::process::id()));
    let fixtures = root.join("fixtures");
    std::fs::create_dir_all(&fixtures)?;
    for cause in ["crash", "timeout"] {
        let literal = |name| {
            json!({
                "name":name, "function":"snprintf", "mode":"both", "spec_section":"C",
                "inputs":{"format":"hello","size":6}, "expected_output":"hello", "expected_return":5
            })
        };
        let source = json!({
            "version":"v1", "family":"stream", "captured_at":"2026-02-25T00:00:00Z",
            "cases":[literal("first"), {
                "name":"stop", "function":format!("__harness_test_{cause}"),
                "mode":"strict", "spec_section":"test", "inputs":{}, "expected_output":"n/a"
            }, literal("last")]
        });
        std::fs::write(fixtures.join("stream.json"), serde_json::to_vec(&source)?)?;
        let json = root.join(format!("{cause}.json"));
        let log = root.join(format!("{cause}.jsonl"));
        let output = Command::new(env!("CARGO_BIN_EXE_harness"))
            .args(["conformance-matrix", "--fixture"])
            .arg(&fixtures)
            .args(["--mode", "both", "--case-timeout-ms", "1000"])
            .args(["--fail-on-mismatch", "--output"])
            .arg(&json)
            .arg("--log")
            .arg(&log)
            .output()?;
        eprintln!("{cause} report={json:?} log={log:?} {output:?}");
        assert!(!output.status.success());
        let matrix: serde_json::Value = serde_json::from_slice(&std::fs::read(json)?)?;
        let rows = matrix["cases"].as_array().unwrap();
        assert_eq!(rows.len(), 5);
        assert!(rows.iter().any(|r| r["status"] == cause));
        assert!(rows.iter().any(|r| {
            r["mode"] == "strict"
                && r["status"] == "error"
                && r["error"]
                    .as_str()
                    .unwrap_or("")
                    .contains("stream incomplete")
        }));
        let other: Vec<_> = rows.iter().filter(|r| r["mode"] == "hardened").collect();
        assert_eq!(other.len(), 2);
        assert!(other.iter().all(|r| r["passed"] == true));
        assert_eq!(
            other[0]["runtime_mode"]["pid"],
            other[1]["runtime_mode"]["pid"]
        );
        for (index, row) in other.iter().enumerate() {
            assert_eq!(row["runtime_mode"]["child"]["sequence"], index + 1);
        }
    }
    Ok(())
}

#[test]
fn printf_conformance_fixture_exists() -> Result<(), String> {
    let path = repo_root()?.join("tests/conformance/fixtures/printf_conformance.json");
    assert!(path.exists(), "printf_conformance.json fixture must exist");
    Ok(())
}

#[test]
fn printf_conformance_fixture_valid_schema() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    assert_eq!(fixture.version, "v1");
    assert_eq!(fixture.family, "printf_conformance");
    assert!(!fixture.cases.is_empty(), "Must have test cases");
    for case in &fixture.cases {
        assert!(!case.name.is_empty(), "Case name must not be empty");
        assert!(!case.function.is_empty(), "Function must not be empty");
    }
    Ok(())
}

#[test]
fn printf_conformance_covers_integer_specifiers() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("_d_")),
        "Missing %d tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("_i_")),
        "Missing %i tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("_u_")),
        "Missing %u tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("_o_")),
        "Missing %o tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("_x_")),
        "Missing %x tests"
    );
    Ok(())
}

#[test]
fn printf_conformance_covers_float_specifiers() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("_f_")),
        "Missing %f tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("_e_")),
        "Missing %e tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("_g_")),
        "Missing %g tests"
    );
    Ok(())
}

#[test]
fn printf_conformance_covers_string_specifiers() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("_s_")),
        "Missing %s tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("_c_")),
        "Missing %c tests"
    );
    Ok(())
}

#[test]
fn printf_conformance_covers_flags() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("left")),
        "Missing left-justify (-) tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("zero_pad")),
        "Missing zero-pad (0) tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("plus")),
        "Missing plus (+) flag tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("space")),
        "Missing space flag tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("alt")),
        "Missing alternate (#) flag tests"
    );
    Ok(())
}

#[test]
fn printf_conformance_covers_length_modifiers() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("hh_")),
        "Missing hh length tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("h_")),
        "Missing h length tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("l_")),
        "Missing l length tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("ll_")),
        "Missing ll length tests"
    );
    Ok(())
}

#[test]
fn printf_conformance_covers_snprintf() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    let snprintf_cases = fixture
        .cases
        .iter()
        .filter(|c| c.function == "snprintf")
        .count();
    assert!(snprintf_cases >= 2, "snprintf needs at least 2 test cases");
    Ok(())
}

#[test]
fn printf_conformance_modes_valid() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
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
fn printf_conformance_case_count_stable() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    assert!(
        fixture.cases.len() >= 50,
        "printf_conformance fixture has {} cases, expected at least 50",
        fixture.cases.len()
    );
    eprintln!(
        "printf_conformance fixture has {} test cases",
        fixture.cases.len()
    );
    Ok(())
}

#[test]
fn printf_conformance_has_spec_references() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    for case in &fixture.cases {
        assert!(
            case.spec_section.contains("C11") || case.spec_section.contains("POSIX"),
            "Case {} spec_section should reference C11 or POSIX: {}",
            case.name,
            case.spec_section
        );
    }
    Ok(())
}

#[test]
fn printf_conformance_covers_special_values() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    let case_names: Vec<&str> = fixture.cases.iter().map(|c| c.name.as_str()).collect();
    assert!(
        case_names.iter().any(|n| n.contains("inf")),
        "Missing infinity tests"
    );
    assert!(
        case_names.iter().any(|n| n.contains("nan")),
        "Missing NaN tests"
    );
    Ok(())
}

// ---------------------------------------------------------------------------
// Execution coverage (bd-12hh)
// ---------------------------------------------------------------------------
//
// Dispatch fixture cases with a concrete `expected_output: Some(String)`
// through both the in-process executor and the isolated harness
// subprocess. Cases that rely on `expected_output_bytes` or
// `expected_output_pattern` (e.g. %p pointer addresses, %a hex floats
// whose exact output is non-deterministic) are skipped here — their
// validation belongs in a dedicated bytes/pattern path.

/// Cases where FrankenLibC's fixture output is correct, but the host
/// oracle path cannot yet push an x86_64 `long double` through Rust's
/// C-variadic boundary and reports an explicit oracle gap.
const HOST_LONG_DOUBLE_ORACLE_GAPS: &[&str] = &["sprintf_Lf_basic", "sprintf_Le_basic"];

fn case_has_host_long_double_oracle_gap(name: &str) -> bool {
    HOST_LONG_DOUBLE_ORACLE_GAPS.contains(&name)
}

fn host_output_is_explicit_long_double_oracle_gap(value: &str) -> bool {
    matches!(value, "UNSUPPORTED_HOST_ORACLE" | "nan" | "-nan")
}

#[test]
fn printf_conformance_fixture_cases_match_execute_fixture_case() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    let mut executed = 0usize;
    let mut skipped = 0usize;

    for case in &fixture.cases {
        if case_has_host_long_double_oracle_gap(&case.name) {
            eprintln!("skip {} — host long-double oracle gap", case.name);
            skipped += 1;
            continue;
        }
        let Some(expected_output) = case.expected_output.as_deref() else {
            skipped += 1;
            continue;
        };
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
            if case.expected_n_value.is_some() {
                assert_eq!(*mode, "hardened");
                assert_eq!(result.host_output, "SKIP");
                assert!(!result.host_parity);
            } else {
                assert!(
                    result.host_parity || result.host_output == "UB",
                    "defined host behavior diverged for {} ({mode}): host={}, impl={}",
                    case.name,
                    result.host_output,
                    result.impl_output
                );
            }
            executed += 1;
        }
    }
    eprintln!(
        "printf_conformance in-process: executed={executed} skipped={skipped} (skipped cases use expected_output_bytes/pattern)"
    );
    Ok(())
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
    printf: Option<frankenlibc_fixture_exec::PrintfObservation>,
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

#[test]
fn printf_long_double_host_oracle_gap_is_explicit_in_process() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    let mut seen = Vec::new();

    for case in &fixture.cases {
        if !matches!(case.name.as_str(), "sprintf_Lf_basic" | "sprintf_Le_basic") {
            continue;
        }
        let expected_output = case
            .expected_output
            .as_deref()
            .ok_or_else(|| String::from("long-double printf fixture missing expected_output"))?;
        let result = execute_fixture_case(&case.function, &case.inputs, "strict")
            .map_err(|err| format!("long-double printf fixture failed in process: {err}"))?;
        assert_eq!(
            result.impl_output, expected_output,
            "FrankenLibC long-double fixture output mismatch for {}",
            case.name
        );
        assert!(
            !result.host_parity,
            "host long-double oracle gap should remain explicit for {}",
            case.name
        );
        assert!(
            host_output_is_explicit_long_double_oracle_gap(&result.host_output),
            "host long-double oracle should expose an explicit varargs gap for {}: host={}, impl={}",
            case.name,
            result.host_output,
            result.impl_output
        );
        seen.push(case.name.as_str());
    }

    assert_eq!(
        seen,
        vec!["sprintf_Lf_basic", "sprintf_Le_basic"],
        "long-double printf fixtures must execute instead of being skipped"
    );
    Ok(())
}

#[test]
fn printf_long_double_host_oracle_gap_is_explicit_via_harness_matrix() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    let mut seen = Vec::new();

    for case in &fixture.cases {
        if !matches!(case.name.as_str(), "sprintf_Lf_basic" | "sprintf_Le_basic") {
            continue;
        }
        let expected_output = case
            .expected_output
            .as_deref()
            .ok_or_else(|| String::from("long-double printf fixture missing expected_output"))?;
        let result = execute_case_via_harness(&case.function, &case.inputs, "strict")
            .map_err(|err| format!("long-double printf fixture failed via harness: {err}"))?;
        assert!(
            !result.host_parity,
            "host long-double oracle gap should remain explicit via harness for {}",
            case.name
        );
        assert!(
            host_output_is_explicit_long_double_oracle_gap(&result.host_output),
            "host long-double oracle should expose an explicit varargs gap via harness for {}: host={}, impl={}",
            case.name,
            result.host_output,
            result.impl_output
        );
        assert_eq!(result.impl_output, expected_output);
        seen.push(case.name.as_str());
    }

    assert_eq!(
        seen,
        vec!["sprintf_Lf_basic", "sprintf_Le_basic"],
        "long-double printf fixtures must execute through the harness matrix"
    );
    Ok(())
}

#[test]
fn printf_conformance_fixture_executes_with_host_parity_via_harness_matrix() -> Result<(), String> {
    let fixture = load_fixture("printf_conformance")?;
    let mut executed = 0usize;
    let mut skipped = 0usize;

    for case in &fixture.cases {
        if case_has_host_long_double_oracle_gap(&case.name) {
            eprintln!("skip {} — host long-double oracle gap", case.name);
            skipped += 1;
            continue;
        }
        let Some(expected_output) = case.expected_output.as_deref() else {
            skipped += 1;
            continue;
        };
        let modes: &[&str] = if case.mode.eq_ignore_ascii_case("both") {
            &["strict", "hardened"]
        } else {
            &[case.mode.as_str()]
        };

        for mode in modes {
            let result =
                execute_case_via_harness(&case.function, &case.inputs, mode).map_err(|err| {
                    format!(
                        "printf_conformance case {} ({mode}) failed to execute via harness: {err}",
                        case.name
                    )
                })?;
            if let Some(expected) = case.expected_n_value {
                assert_eq!(*mode, "hardened");
                assert_eq!(result.host_output, "SKIP");
                assert!(!result.host_parity);
                let effects = result.printf.as_ref().expect("child must transport %n");
                assert!(effects.host.is_none());
                assert_eq!(effects.candidate.n_value, Some(expected));
            } else {
                assert!(
                    result.host_parity || result.host_output == "UB",
                    "printf_conformance case {} ({mode}) lost host parity via harness: host_output={}, impl_output={}",
                    case.name,
                    result.host_output,
                    result.impl_output
                );
            }
            assert_eq!(
                result.impl_output, expected_output,
                "printf_conformance case {} ({mode}) mismatched fixture output via harness",
                case.name
            );
            executed += 1;
        }
    }
    eprintln!("printf_conformance harness-matrix: executed={executed} skipped={skipped}");
    Ok(())
}
