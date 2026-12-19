//! Deterministic harness orchestration using /dp/asupersync tooling.
//!
//! This module is build/test tooling only. It is intentionally compiled behind
//! the `asupersync-tooling` feature so `libc.so` runtime crates never depend on
//! Asupersync.
//!
//! Goals:
//! - Deterministic scheduling: stable ordering of fixture sets and cases.
//! - Traceability IDs: stable per-execution identifiers.
//! - Structured evidence: checkpoints + structured events per case execution.

#![cfg(feature = "asupersync-tooling")]

use std::time::Instant;

use asupersync_conformance::logging::{ConformanceTestLogger, with_test_logger};
use asupersync_conformance::{Checkpoint, SuiteResult, SuiteTestResult, TestCategory, TestResult};
use frankenlibc_fixture_exec::execute_observed_fixture_case;
use serde_json::json;

use crate::conformance_matrix::CaseExecution;
use crate::diff;
use crate::fixtures::{FixtureCase, FixtureSet};
use crate::verify::{
    VerificationResult, expected_output_match, expected_output_match_note, report_actual_output,
    report_note_output,
};

/// Outputs from a deterministic fixture verification run.
#[derive(Debug)]
pub struct OrchestratedRun {
    /// Per-case verification results (for legacy markdown/json reporting).
    pub verification_results: Vec<VerificationResult>,
    /// Structured suite result (for tooling + evidence capture).
    pub suite: SuiteResult,
}

/// Run a fixture verification campaign deterministically and capture asupersync-style evidence.
#[must_use]
pub fn run_fixture_verification(campaign: &str, fixture_sets: &[FixtureSet]) -> OrchestratedRun {
    run_with_executor(campaign, fixture_sets, "direct", |case, mode| {
        execute_observed_fixture_case(&case.function, &case.inputs, mode)
            .map_or_else(CaseExecution::Error, CaseExecution::Completed)
    })
}

/// Keep ordering, verdicts and checkpoint capture identical across transports.
/// The callback supplies the actual child outcome, including timeout or crash.
#[must_use]
pub fn run_isolated_verification(
    campaign: &str,
    fixture_sets: &[FixtureSet],
    execute: impl FnMut(&FixtureCase, &str) -> CaseExecution,
) -> OrchestratedRun {
    run_with_executor(campaign, fixture_sets, "isolated", execute)
}

pub fn run_with_executor(
    campaign: &str,
    fixture_sets: &[FixtureSet],
    route: &str,
    mut execute: impl FnMut(&FixtureCase, &str) -> CaseExecution,
) -> OrchestratedRun {
    let suite_start = Instant::now();
    let mut suite = SuiteResult::new(format!("frankenlibc-harness:{campaign}"));
    let mut verification_results = Vec::new();

    let mut sets: Vec<&FixtureSet> = fixture_sets.iter().collect();
    sets.sort_by(|a, b| {
        a.family
            .cmp(&b.family)
            .then_with(|| a.captured_at.cmp(&b.captured_at))
            .then_with(|| a.version.cmp(&b.version))
    });

    for set in sets {
        let mut cases: Vec<&FixtureCase> = set.cases.iter().collect();
        cases.sort_by(|a, b| {
            a.function
                .cmp(&b.function)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.mode.cmp(&b.mode))
        });

        for case in cases {
            for exec_mode in case_execution_modes(&case.mode) {
                let (verification, suite_item) =
                    run_one_case(campaign, set, case, &exec_mode, route, || {
                        execute(case, &exec_mode)
                    });

                if suite_item.result.passed {
                    suite.passed += 1;
                } else {
                    suite.failed += 1;
                }
                suite.results.push(suite_item);
                verification_results.push(verification);
            }
        }
    }

    suite.total = suite.results.len();
    suite.duration_ms = suite_start.elapsed().as_millis() as u64;

    OrchestratedRun {
        verification_results,
        suite,
    }
}

fn case_execution_modes(mode: &str) -> Vec<String> {
    let mode = mode.trim();
    if mode.eq_ignore_ascii_case("both") {
        return vec![String::from("strict"), String::from("hardened")];
    }
    vec![mode.to_ascii_lowercase()]
}

fn category_for_family(family: &str) -> TestCategory {
    let family = family.to_ascii_lowercase();
    if family.contains("pthread") {
        return TestCategory::Sync;
    }
    if family.starts_with("time") {
        return TestCategory::Time;
    }
    if family.starts_with("signal") {
        return TestCategory::Cancel;
    }
    TestCategory::IO
}

/// Check the projections in dispatch order before the CLI sorts the report.
/// Timestamps belong to this execution and are never compared across runs.
pub fn validate_suite_evidence(
    rows: &[VerificationResult],
    suite: &SuiteResult,
    isolated: bool,
) -> Result<(), String> {
    use asupersync_conformance::logging::TestEventKind;
    let route = if isolated { "isolated" } else { "direct" };
    if rows.len() != suite.results.len() || rows.len() != suite.total {
        return Err(format!("{route} suite lost or duplicated a case"));
    }
    for (row, item) in rows.iter().zip(&suite.results) {
        let invalid = |field: &str| format!("{}: inconsistent {route} {field}", row.trace_id);
        if item.test_id != row.trace_id
            || item.test_name != row.case_name
            || item.category != category_for_family(&row.family)
            || item.expected != row.expected
            || item.result.passed != row.passed
            || item.result.duration_ms.is_none()
        {
            return Err(invalid("suite row"));
        }
        let [meta, inputs, outcome] = item.result.checkpoints.as_slice() else {
            return Err(invalid("checkpoint count"));
        };
        if meta.name != "meta"
            || meta.data["trace_id"] != row.trace_id
            || meta.data["campaign"] != row.campaign
            || meta.data["family"] != row.family
            || meta.data["function"] != row.symbol
            || meta.data["mode"] != row.mode
            || meta.data["route"] != route
            || meta.data["category"] != json!(item.category)
            || inputs.name != "inputs"
            || inputs.data["inputs"] != row.inputs
        {
            return Err(invalid("checkpoint identity"));
        }
        let diagnostic = if row.errno_check.is_some() {
            if outcome.name != "execution"
                || outcome.data["impl_output"] != row.actual
                || outcome.data["errno_check"] != json!(row.errno_check)
                || outcome.data["host_parity"] != json!(row.host_parity)
                || outcome.data["host_observation"] != json!(row.host_observation)
                || outcome.data["runtime_mode"] != json!(row.runtime_mode)
                || outcome.data["printf_check"] != json!(row.printf_check)
                || outcome.data["first_failing_field"] != json!(row.first_failing_field)
            {
                return Err(invalid("execution"));
            }
            row.diff
                .as_ref()
                .map(|diff| ("fixture.diff", json!({"diff": diff})))
        } else {
            let Some((cause, error)) = row.actual.split_once(':') else {
                return Err(invalid("failure cause"));
            };
            if outcome.name != "execution_error"
                || outcome.data["cause"] != cause
                || outcome.data["error"] != error
                || row.passed
            {
                return Err(invalid("execution error"));
            }
            Some(("fixture.error", json!({"error": error, "diff": row.diff})))
        };
        let [phase, events @ ..] = item.events.as_slice() else {
            return Err(invalid("missing events"));
        };
        if phase.kind != TestEventKind::Phase
            || phase.name != "execute"
            || events.len() != 3 + usize::from(diagnostic.is_some())
            || events.iter().any(|e| e.kind != TestEventKind::Checkpoint)
        {
            return Err(invalid("event sequence"));
        }
        for (event, checkpoint) in events.iter().zip(&item.result.checkpoints) {
            if event.name != format!("fixture.{}", checkpoint.name)
                || event.details != checkpoint.data
            {
                return Err(invalid(&checkpoint.name));
            }
        }
        if let Some((name, data)) = diagnostic
            && (events[3].name != name || events[3].details != data)
        {
            return Err(invalid(name));
        }
    }
    Ok(())
}

fn run_one_case(
    campaign: &str,
    set: &FixtureSet,
    case: &FixtureCase,
    exec_mode: &str,
    route: &str,
    execute: impl FnOnce() -> CaseExecution,
) -> (VerificationResult, SuiteTestResult) {
    let trace_id = case.trace_id(campaign, &set.family, exec_mode);
    let display_case_name = case.display_name(exec_mode);

    let logger = ConformanceTestLogger::new(&display_case_name, &case.spec_section);
    logger.phase("execute");

    let start = Instant::now();
    let evidence = with_test_logger(&logger, || {
        execute_case_with_evidence(&trace_id, campaign, set, case, exec_mode, route, execute)
    });
    let duration_ms = start.elapsed().as_millis() as u64;

    let verification = VerificationResult {
        inputs: case.inputs.clone(),
        trace_id: trace_id.clone(),
        campaign: campaign.to_string(),
        family: set.family.clone(),
        symbol: case.function.clone(),
        mode: exec_mode.to_string(),
        case_name: display_case_name.clone(),
        spec_section: case.spec_section.clone(),
        passed: evidence.passed,
        expected: case.expected_output.clone(),
        actual: evidence.actual.clone(),
        errno_check: evidence.errno_check,
        first_failing_field: evidence.first_failing_field,
        host_output: evidence.host_output.clone(),
        host_observation: evidence.host_observation,
        runtime_mode: evidence.runtime_mode,
        printf_check: evidence.printf_check,
        host_parity: evidence.host_parity,
        diff: evidence.diff.clone(),
    };

    let mut result = if evidence.passed {
        TestResult::passed()
    } else {
        let msg = evidence
            .diff
            .clone()
            .unwrap_or_else(|| String::from("mismatch"));
        TestResult::failed(msg)
    };
    result.duration_ms = Some(duration_ms);
    result.checkpoints = evidence.checkpoints;

    let suite_item = SuiteTestResult {
        test_id: trace_id,
        test_name: display_case_name,
        category: category_for_family(&set.family),
        expected: case.expected_output.clone(),
        result,
        events: logger.events(),
    };

    (verification, suite_item)
}

#[derive(Debug)]
struct CaseEvidence {
    actual: String,
    errno_check: Option<crate::verify::ErrnoCheck>,
    first_failing_field: Option<crate::verify::FailureField>,
    host_output: Option<String>,
    host_observation: Option<Box<frankenlibc_fixture_exec::HostObservation>>,
    runtime_mode: Option<Box<frankenlibc_fixture_exec::RuntimeModeObservation>>,
    printf_check: Option<Box<crate::verify::PrintfCheck>>,
    host_parity: Option<bool>,
    diff: Option<String>,
    passed: bool,
    checkpoints: Vec<Checkpoint>,
}

fn execute_case_with_evidence(
    trace_id: &str,
    campaign: &str,
    set: &FixtureSet,
    case: &FixtureCase,
    exec_mode: &str,
    route: &str,
    execute: impl FnOnce() -> CaseExecution,
) -> CaseEvidence {
    let mut checkpoints = Vec::with_capacity(3);
    let mut record = |name: &str, data: serde_json::Value| {
        asupersync_conformance::checkpoint(&format!("fixture.{name}"), data.clone());
        checkpoints.push(Checkpoint::new(name, data));
    };
    record(
        "meta",
        json!({
            "trace_id": trace_id,
            "campaign": campaign,
            "route": route,
            "category": category_for_family(&set.family),
            "family": &set.family,
            "function": &case.function,
            "case": &case.name,
            "mode": exec_mode,
            "spec_section": &case.spec_section,
        }),
    );
    record(
        "inputs",
        json!({
            "inputs": &case.inputs,
            "expected_errno": case.expected_errno,
        }),
    );

    let execution = match execute().checked(case, exec_mode) {
        CaseExecution::Completed(observed) => Ok(observed),
        CaseExecution::Error(error) => Err(("unsupported", error)),
        CaseExecution::Crash(error) => Err(("crash", error)),
        CaseExecution::Timeout(error) => Err(("timeout", error)),
    };
    match execution {
        Ok(observed) => {
            let check = crate::verify::ErrnoCheck::evaluate(case, observed.observation);
            let host_parity = observed.symbol_host_parity();
            let run = observed.run;
            let mut notes = Vec::new();
            if host_parity == Some(false) {
                notes.push(format!(
                    "{exec_mode} host parity mismatch: host={}, impl={}",
                    report_note_output(&run.host_output),
                    report_note_output(&run.impl_output)
                ));
            }
            if let Some(note) = run.note.clone() {
                notes.push(note);
            }
            let output =
                crate::verify::OutputCheck::evaluate(case, &run.impl_output, observed.printf);
            let match_kind = output.kind;
            if let Some(message) = output.diagnostic() {
                notes.push(message);
            }
            if let Some(kind) = match_kind
                && let Some(note) = expected_output_match_note(kind)
            {
                notes.push(note.to_string());
            }
            let host_match_kind = expected_output_match(&case.expected_output, &run.host_output);
            let report_host_output = report_actual_output(
                &case.function,
                &case.expected_output,
                &report_note_output(&run.host_output),
                host_match_kind,
            );
            let report_impl_output = report_actual_output(
                &case.function,
                &case.expected_output,
                &report_note_output(&run.impl_output),
                match_kind,
            );

            let mut diff_out = None;
            if match_kind.is_none() {
                diff_out = Some(diff::render_diff(&case.expected_output, &run.impl_output));
            } else if !notes.is_empty() {
                diff_out = Some(notes.join("\n"));
            }

            let diff_out = check.with_diagnostic(diff_out);
            let first_failing_field = output.first_failure(check, host_parity != Some(false));
            record(
                "execution",
                json!({
                    "first_failing_field": first_failing_field,
                    "errno_check": check,
                    "host_output": host_parity.map(|_| &report_host_output),
                    "host_observation": observed.host_observation,
                    "runtime_mode": observed.runtime_mode,
                    "printf_check": output.printf,
                    "host_reference": if case.function == "sprintf" {
                        frankenlibc_fixture_exec::HostReference::CandidateOnly
                    } else {
                        frankenlibc_fixture_exec::HostReference::from_output(&run.host_output)
                    },
                    "impl_output": &report_impl_output,
                    "host_parity": host_parity,
                    "note": &run.note,
                    "notes": notes,
                    "diff": &diff_out,
                }),
            );

            if let Some(diff_text) = diff_out.as_ref() {
                asupersync_conformance::checkpoint(
                    "fixture.diff",
                    json!({
                        "diff": diff_text,
                    }),
                );
            }

            CaseEvidence {
                actual: report_impl_output,
                errno_check: Some(check),
                first_failing_field,
                host_output: host_parity.map(|_| report_host_output),
                host_observation: observed.host_observation,
                runtime_mode: observed.runtime_mode,
                printf_check: output.printf,
                host_parity,
                diff: diff_out,
                passed: first_failing_field.is_none(),
                checkpoints,
            }
        }
        Err((cause, err)) => {
            let actual = format!("{cause}:{err}");
            let diff_out = Some(diff::render_diff(&case.expected_output, &actual));

            record(
                "execution_error",
                json!({
                    "cause": cause,
                    "error": &err,
                }),
            );

            if let Some(diff_text) = diff_out.as_ref() {
                asupersync_conformance::checkpoint(
                    "fixture.error",
                    json!({
                        "error": &err,
                        "diff": diff_text,
                    }),
                );
            }

            CaseEvidence {
                actual,
                errno_check: None,
                first_failing_field: Some(crate::verify::FailureField::Execution),
                host_output: None,
                host_observation: None,
                runtime_mode: None,
                printf_check: None,
                host_parity: None,
                diff: diff_out,
                passed: false,
                checkpoints,
            }
        }
    }
}
