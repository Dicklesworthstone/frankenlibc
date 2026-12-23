//! Test execution engine.

use crate::fixtures::FixtureSet;
use crate::verify::{
    VerificationResult, expected_output_match, expected_output_match_note, report_actual_output,
    report_note_output,
};
use crate::{FixtureCase, diff};
use frankenlibc_fixture_exec::execute_observed_fixture_case;

/// Runs a fixture set and collects verification results.
pub struct TestRunner {
    /// Name of the test campaign.
    pub campaign: String,
    /// Mode being tested (strict or hardened).
    pub mode: String,
}

impl TestRunner {
    /// Create a new test runner.
    #[must_use]
    pub fn new(campaign: impl Into<String>, mode: impl Into<String>) -> Self {
        Self {
            campaign: campaign.into(),
            mode: mode.into(),
        }
    }

    /// Run all fixtures in a set and return results.
    pub fn run(&self, fixture_set: &FixtureSet) -> Vec<VerificationResult> {
        fixture_set
            .cases
            .iter()
            .filter(|case| mode_matches(&self.mode, &case.mode))
            .map(|case| {
                let evidence = execute_case(case, &self.mode);
                let case_name = case.display_name(&self.mode);
                let trace_id = case.trace_id(&self.campaign, &fixture_set.family, &self.mode);
                VerificationResult {
                    inputs: case.inputs.clone(),
                    trace_id,
                    campaign: self.campaign.clone(),
                    family: fixture_set.family.clone(),
                    symbol: case.function.clone(),
                    mode: self.mode.clone(),
                    case_name,
                    spec_section: case.spec_section.clone(),
                    passed: evidence.passed,
                    expected: case.expected_output.clone(),
                    actual: evidence.actual,
                    errno_check: evidence.errno_check,
                    first_failing_field: evidence.first_failing_field,
                    host_output: evidence.host_output,
                    host_observation: evidence.host_observation,
                    runtime_mode: evidence.runtime_mode,
                    printf_check: evidence.printf_check,
                    host_parity: evidence.host_parity,
                    diff: evidence.diff,
                }
            })
            .collect()
    }
}

fn mode_matches(active_mode: &str, case_mode: &str) -> bool {
    let active = active_mode.to_ascii_lowercase();
    let case = case_mode.to_ascii_lowercase();
    case == active || case == "both"
}

#[derive(Debug)]
struct RunnerCaseEvidence {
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
}

fn execute_case(case: &FixtureCase, active_mode: &str) -> RunnerCaseEvidence {
    // Fixture cases with mode=both should execute under the runner's active mode.
    let execution = execute_observed_fixture_case(&case.function, &case.inputs, active_mode)
        .and_then(|observed| {
            crate::verify::validate_live_comparison(case, active_mode, &observed)?;
            Ok(observed)
        });
    match execution {
        Ok(observed) => {
            let check = crate::verify::ErrnoCheck::evaluate(case, observed.observation);
            let host_parity = observed.symbol_host_parity();
            let run = observed.run;
            let mut notes = Vec::new();
            if host_parity == Some(false) {
                notes.push(format!(
                    "{active_mode} host parity mismatch: host={}, impl={}",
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
            // Typed comparisons must replay the original bytes. For example,
            // memcpy can copy "-nan" without performing floating point work.
            let report_host_output = if observed.host_observation.is_some() {
                run.host_output
            } else {
                report_actual_output(
                    &case.function,
                    &case.expected_output,
                    &report_note_output(&run.host_output),
                    host_match_kind,
                )
            };

            let mut diff_out = None;
            if match_kind.is_none() {
                diff_out = Some(diff::render_diff(&case.expected_output, &run.impl_output));
            } else if !notes.is_empty() {
                diff_out = Some(notes.join("\n"));
            }

            let first_failing_field = output.first_failure(check, host_parity != Some(false));
            RunnerCaseEvidence {
                actual: report_actual_output(
                    &case.function,
                    &case.expected_output,
                    &run.impl_output,
                    match_kind,
                ),
                host_output: host_parity.map(|_| report_host_output),
                host_observation: observed.host_observation,
                runtime_mode: observed.runtime_mode,
                printf_check: output.printf,
                host_parity,
                errno_check: Some(check),
                first_failing_field,
                diff: check.with_diagnostic(diff_out),
                passed: first_failing_field.is_none(),
            }
        }
        Err(err) => {
            let actual = format!("unsupported:{err}");
            let diff_out = Some(diff::render_diff(&case.expected_output, &actual));
            RunnerCaseEvidence {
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
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FixtureSet;

    #[test]
    fn pattern_matches_keep_scalar_outputs_replayable() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"ctype",
                "captured_at":"2026-02-09T00:00:00Z",
                "cases":[
                    {"name":"alpha","function":"isalpha","spec_section":"C","inputs":{"c":65},"expected_output":"^1$","expected_errno":0,"mode":"both"}
                ]
            }"#,
        )
        .expect("valid ctype fixture");

        for mode in ["strict", "hardened"] {
            let mut rows = TestRunner::new("pattern", mode).run(&fixture);
            assert_eq!(rows.len(), 1);
            let row = &mut rows[0];
            assert!(row.passed);
            assert_eq!(row.actual, "1");
            assert_eq!(row.host_output.as_deref(), Some("1"));
            assert_eq!(row.observed_host_parity(), Some(true));
            row.inputs["c"] = 66.into();
            assert_eq!(row.observed_host_parity(), None);
        }
    }

    #[test]
    fn strict_runner_executes_matching_cases() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"string/memcpy",
                "captured_at":"2026-02-09T00:00:00Z",
                "cases":[
                    {"name":"strict_copy","function":"memcpy","spec_section":"POSIX memcpy","inputs":{"src":[1,2,3],"dst_len":3,"n":2},"expected_output":"[1, 2, 0]","expected_errno":0,"mode":"strict"},
                    {"name":"hard_copy","function":"memcpy","spec_section":"POSIX memcpy","inputs":{"src":[1,2,3],"dst_len":3,"n":3},"expected_output":"[1, 2, 3]","expected_errno":0,"mode":"hardened"}
                ]
            }"#,
        )
        .expect("valid fixture json");

        let strict = TestRunner::new("smoke", "strict").run(&fixture);
        assert_eq!(strict.len(), 1);
        assert!(strict[0].passed);
        assert_eq!(strict[0].symbol, "memcpy");
        assert_eq!(strict[0].mode, "strict");
        assert_eq!(strict[0].host_output.as_deref(), Some("[1, 2, 0]"));
        assert_eq!(strict[0].host_parity, Some(true));
        assert!(strict[0].trace_id.contains("smoke::"));
    }

    #[test]
    fn hardened_runner_executes_matching_cases() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"string/strlen",
                "captured_at":"2026-02-09T00:00:00Z",
                "cases":[
                    {"name":"strict_len","function":"strlen","spec_section":"POSIX strlen","inputs":{"s":[65,0]},"expected_output":"1","expected_errno":0,"mode":"strict"},
                    {"name":"hard_len","function":"strlen","spec_section":"POSIX strlen","inputs":{"s":[70,79,79,0]},"expected_output":"3","expected_errno":0,"mode":"hardened"}
                ]
            }"#,
        )
        .expect("valid fixture json");

        let hardened = TestRunner::new("smoke", "hardened").run(&fixture);
        assert_eq!(hardened.len(), 1);
        assert!(hardened[0].passed);
        assert_eq!(hardened[0].symbol, "strlen");
        assert_eq!(hardened[0].mode, "hardened");
        assert_eq!(hardened[0].host_output.as_deref(), Some("3"));
        assert_eq!(hardened[0].host_parity, Some(true));
    }

    #[test]
    fn both_mode_fixture_executes_under_active_mode() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"string/strlen",
                "captured_at":"2026-02-09T00:00:00Z",
                "cases":[
                    {"name":"len_both","function":"strlen","spec_section":"POSIX strlen","inputs":{"s":[65,0]},"expected_output":"1","expected_errno":0,"mode":"both"}
                ]
            }"#,
        )
        .expect("valid fixture json");

        let strict = TestRunner::new("both", "strict").run(&fixture);
        assert_eq!(strict.len(), 1);
        assert!(strict[0].passed);
        assert_eq!(strict[0].case_name, "len_both [strict]");
        assert_eq!(strict[0].mode, "strict");

        let hardened = TestRunner::new("both", "hardened").run(&fixture);
        assert_eq!(hardened.len(), 1);
        assert!(hardened[0].passed);
        assert_eq!(hardened[0].case_name, "len_both [hardened]");
        assert_eq!(hardened[0].mode, "hardened");
    }

    #[test]
    fn strict_marks_overflow_fixture_as_ub() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"string/memcpy",
                "captured_at":"2026-02-09T00:00:00Z",
                "cases":[
                    {"name":"strict_overflow","function":"memcpy","spec_section":"TSM strict","inputs":{"src":[1,2,3,4],"dst_len":2,"n":4},"expected_output":"UB","expected_errno":0,"mode":"strict"}
                ]
            }"#,
        )
        .expect("valid fixture json");

        let strict = TestRunner::new("ub", "strict").run(&fixture);
        assert_eq!(strict.len(), 1);
        assert!(strict[0].passed);
        assert_eq!(strict[0].symbol, "memcpy");
    }

    #[test]
    fn hardened_truncates_unterminated_strlen_fixture() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"string/strlen",
                "captured_at":"2026-02-09T00:00:00Z",
                "cases":[
                    {"name":"hard_unterminated","function":"strlen","spec_section":"TSM hardened","inputs":{"s":[1,2,3]},"expected_output":"3","expected_errno":0,"mode":"hardened"}
                ]
            }"#,
        )
        .expect("valid fixture json");

        let hardened = TestRunner::new("hard", "hardened").run(&fixture);
        assert_eq!(hardened.len(), 1);
        assert!(hardened[0].passed);
        assert_eq!(hardened[0].symbol, "strlen");
    }
}
